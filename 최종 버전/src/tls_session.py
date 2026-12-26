#!/usr/bin/env python3
"""
역할 ② TLS 세션 (1212 업스트림 연결 풀링 버전):
지정 도메인의 HTTPS 를 선택적으로 복호화(MITM)하여 캐시하고,
원 서버(업스트림) 구간에도 TLS 연결 풀링을 적용해 Cold / MISS 지연을 단축한다.
"""

from __future__ import annotations
from collections import deque
from pathlib import Path
import select
import socket
import ssl
import sys
import threading
import time

_THIS_DIR = Path(__file__).resolve().parent
_PARENT_DIR = _THIS_DIR.parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))
if (_PARENT_DIR / "pki.py").is_file() and str(_PARENT_DIR) not in sys.path:
    sys.path.append(str(_PARENT_DIR))

import pki
import proxy

ALPN = ["http/1.1"]  # 우리 파서·캐시는 HTTP/1.1 텍스트만 다룬다
IDLE_TIMEOUT = proxy.TIMEOUT
MAX_REQUESTS_PER_CONN = 100
_HOP_BY_HOP = frozenset({
    b"connection",
    b"keep-alive",
    b"proxy-authenticate",
    b"proxy-authorization",
    b"proxy-connection",
    b"te",
    b"trailers",
    b"upgrade",
})
_IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "PUT", "DELETE"})


def parse_targets(spec):
    """'example.com, .wikipedia.org' -> {'example.com', '.wikipedia.org'}"""
    names = set()
    for item in spec.split(","):
        item = item.strip().lower().rstrip(".")
        if item:
            names.add(item)
    return names


def https_key(host, port, path):
    """캐시 키. HTTP 의 key_from_url 과 같은 규칙: host 소문자, 기본 포트(443) 생략, #조각 제거."""
    host = host.lower().rstrip(".")
    netloc = host if port == 443 else f"{host}:{port}"
    path = path.split("#", 1)[0]
    if not path.startswith("/"):
        path = "/" + path
    return f"https://{netloc}{path}"


def _origin_path(target, expected_host=None, expected_port=None):
    """요청 줄의 대상 -> 경로. 절대 URL(https://...)이면 authority(호스트/포트)까지 엄격 검증한다."""
    if not target or any(ord(ch) <= 32 or ord(ch) == 127 for ch in target):
        return None
    if target.startswith("/"):
        return target
    if target.lower().startswith("https://"):
        rest = target[len("https://"):]
        cuts = [i for i in (rest.find("/"), rest.find("?"), rest.find("#")) if i != -1]
        cut = min(cuts) if cuts else len(rest)
        authority = rest[:cut]
        if not authority or "@" in authority:
            return None
        try:
            auth_host, auth_port = parse_host_and_port(authority)
        except ValueError:
            return None
        effective_port = auth_port if auth_port is not None else 443
        if expected_host is not None:
            exp_host = (expected_host or "").strip().lower().rstrip(".").strip("[]")
            if auth_host != exp_host:
                return None
        if expected_port is not None and effective_port != int(expected_port):
            return None
        path = rest[cut:] if cut < len(rest) else "/"
        path = path.split("#", 1)[0]
        if not path:
            path = "/"
        return path if path.startswith("/") else "/" + path
    return None


def _header_value(head, name):
    values = []
    for line in head.split(b"\r\n")[1:]:
        key, _, value = line.partition(b":")
        if key.strip().lower() == name:
            values.append(value.strip().lower())
    if not values:
        return None
    return b", ".join(values)


def parse_host_header(head):
    """Return list of raw Host header values from HTTP request head."""
    hosts = []
    for line in head.split(b"\r\n")[1:]:
        key, _, value = line.partition(b":")
        if key.strip().lower() == b"host":
            hosts.append(value.strip().decode("latin-1", errors="ignore"))
    return hosts


def parse_host_and_port(raw_host):
    """Parse Host header value ('example.com', 'example.com:8443', '[::1]:8443') -> (norm_host, explicit_port_or_None)."""
    val = (raw_host or "").strip()
    if not val or "@" in val or any(ord(ch) <= 32 or ord(ch) == 127 for ch in val):
        raise ValueError(f"invalid Host header: {raw_host!r}")
    if val.startswith("["):
        end_b = val.find("]")
        if end_b == -1:
            raise ValueError(f"unclosed IPv6 Host header: {raw_host!r}")
        h = val[1:end_b].lower()
        rem = val[end_b + 1:]
        if rem:
            if not rem.startswith(":") or not (rem[1:].isascii() and rem[1:].isdigit()):
                raise ValueError(f"invalid port in Host header: {raw_host!r}")
            p = int(rem[1:])
            if not 1 <= p <= 65535:
                raise ValueError(f"port out of range: {p}")
            return h, p
        return h, None
    if ":" in val:
        h, p_str = val.split(":", 1)
        if not (p_str.isascii() and p_str.isdigit()):
            raise ValueError(f"invalid port in Host header: {raw_host!r}")
        p = int(p_str)
        if not 1 <= p <= 65535:
            raise ValueError(f"port out of range: {p}")
        return h.lower().rstrip("."), p
    return val.lower().rstrip("."), None


def validate_host_header(head, expected_host, expected_port, version="HTTP/1.1"):
    """Validate single Host header matching expected_host (and explicit port if provided).
    Returns (ok, parsed_host_or_None).
    """
    hosts = parse_host_header(head)
    if len(hosts) > 1:
        return False, None
    if not hosts:
        return (version.strip() != "HTTP/1.1"), None
    try:
        hdr_host, hdr_port = parse_host_and_port(hosts[0])
    except ValueError:
        return False, None
    exp_host = (expected_host or "").strip().lower().rstrip(".").strip("[]")
    if hdr_host != exp_host:
        return False, hdr_host
    if hdr_port is not None and hdr_port != int(expected_port):
        return False, hdr_host
    return True, hdr_host


def for_client(response, method, keep_alive):
    """원 서버 응답(또는 캐시 응답)을 브라우저와의 keep-alive 연결에 맞게 고친다."""
    end = response.find(b"\r\n\r\n")
    if end == -1:
        return response, False
    head, body = response[:end], response[end + 4:]
    lines = head.split(b"\r\n")
    status = lines[0].split(b" ", 2)
    code = status[1] if len(status) > 1 else b""
    no_body = method == "HEAD" or code in (b"204", b"304") or code.startswith(b"1")

    protected_e2e = getattr(
        proxy,
        "_PROTECTED_END_TO_END_HEADERS",
        frozenset({
            b"host", b"content-length", b"transfer-encoding", b"cookie", b"authorization",
            b"set-cookie", b"cache-control", b"pragma", b"expires", b"vary", b"etag",
            b"last-modified", b"age", b"date", b"content-type", b"content-encoding",
            b"content-disposition", b"content-range", b"range", b"location", b"www-authenticate",
        }),
    )
    drop_headers = set(_HOP_BY_HOP)
    for line in lines[1:]:
        hname, _, hval = line.partition(b":")
        if hname.strip().lower() == b"connection":
            for tok in hval.split(b","):
                t = tok.strip().lower()
                if t and t not in protected_e2e:
                    drop_headers.add(t)

    status_line = b"HTTP/1.1 " + status[1] + (b" " + status[2] if len(status) > 2 else b"")
    out = [status_line if status[0].startswith(b"HTTP/") and len(status) > 1 else lines[0]]
    framed = no_body
    for line in lines[1:]:
        name, _, value = line.partition(b":")
        name, value = name.strip().lower(), value.strip().lower()
        if name in drop_headers:
            continue
        if name == b"content-length" and not no_body:
            framed = True
            if not (value.isascii() and value.isdigit()) or int(value) != len(body):
                keep_alive = False
        elif name == b"transfer-encoding" and not no_body:
            te_toks = [t.strip(b" \t") for t in value.split(b",") if t.strip(b" \t")]
            if te_toks and te_toks[-1] == b"chunked":
                framed = True
                if not proxy.is_complete_chunked_body(body):
                    keep_alive = False
            else:
                keep_alive = False
        out.append(line)
    if not framed:
        out.append(b"Content-Length: %d" % len(body))
    out.append(b"Connection: keep-alive" if keep_alive else b"Connection: close")
    return b"\r\n".join(out) + b"\r\n\r\n" + body, keep_alive


_BROWSER_CACHE_DROP = frozenset({
    b"cache-control",
    b"expires",
    b"etag",
    b"last-modified",
    b"pragma",
})


def format_response_head(
    head: bytes,
    body_len: int | None,
    method: str,
    keep_alive: bool,
    age_seconds: int | None = None,
    strip_browser_cache: bool = False,
    trusted_framed: bool = False,
    body_for_chunk_check: bytes | None = None,
):
    """
    단일 패스로 응답 헤더만 재구성합니다 (본문 복사 0회, 캐시 HIT 시 chunked 재스캔 생략).
    body_len=None 은 스트리밍(EOF 종료) 응답을 의미하며 keep_alive=False 로 강제합니다.
    반환: (wire_head_with_crlfcrlf, keep_alive, no_body)
    """
    lines = head.split(b"\r\n")
    status = lines[0].split(b" ", 2)
    code = status[1] if len(status) > 1 else b""
    no_body = method == "HEAD" or code in (b"204", b"304") or code.startswith(b"1")

    protected_e2e = getattr(
        proxy,
        "_PROTECTED_END_TO_END_HEADERS",
        frozenset({
            b"host", b"content-length", b"transfer-encoding", b"cookie", b"authorization",
            b"set-cookie", b"cache-control", b"pragma", b"expires", b"vary", b"etag",
            b"last-modified", b"age", b"date", b"content-type", b"content-encoding",
            b"content-disposition", b"content-range", b"range", b"location", b"www-authenticate",
        }),
    )
    drop_headers = set(_HOP_BY_HOP)
    for line in lines[1:]:
        hname, _, hval = line.partition(b":")
        if hname.strip().lower() == b"connection":
            for tok in hval.split(b","):
                t = tok.strip().lower()
                if t and t not in protected_e2e:
                    drop_headers.add(t)

    status_line = b"HTTP/1.1 " + status[1] + (b" " + status[2] if len(status) > 2 else b"")
    out = [status_line if status[0].startswith(b"HTTP/") and len(status) > 1 else lines[0]]
    framed = no_body
    for line in lines[1:]:
        name, _, value = line.partition(b":")
        lname = name.strip().lower()
        if lname in drop_headers:
            continue
        if age_seconds is not None and lname == b"age":
            continue
        if strip_browser_cache and lname in _BROWSER_CACHE_DROP:
            continue
        lval = value.strip().lower()
        if lname == b"content-length" and not no_body:
            framed = True
            if body_len is not None:
                if not (lval.isascii() and lval.isdigit()) or int(lval) != body_len:
                    keep_alive = False
        elif lname == b"transfer-encoding" and not no_body:
            te_toks = [t.strip(b" \t") for t in lval.split(b",") if t.strip(b" \t")]
            if te_toks and te_toks[-1] == b"chunked":
                framed = True
                if not trusted_framed and body_for_chunk_check is not None:
                    if not proxy.is_complete_chunked_body(body_for_chunk_check):
                        keep_alive = False
            else:
                keep_alive = False
        out.append(line)

    if not framed:
        if body_len is not None:
            out.append(b"Content-Length: %d" % body_len)
        else:
            keep_alive = False

    if age_seconds is not None:
        out.append(f"Age: {max(0, int(age_seconds))}".encode("latin-1"))

    if strip_browser_cache:
        out.append(b"Cache-Control: no-store, no-cache, must-revalidate, max-age=0")
        out.append(b"Pragma: no-cache")
        out.append(b"Expires: 0")

    out.append(b"Connection: keep-alive" if keep_alive else b"Connection: close")
    return b"\r\n".join(out) + b"\r\n\r\n", keep_alive, no_body


def sendall_formatted(
    sock,
    raw_response: bytes,
    method: str,
    keep_alive: bool,
    head_end: int | None = None,
    age_seconds: int | None = None,
    strip_browser_cache: bool = False,
    trusted_framed: bool = False,
) -> bool:
    """
    본문 bytes 복사 없이(memoryview 슬라이스 사용) 헤더만 가공해 소켓으로 전송합니다.
    반환: keep_alive 유지 여부
    """
    end = head_end if (head_end is not None and head_end >= 0) else raw_response.find(b"\r\n\r\n")
    if end == -1:
        sock.sendall(raw_response)
        return False
    head = raw_response[:end]
    body_offset = end + 4
    body_len = len(raw_response) - body_offset
    wire_head, keep, no_body = format_response_head(
        head,
        body_len=body_len,
        method=method,
        keep_alive=keep_alive,
        age_seconds=age_seconds,
        strip_browser_cache=strip_browser_cache,
        trusted_framed=trusted_framed,
        body_for_chunk_check=None if trusted_framed else raw_response[body_offset:],
    )
    if no_body or body_len <= 0:
        sock.sendall(wire_head)
    else:
        sock.sendall(wire_head)
        sock.sendall(memoryview(raw_response)[body_offset:])
    return keep


class UpstreamTlsPool:
    """Thread-safe per-(host, port) pool of reusable upstream SSLSockets."""

    def __init__(self, max_per_host=16, idle_ttl=60.0, max_uses=200):
        self.max_per_host = max_per_host
        self.idle_ttl = idle_ttl
        self.max_uses = max_uses
        self._lock = threading.Lock()
        self._pools = {}  # (host, port) -> deque[(ssl_sock, last_used, uses)]
        self._hits = 0
        self._misses = 0
        self._discards = 0

    @staticmethod
    def _close_quiet(sock):
        try:
            sock.close()
        except OSError:
            pass

    def acquire(self, host, port):
        """Return (ssl_sock, uses) if a live idle connection exists, else (None, 0)."""
        key = (host.lower().rstrip("."), int(port))
        now = time.monotonic()
        stale = []
        picked = None
        with self._lock:
            q = self._pools.get(key)
            while q:
                sock, last_used, uses = q.pop()
                if (now - last_used) > self.idle_ttl or sock.fileno() == -1:
                    stale.append(sock)
                    self._discards += 1
                    continue
                picked = (sock, uses)
                self._hits += 1
                break
            if picked is None:
                self._misses += 1
        for sock in stale:
            self._close_quiet(sock)
        return picked if picked is not None else (None, 0)

    def release(self, host, port, sock, keep_alive, uses):
        """Return a healthy socket to the pool or close it if non-reusable/full."""
        if not keep_alive or uses >= self.max_uses or sock.fileno() == -1:
            self._close_quiet(sock)
            with self._lock:
                self._discards += 1
            return

        key = (host.lower().rstrip("."), int(port))
        evicted = None
        with self._lock:
            q = self._pools.setdefault(key, deque())
            if len(q) >= self.max_per_host:
                evicted, _, _ = q.popleft()
                self._discards += 1
            q.append((sock, time.monotonic(), uses))
        if evicted is not None:
            self._close_quiet(evicted)

    def record_stale_retry(self):
        with self._lock:
            self._discards += 1

    def close_all(self):
        with self._lock:
            socks = [sock for q in self._pools.values() for sock, _, _ in q]
            self._pools.clear()
        for sock in socks:
            self._close_quiet(sock)

    def stats(self):
        with self._lock:
            pooled = sum(len(q) for q in self._pools.values())
            total = self._hits + self._misses
            return {
                "hits": self._hits,
                "misses": self._misses,
                "discards": self._discards,
                "pooled_connections": pooled,
                "reuse_ratio_pct": round((self._hits / total) * 100.0, 2) if total else 0.0,
            }


class MitmSession:
    """통합 서버의 CONNECT 분기에서 선택적 HTTPS MITM 및 업스트림 TLS 풀링을 처리한다."""

    def __init__(
        self,
        targets,
        cert_for=pki.get_cert_for,
        upstream_cafile=None,
        verbose=True,
        enable_upstream_pool=True,
    ):
        if callable(targets):
            self._is_target = targets
        else:
            names = {name.lower().rstrip(".") for name in targets}
            self._is_target = lambda host: host in names or any(
                n.startswith(".") and (host.endswith(n) or host == n[1:]) for n in names
            )
        self._cert_for = cert_for
        self._server_contexts = {}
        self._upstream_sessions = {}  # (host, port) -> ssl.SSLSession for TLS session resumption
        self._cert_lock = threading.Lock()
        self._session_lock = threading.Lock()
        self._lock = self._cert_lock  # backward-compatible alias
        self._upstream_ctx = ssl.create_default_context(cafile=upstream_cafile)
        self._upstream_ctx.set_alpn_protocols(ALPN)
        self.verbose = verbose
        self.enable_upstream_pool = enable_upstream_pool
        self._upstream_pool = UpstreamTlsPool() if enable_upstream_pool else None

    def prewarm_hosts(self, hosts):
        """Pre-issue host certificates and build SSLContexts in background to eliminate Cold openssl cost."""
        for raw_host in hosts or ():
            host = str(raw_host).strip().lower().rstrip(".")
            if not host or host.startswith(".") or host.startswith("*"):
                continue
            try:
                self._server_context(host)
            except Exception:
                pass

    def wants(self, host):
        return bool(self._is_target(host.lower().rstrip(".")))

    def _log(self, message):
        if self.verbose:
            print(message, flush=True)

    def upstream_pool_stats(self):
        if self._upstream_pool is None:
            return {"enabled": False}
        data = self._upstream_pool.stats()
        data["enabled"] = True
        return data

    def close(self):
        if self._upstream_pool is not None:
            self._upstream_pool.close_all()

    def _server_context(self, host):
        with self._cert_lock:
            ctx = self._server_contexts.get(host)
            if ctx is not None:
                return ctx
        cert, key = self._cert_for(host)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        ctx.set_alpn_protocols(ALPN)
        with self._cert_lock:
            return self._server_contexts.setdefault(host, ctx)

    def _run_tls_loop(self, tls, host, port, server, req_buf, remaining_reqs, connect_host=None):
        """
        복호화된 TLS 소켓에서 요청을 처리합니다.
        유휴 Keep-Alive 대기 시 server._idle_mux 로 소켓을 파킹해 워커 슬롯을 즉시 반납하며,
        소유권이 이전된 경우 True 를 반환합니다.
        """
        for idx in range(remaining_reqs):
            tls.settimeout(IDLE_TIMEOUT)
            try:
                try:
                    head, body = server.recv_request(tls, buf=req_buf)
                except TypeError:
                    head, body = server.recv_request(tls)
            except ValueError as exc:
                server.send_error(
                    tls,
                    getattr(exc, "status_code", 400),
                    getattr(exc, "reason", "Bad Request"),
                )
                return False
            except OSError:
                return False
            if not head or not self._serve_one(tls, host, port, server, head, body):
                return False

            rem_next = remaining_reqs - idx - 1
            if rem_next <= 0 or getattr(server, "single_threaded", False):
                return False
            if req_buf or (hasattr(tls, "pending") and tls.pending() > 0):
                continue
            try:
                if select.select([tls], [], [], 0)[0]:
                    continue
            except (OSError, ValueError):
                return False
            idle_mux = getattr(server, "_idle_mux", None)
            if idle_mux is not None:
                def _resume_tls_cb(sock, _rb=req_buf, _rn=rem_next, _ch=connect_host):
                    server.sync.on_thread_start()
                    parked_again = False
                    try:
                        tl = getattr(self, "_thread_local", None)
                        prev_ch = getattr(tl, "connect_host", None) if tl is not None else None
                        if tl is not None:
                            tl.connect_host = _ch
                        try:
                            parked_again = self._run_tls_loop(
                                sock, host, port, server, _rb, _rn, connect_host=_ch
                            )
                        finally:
                            if tl is not None:
                                tl.connect_host = prev_ch
                    except Exception:
                        server.sync.record_error()
                    finally:
                        server.sync.on_thread_end()
                        if not parked_again:
                            try:
                                sock.close()
                            except Exception:
                                pass
                        server.sync.thread_limiter.release()

                if idle_mux.park(tls, timeout=float(IDLE_TIMEOUT), callback=_resume_tls_cb):
                    return True
                return False
        return False

    def handle(self, client_sock, host, port, server, early_data=b"", connect_host=None):
        """CONNECT 를 받은 소켓에서 MITM 세션을 처리한다. Keep-Alive 파킹 시 True 반환."""
        try:
            ctx = self._server_context(host)
        except (RuntimeError, ValueError, OSError) as e:
            server.sync.record_error()
            self._log(f"[MITM] {host}: 인증서 준비 실패 ({e})")
            server.send_error(client_sock, 502, "Bad Gateway")
            return False

        try:
            client_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        client_sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        if early_data:
            server.sync.record_error()
            self._log(f"[MITM] {host}: CONNECT 직후 데이터가 먼저 와서 종료")
            return False

        try:
            tls = ctx.wrap_socket(client_sock, server_side=True)
        except (ssl.SSLError, OSError) as e:
            server.sync.record_error()
            reason = getattr(e, "reason", None) or e
            self._log(f"[MITM] {host}: 브라우저 쪽 TLS 실패 ({reason}) - certs/ca.crt 를 신뢰 등록했는지 확인")
            return False

        transferred = False
        try:
            transferred = self._run_tls_loop(
                tls, host, port, server, bytearray(), MAX_REQUESTS_PER_CONN, connect_host=connect_host
            )
            return transferred
        finally:
            if not transferred:
                try:
                    tls.close()
                except OSError:
                    pass

    def _serve_one(self, tls, host, port, server, head, body):
        """복호화된 요청 하나를 처리한다."""
        t_start = time.perf_counter()
        try:
            method, target, version = head.split(b"\r\n", 1)[0].decode("latin-1").split(" ", 2)
        except ValueError:
            server.send_error(tls, 400, "Bad Request")
            return False
        path = _origin_path(target, expected_host=host, expected_port=port)
        if path is None:
            server.send_error(tls, 400, "Bad Request")
            return False

        host_ok, _ = validate_host_header(head, host, port, version=version)
        if not host_ok:
            server.sync.record_error()
            server.send_error(tls, 400, "Bad Request")
            return False

        url = https_key(host, port, path)
        conn_val = _header_value(head, b"connection") or b""
        client_keep_alive = version.strip() == "HTTP/1.1" and b"close" not in conn_val
        use_cache = method == "GET" and not server.disable_cache

        if use_cache:
            cached = server.sync.safe_cache_get(url)
            if cached is not None:
                out, keep = for_client(cached, method, client_keep_alive)
                tls.sendall(out)
                server.sync.record_hit((time.perf_counter() - t_start) * 1000.0, len(cached))
                self._log(f"[MITM HIT ] {method} {url}")
                return keep

        try:
            response, rtt_ms = self._forward(host, port, head, body, method, path, version)
        except proxy.RequestTooLargeError as e:
            server.sync.record_error()
            self._log(f"[MITM] {host}: 원 서버 응답 크기 초과 ({e}) -> {e.status_code}")
            server.send_error(tls, e.status_code, e.reason)
            return False
        except ssl.SSLCertVerificationError as e:
            server.sync.record_error()
            self._log(f"[MITM] {host}: 원 서버 인증서 검증 실패 ({e.verify_message}) -> 502")
            server.send_error(tls, 502, "Bad Gateway")
            return False
        except socket.timeout:
            server.sync.record_error()
            server.send_error(tls, 504, "Gateway Timeout")
            return False
        except ValueError as e:
            server.sync.record_error()
            self._log(f"[MITM] {host}: 원 서버 응답 파싱 오류 ({e}) -> 502")
            server.send_error(tls, 502, "Bad Gateway")
            return False
        except OSError as e:
            server.sync.record_error()
            self._log(f"[MITM] {host}: 원 서버 연결 실패 ({e!r}) -> 502")
            server.send_error(tls, 502, "Bad Gateway")
            return False
        if not response:
            server.sync.record_error()
            server.send_error(tls, 502, "Bad Gateway")
            return False

        if use_cache:
            if server.is_cacheable(method, response):
                if not server.sync.safe_cache_put(url, response):
                    server.sync.record_cache_rejected()
            else:
                server.sync.record_cache_uncacheable()

        out, keep = for_client(response, method, client_keep_alive)
        tls.sendall(out)
        server.sync.record_miss((time.perf_counter() - t_start) * 1000.0, rtt_ms)
        self._log(f"[MITM MISS] {method} {url}")
        return keep

    def _open_upstream_tls(self, host, port, connect_host=None):
        key = (host.lower().rstrip("."), int(port))
        with self._session_lock:
            saved_session = self._upstream_sessions.get(key)
        t_conn = time.perf_counter()
        raw = proxy.create_pinned_connection(host, port, timeout=proxy.TIMEOUT, connect_hosts=connect_host)
        try:
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        try:
            if saved_session is not None:
                try:
                    upstream = self._upstream_ctx.wrap_socket(
                        raw, server_hostname=host, session=saved_session
                    )
                except (ssl.SSLError, ValueError, TypeError):
                    try:
                        raw.close()
                    except OSError:
                        pass
                    raw = proxy.create_pinned_connection(host, port, timeout=proxy.TIMEOUT, connect_hosts=connect_host)
                    try:
                        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    except OSError:
                        pass
                    upstream = self._upstream_ctx.wrap_socket(raw, server_hostname=host)
            else:
                upstream = self._upstream_ctx.wrap_socket(raw, server_hostname=host)
        except Exception:
            try:
                raw.close()
            except OSError:
                pass
            raise
        upstream.settimeout(proxy.TIMEOUT)
        try:
            sess = getattr(upstream, "session", None)
            if sess is not None:
                with self._session_lock:
                    self._upstream_sessions[key] = sess
        except Exception:
            pass
        rtt_ms = (time.perf_counter() - t_conn) * 1000.0
        return upstream, rtt_ms

    @staticmethod
    def _is_idle_socket_stale(sock):
        """Return True if an idle pooled socket already has EOF or unexpected unread data."""
        try:
            if sock.fileno() == -1:
                return True
            if hasattr(sock, "pending") and sock.pending() > 0:
                return True
            readable, _, _ = select.select([sock], [], [], 0)
            return bool(readable)
        except (OSError, ValueError):
            return True

    def _forward(self, host, port, head, body, method, path, version, connect_host=None, stream_ctx=None):
        """
        풀링된 업스트림 TLS 연결을 우선 재사용해 요청을 전송하고 응답 1건을 수신(또는 스트리밍)한다.
        유휴 연결이 원 서버에 의해 이미 닫혀 있으면 폐기하고 새 TLS 연결로 1회 재시도한다.
        (비-멱등 메서드는 전송 후 실패 시 중복 실행 방지를 위해 자동 재시도하지 않는다.)
        """
        keep_alive_req = self.enable_upstream_pool and self._upstream_pool is not None
        can_retry = method.upper() in _IDEMPOTENT_METHODS
        request = proxy.build_upstream_request(
            head, body, method, path, version, keep_alive=keep_alive_req
        )
        relay_fn = getattr(proxy, "relay_response_or_buffer", None)
        stream_err_cls = getattr(proxy, "StreamRelayError", None)

        def _read_resp(sock):
            if stream_ctx is not None and callable(relay_fn):
                stream_ctx.pop("framed_complete", None)
                stream_ctx.pop("truncated", None)
                stream_ctx.pop("streamed_info", None)
                return relay_fn(
                    sock,
                    stream_ctx["client_sock"],
                    method=method,
                    max_buffer_bytes=stream_ctx["max_buffer_bytes"],
                    decide_buffer_fn=stream_ctx.get("decide_buffer_fn"),
                    format_head_fn=stream_ctx.get("format_head_fn"),
                    meta_out=stream_ctx,
                )
            resp_b, reuse_b = proxy.recv_response(sock, method=method)
            return resp_b, reuse_b, None

        if keep_alive_req:
            pooled_sock, uses = self._upstream_pool.acquire(host, port)
            if pooled_sock is not None:
                if self._is_idle_socket_stale(pooled_sock):
                    UpstreamTlsPool._close_quiet(pooled_sock)
                    self._upstream_pool.record_stale_retry()
                else:
                    try:
                        pooled_sock.settimeout(proxy.TIMEOUT)
                        pooled_sock.sendall(request)
                        response, can_reuse, streamed_info = _read_resp(pooled_sock)
                        if streamed_info is not None:
                            stream_ctx["streamed_info"] = streamed_info
                            self._upstream_pool.release(host, port, pooled_sock, can_reuse, uses + 1)
                            return None, 0.0
                        if response:
                            self._upstream_pool.release(host, port, pooled_sock, can_reuse, uses + 1)
                            return response, 0.0
                        UpstreamTlsPool._close_quiet(pooled_sock)
                        self._upstream_pool.record_stale_retry()
                        if not can_retry:
                            return b"", 0.0
                    except proxy.RequestTooLargeError:
                        UpstreamTlsPool._close_quiet(pooled_sock)
                        self._upstream_pool.record_stale_retry()
                        raise
                    except Exception as exc:
                        UpstreamTlsPool._close_quiet(pooled_sock)
                        self._upstream_pool.record_stale_retry()
                        if stream_err_cls is not None and isinstance(exc, stream_err_cls):
                            raise
                        if not isinstance(exc, (ssl.SSLError, OSError, ValueError)) or not can_retry:
                            raise

        upstream, rtt_ms = self._open_upstream_tls(host, port, connect_host=connect_host)
        try:
            upstream.sendall(request)
            response, can_reuse, streamed_info = _read_resp(upstream)
        except Exception:
            UpstreamTlsPool._close_quiet(upstream)
            raise

        if streamed_info is not None:
            stream_ctx["streamed_info"] = streamed_info
            if keep_alive_req:
                self._upstream_pool.release(host, port, upstream, can_reuse, 1)
            else:
                UpstreamTlsPool._close_quiet(upstream)
            return None, rtt_ms

        if keep_alive_req:
            self._upstream_pool.release(host, port, upstream, bool(response) and can_reuse, 1)
        else:
            UpstreamTlsPool._close_quiet(upstream)
        return response, rtt_ms


# ==============================================================================
# 자체 테스트
# ==============================================================================
def _start_test_origin(cert, key, http11_keep_alive=False):
    """경로별 호출 횟수와 TLS/TCP 연결 횟수를 세는 로컬 HTTPS 원 서버."""
    import http.server

    calls = {}
    conn_count = [0]

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1" if http11_keep_alive else "HTTP/1.0"

        def setup(self):
            super().setup()
            conn_count[0] += 1

        def log_message(self, *args):
            pass

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            calls[path] = calls.get(path, 0) + 1
            body = f"body of {path}".encode()
            self.send_response(200)
            if path == "/cookie":
                self.send_header("Set-Cookie", "session=secret")
            if path != "/eof":
                self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "public, max-age=60")
            self.end_headers()
            self.wfile.write(body)

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, httpd.server_address[1], calls, conn_count


def _start_test_proxy(session):
    import role_d_concurrency

    srv = role_d_concurrency.MultiThreadedProxyServer(host="127.0.0.1", port=0, mitm_session=session)
    threading.Thread(target=srv.start_server, daemon=True).start()
    return srv, srv.wait_until_ready()


def _connect(proxy_port, host, port, cafile, alpn=("h2", "http/1.1"), server_hostname=None):
    raw = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
    raw.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
    reply = b""
    while b"\r\n\r\n" not in reply:
        chunk = raw.recv(1024)
        if not chunk:
            break
        reply += chunk
    if not reply.startswith(b"HTTP/1.1 200"):
        raw.close()
        return reply, None
    ctx = ssl.create_default_context(cafile=cafile)
    ctx.set_alpn_protocols(list(alpn))
    return reply, ctx.wrap_socket(raw, server_hostname=server_hostname or host)


def _get(tls, host, path):
    tls.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = tls.recv(4096)
        if not chunk:
            return data, b""
        data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    length = int(_header_value(head, b"content-length") or b"0")
    while len(body) < length:
        chunk = tls.recv(4096)
        if not chunk:
            break
        body += chunk
    return head, body


def _self_test():
    import pathlib
    import tempfile

    results = []

    def check(name, cond):
        results.append(cond)
        print(f"[{'PASS' if cond else 'FAIL'}] {name}")

    saved = (pki.CERT_DIR, pki.CA_CERT, pki.CA_KEY, pki.LEAF_KEY, pki.HOST_DIR, dict(pki._issued))
    with tempfile.TemporaryDirectory() as tmp:
        base = pathlib.Path(tmp)
        pki.CERT_DIR, pki.CA_CERT, pki.CA_KEY = base, base / "ca.crt", base / "ca.key"
        pki.LEAF_KEY, pki.HOST_DIR = base / "leaf.key", base / "hosts"
        pki._issued.clear()
        try:
            ca = pki.ensure_ca()
            origin, oport, calls, _ = _start_test_origin(*pki.get_cert_for("localhost"), http11_keep_alive=False)
            session = MitmSession({"localhost"}, upstream_cafile=ca, verbose=False)
            srv, pport = _start_test_proxy(session)

            check(
                "대상 판정: 정확히 일치 / '.도메인' 은 하위 포함 / 비슷한 이름은 제외",
                MitmSession({".example.org", "a.com"}).wants("x.example.org")
                and MitmSession({".example.org"}).wants("example.org")
                and not MitmSession({".example.org"}).wants("badexample.org")
                and not MitmSession({"a.com"}).wants("b.a.com"),
            )
            check(
                "캐시 키: 소문자, 기본 포트 443 생략, #조각 제거",
                https_key("Example.COM.", 443, "/a?b#c") == "https://example.com/a?b"
                and https_key("example.com", 8443, "/") == "https://example.com:8443/",
            )

            reply, tls = _connect(pport, "localhost", oport, ca)
            check("지정 도메인: CONNECT 200 후 우리 CA 인증서로 TLS 성립", tls is not None)
            check("ALPN: 클라이언트가 h2 를 먼저 제시해도 http/1.1 로 고정", tls.selected_alpn_protocol() == "http/1.1")
            h1, b1 = _get(tls, "localhost", "/static")
            h2, b2 = _get(tls, "localhost", "/static")
            check(
                "keep-alive: 한 TLS 연결에서 요청 2개, 두 번째는 캐시 HIT (원 서버 호출 1번)",
                b1 == b2 == b"body of /static"
                and calls.get("/static") == 1
                and _header_value(h2, b"connection") == b"keep-alive",
            )
            check("원 서버가 HTTP/1.0 이어도 브라우저에는 HTTP/1.1 로 전달", h1.startswith(b"HTTP/1.1 200 OK\r\n"))
            h3, b3 = _get(tls, "localhost", "/eof")
            h4, b4 = _get(tls, "localhost", "/static")
            check(
                "길이 없이 끝난 응답에 Content-Length 를 붙여 연결을 계속 씀",
                b3 == b"body of /eof"
                and _header_value(h3, b"content-length") == b"12"
                and b4 == b"body of /static",
            )
            tls.close()

            _, tls = _connect(pport, "localhost", oport, ca)
            _get(tls, "localhost", "/static")
            check("다른 연결(다른 사용자)도 같은 캐시를 씀", calls.get("/static") == 1)
            _get(tls, "localhost", "/cookie")
            _get(tls, "localhost", "/cookie")
            check("Set-Cookie 응답은 저장하지 않음 (원 서버 호출 2번)", calls.get("/cookie") == 2)
            tls.close()

            for _ in range(2):
                _, tls = _connect(pport, "127.0.0.1", oport, ca, server_hostname="localhost")
                _get(tls, "localhost", "/tunnel")
                tls.close()
            check("대상이 아닌 host 는 기존 터널로 통과 (캐시 안 됨, 원 서버 호출 2번)", calls.get("/tunnel") == 2)

            try:
                _connect(pport, "localhost", oport, cafile=None)
                rejected = False
            except ssl.SSLCertVerificationError:
                rejected = True
            _, tls = _connect(pport, "localhost", oport, ca)
            head, _ = _get(tls, "localhost", "/static")
            tls.close()
            check("우리 CA 를 모르는 클라이언트는 TLS 실패, 프록시는 계속 동작", rejected and head.startswith(b"HTTP/1.1 200"))

            strict = MitmSession({"localhost"}, verbose=False)
            srv2, pport2 = _start_test_proxy(strict)
            _, tls = _connect(pport2, "localhost", oport, ca)
            head, _ = _get(tls, "localhost", "/static")
            tls.close()
            check("원 서버 인증서를 신뢰할 수 없으면 502 (위조 사이트를 정상처럼 보여 주지 않음)", head.startswith(b"HTTP/1.1 502"))

            # 업스트림 TLS 연결 풀링 검증 (HTTP/1.1 Keep-Alive 원 서버)
            origin_ka, oport_ka, calls_ka, conns_ka = _start_test_origin(
                *pki.get_cert_for("localhost"), http11_keep_alive=True
            )
            ka_session = MitmSession({"localhost"}, upstream_cafile=ca, verbose=False)
            srv3, pport3 = _start_test_proxy(ka_session)
            _, tls = _connect(pport3, "localhost", oport_ka, ca)
            _, r1 = _get(tls, "localhost", "/pool-a")
            _, r2 = _get(tls, "localhost", "/pool-b")
            tls.close()
            pstats = ka_session.upstream_pool_stats()
            check(
                "업스트림 TLS 연결 풀링: 서로 다른 2개 MISS 요청을 단일 원 서버 TLS 연결로 재사용",
                r1 == b"body of /pool-a"
                and r2 == b"body of /pool-b"
                and calls_ka.get("/pool-a") == 1
                and calls_ka.get("/pool-b") == 1
                and conns_ka[0] == 1
                and pstats.get("hits", 0) >= 1,
            )

            srv.stop()
            srv2.stop()
            srv3.stop()
            origin.shutdown()
            origin_ka.shutdown()
        finally:
            pki.CERT_DIR, pki.CA_CERT, pki.CA_KEY, pki.LEAF_KEY, pki.HOST_DIR = saved[:5]
            pki._issued.clear()
            pki._issued.update(saved[5])

    print(f"\n{sum(results)}/{len(results)} passed")
    return all(results)


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.exit(0 if _self_test() else 1)
    print(__doc__)
