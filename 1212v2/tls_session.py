#!/usr/bin/env python3
"""
역할 ② TLS 세션 (1212 업스트림 연결 풀링 버전):
지정 도메인의 HTTPS 를 선택적으로 복호화(MITM)하여 캐시하고,
원 서버(업스트림) 구간에도 TLS 연결 풀링을 적용해 Cold / MISS 지연을 단축한다.
"""
from collections import deque
from pathlib import Path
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
_HOP_BY_HOP = (b"connection", b"keep-alive", b"proxy-connection")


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


def _origin_path(target):
    """요청 줄의 대상 -> 경로."""
    if target.startswith("/"):
        return target
    if target.lower().startswith("https://"):
        rest = target[len("https://"):]
        cuts = [i for i in (rest.find("/"), rest.find("?")) if i != -1]
        path = rest[min(cuts):] if cuts else "/"
        return path if path.startswith("/") else "/" + path
    return None


def _header_value(head, name):
    for line in head.split(b"\r\n")[1:]:
        key, _, value = line.partition(b":")
        if key.strip().lower() == name:
            return value.strip().lower()
    return None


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

    status_line = b"HTTP/1.1 " + status[1] + (b" " + status[2] if len(status) > 2 else b"")
    out = [status_line if status[0].startswith(b"HTTP/") and len(status) > 1 else lines[0]]
    framed = no_body
    for line in lines[1:]:
        name, _, value = line.partition(b":")
        name, value = name.strip().lower(), value.strip().lower()
        if name in _HOP_BY_HOP:
            continue
        if name == b"content-length" and not no_body:
            framed = True
            if not value.isdigit() or int(value) != len(body):
                keep_alive = False
        elif name == b"transfer-encoding" and b"chunked" in value:
            framed = True
            if not body.endswith(b"0\r\n\r\n"):
                keep_alive = False
        out.append(line)
    if not framed:
        out.append(b"Content-Length: %d" % len(body))
    out.append(b"Connection: keep-alive" if keep_alive else b"Connection: close")
    return b"\r\n".join(out) + b"\r\n\r\n" + body, keep_alive


class UpstreamTlsPool:
    """Thread-safe per-(host, port) pool of reusable upstream SSLSockets."""

    def __init__(self, max_per_host=8, idle_ttl=30.0, max_uses=100):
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
        self._lock = threading.Lock()
        self._upstream_ctx = ssl.create_default_context(cafile=upstream_cafile)
        self._upstream_ctx.set_alpn_protocols(ALPN)
        self.verbose = verbose
        self.enable_upstream_pool = enable_upstream_pool
        self._upstream_pool = UpstreamTlsPool() if enable_upstream_pool else None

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
        with self._lock:
            ctx = self._server_contexts.get(host)
            if ctx is None:
                cert, key = self._cert_for(host)
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(cert, key)
                ctx.set_alpn_protocols(ALPN)
                self._server_contexts[host] = ctx
            return ctx

    def handle(self, client_sock, host, port, server, early_data=b""):
        """CONNECT 를 받은 소켓에서 MITM 세션 하나를 끝까지 처리한다."""
        try:
            ctx = self._server_context(host)
        except (RuntimeError, ValueError, OSError) as e:
            server.sync.record_error()
            self._log(f"[MITM] {host}: 인증서 준비 실패 ({e})")
            server.send_error(client_sock, 502, "Bad Gateway")
            return

        client_sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        if early_data:
            server.sync.record_error()
            self._log(f"[MITM] {host}: CONNECT 직후 데이터가 먼저 와서 종료")
            return

        try:
            tls = ctx.wrap_socket(client_sock, server_side=True)
        except (ssl.SSLError, OSError) as e:
            server.sync.record_error()
            reason = getattr(e, "reason", None) or e
            self._log(f"[MITM] {host}: 브라우저 쪽 TLS 실패 ({reason}) - certs/ca.crt 를 신뢰 등록했는지 확인")
            return

        with tls:
            for _ in range(MAX_REQUESTS_PER_CONN):
                tls.settimeout(IDLE_TIMEOUT)
                try:
                    head, body = server.recv_request(tls)
                except ValueError as exc:
                    server.send_error(
                        tls,
                        getattr(exc, "status_code", 400),
                        getattr(exc, "reason", "Bad Request"),
                    )
                    return
                except OSError:
                    return
                if not head or not self._serve_one(tls, host, port, server, head, body):
                    return

    def _serve_one(self, tls, host, port, server, head, body):
        """복호화된 요청 하나를 처리한다."""
        t_start = time.perf_counter()
        try:
            method, target, version = head.split(b"\r\n", 1)[0].decode("latin-1").split(" ", 2)
        except ValueError:
            server.send_error(tls, 400, "Bad Request")
            return False
        path = _origin_path(target)
        if path is None:
            server.send_error(tls, 400, "Bad Request")
            return False

        url = https_key(host, port, path)
        client_keep_alive = version.strip() == "HTTP/1.1" and _header_value(head, b"connection") != b"close"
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
        except ssl.SSLCertVerificationError as e:
            server.sync.record_error()
            self._log(f"[MITM] {host}: 원 서버 인증서 검증 실패 ({e.verify_message}) -> 502")
            server.send_error(tls, 502, "Bad Gateway")
            return False
        except socket.timeout:
            server.sync.record_error()
            server.send_error(tls, 504, "Gateway Timeout")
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

    def _open_upstream_tls(self, host, port):
        t_conn = time.perf_counter()
        raw = socket.create_connection((host, port), timeout=proxy.TIMEOUT)
        try:
            upstream = self._upstream_ctx.wrap_socket(raw, server_hostname=host)
        except Exception:
            try:
                raw.close()
            except OSError:
                pass
            raise
        upstream.settimeout(proxy.TIMEOUT)
        rtt_ms = (time.perf_counter() - t_conn) * 1000.0
        return upstream, rtt_ms

    def _forward(self, host, port, head, body, method, path, version):
        """
        풀링된 업스트림 TLS 연결을 우선 재사용해 요청을 전송하고 응답 1건을 수신한다.
        유휴 연결이 원 서버에 의해 이미 닫혀 있으면 폐기하고 새 TLS 연결로 1회 재시도한다.
        """
        keep_alive_req = self.enable_upstream_pool and self._upstream_pool is not None
        request = proxy.build_upstream_request(
            head, body, method, path, version, keep_alive=keep_alive_req
        )

        if keep_alive_req:
            pooled_sock, uses = self._upstream_pool.acquire(host, port)
            if pooled_sock is not None:
                try:
                    pooled_sock.settimeout(proxy.TIMEOUT)
                    pooled_sock.sendall(request)
                    response, can_reuse = proxy.recv_response(pooled_sock, method=method)
                    if response:
                        self._upstream_pool.release(host, port, pooled_sock, can_reuse, uses + 1)
                        return response, 0.0
                except (ssl.SSLError, OSError, ValueError):
                    pass
                UpstreamTlsPool._close_quiet(pooled_sock)
                self._upstream_pool.record_stale_retry()

        upstream, rtt_ms = self._open_upstream_tls(host, port)
        try:
            upstream.sendall(request)
            response, can_reuse = proxy.recv_response(upstream, method=method)
        except Exception:
            UpstreamTlsPool._close_quiet(upstream)
            raise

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
