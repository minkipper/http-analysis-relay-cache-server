#!/usr/bin/env python3
"""
[Role D: 다중 접속 제어, Lock 동기화, 전체 통합, 벤치마킹 및 Upstage Solar 에이전트]
- 역할 D가 담당하는 동시성 제어(워커 스레딩, 뮤텍스 Lock, 데드락/경쟁 상태 방지),
  모듈 통합 파이프라인(역할 A · B · C 어댑터 호환), tail latency(p50/p95) 부하 벤치마킹,
  Upstage Solar Tool-Calling 기반 자율 진단 에이전트를 구현한 모듈입니다.
- 같은 폴더의 팀원 모듈과 자동 연동됩니다:
  * 역할 A (proxy.py / socket_core.py): TCP 송수신 및 Origin 릴레이
  * 역할 B (http_parser.py):            HTTP 요청 파싱 및 블랙리스트 필터
  * 역할 C (lru_cache.py):              바이트 기반 LRU 캐시 및 캐시 정책
"""

import argparse
from collections import deque
from contextlib import contextmanager
import http.server
import json
import os
from pathlib import Path
import select
import socket
import sys
import threading
import time
import urllib.error
import urllib.request

_THIS_DIR = Path(__file__).resolve().parent
_PARENT_DIR = _THIS_DIR.parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))
if (_PARENT_DIR / "http_parser.py").is_file() and str(_PARENT_DIR) not in sys.path:
    sys.path.append(str(_PARENT_DIR))

try:
    import cache_policy as _cache_policy
except ImportError:
    _cache_policy = None

# =====================================================================
# 1. 팀원 A, B, C 모듈 연결 인터페이스 & 호환 어댑터
# =====================================================================
def load_dotenv_file(env_path: str = None) -> bool:
    """프로젝트 폴더의 .env 파일에서 환경변수를 로드합니다 (이미 설정된 환경변수 우선)."""
    target = env_path or os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    if not os.path.isfile(target):
        return False

    loaded = False
    with open(target, encoding="utf-8") as fp:
        for raw_line in fp:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.partition("=")
            key = key.strip()
            if key.startswith("export "):
                key = key[7:].strip()
            val = val.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                val = val[1:-1]
            if key:
                os.environ.setdefault(key, val)
                loaded = True
    return loaded


def _extract_path_and_version(head: bytes, url: str = "") -> tuple:
    """HTTP 요청 첫 줄과 URL에서 origin-form 경로(path)와 HTTP 버전을 안전하게 추출합니다."""
    first_line = head.split(b"\r\n", 1)[0].decode("latin-1", errors="ignore")
    parts = first_line.split(" ", 2)
    version = parts[2].strip() if len(parts) >= 3 and parts[2].strip().startswith("HTTP/") else "HTTP/1.1"
    raw_target = (url or (parts[1] if len(parts) >= 2 else "/")).strip()
    raw_target = raw_target.split("#", 1)[0]

    if raw_target.lower().startswith("http://"):
        rest = raw_target[7:]
        cuts = [i for i in (rest.find("/"), rest.find("?")) if i != -1]
        cut = min(cuts) if cuts else len(rest)
        path = rest[cut:]
        if not path.startswith("/"):
            path = "/" + path
    elif raw_target.startswith("/"):
        path = raw_target
    else:
        path = "/"
    return path, version


def _extract_host_header(head: bytes) -> tuple:
    """상대 경로(origin-form) 요청 시 Host 헤더에서 (host, port)를 보조 추출합니다."""
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"host":
            host_val = value.decode("latin-1", errors="ignore").strip()
            if not host_val:
                return "", 80
            host, colon, port_str = host_val.rpartition(":")
            if not colon or "]" in port_str:
                return host_val, 80
            port = int(port_str)
            if not 1 <= port <= 65535:
                raise ValueError(f"Invalid port in Host header: {port}")
            return host.strip(), port
    return "", 80


MAX_HEADER_BYTES = 64 * 1024
MAX_BODY_BYTES = 10 * 1024 * 1024


class _FallbackRequestTooLargeError(ValueError):
    """Fallback exception when HTTP request headers or body exceed configured limits."""

    def __init__(self, message: str, status_code: int = 431, reason: str = "Request Header Fields Too Large"):
        super().__init__(message)
        self.status_code = status_code
        self.reason = reason


def _fallback_recv_request(
    conn: socket.socket,
    buf_size: int = 4096,
    max_header_bytes: int = MAX_HEADER_BYTES,
    max_body_bytes: int = MAX_BODY_BYTES,
    buf: bytearray = None,
) -> tuple:
    """proxy.py 미존재 시 동작하는 순수 stdlib TCP HTTP 요청 수신기."""
    data = buf if buf is not None else bytearray()
    while True:
        sep = data.find(b"\r\n\r\n")
        if sep == -1:
            if len(data) > max_header_bytes:
                raise _FallbackRequestTooLargeError(
                    f"HTTP header exceeds {max_header_bytes} bytes",
                    431,
                    "Request Header Fields Too Large",
                )
            chunk = conn.recv(buf_size)
            if not chunk:
                return b"", b""
            data.extend(chunk)
        else:
            if sep > max_header_bytes:
                raise _FallbackRequestTooLargeError(
                    f"HTTP header exceeds {max_header_bytes} bytes",
                    431,
                    "Request Header Fields Too Large",
                )
            break

    head = bytes(data[:sep])
    del data[:sep + 4]
    method = head.split(b"\r\n", 1)[0].split(b" ", 1)[0].strip().upper()
    length = 0
    has_content_length = False
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-length":
            length = int(value.strip())
            if length < 0:
                raise ValueError("negative Content-Length")
            has_content_length = True
            if length > max_body_bytes:
                raise _FallbackRequestTooLargeError(
                    f"HTTP body exceeds {max_body_bytes} bytes",
                    413,
                    "Payload Too Large",
                )
    if has_content_length:
        while len(data) < length:
            chunk = conn.recv(min(buf_size, length - len(data)))
            if not chunk:
                raise ValueError("incomplete HTTP request body")
            data.extend(chunk)
        req_body = bytes(data[:length])
        del data[:length]
        return head, req_body
    if method == b"CONNECT":
        early = bytes(data)
        data.clear()
        return head, early
    return head, b""


def _fallback_send_error(conn: socket.socket, code: int, reason: str) -> None:
    """proxy.py 미존재 시 동작하는 HTTP 에러 응답 송신기."""
    body = f"{code} {reason}\n".encode("utf-8")
    response = (
        f"HTTP/1.1 {code} {reason}\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("latin-1") + body
    try:
        conn.sendall(response)
    except OSError:
        pass


# --- 역할 A 연결: socket_core.py 우선, 없으면 실제 팀원 파일 proxy.py 자동 연결 ---
try:
    from proxy import (
        BUF_SIZE as PROXY_BUF_SIZE,
        TIMEOUT as PROXY_TIMEOUT,
        build_upstream_request as _proxy_build_upstream_request,
        recv_request as _proxy_recv_request,
        send_error as _proxy_send_error,
    )
    try:
        from proxy import tunnel as _proxy_tunnel
    except ImportError:
        _proxy_tunnel = None
    _HAS_ROLE_A_PROXY = True
except ImportError:
    PROXY_BUF_SIZE = 4096
    PROXY_TIMEOUT = 10
    _proxy_build_upstream_request = None
    _proxy_recv_request = None
    _proxy_send_error = None
    _proxy_tunnel = None
    _HAS_ROLE_A_PROXY = False

recv_http_request = _proxy_recv_request or _fallback_recv_request
send_http_error = _proxy_send_error or _fallback_send_error
tunnel_connection = _proxy_tunnel

try:
    from socket_core import forward_to_origin
except ImportError:
    if _HAS_ROLE_A_PROXY:
        def forward_to_origin(host: str, port: int, request_bytes: bytes, connect_host: str = None):
            """
            역할 A(proxy.py)의 build_upstream_request/TIMEOUT/BUF_SIZE를 재사용하고,
            TCP Handshake RTT 측정 및 캐시 저장용 전체 응답 바이트 수집을 수행하는 릴레이 함수.
            """
            import proxy as _proxy_mod

            too_large_cls = getattr(_proxy_mod, "RequestTooLargeError", _FallbackRequestTooLargeError)
            req_head, _, req_body = request_bytes.partition(b"\r\n\r\n")
            first_line = req_head.split(b"\r\n", 1)[0].decode("latin-1", errors="ignore")
            parts = first_line.split(" ", 2)
            method = parts[0].strip() if parts and parts[0].strip() else "GET"
            raw_url = parts[1].strip() if len(parts) >= 2 else "/"
            path, version = _extract_path_and_version(req_head, raw_url)
            upstream_req = _proxy_build_upstream_request(req_head, req_body, method, path, version)

            max_resp_bytes = MAX_HEADER_BYTES + MAX_BODY_BYTES
            dial_fn = getattr(_proxy_mod, "create_pinned_connection", None)
            t_conn = time.perf_counter()
            conn_cm = (
                dial_fn(host, port, timeout=PROXY_TIMEOUT, connect_hosts=connect_host)
                if callable(dial_fn)
                else socket.create_connection((connect_host or host, port), timeout=PROXY_TIMEOUT)
            )
            with conn_cm as upstream:
                handshake_rtt_ms = (time.perf_counter() - t_conn) * 1000.0
                upstream.settimeout(PROXY_TIMEOUT)
                upstream.sendall(upstream_req)
                chunks = []
                total_read = 0
                while True:
                    chunk = upstream.recv(PROXY_BUF_SIZE)
                    if not chunk:
                        break
                    total_read += len(chunk)
                    if total_read > max_resp_bytes:
                        raise too_large_cls(
                            f"HTTP response exceeds {max_resp_bytes} bytes",
                            502,
                            "Bad Gateway",
                        )
                    chunks.append(chunk)
            raw_resp = b"".join(chunks)
            if b"\r\n\r\n" in raw_resp:
                validate_fn = getattr(_proxy_mod, "_validate_header_block", None)
                if callable(validate_fn):
                    validate_fn(raw_resp.split(b"\r\n\r\n", 1)[0], is_request=False)
            return raw_resp, handshake_rtt_ms


        class UpstreamHttpPool:
            """Thread-safe per-(host, port) pool of reusable plain-HTTP upstream TCP sockets."""

            def __init__(self, max_per_host: int = 16, idle_ttl: float = 60.0, max_uses: int = 200):
                self.max_per_host = max_per_host
                self.idle_ttl = idle_ttl
                self.max_uses = max_uses
                self._lock = threading.Lock()
                self._pools = {}
                self._hits = 0
                self._misses = 0
                self._discards = 0

            @staticmethod
            def _close_quiet(sock) -> None:
                try:
                    sock.close()
                except OSError:
                    pass

            def acquire(self, host: str, port: int):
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

            def release(self, host: str, port: int, sock, keep_alive: bool, uses: int) -> None:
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

            def record_stale_retry(self) -> None:
                with self._lock:
                    self._discards += 1

            def close_all(self) -> None:
                with self._lock:
                    socks = [sock for q in self._pools.values() for sock, _, _ in q]
                    self._pools.clear()
                for sock in socks:
                    self._close_quiet(sock)

            def stats(self) -> dict:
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


        _IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "PUT", "DELETE"})

        def _is_idle_http_socket_stale(sock) -> bool:
            try:
                if sock.fileno() == -1:
                    return True
                readable, _, _ = select.select([sock], [], [], 0)
                return bool(readable)
            except (OSError, ValueError):
                return True

        def forward_to_origin_pooled(
            host: str,
            port: int,
            request_bytes: bytes,
            pool: UpstreamHttpPool = None,
            connect_host: str = None,
            stream_ctx: dict = None,
        ):
            """Upstream HTTP relay using Keep-Alive connection pooling + optional streaming relay."""
            import proxy as _proxy_mod

            recv_resp_fn = getattr(_proxy_mod, "recv_response", None)
            relay_fn = getattr(_proxy_mod, "relay_response_or_buffer", None)
            too_large_cls = getattr(_proxy_mod, "RequestTooLargeError", None)
            stream_err_cls = getattr(_proxy_mod, "StreamRelayError", None)
            if pool is None or recv_resp_fn is None:
                return forward_to_origin(host, port, request_bytes, connect_host=connect_host)

            req_head, _, req_body = request_bytes.partition(b"\r\n\r\n")
            first_line = req_head.split(b"\r\n", 1)[0].decode("latin-1", errors="ignore")
            parts = first_line.split(" ", 2)
            method = parts[0].strip() if parts and parts[0].strip() else "GET"
            raw_url = parts[1].strip() if len(parts) >= 2 else "/"
            path, version = _extract_path_and_version(req_head, raw_url)
            can_retry = method.upper() in _IDEMPOTENT_METHODS
            upstream_req = _proxy_build_upstream_request(
                req_head, req_body, method, path, version, keep_alive=True
            )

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
                resp_b, reuse_b = recv_resp_fn(sock, method=method)
                return resp_b, reuse_b, None

            pooled_sock, uses = pool.acquire(host, port)
            if pooled_sock is not None:
                if _is_idle_http_socket_stale(pooled_sock):
                    UpstreamHttpPool._close_quiet(pooled_sock)
                    pool.record_stale_retry()
                else:
                    try:
                        pooled_sock.settimeout(PROXY_TIMEOUT)
                        pooled_sock.sendall(upstream_req)
                        resp, can_reuse, streamed_info = _read_resp(pooled_sock)
                        if streamed_info is not None:
                            stream_ctx["streamed_info"] = streamed_info
                            pool.release(host, port, pooled_sock, can_reuse, uses + 1)
                            return None, 0.0
                        if resp:
                            pool.release(host, port, pooled_sock, can_reuse, uses + 1)
                            return resp, 0.0
                        UpstreamHttpPool._close_quiet(pooled_sock)
                        pool.record_stale_retry()
                        if not can_retry:
                            return b"", 0.0
                    except Exception as exc:
                        UpstreamHttpPool._close_quiet(pooled_sock)
                        pool.record_stale_retry()
                        if stream_err_cls is not None and isinstance(exc, stream_err_cls):
                            raise
                        if too_large_cls is not None and isinstance(exc, too_large_cls):
                            raise
                        if not isinstance(exc, (OSError, ValueError)) or not can_retry:
                            raise

            dial_fn = getattr(_proxy_mod, "create_pinned_connection", None)
            t_conn = time.perf_counter()
            upstream = (
                dial_fn(host, port, timeout=PROXY_TIMEOUT, connect_hosts=connect_host)
                if callable(dial_fn)
                else socket.create_connection((connect_host or host, port), timeout=PROXY_TIMEOUT)
            )
            try:
                upstream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            handshake_rtt_ms = (time.perf_counter() - t_conn) * 1000.0
            upstream.settimeout(PROXY_TIMEOUT)
            try:
                upstream.sendall(upstream_req)
                resp, can_reuse, streamed_info = _read_resp(upstream)
            except Exception:
                UpstreamHttpPool._close_quiet(upstream)
                raise
            if streamed_info is not None:
                stream_ctx["streamed_info"] = streamed_info
                pool.release(host, port, upstream, can_reuse, 1)
                return None, handshake_rtt_ms
            pool.release(host, port, upstream, bool(resp) and can_reuse, 1)
            return resp, handshake_rtt_ms
    else:
        def forward_to_origin(host: str, port: int, request_bytes: bytes):
            raise NotImplementedError("역할 A 모듈(proxy.py 또는 socket_core.py)이 아직 연결되지 않았습니다.")

# --- 역할 B 연결: http_parser.py ---
try:
    from http_parser import parse_http_request
except ImportError:
    def parse_http_request(raw_bytes: bytes):
        raise NotImplementedError("역할 B 모듈(http_parser.py -> parse_http_request)이 아직 연결되지 않았습니다.")

# --- 역할 C 연결: lru_cache.py ---
try:
    from lru_cache import LRUCache, is_cacheable, key_from_url
except ImportError:
    class LRUCache:
        def __init__(self, max_bytes: int = 10 * 1024 * 1024, max_item_bytes: int = None):
            self.max_bytes = max_bytes
            self.max_item_bytes = max_item_bytes

        def get(self, key: str):
            raise NotImplementedError("역할 C 모듈(lru_cache.py -> LRUCache.get)이 아직 연결되지 않았습니다.")

        def put(self, key: str, value: bytes) -> bool:
            raise NotImplementedError("역할 C 모듈(lru_cache.py -> LRUCache.put)이 아직 연결되지 않았습니다.")

        def stats(self) -> dict:
            raise NotImplementedError("역할 C 모듈(lru_cache.py -> LRUCache.stats)이 아직 연결되지 않았습니다.")

    def key_from_url(url: str):
        raise NotImplementedError("역할 C 모듈(lru_cache.py -> key_from_url)이 아직 연결되지 않았습니다.")

    def is_cacheable(method: str, response: bytes) -> bool:
        raise NotImplementedError("역할 C 모듈(lru_cache.py -> is_cacheable)이 아직 연결되지 않았습니다.")


def _percentile_sorted(ordered: list, pct: float) -> float:
    """이미 정렬된 리스트에서 백분위수(p50, p95 등)를 O(1)로 계산합니다."""
    if not ordered:
        return 0.0
    if len(ordered) == 1:
        return float(ordered[0])
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo = int(rank)
    hi = min(lo + 1, len(ordered) - 1)
    frac = rank - lo
    return ordered[lo] + (ordered[hi] - ordered[lo]) * frac


def _percentile(values: list, pct: float) -> float:
    """순수 Python 기반 백분위수(p50, p95 등) 계산 헬퍼."""
    if not values:
        return 0.0
    return _percentile_sorted(sorted(values), pct)


# =====================================================================
# 2. [역할 D 핵심 1] 스레드 동기화, 뮤텍스 Lock 경합 계측 & 동적 정책 제어
# =====================================================================
MAX_LATENCY_SAMPLES = 10_000


class RequestTracker:
    """
    캐시 용량이 충분한지 판단할 근거를 모읍니다. 모든 메서드는 cache_lock 안에서 호출됩니다.
    - refetched: 저장했다가 밀려난 뒤 다시 가져온 횟수 (용량이 충분했다면 적중했을 요청)
    - distinct_bytes: 이번 구간에 쓰인 서로 다른 응답의 크기 합 (모두 담는 데 필요한 용량)
    """

    MAX_KEYS = 50_000  # shortcut: later keys are ignored, raise if one window sees more URLs

    def __init__(self):
        self._seen = set()
        self.reset()

    def reset(self) -> None:
        self.refetched = 0
        self._window = {}

    def touch(self, key: str, size: int) -> None:
        if key in self._window or len(self._window) < self.MAX_KEYS:
            self._window[key] = size

    def store(self, key: str, size: int, already_cached: bool) -> None:
        if key in self._seen:
            self.refetched += not already_cached
        elif len(self._seen) < self.MAX_KEYS:
            self._seen.add(key)
        self.touch(key, size)

    @property
    def distinct_bytes(self) -> int:
        return sum(self._window.values())


class ThreadSafeSynchronizer:
    """
    다수의 스레드가 동시에 역할 C의 LRUCache 및 통계 지표에 접근할 때
    경쟁 상태(Race Condition)와 교착 상태(Deadlock)를 방지하는 동기화 클래스.
    """

    def __init__(
        self,
        cache_engine,
        max_threads: int = 64,
        max_latency_samples: int = MAX_LATENCY_SAMPLES,
    ):
        if max_latency_samples <= 0:
            raise ValueError("max_latency_samples must be positive")
        self.cache_engine = cache_engine
        self.tracker = None  # CacheTuningAgent가 붙을 때만 켜짐
        self.max_latency_samples = max_latency_samples
        self.cache_lock = threading.Lock()
        self.stats_lock = threading.Lock()
        self._idle_cond = threading.Condition(self.stats_lock)
        self.thread_limiter = threading.BoundedSemaphore(max_threads)

        # cache_lock 내부에서만 읽고 쓰는 Lock 경합 계측 값 (중첩 Lock 방지)
        self._lock_acquisitions = 0
        self._lock_wait_total_ms = 0.0
        self._lock_wait_max_ms = 0.0

        self._stats = {
            "total_requests": 0,
            "cache_hits": 0,
            "cache_misses": 0,
            "cache_revalidated_304": 0,
            "cache_uncacheable": 0,
            "cache_rejected_oversize": 0,
            "blocked_requests": 0,
            "errors": 0,
            "active_threads": 0,
            "peak_threads": 0,
            "saved_bytes": 0,
            "hit_latencies_ms": deque(maxlen=max_latency_samples),
            "miss_latencies_ms": deque(maxlen=max_latency_samples),
            "handshake_rtts_ms": deque(maxlen=max_latency_samples),
        }

    @contextmanager
    def _timed_cache_lock(self):
        """캐시 Lock 획득 대기 시간을 계측하면서 안전하게 임계 영역을 보호합니다."""
        t0 = time.perf_counter()
        self.cache_lock.acquire()
        wait_ms = (time.perf_counter() - t0) * 1000.0
        try:
            self._lock_acquisitions += 1
            self._lock_wait_total_ms += wait_ms
            if wait_ms > self._lock_wait_max_ms:
                self._lock_wait_max_ms = wait_ms
            yield
        finally:
            self.cache_lock.release()

    def safe_cache_get(self, cache_key: str):
        """
        역할 C의 LRUCache.get()은 적중 시 노드를 이중 연결 리스트의 맨 앞(MRU)으로 이동시키므로
        단순 읽기가 아닌 쓰기 연산입니다. 따라서 반드시 뮤텍스 Lock으로 보호하여 조회합니다.
        """
        with self._timed_cache_lock():
            value = self.cache_engine.get(cache_key)
            if self.tracker is not None and value is not None:
                self.tracker.touch(cache_key, len(value))
            return value

    def safe_cache_get_entry(self, cache_key: str):
        """TTL 만료 및 조건부 재검증(FRESH/STALE/MISS)을 지원하는 스레드 안전 캐시 조회"""
        with self._timed_cache_lock():
            if hasattr(self.cache_engine, "get_entry"):
                entry = self.cache_engine.get_entry(cache_key)
                if self.tracker is not None and entry[1] is not None:
                    self.tracker.touch(cache_key, len(entry[1]))
                return entry
            val = self.cache_engine.get(cache_key)
            if val is not None:
                return "FRESH", val, {"age": 0, "etag": None, "last_modified": None}
            return "MISS", None, None

    def safe_cache_put(
        self,
        cache_key: str,
        response_bytes: bytes,
        ttl=None,
        etag=None,
        last_modified=None,
        swr=None,
        must_revalidate: bool = False,
        initial_age: int = 0,
    ) -> bool:
        """뮤텍스 Lock으로 보호된 상태에서 LRU 캐시 삽입 및 바이트 기반 퇴출(Eviction)"""
        with self._timed_cache_lock():
            if self.tracker is not None:
                cached = cache_key in getattr(self.cache_engine, "_map", ())
                self.tracker.store(cache_key, len(response_bytes), cached)
            if (
                ttl is None
                and etag is None
                and last_modified is None
                and swr is None
                and not must_revalidate
                and not initial_age
            ):
                return bool(self.cache_engine.put(cache_key, response_bytes))
            try:
                return bool(
                    self.cache_engine.put(
                        cache_key,
                        response_bytes,
                        ttl=ttl,
                        etag=etag,
                        last_modified=last_modified,
                        swr=swr,
                        must_revalidate=must_revalidate,
                        initial_age=initial_age,
                    )
                )
            except TypeError:
                try:
                    return bool(
                        self.cache_engine.put(
                            cache_key,
                            response_bytes,
                            ttl=ttl,
                            etag=etag,
                            last_modified=last_modified,
                            swr=swr,
                            must_revalidate=must_revalidate,
                        )
                    )
                except TypeError:
                    try:
                        return bool(
                            self.cache_engine.put(
                                cache_key,
                                response_bytes,
                                ttl=ttl,
                                etag=etag,
                                last_modified=last_modified,
                            )
                        )
                    except TypeError:
                        return bool(self.cache_engine.put(cache_key, response_bytes))

    def safe_cache_touch_hit(self, cache_key: str) -> bool:
        """SWR 등으로 STALE 항목을 제공했을 때 Lock 보호 하에 MRU 위치와 hits 통계를 갱신"""
        with self._timed_cache_lock():
            if hasattr(self.cache_engine, "touch_hit"):
                return bool(self.cache_engine.touch_hit(cache_key))
            return False

    def safe_cache_delete(self, cache_key: str) -> bool:
        """뮤텍스 Lock으로 보호된 상태에서 특정 캐시 키 제거 (STALE 정리용)"""
        with self._timed_cache_lock():
            if hasattr(self.cache_engine, "delete"):
                return bool(self.cache_engine.delete(cache_key))
            return False

    def safe_cache_stats(self):
        """뮤텍스 Lock으로 보호된 상태에서 역할 C LRU 캐시 내부 통계 조회"""
        with self._timed_cache_lock():
            if hasattr(self.cache_engine, "stats"):
                return self.cache_engine.stats()
            return None

    def _snapshot_cache_and_lock_metrics(self) -> tuple:
        """단일 cache_lock 진입으로 캐시 엔진 통계와 Lock 경합 통계를 함께 스냅샷합니다."""
        with self._timed_cache_lock():
            engine_stats = self.cache_engine.stats() if hasattr(self.cache_engine, "stats") else None
            acqs = self._lock_acquisitions
            avg_wait = (self._lock_wait_total_ms / acqs) if acqs > 0 else 0.0
            lock_metrics = {
                "cache_lock_acquisitions": acqs,
                "avg_cache_lock_wait_ms": round(avg_wait, 4),
                "max_cache_lock_wait_ms": round(self._lock_wait_max_ms, 4),
            }
            return engine_stats, lock_metrics

    def safe_update_cache_policy(self, max_bytes: int = None, max_item_bytes: int = None) -> dict:
        """뮤텍스 Lock 보호 하에 런타임 캐시 용량(max_bytes, max_item_bytes)을 동적 조정합니다."""
        if max_bytes is not None and max_bytes <= 0:
            raise ValueError("max_bytes must be positive")
        if max_item_bytes is not None and max_item_bytes <= 0:
            raise ValueError("max_item_bytes must be positive")

        with self._timed_cache_lock():
            evicted_on_resize = 0
            if max_bytes is not None and hasattr(self.cache_engine, "max_bytes"):
                self.cache_engine.max_bytes = max_bytes
                if hasattr(self.cache_engine, "max_item_bytes"):
                    self.cache_engine.max_item_bytes = min(self.cache_engine.max_item_bytes, max_bytes)
            if max_item_bytes is not None and hasattr(self.cache_engine, "max_item_bytes"):
                current_max = getattr(self.cache_engine, "max_bytes", max_item_bytes)
                self.cache_engine.max_item_bytes = min(max_item_bytes, current_max)

            # max_bytes 축소 시 현재 사용량이 새 상한을 넘으면 LRU 꼬리부터 즉시 퇴출
            if (
                hasattr(self.cache_engine, "_bytes")
                and hasattr(self.cache_engine, "max_bytes")
                and hasattr(self.cache_engine, "_tail")
                and hasattr(self.cache_engine, "_head")
                and hasattr(self.cache_engine, "_remove")
            ):
                while (
                    self.cache_engine._bytes > self.cache_engine.max_bytes
                    and self.cache_engine._tail.prev is not self.cache_engine._head
                ):
                    self.cache_engine._remove(self.cache_engine._tail.prev)
                    if hasattr(self.cache_engine, "_evictions"):
                        self.cache_engine._evictions += 1
                    evicted_on_resize += 1

            engine_stats = self.cache_engine.stats() if hasattr(self.cache_engine, "stats") else None
            return {
                "max_bytes": getattr(self.cache_engine, "max_bytes", None),
                "max_item_bytes": getattr(self.cache_engine, "max_item_bytes", None),
                "evicted_on_resize": evicted_on_resize,
                "cache_engine_stats": engine_stats,
            }

    def safe_cache_clear(self) -> None:
        """뮤텍스 Lock으로 보호된 상태에서 캐시 초기화"""
        with self._timed_cache_lock():
            if hasattr(self.cache_engine, "clear"):
                self.cache_engine.clear()
            else:
                max_bytes = getattr(self.cache_engine, "max_bytes", 10 * 1024 * 1024)
                max_item_bytes = getattr(self.cache_engine, "max_item_bytes", None)
                self.cache_engine = type(self.cache_engine)(
                    max_bytes=max_bytes,
                    max_item_bytes=max_item_bytes,
                )

    def on_thread_start(self) -> None:
        """활성 워커 스레드 수 및 최대 동시 실행 스레드 수 기록"""
        with self.stats_lock:
            self._stats["active_threads"] += 1
            if self._stats["active_threads"] > self._stats["peak_threads"]:
                self._stats["peak_threads"] = self._stats["active_threads"]

    def on_thread_end(self) -> None:
        """워커 스레드 종료 시 활성 스레드 수 감소 및 idle 대기자 알림"""
        with self._idle_cond:
            self._stats["active_threads"] = max(0, self._stats["active_threads"] - 1)
            if self._stats["active_threads"] == 0:
                self._idle_cond.notify_all()

    def wait_for_idle(self, timeout: float = 2.0) -> bool:
        """실행 중인 모든 워커 스레드가 정리될 때까지 대기 (Graceful Shutdown)"""
        deadline = time.monotonic() + timeout
        with self._idle_cond:
            while self._stats["active_threads"] > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._idle_cond.wait(timeout=remaining)
            return True

    def record_hit(self, latency_ms: float, byte_len: int) -> None:
        with self.stats_lock:
            self._stats["total_requests"] += 1
            self._stats["cache_hits"] += 1
            self._stats["saved_bytes"] += byte_len
            self._stats["hit_latencies_ms"].append(round(latency_ms, 3))

    def record_revalidated_304(
        self,
        latency_ms: float,
        byte_len: int,
        handshake_rtt_ms: float = 0.0,
    ) -> None:
        """조건부 재검증(304 Not Modified)으로 기존 캐시 본문을 재사용한 경우 기록"""
        with self.stats_lock:
            self._stats["total_requests"] += 1
            self._stats["cache_hits"] += 1
            self._stats["cache_revalidated_304"] += 1
            self._stats["saved_bytes"] += byte_len
            self._stats["hit_latencies_ms"].append(round(latency_ms, 3))
            self._stats["handshake_rtts_ms"].append(round(handshake_rtt_ms, 3))

    def record_miss(self, latency_ms: float, handshake_rtt_ms: float = 0.0) -> None:
        with self.stats_lock:
            self._stats["total_requests"] += 1
            self._stats["cache_misses"] += 1
            self._stats["miss_latencies_ms"].append(round(latency_ms, 3))
            self._stats["handshake_rtts_ms"].append(round(handshake_rtt_ms, 3))

    def record_cache_uncacheable(self) -> None:
        """is_cacheable() 정책상 저장하지 않은 응답 건수 기록"""
        with self.stats_lock:
            self._stats["cache_uncacheable"] += 1

    def record_cache_rejected(self) -> None:
        """max_item_bytes 초과 등으로 put()이 거부한 응답 건수 기록"""
        with self.stats_lock:
            self._stats["cache_rejected_oversize"] += 1

    def record_blocked(self) -> None:
        with self.stats_lock:
            self._stats["total_requests"] += 1
            self._stats["blocked_requests"] += 1

    def record_error(self) -> None:
        with self.stats_lock:
            self._stats["total_requests"] += 1
            self._stats["errors"] += 1

    def get_benchmark_report(self, include_percentiles: bool = True) -> dict:
        """스레드 안전하게 성능 리포트 생성 (정렬·통계 연산은 stats_lock 밖에서 수행하여 워커 정지 방지)"""
        # 중첩 Lock(Deadlock 위험)을 원천 차단하기 위해 cache_lock 조회를 stats_lock 밖에서 먼저 수행
        cache_engine_stats, lock_metrics = self._snapshot_cache_and_lock_metrics()

        with self.stats_lock:
            total = self._stats["total_requests"]
            hits = self._stats["cache_hits"]
            misses = self._stats["cache_misses"]
            reval_304 = self._stats["cache_revalidated_304"]
            uncacheable = self._stats["cache_uncacheable"]
            rejected_oversize = self._stats["cache_rejected_oversize"]
            blocked = self._stats["blocked_requests"]
            errors = self._stats["errors"]
            active_threads = self._stats["active_threads"]
            peak_threads = self._stats["peak_threads"]
            saved_bytes = self._stats["saved_bytes"]
            hit_lats = list(self._stats["hit_latencies_ms"])
            miss_lats = list(self._stats["miss_latencies_ms"])
            rtts = list(self._stats["handshake_rtts_ms"]) if include_percentiles else None

        avg_hit = sum(hit_lats) / len(hit_lats) if hit_lats else 0.0
        avg_miss = sum(miss_lats) / len(miss_lats) if miss_lats else 0.0
        avg_rtt = (sum(rtts) / len(rtts)) if rtts else 0.0
        speedup = (avg_miss / avg_hit) if avg_hit > 0 and avg_miss > 0 else 0.0

        if include_percentiles:
            hit_sorted = sorted(hit_lats)
            miss_sorted = sorted(miss_lats)
            p50_hit = round(_percentile_sorted(hit_sorted, 50), 3)
            p95_hit = round(_percentile_sorted(hit_sorted, 95), 3)
            p50_miss = round(_percentile_sorted(miss_sorted, 50), 3)
            p95_miss = round(_percentile_sorted(miss_sorted, 95), 3)
        else:
            p50_hit = 0.0
            p95_hit = 0.0
            p50_miss = 0.0
            p95_miss = 0.0

        return {
            "total_requests": total,
            "cache_hits": hits,
            "cache_misses": misses,
            "cache_revalidated_304": reval_304,
            "cache_uncacheable": uncacheable,
            "cache_rejected_oversize": rejected_oversize,
            "hit_ratio_pct": round((hits / (hits + misses)) * 100, 2) if (hits + misses) > 0 else 0.0,
            "blocked_requests": blocked,
            "errors": errors,
            "active_threads": active_threads,
            "peak_concurrent_threads": peak_threads,
            "saved_bandwidth_bytes": saved_bytes,
            "avg_hit_latency_ms": round(avg_hit, 3),
            "p50_hit_latency_ms": p50_hit,
            "p95_hit_latency_ms": p95_hit,
            "avg_miss_latency_ms": round(avg_miss, 3),
            "p50_miss_latency_ms": p50_miss,
            "p95_miss_latency_ms": p95_miss,
            "avg_tcp_handshake_rtt_ms": round(avg_rtt, 3),
            "cache_speedup_factor": round(speedup, 2),
            **lock_metrics,
            "cache_engine_stats": cache_engine_stats,
        }


# =====================================================================
# 3. [역할 D 핵심 2] 멀티스레드 프록시 메인 루프 & 전체 모듈 오케스트레이션
# =====================================================================
class _WorkerPool:
    """Reusable bounded daemon worker pool (eliminates per-connection Thread spawn overhead)."""

    def __init__(self, max_workers: int = 64):
        self.max_workers = max(1, int(max_workers))
        self._cond = threading.Condition()
        self._tasks = deque()
        self._workers = 0
        self._idle = 0
        self._closed = False

    def submit(self, fn) -> bool:
        with self._cond:
            if self._closed:
                return False
            self._tasks.append(fn)
            # Compare with the queue, not zero: a worker already woken for an earlier task still counts
            # as idle, and a second task would then wait until some busy worker finishes.
            if len(self._tasks) > self._idle and self._workers < self.max_workers:
                self._workers += 1
                t = threading.Thread(target=self._run, daemon=True, name="proxy-worker")
                try:
                    t.start()
                except Exception:
                    self._workers -= 1
                    self._tasks.pop()
                    return False
            self._cond.notify()
            return True

    def _run(self) -> None:
        while True:
            with self._cond:
                while not self._tasks and not self._closed:
                    self._idle += 1
                    self._cond.wait(timeout=30.0)
                    self._idle -= 1
                    if not self._tasks and not self._closed:
                        # Shrink idle workers gently when traffic subsides
                        if self._workers > 4:
                            self._workers -= 1
                            return
                if not self._tasks and self._closed:
                    self._workers -= 1
                    return
                task = self._tasks.popleft()
            try:
                task()
            except Exception:
                pass

    def close(self) -> None:
        with self._cond:
            self._closed = True
            self._cond.notify_all()


class TunnelMultiplexer:
    """Single-thread non-blocking multiplexer for blind HTTPS CONNECT tunnels (0 worker slots held)."""

    MAX_PENDING_BYTES = 256 * 1024

    def __init__(self, max_tunnels: int = 200):
        self.max_tunnels = max(1, min(int(max_tunnels), 240))
        self._lock = threading.Lock()
        self._tunnels = {}  # id -> dict
        self._sock_map = {}  # sock -> (tid, is_client)
        self._next_id = 1
        self._stop = threading.Event()
        self._wake_r, self._wake_w = socket.socketpair()
        self._wake_r.setblocking(False)
        self._wake_w.setblocking(False)
        self._thread = threading.Thread(target=self._loop, daemon=True, name="tunnel-mux")
        self._thread.start()

    def _wake(self) -> None:
        try:
            self._wake_w.send(b"\x01")
        except OSError:
            pass

    @staticmethod
    def _close_quiet(sock) -> None:
        try:
            sock.close()
        except OSError:
            pass

    def register(self, client_sock, upstream_sock, early_c2u: bytes = b"", idle_timeout: float = 10.0) -> bool:
        if self._stop.is_set():
            return False
        with self._lock:
            if len(self._tunnels) >= self.max_tunnels:
                return False
            try:
                client_sock.setblocking(False)
                upstream_sock.setblocking(False)
            except OSError:
                return False
            tid = self._next_id
            self._next_id += 1
            now = time.monotonic()
            self._tunnels[tid] = {
                "client": client_sock,
                "upstream": upstream_sock,
                "c2u": bytearray(early_c2u) if early_c2u else bytearray(),
                "u2c": bytearray(),
                "last_active": now,
                "idle_timeout": max(1.0, float(idle_timeout)),
            }
            self._sock_map[client_sock] = (tid, True)
            self._sock_map[upstream_sock] = (tid, False)
        self._wake()
        return True

    def _drop_tunnel_locked(self, tid: int, to_close: list) -> None:
        st = self._tunnels.pop(tid, None)
        if st is None:
            return
        self._sock_map.pop(st["client"], None)
        self._sock_map.pop(st["upstream"], None)
        to_close.append(st["client"])
        to_close.append(st["upstream"])

    def _loop(self) -> None:
        while not self._stop.is_set():
            to_close = []
            now = time.monotonic()
            with self._lock:
                rlist = [self._wake_r]
                wlist = []
                expired = []
                for tid, st in self._tunnels.items():
                    if (now - st["last_active"]) > st["idle_timeout"]:
                        expired.append(tid)
                        continue
                    c, u = st["client"], st["upstream"]
                    if c.fileno() == -1 or u.fileno() == -1:
                        expired.append(tid)
                        continue
                    if len(st["c2u"]) < self.MAX_PENDING_BYTES:
                        rlist.append(c)
                    if len(st["u2c"]) < self.MAX_PENDING_BYTES:
                        rlist.append(u)
                    if st["u2c"]:
                        wlist.append(c)
                    if st["c2u"]:
                        wlist.append(u)
                for tid in expired:
                    self._drop_tunnel_locked(tid, to_close)
            for s in to_close:
                self._close_quiet(s)

            try:
                readable, writable, _ = select.select(rlist, wlist, [], 0.5)
            except (OSError, ValueError):
                # Clean up any closed/bad fds
                bad_close = []
                with self._lock:
                    bad = [
                        tid
                        for tid, st in self._tunnels.items()
                        if st["client"].fileno() == -1 or st["upstream"].fileno() == -1
                    ]
                    for tid in bad:
                        self._drop_tunnel_locked(tid, bad_close)
                for s in bad_close:
                    self._close_quiet(s)
                continue

            if self._wake_r in readable:
                try:
                    while self._wake_r.recv(1024):
                        pass
                except OSError:
                    pass

            if not readable and not writable:
                continue

            now = time.monotonic()
            close_after = []
            with self._lock:
                for sock in readable:
                    if sock is self._wake_r:
                        continue
                    info = self._sock_map.get(sock)
                    if info is None:
                        continue
                    tid, is_client = info
                    st = self._tunnels.get(tid)
                    if st is None:
                        continue
                    try:
                        data = sock.recv(PROXY_BUF_SIZE)
                    except BlockingIOError:
                        continue
                    except OSError:
                        self._drop_tunnel_locked(tid, close_after)
                        continue
                    if not data:
                        self._drop_tunnel_locked(tid, close_after)
                        continue
                    st["last_active"] = now
                    out_buf = st["c2u"] if is_client else st["u2c"]
                    dst = st["upstream"] if is_client else st["client"]
                    if not out_buf:
                        try:
                            sent = dst.send(data)
                            if sent < len(data):
                                out_buf.extend(data[sent:])
                        except BlockingIOError:
                            out_buf.extend(data)
                        except OSError:
                            self._drop_tunnel_locked(tid, close_after)
                    else:
                        out_buf.extend(data)

                for sock in writable:
                    info = self._sock_map.get(sock)
                    if info is None:
                        continue
                    tid, is_client = info
                    st = self._tunnels.get(tid)
                    if st is None:
                        continue
                    out_buf = st["u2c"] if is_client else st["c2u"]
                    if not out_buf:
                        continue
                    try:
                        sent = sock.send(out_buf)
                        if sent > 0:
                            del out_buf[:sent]
                            st["last_active"] = now
                    except BlockingIOError:
                        continue
                    except OSError:
                        self._drop_tunnel_locked(tid, close_after)

            for s in close_after:
                self._close_quiet(s)

    def close_all(self) -> None:
        self._stop.set()
        self._wake()
        with self._lock:
            socks = []
            for st in self._tunnels.values():
                socks.append(st["client"])
                socks.append(st["upstream"])
            self._tunnels.clear()
            self._sock_map.clear()
        for s in socks:
            self._close_quiet(s)
        self._close_quiet(self._wake_r)
        self._close_quiet(self._wake_w)


class IdleSocketMultiplexer:
    """Parks idle accepted & Keep-Alive (HTTP / HTTPS TLS) sockets in 1 selector thread (0 worker slots held)."""

    def __init__(self, dispatch_fn, send_503_fn, max_sockets: int = 400):
        self._dispatch_fn = dispatch_fn
        self._send_503_fn = send_503_fn
        self.max_sockets = max(16, min(int(max_sockets), 480))
        self._lock = threading.Lock()
        self._entries = {}  # sock -> (deadline, callback)
        self._pending = deque()  # (sock, callback, deadline_503)
        self._stop = threading.Event()
        self._wake_r, self._wake_w = socket.socketpair()
        self._wake_r.setblocking(False)
        self._wake_w.setblocking(False)
        self._thread = threading.Thread(target=self._loop, daemon=True, name="idle-mux")
        self._thread.start()

    def _wake(self) -> None:
        try:
            self._wake_w.send(b"\x01")
        except OSError:
            pass

    @staticmethod
    def _close_quiet(sock) -> None:
        try:
            sock.close()
        except OSError:
            pass

    def park(self, sock, timeout: float, callback) -> bool:
        if self._stop.is_set() or sock.fileno() == -1:
            return False
        evicted = None
        deadline = time.monotonic() + max(0.5, float(timeout))
        with self._lock:
            if self._stop.is_set():
                return False
            if len(self._entries) >= self.max_sockets:
                # Evict the soonest-expiring idle socket to stay safely under FD_SETSIZE
                oldest_sock = min(self._entries.items(), key=lambda kv: kv[1][0])[0]
                self._entries.pop(oldest_sock, None)
                evicted = oldest_sock
            self._entries[sock] = (deadline, callback)
        if evicted is not None:
            self._close_quiet(evicted)
        self._wake()
        return True

    def _drain_pending(self) -> None:
        if not self._pending:
            return
        now = time.monotonic()
        requeue = deque()
        while self._pending:
            sock, cb, dl503 = self._pending.popleft()
            if self._stop.is_set():
                self._close_quiet(sock)
                continue
            if self._dispatch_fn(sock, cb):
                continue
            if now >= dl503:
                self._send_503_fn(sock)
            else:
                requeue.append((sock, cb, dl503))
        self._pending = requeue

    def _loop(self) -> None:
        while not self._stop.is_set():
            self._drain_pending()
            to_close = []
            now = time.monotonic()
            with self._lock:
                rlist = [self._wake_r]
                expired = []
                for sock, (dl, _) in self._entries.items():
                    if now >= dl or sock.fileno() == -1:
                        expired.append(sock)
                    else:
                        rlist.append(sock)
                for sock in expired:
                    self._entries.pop(sock, None)
                    to_close.append(sock)
            for s in to_close:
                self._close_quiet(s)

            wait_sec = 0.02 if self._pending else 0.5
            try:
                readable, _, _ = select.select(rlist, [], [], wait_sec)
            except (OSError, ValueError):
                bad_close = []
                with self._lock:
                    bad = [s for s in self._entries if s.fileno() == -1]
                    for s in bad:
                        self._entries.pop(s, None)
                        bad_close.append(s)
                for s in bad_close:
                    self._close_quiet(s)
                continue

            if self._wake_r in readable:
                try:
                    while self._wake_r.recv(1024):
                        pass
                except OSError:
                    pass

            ready_items = []
            if readable:
                with self._lock:
                    for sock in readable:
                        if sock is self._wake_r:
                            continue
                        item = self._entries.pop(sock, None)
                        if item is not None:
                            ready_items.append((sock, item[1]))

            now2 = time.monotonic()
            for sock, cb in ready_items:
                if not self._dispatch_fn(sock, cb):
                    self._pending.append((sock, cb, now2 + 0.2))
            self._drain_pending()

    def close_all(self) -> None:
        self._stop.set()
        self._wake()
        with self._lock:
            socks = list(self._entries.keys())
            self._entries.clear()
        while self._pending:
            s, _, _ = self._pending.popleft()
            socks.append(s)
        for s in socks:
            self._close_quiet(s)
        self._close_quiet(self._wake_r)
        self._close_quiet(self._wake_w)


class MultiThreadedProxyServer:
    """
    다중 클라이언트 접속을 스레드로 병렬 처리하며,
    역할 B(파서/필터) -> 역할 D+C(Lock 기반 캐시 조회) -> 역할 A(소켓 릴레이) 파이프라인을 조율합니다.
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8080,
        cache_max_bytes: int = 10 * 1024 * 1024,
        cache_max_item_bytes: int = None,
        max_threads: int = 64,
        single_threaded: bool = False,
        disable_cache: bool = False,
        verbose: bool = False,
        parser_fn=None,
        forward_fn=None,
        cache_engine=None,
        is_cacheable_fn=None,
        key_from_url_fn=None,
        recv_fn=None,
        send_error_fn=None,
        tunnel_fn=None,
        mitm_session=None,
        enable_upstream_pool: bool = True,
    ):
        self.host = host
        self.port = port
        self.single_threaded = single_threaded
        self.disable_cache = disable_cache
        self.verbose = verbose
        self._log_lock = threading.Lock()

        # 역할 A, B, C 구현체 연결
        self.parse_http_request = parser_fn or parse_http_request
        self.upstream_pool = (
            UpstreamHttpPool()
            if (enable_upstream_pool and forward_fn is None and "UpstreamHttpPool" in globals())
            else None
        )
        if forward_fn is not None:
            self.forward_to_origin = forward_fn
        elif self.upstream_pool is not None:
            self.forward_to_origin = lambda h, p, req, connect_host=None, stream_ctx=None: forward_to_origin_pooled(
                h, p, req, pool=self.upstream_pool, connect_host=connect_host, stream_ctx=stream_ctx
            )
        else:
            self.forward_to_origin = forward_to_origin
        self.is_cacheable = is_cacheable_fn or is_cacheable
        self.key_from_url = key_from_url_fn or key_from_url
        self.recv_request = recv_fn or recv_http_request
        self.send_error = send_error_fn or send_http_error
        self.tunnel = tunnel_fn or tunnel_connection
        self.mitm_session = mitm_session

        self.sync = ThreadSafeSynchronizer(
            cache_engine=cache_engine or LRUCache(
                max_bytes=cache_max_bytes,
                max_item_bytes=cache_max_item_bytes,
            ),
            max_threads=max_threads,
        )

        self._max_threads = max_threads
        self._worker_pool = None
        self._idle_mux = None
        self._tunnel_mux = None
        self._stop_event = threading.Event()
        self._ready_event = threading.Event()
        self._startup_error = None
        self.bound_port = None
        self.server_socket = None

    def _log(self, tag: str, detail: str) -> None:
        """스레드 안전하게 요청별 실시간 로그를 출력합니다."""
        if self.verbose:
            ts = time.strftime("%H:%M:%S")
            tname = threading.current_thread().name
            with self._log_lock:
                print(f"[{ts}][{tname}] {tag} {detail}", flush=True)

    def _normalize_parsed_request(self, parsed, head: bytes):
        """
        역할 B(http_parser.py)의 dict 반환 형식과 기존 5-튜플 반환 형식을 모두 수용하고,
        누락된 path / version / 상대 경로 Host 헤더를 안전하게 정규화합니다.
        """
        if parsed is None:
            return None

        if isinstance(parsed, dict):
            method = (parsed.get("method") or "").strip().upper()
            host = (parsed.get("host") or "").strip()
            port = parsed.get("port", 80)
            url_key = (parsed.get("url") or parsed.get("url_key") or "").strip()
            is_blocked = bool(parsed.get("is_blocked", False))
            path = parsed.get("path")
            version = parsed.get("version")
        elif isinstance(parsed, (tuple, list)) and len(parsed) >= 5:
            method = (parsed[0] or "").strip().upper()
            host = (parsed[1] or "").strip()
            port = parsed[2]
            url_key = (parsed[3] or "").strip()
            is_blocked = bool(parsed[4])
            path = parsed[5] if len(parsed) >= 6 else None
            version = parsed[6] if len(parsed) >= 7 else None
        else:
            return None

        if not method:
            return None

        port = int(port)
        if not 1 <= port <= 65535:
            raise ValueError(f"Port out of range: {port}")

        extracted_path, extracted_version = _extract_path_and_version(head, url_key)
        path = path or extracted_path
        version = version or extracted_version

        # 역할 B가 상대 경로("GET /path HTTP/1.1")에서 host를 비워둘 경우 Host 헤더로 보완
        if not host and method != "CONNECT" and url_key.startswith("/"):
            host, hdr_port = _extract_host_header(head)
            if host and port == 80:
                port = hdr_port

        return {
            "method": method,
            "host": host,
            "port": port,
            "url_key": url_key,
            "is_blocked": is_blocked,
            "path": path,
            "version": version,
        }

    def _resolve_cache_key(self, url_key: str):
        """역할 C의 key_from_url() 규칙으로 캐시 키를 정규화합니다. 키를 만들 수 없으면 None(캐시 건너뜀)."""
        if not url_key:
            return None
        return self.key_from_url(url_key)

    def client_worker_thread(self, client_socket: socket.socket, client_addr) -> None:
        """개별 스레드가 실행하는 클라이언트 1건 처리 파이프라인"""
        t_start = time.perf_counter()
        self.sync.on_thread_start()
        try:
            client_socket.settimeout(float(PROXY_TIMEOUT))

            # 0) [역할 A] TCP 바이트 스트림에서 완전한 HTTP 요청(헤더 + 본문) 수신
            try:
                head, body = self.recv_request(client_socket)
            except ValueError as exc:
                self.sync.record_error()
                self.send_error(
                    client_socket,
                    getattr(exc, "status_code", 400),
                    getattr(exc, "reason", "Bad Request"),
                )
                return
            except OSError:
                # 브라우저 사전 연결(preconnect) 후 조용히 끊긴 경우
                return

            if not head:
                return

            request_bytes = head + b"\r\n\r\n" + body

            # 1) [역할 B] HTTP 프로토콜 파싱 및 유해 사이트 필터링
            try:
                raw_parsed = self.parse_http_request(request_bytes)
                info = self._normalize_parsed_request(raw_parsed, head)
            except ValueError:
                self.sync.record_error()
                self.send_error(client_socket, 400, "Bad Request")
                return

            if not info or not info["host"] or not info["url_key"]:
                self.sync.record_error()
                self.send_error(client_socket, 400, "Bad Request")
                return

            method = info["method"]
            host = info["host"]
            port = info["port"]
            url_key = info["url_key"]
            path = info["path"]
            is_blocked = info["is_blocked"]

            if is_blocked:
                self.sync.record_blocked()
                blocked_body = b"<html><body><h1>403 Forbidden: Blocked by Proxy Filter</h1></body></html>"
                blocked_resp = (
                    f"HTTP/1.1 403 Forbidden\r\n"
                    f"Content-Type: text/html; charset=utf-8\r\n"
                    f"Content-Length: {len(blocked_body)}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("latin-1") + blocked_body
                client_socket.sendall(blocked_resp)
                self._log("[BLOCKED]", f"{url_key} -> 403 Forbidden")
                return

            if method == "CONNECT":
                if self.mitm_session is not None and self.mitm_session.wants(host):
                    self.mitm_session.handle(client_socket, host, port, self, early_data=body)
                    return
                if self.tunnel is None:
                    self.send_error(client_socket, 501, "Not Implemented")
                    return
                sent = False
                try:
                    with socket.create_connection((host, port), timeout=float(PROXY_TIMEOUT)) as upstream:
                        upstream.settimeout(float(PROXY_TIMEOUT))
                        client_socket.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        sent = True
                        self._log("[HTTPS TUNNEL]", f"{host}:{port}")
                        if body:
                            upstream.sendall(body)
                        self.tunnel(client_socket, upstream)
                except socket.timeout:
                    if not sent:
                        self.sync.record_error()
                        self.send_error(client_socket, 504, "Gateway Timeout")
                except OSError:
                    if not sent:
                        self.sync.record_error()
                        self.send_error(client_socket, 502, "Bad Gateway")
                return

            # 2) [역할 D Lock + 역할 C] 정규화된 키로 LRU 캐시 조회 (TTL Freshness + STALE 재검증 + Vary 분리)
            use_cache = (not self.disable_cache) and (method == "GET")
            if use_cache and _cache_policy is not None:
                plain_req_policy = _cache_policy.HTTPSCachePolicy(
                    static_only=False, block_request_cookie=True
                )
                if not plain_req_policy.evaluate_request(method=method, path=path, request_head=head).allowed:
                    use_cache = False
            base_cache_key = self._resolve_cache_key(url_key) if use_cache else None
            cache_key = (
                _cache_policy.vary_cache_key(base_cache_key, head)
                if (base_cache_key is not None and _cache_policy is not None)
                else base_cache_key
            )
            stale_bytes = None
            stale_meta = None
            revalidation_injected = False
            forward_request_bytes = request_bytes

            if cache_key is not None:
                cache_state, cached_bytes, entry_meta = self.sync.safe_cache_get_entry(cache_key)
                if cache_state == "FRESH" and cached_bytes is not None:
                    client_socket.sendall(cached_bytes)
                    elapsed_ms = (time.perf_counter() - t_start) * 1000.0
                    self.sync.record_hit(elapsed_ms, len(cached_bytes))
                    self._log("[CACHE HIT]", f"{cache_key} ({elapsed_ms:.2f} ms, {len(cached_bytes)} bytes)")
                    return
                if cache_state == "STALE" and cached_bytes is not None and _cache_policy is not None:
                    stale_bytes = cached_bytes
                    stale_meta = entry_meta or {}
                    cond_head, revalidation_injected = _cache_policy.add_conditional_headers(
                        head,
                        etag=stale_meta.get("etag"),
                        last_modified=stale_meta.get("last_modified"),
                    )
                    if revalidation_injected:
                        forward_request_bytes = cond_head + b"\r\n\r\n" + body

            # 3) [역할 A] Cache Miss 또는 STALE 재검증 시 외부 웹 서버로 TCP 소켓 중계
            try:
                result = self.forward_to_origin(host, port, forward_request_bytes)
            except ValueError as exc:
                self.sync.record_error()
                self.send_error(
                    client_socket,
                    getattr(exc, "status_code", 502),
                    getattr(exc, "reason", "Bad Gateway"),
                )
                return
            except socket.timeout:
                self.sync.record_error()
                self.send_error(client_socket, 504, "Gateway Timeout")
                return
            except OSError:
                self.sync.record_error()
                self.send_error(client_socket, 502, "Bad Gateway")
                return

            if isinstance(result, tuple):
                response_bytes, handshake_rtt_ms = result
            else:
                response_bytes, handshake_rtt_ms = result, 0.0

            if not response_bytes or b"\r\n\r\n" not in response_bytes:
                self.sync.record_error()
                self.send_error(client_socket, 502, "Bad Gateway")
                return

            # 3-B) STALE 조건부 재검증 -> 304 Not Modified 수신 시 병합 응답을 재검증 후 캐시 갱신
            if (
                stale_bytes is not None
                and _cache_policy is not None
                and _cache_policy.parse_status_code(response_bytes) == 304
            ):
                merged_bytes = _cache_policy.merge_304_response(stale_bytes, response_bytes)
                merged_ok = self.is_cacheable(method, merged_bytes) and _cache_policy.HTTPSCachePolicy(
                    static_only=False, block_request_cookie=True
                ).evaluate_response(
                    method=method, path=path, response_bytes=merged_bytes, request_head=head
                ).allowed
                if merged_ok:
                    new_meta = _cache_policy.extract_cache_metadata(merged_bytes)
                    self.sync.safe_cache_put(
                        cache_key,
                        merged_bytes,
                        ttl=new_meta["ttl"],
                        etag=new_meta["etag"],
                        last_modified=new_meta["last_modified"],
                        swr=new_meta.get("swr"),
                        must_revalidate=new_meta.get("must_revalidate", False),
                        initial_age=new_meta.get("initial_age", 0),
                    )
                else:
                    self.sync.safe_cache_delete(cache_key)
                client_socket.sendall(merged_bytes if revalidation_injected else response_bytes)
                elapsed_ms = (time.perf_counter() - t_start) * 1000.0
                self.sync.record_revalidated_304(elapsed_ms, len(stale_bytes), handshake_rtt_ms)
                self._log(
                    "[CACHE 304]",
                    f"{cache_key} ({elapsed_ms:.2f} ms | revalidated, {len(stale_bytes)} bytes saved)",
                )
                return

            # 4) [역할 D Lock + 역할 C] 캐시 정책(is_cacheable) 검증 후 LRU 캐시에 안전하게 저장
            cache_status = "BYPASS"
            if cache_key is not None and response_bytes:
                policy_ok = self.is_cacheable(method, response_bytes)
                if policy_ok and _cache_policy is not None:
                    policy_ok = _cache_policy.HTTPSCachePolicy(
                        static_only=False, block_request_cookie=True
                    ).evaluate_response(
                        method=method, path=path, response_bytes=response_bytes, request_head=head
                    ).allowed
                if policy_ok:
                    put_meta = (
                        _cache_policy.extract_cache_metadata(response_bytes)
                        if _cache_policy is not None
                        else {"ttl": None, "etag": None, "last_modified": None, "initial_age": 0}
                    )
                    stored = self.sync.safe_cache_put(
                        cache_key,
                        response_bytes,
                        ttl=put_meta["ttl"],
                        etag=put_meta["etag"],
                        last_modified=put_meta["last_modified"],
                        swr=put_meta.get("swr"),
                        must_revalidate=put_meta.get("must_revalidate", False),
                        initial_age=put_meta.get("initial_age", 0),
                    )
                    if stored:
                        cache_status = "CACHED"
                    else:
                        cache_status = "REJECTED_OVERSIZE"
                        self.sync.record_cache_rejected()
                else:
                    if stale_bytes is not None:
                        self.sync.safe_cache_delete(cache_key)
                    cache_status = "UNCACHEABLE"
                    self.sync.record_cache_uncacheable()

            # 5) 클라이언트에 최종 응답 전달 및 통계 기록
            if response_bytes:
                client_socket.sendall(response_bytes)
            elapsed_ms = (time.perf_counter() - t_start) * 1000.0
            self.sync.record_miss(elapsed_ms, handshake_rtt_ms)
            self._log(
                "[CACHE MISS]",
                f"{cache_key or url_key} ({elapsed_ms:.2f} ms | Handshake: {handshake_rtt_ms:.2f} ms | {cache_status})",
            )

        except Exception:
            self.sync.record_error()
        finally:
            self.sync.on_thread_end()
            try:
                client_socket.close()
            except Exception:
                pass
            self.sync.thread_limiter.release()

    def wait_until_ready(self, timeout: float = 5.0) -> int:
        """서버 소켓이 bind/listen 완료될 때까지 Event 기반으로 안전하게 대기 후 실제 포트를 반환합니다."""
        if not self._ready_event.wait(timeout=timeout):
            raise TimeoutError("Proxy server did not become ready in time")
        if self._startup_error is not None:
            raise self._startup_error
        return self.bound_port

    def start_server(self) -> None:
        """메인 리스닝 소켓을 열고 접속마다 워커 스레드 생성"""
        try:
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.bind((self.host, self.port))
            self.server_socket.listen(128)
            self.server_socket.settimeout(1.0)
            self.bound_port = self.server_socket.getsockname()[1]
        except Exception as exc:
            self._startup_error = exc
            self._ready_event.set()
            raise

        if not self.single_threaded:
            self._worker_pool = _WorkerPool(max_workers=self._max_threads)
            self._tunnel_mux = TunnelMultiplexer(max_tunnels=200)
            self._idle_mux = IdleSocketMultiplexer(
                dispatch_fn=self._try_dispatch_ready_socket,
                send_503_fn=self._reject_saturated_socket,
                max_sockets=400,
            )

        self._ready_event.set()

        try:
            while not self._stop_event.is_set():
                try:
                    client_sock, client_addr = self.server_socket.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break

                if self._stop_event.is_set():
                    try:
                        client_sock.close()
                    except Exception:
                        pass
                    break

                if self.single_threaded:
                    # 단일 스레드 비교 벤치마크용 순차 실행
                    acquired = self.sync.thread_limiter.acquire(timeout=0.2)
                    if not acquired:
                        self._reject_saturated_socket(client_sock)
                        continue
                    self.client_worker_thread(client_sock, client_addr)
                    continue

                cb = lambda s, _addr=client_addr: self.client_worker_thread(s, _addr)
                # 이미 데이터가 도착한 소켓은 즉시 워커로 디스패치하고, 유휴 소켓은 IdleSocketMultiplexer 에 파킹
                already_readable = False
                try:
                    already_readable = bool(select.select([client_sock], [], [], 0)[0])
                except (OSError, ValueError):
                    already_readable = True

                if already_readable:
                    if not self._try_dispatch_ready_socket(client_sock, cb):
                        # 활성 워커가 모두 바쁜 경우 IdleSocketMultiplexer 의 대기열로 넘겨 0.2초 유예
                        if not self._idle_mux.park(client_sock, timeout=0.2, callback=cb):
                            self._reject_saturated_socket(client_sock)
                else:
                    if not self._idle_mux.park(client_sock, timeout=float(PROXY_TIMEOUT), callback=cb):
                        try:
                            client_sock.close()
                        except Exception:
                            pass
        finally:
            if self.server_socket:
                try:
                    self.server_socket.close()
                except Exception:
                    pass

    def _reject_saturated_socket(self, client_sock: socket.socket) -> None:
        """활성 워커가 모두 포화된 경우에만 503 Service Unavailable 응답 후 소켓을 닫습니다."""
        self.sync.record_error()
        try:
            client_sock.settimeout(1.0)
            body_503 = b"503 Service Unavailable: Proxy thread pool saturated\n"
            client_sock.sendall(
                (
                    f"HTTP/1.1 503 Service Unavailable\r\n"
                    f"Content-Type: text/plain; charset=utf-8\r\n"
                    f"Content-Length: {len(body_503)}\r\n"
                    f"Retry-After: 1\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("latin-1")
                + body_503
            )
            try:
                client_sock.shutdown(socket.SHUT_WR)
                if select.select([client_sock], [], [], 0)[0]:
                    client_sock.settimeout(0.05)
                    client_sock.recv(4096)
            except OSError:
                pass
        except OSError:
            pass
        finally:
            try:
                client_sock.close()
            except Exception:
                pass

    def _try_dispatch_ready_socket(self, sock: socket.socket, callback) -> bool:
        """비블로킹으로 워커 슬롯을 확보해 재사용 워커 풀에 작업을 제출합니다."""
        if self._stop_event.is_set():
            try:
                sock.close()
            except Exception:
                pass
            return True
        if not self.sync.thread_limiter.acquire(blocking=False):
            return False
        pool = self._worker_pool
        if pool is not None:
            if pool.submit(lambda: callback(sock)):
                return True
            self.sync.thread_limiter.release()
            try:
                sock.close()
            except Exception:
                pass
            return True
        worker = threading.Thread(target=callback, args=(sock,), daemon=True)
        try:
            worker.start()
            return True
        except Exception:
            self.sync.thread_limiter.release()
            try:
                sock.close()
            except Exception:
                pass
            return True

    def stop(self, join_timeout: float = 2.0) -> None:
        """서버 종료 및 진행 중인 워커 스레드·멀티플렉서·업스트림 연결 풀 정리 대기"""
        self._stop_event.set()
        if self.server_socket:
            try:
                self.server_socket.close()
            except Exception:
                pass
        if getattr(self, "_idle_mux", None) is not None:
            self._idle_mux.close_all()
        if getattr(self, "_tunnel_mux", None) is not None:
            self._tunnel_mux.close_all()
        if join_timeout > 0:
            self.sync.wait_for_idle(timeout=join_timeout)
        if getattr(self, "_worker_pool", None) is not None:
            self._worker_pool.close()
        if getattr(self, "upstream_pool", None) is not None:
            self.upstream_pool.close_all()
        if getattr(self, "mitm_session", None) is not None and hasattr(self.mitm_session, "close"):
            self.mitm_session.close()


# =====================================================================
# 4. [역할 D 핵심 3] 동시성 부하 벤치마킹 (p50/p95 포함)
# =====================================================================
class BenchmarkRunner:
    """
    단일 스레드 vs 멀티스레드 vs 멀티스레드+LRU 캐시 모드의
    총 처리 시간, 초당 처리량(RPS), 평균 및 p50/p95 지연(ms)을 비교 측정합니다.
    """

    @staticmethod
    def _send_one_request(proxy_host: str, proxy_port: int, url: str, host_header: str) -> float:
        t0 = time.perf_counter()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(10.0)
            s.connect((proxy_host, proxy_port))
            req = f"GET {url} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n".encode("latin-1")
            s.sendall(req)
            while s.recv(8192):
                pass
        return (time.perf_counter() - t0) * 1000.0

    def run_concurrent_load(
        self,
        proxy_host: str,
        proxy_port: int,
        urls: list,
        host_header: str,
        concurrency: int = 10,
    ) -> dict:
        """지정한 동시 접속 수(concurrency)로 프록시 서버에 병렬 요청 부하를 가합니다."""
        sem = threading.BoundedSemaphore(concurrency)
        latencies = []
        lat_lock = threading.Lock()

        def _client_task(target_url: str):
            with sem:
                lat_ms = self._send_one_request(proxy_host, proxy_port, target_url, host_header)
                with lat_lock:
                    latencies.append(lat_ms)

        t0 = time.perf_counter()
        threads = [threading.Thread(target=_client_task, args=(u,)) for u in urls]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        wall_sec = time.perf_counter() - t0

        return {
            "requests": len(urls),
            "concurrency": concurrency,
            "total_wall_sec": round(wall_sec, 3),
            "throughput_rps": round(len(urls) / wall_sec, 2) if wall_sec > 0 else 0.0,
            "avg_latency_ms": round(sum(latencies) / len(latencies), 2) if latencies else 0.0,
            "p50_latency_ms": round(_percentile(latencies, 50), 2),
            "p95_latency_ms": round(_percentile(latencies, 95), 2),
        }

    def compare_modes(
        self,
        urls: list,
        host_header: str,
        concurrency: int = 10,
        cache_max_bytes: int = 10 * 1024 * 1024,
        cache_max_item_bytes: int = None,
        parser_fn=None,
        forward_fn=None,
    ) -> list:
        """3가지 실행 모드(단일 스레드, 멀티스레드, 멀티스레드+캐시)를 순차 벤치마크"""
        configs = [
            ("1. Single-Thread (No Cache)", True, True),
            ("2. Multi-Thread  (No Cache)", False, True),
            ("3. Multi-Thread + LRU Cache", False, False),
        ]
        results = []
        for title, single_threaded, disable_cache in configs:
            proxy = MultiThreadedProxyServer(
                host="127.0.0.1",
                port=0,
                cache_max_bytes=cache_max_bytes,
                cache_max_item_bytes=cache_max_item_bytes,
                single_threaded=single_threaded,
                disable_cache=disable_cache,
                parser_fn=parser_fn,
                forward_fn=forward_fn,
            )
            srv_thread = threading.Thread(target=proxy.start_server, daemon=True)
            srv_thread.start()
            bound_port = proxy.wait_until_ready()

            load_res = self.run_concurrent_load("127.0.0.1", bound_port, urls, host_header, concurrency)
            report = proxy.sync.get_benchmark_report()
            proxy.stop()

            results.append({"title": title, "load": load_res, "report": report})
        return results

    @staticmethod
    def print_comparison_table(results: list) -> None:
        header = (
            f"{'Scenario':<30} | {'Total Time':>10} | {'Throughput':>12} | "
            f"{'Avg Lat':>10} | {'p95 Lat':>10} | {'Hit Ratio':>9}"
        )
        print(header)
        print("-" * len(header))
        for item in results:
            ld = item["load"]
            rp = item["report"]
            print(
                f"{item['title']:<30} | "
                f"{ld['total_wall_sec']:>8.3f} s | "
                f"{ld['throughput_rps']:>8.2f} r/s | "
                f"{ld['avg_latency_ms']:>7.2f} ms | "
                f"{ld['p95_latency_ms']:>7.2f} ms | "
                f"{rp['hit_ratio_pct']:>8.1f}%"
            )


# =====================================================================
# 5. [역할 D 핵심 4] Upstage Solar Function-Calling 진단 & 튜닝 에이전트
# =====================================================================
def _post_solar_chat(api_key: str, base_url: str, model: str, messages: list, tools: list = None) -> dict:
    """Upstage Solar Chat Completions API 공통 POST 호출 헬퍼 (HTTPS 강제)."""
    clean_base = (base_url or "").strip().rstrip("/")
    if not clean_base.lower().startswith("https://"):
        raise ValueError("UPSTAGE_BASE_URL must use https:// to protect API credentials in transit")
    body = {"model": model, "messages": messages, "temperature": 0.2}
    if tools is not None:
        body["tools"] = tools
    payload = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        f"{clean_base}/chat/completions",
        data=payload,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=90) as resp:
        return json.loads(resp.read().decode("utf-8"))


class SolarProxyAgent:
    """
    프록시 서버의 성능 지표를 조회하고 캐시 정책을 동적으로 튜닝할 수 있는
    Upstage Solar Tool-Calling 기반 자율 에이전트 (API 키 미설정 시 로컬 규칙 기반 폴백).
    """

    TOOLS = [
        {
            "type": "function",
            "function": {
                "name": "get_proxy_report",
                "description": "현재 멀티스레드 프록시 서버의 요청 수, 캐시 적중률, p50/p95 지연시간, TCP RTT, Lock 경합 및 캐시 엔진 통계를 조회합니다.",
                "parameters": {"type": "object", "properties": {}, "required": []},
            },
        },
        {
            "type": "function",
            "function": {
                "name": "get_cache_config",
                "description": "현재 프록시 서버의 캐시 용량 상한(max_bytes, max_item_bytes) 및 스레딩/캐시 활성화 설정을 조회합니다.",
                "parameters": {"type": "object", "properties": {}, "required": []},
            },
        },
        {
            "type": "function",
            "function": {
                "name": "update_cache_policy",
                "description": "런타임 중 LRU 캐시의 최대 용량(max_bytes) 또는 단일 항목 상한(max_item_bytes)을 동적으로 변경합니다.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "max_bytes": {"type": "integer", "description": "새 전체 캐시 용량 상한 (bytes)"},
                        "max_item_bytes": {"type": "integer", "description": "새 단일 항목 상한 (bytes)"},
                    },
                    "required": [],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "reset_cache",
                "description": "현재 LRU 캐시에 저장된 모든 항목을 비웁니다.",
                "parameters": {"type": "object", "properties": {}, "required": []},
            },
        },
    ]

    def __init__(
        self,
        server: MultiThreadedProxyServer = None,
        api_key: str = None,
        model: str = None,
        base_url: str = None,
    ):
        if api_key is None:
            load_dotenv_file()
        self.server = server
        self.api_key = api_key if api_key is not None else os.environ.get("UPSTAGE_API_KEY")
        self.model = model or os.environ.get("UPSTAGE_MODEL") or "solar-pro4"
        self.base_url = (base_url or os.environ.get("UPSTAGE_BASE_URL") or "https://api.upstage.ai/v1").rstrip("/")

    def dispatch_tool(self, name: str, arguments: dict = None) -> dict:
        """에이전트가 선택한 도구 이름과 인자를 실제 프록시 제어 메서드에 안전하게 연결합니다."""
        if self.server is None:
            return {"error": "Proxy server instance is not attached"}

        args = arguments or {}
        try:
            if name == "get_proxy_report":
                return self.server.sync.get_benchmark_report()
            if name == "get_cache_config":
                engine = self.server.sync.cache_engine
                return {
                    "max_bytes": getattr(engine, "max_bytes", None),
                    "max_item_bytes": getattr(engine, "max_item_bytes", None),
                    "disable_cache": self.server.disable_cache,
                    "single_threaded": self.server.single_threaded,
                }
            if name == "update_cache_policy":
                return self.server.sync.safe_update_cache_policy(
                    max_bytes=args.get("max_bytes"),
                    max_item_bytes=args.get("max_item_bytes"),
                )
            if name == "reset_cache":
                self.server.sync.safe_cache_clear()
                return {"cleared": True, "cache_engine_stats": self.server.sync.safe_cache_stats()}
            return {"error": f"Unknown tool: {name}"}
        except Exception as exc:
            return {"error": str(exc)}

    def _call_solar_chat(self, messages: list) -> dict:
        return _post_solar_chat(
            api_key=self.api_key,
            base_url=self.base_url,
            model=self.model,
            messages=messages,
            tools=self.TOOLS,
        )

    def _build_local_diagnosis(self, report: dict, config: dict) -> str:
        """UPSTAGE_API_KEY 미설정 시 로컬 규칙 기반 진단 리포트를 생성합니다."""
        engine = report.get("cache_engine_stats") or {}
        lines = [
            "[Local Agent Diagnosis - UPSTAGE_API_KEY 미설정]",
            (
                f"- 요청 처리: 총 {report['total_requests']}건 "
                f"(HIT {report['cache_hits']} / MISS {report['cache_misses']} / "
                f"적중률 {report['hit_ratio_pct']}%)"
            ),
            (
                f"- 지연 및 동시성: HIT 평균 {report['avg_hit_latency_ms']}ms (p95 {report['p95_hit_latency_ms']}ms) | "
                f"MISS 평균 {report['avg_miss_latency_ms']}ms (p95 {report['p95_miss_latency_ms']}ms) | "
                f"속도 향상 {report['cache_speedup_factor']}x | 최대 동시 스레드 {report['peak_concurrent_threads']}개"
            ),
            (
                f"- TCP Handshake & Lock 경합: 평균 Handshake RTT {report['avg_tcp_handshake_rtt_ms']}ms | "
                f"Lock 획득 {report['cache_lock_acquisitions']}회 "
                f"(평균 대기 {report['avg_cache_lock_wait_ms']}ms, 최대 {report['max_cache_lock_wait_ms']}ms)"
            ),
            (
                f"- 캐시 상태: 사용량 {engine.get('bytes_used', 0)}/{config.get('max_bytes')} bytes | "
                f"Eviction {engine.get('evictions', 0)}회 | "
                f"상한 초과 거부 {report['cache_rejected_oversize']}건 | "
                f"정책상 비캐시 {report['cache_uncacheable']}건"
            ),
        ]
        if report.get("cache_rejected_oversize", 0) > 0:
            lines.append("-> 권고: 단일 항목 상한(max_item_bytes) 초과 거부가 발생했으므로 상향 조정을 검토하세요.")
        if engine.get("evictions", 0) > max(5, report.get("cache_hits", 0)):
            lines.append("-> 권고: 캐시 적중 대비 축출(Eviction)이 빈번하므로 max_bytes 증설을 권장합니다.")
        if report.get("errors", 0) == 0:
            lines.append("-> 안정성: 동시성/소켓 에러 0건으로 정상 동작 중입니다.")
        return "\n".join(lines)

    def run(
        self,
        user_goal: str = "현재 프록시 서버의 동시성, TCP Handshake, LRU 캐시 성능을 진단하고 최적화 방안을 제안해 줘.",
        max_steps: int = 5,
    ) -> dict:
        """도구 호출 루프(Tool-Calling Loop)를 실행하여 프록시 상태를 진단하고 조치를 반환합니다."""
        if not self.api_key:
            report = self.dispatch_tool("get_proxy_report", {})
            config = self.dispatch_tool("get_cache_config", {})
            return {
                "mode": "local_fallback",
                "steps": 1,
                "tool_calls": ["get_proxy_report", "get_cache_config"],
                "summary": self._build_local_diagnosis(report, config),
            }

        messages = [
            {
                "role": "system",
                "content": (
                    "너는 멀티스레드 HTTP 프록시 및 LRU 캐시 성능 분석 에이전트야. "
                    "제공된 도구로 현재 메트릭과 캐시 설정을 먼저 확인한 뒤, "
                    "동시성, TCP Handshake 절감, Lock 경합, LRU 캐시 적중률 관점에서 진단해 줘."
                ),
            },
            {"role": "user", "content": user_goal},
        ]
        called_tools = []
        for step in range(1, max_steps + 1):
            resp = self._call_solar_chat(messages)
            msg = resp["choices"][0]["message"]
            messages.append(msg)
            tool_calls = msg.get("tool_calls") or []
            if not tool_calls:
                return {
                    "mode": "upstage_solar",
                    "steps": step,
                    "tool_calls": called_tools,
                    "summary": msg.get("content") or "",
                }

            for tc in tool_calls:
                fn_name = tc["function"]["name"]
                raw_args = tc["function"].get("arguments") or "{}"
                fn_args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
                called_tools.append(fn_name)
                tool_result = self.dispatch_tool(fn_name, fn_args)
                messages.append({
                    "role": "tool",
                    "tool_call_id": tc["id"],
                    "name": fn_name,
                    "content": json.dumps(tool_result, ensure_ascii=False),
                })

        return {
            "mode": "upstage_solar",
            "steps": max_steps,
            "tool_calls": called_tools,
            "summary": "최대 도구 호출 단계(max_steps)에 도달했습니다.",
        }


class CacheTuningAgent(SolarProxyAgent):
    """
    운영 중인 프록시의 구간별 지표를 보고 LRU 캐시 설정을 조정하는 에이전트.

    구간 측정 -> 결정(Solar, 키가 없으면 고정 규칙) -> 적용 -> 예열 구간 1회 건너뜀 -> 재측정
    -> 적중률이 margin_pct 넘게 떨어졌으면 이전 설정으로 되돌림.
    LLM은 방향을 판단하고, 되돌리기와 한 번에 바꿀 수 있는 폭(_allowed)은 코드가 강제합니다.
    """

    TOOLS = [
        {
            "type": "function",
            "function": {
                "name": "get_window_metrics",
                "description": (
                    "최근 측정 구간들의 적중률(정책상 비캐시 응답 제외), evictions(전체 용량이 모자라 밀려난 수), "
                    "refetched_after_eviction(밀려난 뒤 다시 요청된 수, 용량이 충분했다면 적중했을 요청), "
                    "distinct_bytes(그 구간에 쓰인 서로 다른 응답의 크기 합, 모두 담으려면 "
                    "20% 정도 여유를 더한 용량이 필요), "
                    "rejected_oversize(항목 상한보다 커서 저장하지 못한 수), 현재 설정과 사용량, 이번에 바꿀 수 있는 범위(allowed), "
                    "최근 변경과 그 전후 적중률을 조회합니다. 구간은 오래된 것부터 나열됩니다."
                ),
                "parameters": {"type": "object", "properties": {}, "required": []},
            },
        },
        {
            "type": "function",
            "function": {
                "name": "update_cache_policy",
                "description": "LRU 캐시 설정을 변경합니다. 구간마다 한 번만 적용되며 허용 범위를 벗어난 값은 잘립니다.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "max_bytes": {"type": "integer", "description": "새 전체 캐시 용량 상한 (bytes)"},
                        "max_item_bytes": {"type": "integer", "description": "새 단일 항목 상한 (bytes)"},
                        "reason": {"type": "string", "description": "지표를 근거로 한 변경 이유 (한 문장)"},
                    },
                    "required": ["reason"],
                },
            },
        },
    ]

    GOAL = (
        "너는 지금 운영 중인 프록시의 캐시를 관리하고 있어. 목표는 적은 메모리로 적중률을 높이는 거야. "
        "먼저 get_window_metrics로 최근 구간들을 확인해. 설정 때문에 적중률이 낮을 가능성이 있으면 "
        "update_cache_policy를 한 번 호출해서 시험해 봐. 변경 효과는 이후 구간에서 다시 측정되고, 적중률이 "
        "떨어지면 자동으로 되돌아가므로 확신이 없어도 시험할 수 있어. 앞선 변경이 적중률을 높이지 못했다면 "
        "같은 방향으로 계속 키우지 말고, 필요 없는 메모리는 줄여. 바꿀 이유가 없으면 그대로 둬. "
        "마지막에 판단 이유를 한 문장으로 답해."
    )

    def __init__(
        self,
        server: MultiThreadedProxyServer,
        api_key: str = None,
        model: str = None,
        base_url: str = None,
        interval_sec: float = 30.0,
        min_requests: int = 20,
        margin_pct: float = 2.0,
        max_bytes_cap: int = 256 * 1024 * 1024,
    ):
        super().__init__(server=server, api_key=api_key, model=model, base_url=base_url)
        self.interval_sec = interval_sec
        self.min_requests = min_requests
        self.margin_pct = margin_pct
        initial = self._config()
        self.min_bytes = min(1024 * 1024, initial["max_bytes"])
        self.max_bytes_cap = max(max_bytes_cap, initial["max_bytes"])
        self.history = deque(maxlen=1000)
        self._stop_event = threading.Event()
        self._thread = None
        self._window = None
        self._recent_windows = deque(maxlen=5)
        self._pending = None  # 평가를 기다리는 변경: {"before", "after", "hit_ratio_pct", "settled"}
        self._last_rolled_back = None
        server.sync.tracker = RequestTracker()
        self._baseline = self._counters()

    # ---------- 측정 ----------
    def _config(self) -> dict:
        engine = self.server.sync.cache_engine
        return {"max_bytes": engine.max_bytes, "max_item_bytes": engine.max_item_bytes}

    def _counters(self) -> dict:
        report = self.server.sync.get_benchmark_report()
        engine = report["cache_engine_stats"]
        return {
            "hits": report["cache_hits"],
            # 정책상 저장할 수 없는 응답은 캐시 설정으로 개선할 수 없으므로 제외
            "misses": report["cache_misses"] - report["cache_uncacheable"],
            "evictions": engine["evictions"],
            "rejected_oversize": report["cache_rejected_oversize"],
            "errors": report["errors"],
        }

    def _measure(self) -> dict:
        now = self._counters()
        window = {key: max(0, now[key] - self._baseline[key]) for key in now}
        window["requests"] = window["hits"] + window["misses"]
        with self.server.sync.cache_lock:
            window["refetched_after_eviction"] = self.server.sync.tracker.refetched
            window["distinct_bytes"] = self.server.sync.tracker.distinct_bytes
        window["hit_ratio_pct"] = (
            round(window["hits"] / window["requests"] * 100, 2) if window["requests"] else 0.0
        )
        return window

    # ---------- 결정과 적용 ----------
    def dispatch_tool(self, name: str, arguments: dict = None) -> dict:
        if name == "get_window_metrics":
            return {
                "recent_windows": list(self._recent_windows),
                "config": self._config(),
                "bytes_used": self.server.sync.safe_cache_stats()["bytes_used"],
                **self._allowed(),
                # Earlier "keep" explanations are left out: the model tends to repeat them.
                "recent_changes": [
                    {key: entry[key] for key in entry if key not in ("time", "decider", "window")}
                    for entry in self.history
                    if entry["action"] not in ("keep", "error")
                ][-5:],
            }
        if name == "update_cache_policy":
            try:
                return self._apply(arguments or {})
            except (TypeError, ValueError, OverflowError) as exc:
                return {"error": f"Invalid arguments: {exc}"}
        return {"error": f"Unknown tool: {name}"}

    def _allowed(self) -> dict:
        """이번 구간의 지표가 뒷받침하는 변경 범위 [최소, 최대]. 모든 결정 방식에 똑같이 적용됩니다."""
        config, window = self._config(), self._window
        low = high = config["max_bytes"]
        if window["refetched_after_eviction"] > 0:  # 용량이 더 있었다면 적중했을 요청이 있을 때만 확대
            high = min(low * 2, self.max_bytes_cap)
        if window["rejected_oversize"] == 0:  # 최근에 실제로 쓰인 양 + 20% 아래로는 축소하지 않음
            used = max(entry["distinct_bytes"] for entry in self._recent_windows)
            low = min(low, max(self.min_bytes, int(used * 1.2)))
        item = config["max_item_bytes"]
        item_high = min(item * 2, high) if window["rejected_oversize"] > 0 else item
        return {"allowed_max_bytes": [low, high], "allowed_max_item_bytes": [item, max(item, item_high)]}

    def _apply(self, args: dict) -> dict:
        if self._stop_event.is_set():
            return {"error": "Proxy is shutting down"}
        if self._pending is not None:
            return {"error": "Only one change is allowed per window"}

        before = self._config()
        max_bytes = before["max_bytes"] if args.get("max_bytes") is None else int(args["max_bytes"])
        item = before["max_item_bytes"] if args.get("max_item_bytes") is None else int(args["max_item_bytes"])
        if max_bytes <= 0 or item <= 0:
            raise ValueError("sizes must be positive")
        allowed = self._allowed()
        max_bytes = min(max(max_bytes, allowed["allowed_max_bytes"][0]), allowed["allowed_max_bytes"][1])
        item = min(max(item, allowed["allowed_max_item_bytes"][0]), allowed["allowed_max_item_bytes"][1])
        after = {"max_bytes": max_bytes, "max_item_bytes": min(item, max_bytes)}
        if after == before:
            return {"error": "No change from the current config", "config": before, **allowed}
        if after == self._last_rolled_back:
            return {"error": "This config was just rolled back because it lowered the hit ratio"}

        self.server.sync.safe_update_cache_policy(**after)
        self._pending = {
            "before": before,
            "after": after,
            "hit_ratio_pct": self._window["hit_ratio_pct"],
            "settled": False,
        }
        self._record("tune", before=before, after=after, reason=args.get("reason"))
        return {"applied": after}

    def _decide_by_rule(self) -> None:
        """API 키가 없을 때 쓰는 고정 규칙 (LLM 비교 실험의 기준선)."""
        window, config = self._window, self._config()
        if window["rejected_oversize"] > 0 and config["max_item_bytes"] < config["max_bytes"]:
            self._apply({"max_item_bytes": config["max_item_bytes"] * 2, "reason": "크기 초과 거부 발생"})
        elif window["refetched_after_eviction"] > window["requests"] * 0.05:
            self._apply({"max_bytes": config["max_bytes"] * 2, "reason": "밀려난 응답이 5% 넘게 다시 요청됨"})

    def _judge(self) -> None:
        """조정 전후 적중률을 비교해 유지하거나 되돌립니다."""
        pending, self._pending = self._pending, None
        before, after = pending["hit_ratio_pct"], self._window["hit_ratio_pct"]
        change = {"hit_ratio_before_pct": before, "hit_ratio_after_pct": after}
        if after < before - self.margin_pct:
            self.server.sync.safe_update_cache_policy(**pending["before"])
            self._last_rolled_back = pending["after"]
            self._record("rollback", before=pending["after"], after=pending["before"], **change)
        else:
            self._last_rolled_back = None
            self._record("confirm", after=pending["after"], **change)

    def tick(self) -> None:
        """한 번의 측정-결정 주기. 요청이 min_requests보다 적으면 다음 주기까지 구간을 이어 갑니다."""
        window = self._measure()
        if window["requests"] < self.min_requests:
            return
        self._window = window
        self._recent_windows.append({**window, "max_bytes": self._config()["max_bytes"]})
        if self._pending is not None:
            if self._pending["settled"]:
                self._judge()
            else:
                self._pending["settled"] = True
        elif self.api_key:
            try:
                result = self.run(user_goal=self.GOAL)
                if self._pending is None:
                    self._record("keep", reason=result["summary"])
            except Exception as exc:
                # 결정에 실패해도 프록시는 현재 설정으로 계속 동작
                self._record("error", reason=f"{type(exc).__name__}: {exc}")
        else:
            self._decide_by_rule()
        self._baseline = self._counters()
        with self.server.sync.cache_lock:
            self.server.sync.tracker.reset()

    def _record(self, action: str, reason: str = None, **detail) -> None:
        entry = {
            "time": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "decider": self.model if self.api_key else "rule",
            "action": action,
            "window": self._window,
            **detail,
        }
        if reason:
            entry["reason"] = " ".join(str(reason).split())[:300]
        self.history.append(entry)
        shown = {key: entry[key] for key in entry if key not in ("time", "action", "window")}
        self.server._log(f"[AGENT {action.upper()}]", json.dumps(shown, ensure_ascii=False))

    # ---------- 실행 ----------
    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, name="cache-agent", daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop_event.wait(self.interval_sec):
            self.tick()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)


def analyze_with_solar_agent(report: dict, api_key: str = None) -> str:
    """Upstage Solar API를 호출해 서버 동시성 및 캐시 성능 리포트를 진단합니다 (단발성 호환 API)."""
    if api_key is None:
        load_dotenv_file()
    api_key = api_key if api_key is not None else os.environ.get("UPSTAGE_API_KEY")
    if not api_key:
        engine = report.get("cache_engine_stats") or {}
        return (
            "[Local Summary - UPSTAGE_API_KEY 미설정]\n"
            f"요청 {report['total_requests']}건 | 적중률 {report['hit_ratio_pct']}% | "
            f"p95 HIT {report.get('p95_hit_latency_ms', 0)}ms / MISS {report.get('p95_miss_latency_ms', 0)}ms | "
            f"최대 동시 스레드 {report['peak_concurrent_threads']}개 | "
            f"속도 향상 {report['cache_speedup_factor']}배 | "
            f"Lock 대기 평균 {report.get('avg_cache_lock_wait_ms', 0)}ms | "
            f"Eviction {engine.get('evictions', 0)}회"
        )

    base_url = os.environ.get("UPSTAGE_BASE_URL", "https://api.upstage.ai/v1").rstrip("/")
    model = os.environ.get("UPSTAGE_MODEL") or "solar-pro4"
    data = _post_solar_chat(
        api_key=api_key,
        base_url=base_url,
        model=model,
        messages=[
            {"role": "system", "content": "너는 멀티스레드 HTTP 프록시 및 LRU 캐시 성능 분석 에이전트야."},
            {
                "role": "user",
                "content": (
                    "다음 프록시 서버 성능 측정 결과를 바탕으로 스레드 동시성, TCP Handshake 절감, "
                    f"Lock 경합, LRU 캐시 적중률 개선 포인트를 요약해 줘:\n{json.dumps(report, ensure_ascii=False)}"
                ),
            },
        ],
    )
    return data["choices"][0]["message"]["content"]


# =====================================================================
# 6. 로컬 모의 Origin 서버, 7단계 통합 자체 테스트(--self-test) & 벤치마크(--bench)
# =====================================================================
def _start_mock_origin(delay_sec: float = 0.0):
    """외부 인터넷 없이 4인 모듈 통합/벤치마크를 검증하기 위한 로컬 HTTP Origin 서버."""
    state = {"calls": 0, "lock": threading.Lock()}

    class _MockOriginHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format, *args):
            return

        def do_GET(self):
            with state["lock"]:
                state["calls"] += 1
            if delay_sec > 0:
                time.sleep(delay_sec)

            if self.path.startswith("/nostore"):
                body = b"no-store-secret"
                self.send_response(200)
                self.send_header("Cache-Control", "no-store")
            elif self.path.startswith("/cookie"):
                body = b"cookie-session"
                self.send_response(200)
                self.send_header("Set-Cookie", "session=abc123")
            elif self.path.startswith("/404"):
                body = b"not-found"
                self.send_response(404)
            elif self.path.startswith("/huge"):
                body = b"H" * 2048
                self.send_response(200)
            else:
                body = f"ok:{self.path}".encode("utf-8")
                self.send_response(200)
                self.send_header("Cache-Control", "public, max-age=60")

            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

    class _MockOriginServer(http.server.ThreadingHTTPServer):
        # Default backlog (5) drops connections in the 32-thread stress test.
        request_queue_size = 128

    httpd = _MockOriginServer(("127.0.0.1", 0), _MockOriginHandler)
    th = threading.Thread(target=httpd.serve_forever, daemon=True)
    th.start()
    return httpd, httpd.server_address[1], state


def _send_raw_proxy_request(proxy_port: int, request_line: str, extra_headers: str = "") -> bytes:
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=5.0) as s:
        raw = f"{request_line}\r\n{extra_headers}Connection: close\r\n\r\n".encode("latin-1")
        s.sendall(raw)
        chunks = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)


def _start_echo_tcp_server():
    """HTTPS CONNECT 터널 중계 검증용 로컬 TCP 에코 서버."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]

    def _serve():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                break
            with conn:
                data = conn.recv(1024)
                if data:
                    conn.sendall(b"ECHO:" + data)

    threading.Thread(target=_serve, daemon=True).start()
    return srv, port


def run_self_tests() -> None:
    """역할 A · B · C · D 전체 모듈 통합 검증 (7단계)."""
    def check(name: str, cond: bool):
        status = "PASS" if cond else "FAIL"
        print(f"[{status}] {name}")
        if not cond:
            raise AssertionError(f"Self-test failed: {name}")

    origin, origin_port, origin_state = _start_mock_origin(delay_sec=0.015)
    echo_srv, echo_port = _start_echo_tcp_server()
    try:
        proxy = MultiThreadedProxyServer(
            host="127.0.0.1",
            port=0,
            cache_max_bytes=1200,
            cache_max_item_bytes=512,
            max_threads=64,
        )
        srv_thread = threading.Thread(target=proxy.start_server, daemon=True)
        srv_thread.start()
        proxy_port = proxy.wait_until_ready()

        # [1] 4인 모듈(A + B + C + D) End-to-End 연동: 1st MISS -> 2nd HIT
        r1 = _send_raw_proxy_request(
            proxy_port,
            f"GET http://127.0.0.1:{origin_port}/ok HTTP/1.1",
            f"Host: 127.0.0.1:{origin_port}\r\n",
        )
        r2 = _send_raw_proxy_request(
            proxy_port,
            f"GET http://127.0.0.1:{origin_port}/ok HTTP/1.1",
            f"Host: 127.0.0.1:{origin_port}\r\n",
        )
        check("1. 4-role E2E integration (1st MISS -> 2nd HIT, origin called once)",
              b"ok:/ok" in r1 and r1 == r2 and origin_state["calls"] == 1)

        # [2] 역할 B 블랙리스트 차단(HTTP/HTTPS 403), 비정상 포트(400), 역할 A HTTPS CONNECT 터널(200)
        r_blk = _send_raw_proxy_request(proxy_port, "GET http://game.com/play HTTP/1.1", "Host: game.com\r\n")
        r_blk_https = _send_raw_proxy_request(proxy_port, "CONNECT game.com:443 HTTP/1.1", "Host: game.com:443\r\n")
        r_bad = _send_raw_proxy_request(proxy_port, "GET http://example.com:abc/ HTTP/1.1", "Host: example.com\r\n")
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=5.0) as ts:
            ts.sendall(f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n".encode())
            tunnel_head = ts.recv(1024)
            ts.sendall(b"ping-https")
            tunnel_echo = ts.recv(1024)
        check("2. Role B blacklist HTTP/HTTPS (403), invalid port (400), Role A CONNECT tunnel (200)",
              r_blk.startswith(b"HTTP/1.1 403 Forbidden")
              and r_blk_https.startswith(b"HTTP/1.1 403 Forbidden")
              and r_bad.startswith(b"HTTP/1.1 400 Bad Request")
              and tunnel_head.startswith(b"HTTP/1.1 200 Connection Established")
              and tunnel_echo == b"ECHO:ping-https")

        # [3] 역할 C URL 정규화(#frag) 및 is_cacheable 정책 필터링 (no-store, Set-Cookie, 404, oversize)
        r_frag = _send_raw_proxy_request(
            proxy_port,
            f"GET http://127.0.0.1:{origin_port}/ok#section1 HTTP/1.1",
            f"Host: 127.0.0.1:{origin_port}\r\n",
        )
        calls_before_policies = origin_state["calls"]
        _send_raw_proxy_request(proxy_port, f"GET http://127.0.0.1:{origin_port}/nostore HTTP/1.1", f"Host: 127.0.0.1:{origin_port}\r\n")
        _send_raw_proxy_request(proxy_port, f"GET http://127.0.0.1:{origin_port}/cookie HTTP/1.1", f"Host: 127.0.0.1:{origin_port}\r\n")
        _send_raw_proxy_request(proxy_port, f"GET http://127.0.0.1:{origin_port}/404 HTTP/1.1", f"Host: 127.0.0.1:{origin_port}\r\n")
        _send_raw_proxy_request(proxy_port, f"GET http://127.0.0.1:{origin_port}/huge HTTP/1.1", f"Host: 127.0.0.1:{origin_port}\r\n")
        rep_3 = proxy.sync.get_benchmark_report()
        check("3. Role C URL normalization (#frag) & is_cacheable/oversize enforcement",
              r_frag == r1 and calls_before_policies == 1
              and rep_3["cache_hits"] == 2
              and rep_3["cache_uncacheable"] == 3
              and rep_3["cache_rejected_oversize"] == 1)

        # [4] 32-스레드 동시 부하 스트레스 테스트 (실제 프록시 소켓 경유)
        barrier = threading.Barrier(32)
        stress_results = []
        stress_lock = threading.Lock()

        def stress_worker(idx: int):
            barrier.wait(timeout=5.0)
            resp = _send_raw_proxy_request(
                proxy_port,
                f"GET http://127.0.0.1:{origin_port}/item/{idx % 8} HTTP/1.1",
                f"Host: 127.0.0.1:{origin_port}\r\n",
            )
            with stress_lock:
                stress_results.append(resp)

        threads = [threading.Thread(target=stress_worker, args=(i,)) for i in range(32)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        rep_4 = proxy.sync.get_benchmark_report()
        eng_4 = rep_4["cache_engine_stats"]
        check("4. 32-thread concurrency stress test (peak > 1, bytes <= max_bytes, no corruption)",
              len(stress_results) == 32
              and all(b"ok:/item/" in r for r in stress_results)
              and rep_4["peak_concurrent_threads"] > 1
              and rep_4["cache_lock_acquisitions"] > 0
              and eng_4["bytes_used"] <= eng_4["max_bytes"])

        # [5] BenchmarkRunner 3-모드 비교 (Single vs Multi vs Multi+LRU)
        bench_urls = [f"http://127.0.0.1:{origin_port}/b{i % 4}" for i in range(24)]
        bench_results = BenchmarkRunner().compare_modes(
            urls=bench_urls,
            host_header=f"127.0.0.1:{origin_port}",
            concurrency=4,
            cache_max_bytes=1024 * 1024,
        )
        t_single = bench_results[0]["load"]["total_wall_sec"]
        t_lru = bench_results[2]["load"]["total_wall_sec"]
        hit_lru = bench_results[2]["report"]["hit_ratio_pct"]
        check("5. BenchmarkRunner 3-mode comparison (Multi+LRU faster than Single-Thread, hits > 0)",
              t_lru < t_single and hit_lru >= 50.0 and "p95_latency_ms" in bench_results[2]["load"])

        # [6] 런타임 캐시 정책 축소(safe_update_cache_policy) & 초기화(safe_cache_clear) & Graceful stop
        resized = proxy.sync.safe_update_cache_policy(max_bytes=300, max_item_bytes=200)
        after_resize = resized["cache_engine_stats"]
        proxy.sync.safe_cache_clear()
        after_clear = proxy.sync.safe_cache_stats()
        check("6. Dynamic policy resize eviction & safe_cache_clear",
              after_resize["bytes_used"] <= 300
              and resized["max_item_bytes"] == 200
              and after_clear["items"] == 0 and after_clear["bytes_used"] == 0)

        # [7] SolarProxyAgent 도구 디스패치 및 로컬 폴백 진단 테스트
        agent = SolarProxyAgent(server=proxy, api_key="")
        agent_res = agent.run()
        cfg = agent.dispatch_tool("get_cache_config", {})
        check("7. SolarProxyAgent tool dispatch & local diagnostic fallback",
              agent_res["mode"] == "local_fallback"
              and "get_proxy_report" in agent_res["tool_calls"]
              and cfg["max_bytes"] == 300)

        proxy.stop()
        check("Graceful server shutdown idle", proxy.sync.wait_for_idle(timeout=1.0))
    finally:
        origin.shutdown()
        origin.server_close()
        echo_srv.close()

    print("ALL 7 SELF-TESTS PASSED!")


def run_benchmark_demo() -> None:
    """로컬 모의 Origin 서버를 대상으로 3-모드 동시성 벤치마크 및 에이전트 진단을 실행합니다."""
    origin, origin_port, _ = _start_mock_origin(delay_sec=0.03)
    try:
        urls = [f"http://127.0.0.1:{origin_port}/asset/{i % 5}" for i in range(24)]
        runner = BenchmarkRunner()
        results = runner.compare_modes(
            urls=urls,
            host_header=f"127.0.0.1:{origin_port}",
            concurrency=8,
            cache_max_bytes=2 * 1024 * 1024,
        )
        print("\n📊 [3-Mode Concurrency & Cache Benchmark]")
        runner.print_comparison_table(results)
        print("\n🤖 [Solar Agent / Local Diagnostic Summary]")
        print(analyze_with_solar_agent(results[-1]["report"]))
    finally:
        origin.shutdown()
        origin.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Role D: Multi-Threaded HTTP Proxy, Lock Sync & Benchmark")
    parser.add_argument("--host", default="127.0.0.1", help="Listen host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="Listen port (default: 8080)")
    parser.add_argument("--max-bytes", type=int, default=10 * 1024 * 1024, help="LRU max bytes (default: 10MB)")
    parser.add_argument("--max-item-bytes", type=int, default=None, help="LRU max single item bytes")
    parser.add_argument("--max-threads", type=int, default=64, help="Max concurrent worker threads (default: 64)")
    parser.add_argument("--single-thread", action="store_true", help="Run sequentially in single-thread mode")
    parser.add_argument("--no-cache", action="store_true", help="Disable LRU cache")
    parser.add_argument("--self-test", action="store_true", help="Run 7-stage integrated self-tests")
    parser.add_argument("--bench", action="store_true", help="Run 3-mode concurrency benchmark demo")
    args = parser.parse_args()

    if args.self_test:
        run_self_tests()
    elif args.bench:
        run_benchmark_demo()
    else:
        print(f"🚀 [Role D] MultiThreadedProxyServer 시작 -> http://{args.host}:{args.port}")
        server = MultiThreadedProxyServer(
            host=args.host,
            port=args.port,
            cache_max_bytes=args.max_bytes,
            cache_max_item_bytes=args.max_item_bytes,
            max_threads=args.max_threads,
            single_threaded=args.single_thread,
            disable_cache=args.no_cache,
        )
        try:
            server.start_server()
        except KeyboardInterrupt:
            print("\n🛑 서버 종료 중...")
            server.stop()
            final_report = server.sync.get_benchmark_report()
            print(json.dumps(final_report, indent=2, ensure_ascii=False))
            print(SolarProxyAgent(server=server).run()["summary"])
