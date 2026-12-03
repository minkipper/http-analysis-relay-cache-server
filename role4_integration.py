#!/usr/bin/env python3
"""
Role 4: Selective HTTPS MITM Integration Shell, Synchronizer & Benchmark Runner.

Standalone module that builds on top of the existing 4 teammate modules
(proxy.py, http_parser.py, lru_cache.py, role_d_concurrency.py) without modifying them.
"""

from __future__ import annotations

import argparse
import inspect
import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time

import http_parser
import lru_cache
import proxy
import role_d_concurrency

DEFAULT_START_URL = "http://example.com"
_BASE_PROXY_CLS = role_d_concurrency.MultiThreadedProxyServer


class Role4Synchronizer(role_d_concurrency.ThreadSafeSynchronizer):
    """Extends ThreadSafeSynchronizer with max_threads metadata and HTTPS MITM/Tunnel metrics."""

    def __init__(self, cache_engine, max_threads: int = 64):
        super().__init__(cache_engine=cache_engine, max_threads=max_threads)
        self.max_threads = max_threads
        with self.stats_lock:
            self._stats.update(
                {
                    "https_tunnel_requests": 0,
                    "https_mitm_requests": 0,
                    "https_cache_hits": 0,
                    "https_cache_misses": 0,
                    "https_uncacheable": 0,
                }
            )

    def record_https_tunnel(self) -> None:
        """Record a non-MITM HTTPS CONNECT tunnel pass-through."""
        with self.stats_lock:
            self._stats["total_requests"] += 1
            self._stats["https_tunnel_requests"] += 1

    def record_https_mitm_session(self) -> None:
        """Record an HTTPS CONNECT session dispatched to the selective MITM handler."""
        with self.stats_lock:
            self._stats["https_mitm_requests"] += 1

    def record_https_hit(self, latency_ms: float, byte_len: int) -> None:
        """Record an HTTPS cache HIT after selective TLS decryption."""
        with self.stats_lock:
            self._stats["total_requests"] += 1
            self._stats["cache_hits"] += 1
            self._stats["https_cache_hits"] += 1
            self._stats["saved_bytes"] += byte_len
            self._stats["hit_latencies_ms"].append(round(latency_ms, 3))

    def record_https_miss(
        self,
        latency_ms: float,
        handshake_rtt_ms: float = 0.0,
        uncacheable: bool = False,
    ) -> None:
        """Record an HTTPS cache MISS (and optional uncacheable policy count) after TLS decryption."""
        with self.stats_lock:
            self._stats["total_requests"] += 1
            self._stats["cache_misses"] += 1
            self._stats["https_cache_misses"] += 1
            if uncacheable:
                self._stats["cache_uncacheable"] += 1
                self._stats["https_uncacheable"] += 1
            self._stats["miss_latencies_ms"].append(round(latency_ms, 3))
            self._stats["handshake_rtts_ms"].append(round(handshake_rtt_ms, 3))

    def get_benchmark_report(self) -> dict:
        """Merge Role 4 thread-limit and HTTPS breakdown counters into the base report."""
        report = super().get_benchmark_report()
        with self.stats_lock:
            report["max_threads"] = self.max_threads
            report["https_tunnel_requests"] = self._stats["https_tunnel_requests"]
            report["https_mitm_requests"] = self._stats["https_mitm_requests"]
            report["https_cache_hits"] = self._stats["https_cache_hits"]
            report["https_cache_misses"] = self._stats["https_cache_misses"]
            report["https_uncacheable"] = self._stats["https_uncacheable"]
        return report


class Role4IntegratedProxyServer(role_d_concurrency.MultiThreadedProxyServer):
    """
    Role 4 orchestrator adding selective HTTPS MITM vs CONNECT tunnel branching
    and HTTPS-aware telemetry on top of MultiThreadedProxyServer.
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
        should_mitm_fn=None,
        mitm_handler_fn=None,
        cert_manager=None,
    ):
        init_params = inspect.signature(_BASE_PROXY_CLS.__init__).parameters
        base_kwargs = {
            "host": host,
            "port": port,
            "cache_max_bytes": cache_max_bytes,
            "cache_max_item_bytes": cache_max_item_bytes,
            "max_threads": max_threads,
            "single_threaded": single_threaded,
            "disable_cache": disable_cache,
            "parser_fn": parser_fn,
            "forward_fn": forward_fn,
            "cache_engine": cache_engine,
            "is_cacheable_fn": is_cacheable_fn,
            "key_from_url_fn": key_from_url_fn,
            "recv_fn": recv_fn,
            "send_error_fn": send_error_fn,
        }
        if "verbose" in init_params:
            base_kwargs["verbose"] = verbose
        if "tunnel_fn" in init_params:
            base_kwargs["tunnel_fn"] = tunnel_fn

        super().__init__(**base_kwargs)
        self.verbose = verbose
        self._log_lock = getattr(self, "_log_lock", threading.Lock())
        self.tunnel = tunnel_fn or getattr(self, "tunnel", None) or proxy.tunnel
        self.sync = Role4Synchronizer(
            cache_engine=self.sync.cache_engine,
            max_threads=max_threads,
        )
        self.should_mitm = should_mitm_fn
        self.mitm_handler = mitm_handler_fn
        self.cert_manager = cert_manager

    def _log(self, tag: str, detail: str) -> None:
        """Thread-safe per-request logger compatible with both main and local role_d_concurrency."""
        if self.verbose:
            ts = time.strftime("%H:%M:%S")
            tname = threading.current_thread().name
            with self._log_lock:
                print(f"[{ts}][{tname}] {tag} {detail}", flush=True)

    def _resolve_cache_key(self, url_key: str, *args, **kwargs):
        """Normalize URL cache key via Role C key_from_url."""
        if not url_key:
            return None
        return self.key_from_url(url_key)

    def client_worker_thread(self, client_socket: socket.socket, client_addr) -> None:
        """Process one client connection with selective HTTPS MITM / Tunnel dispatch."""
        t_start = time.perf_counter()
        self.sync.on_thread_start()
        try:
            client_socket.settimeout(float(role_d_concurrency.PROXY_TIMEOUT))

            # 0) [Role A] Receive complete HTTP request headers + body
            try:
                head, body = self.recv_request(client_socket)
            except ValueError:
                self.sync.record_error()
                self.send_error(client_socket, 400, "Bad Request")
                return
            except OSError:
                return

            if not head:
                return

            request_bytes = head + b"\r\n\r\n" + body

            # 1) [Role B] Parse HTTP request & evaluate blacklist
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

            # 2) [Role 2/3/4] Selective HTTPS MITM vs blind CONNECT tunnel
            if method == "CONNECT":
                if (
                    self.mitm_handler is not None
                    and self.should_mitm is not None
                    and self.should_mitm(host)
                ):
                    self.sync.record_https_mitm_session()
                    self._log("[HTTPS MITM]", f"{host}:{port}")
                    try:
                        self.mitm_handler(client_socket, host, port, self)
                    except (socket.timeout, OSError):
                        self.sync.record_error()
                    return

                if self.tunnel is None:
                    self.send_error(client_socket, 501, "Not Implemented")
                    return
                sent = False
                try:
                    with socket.create_connection(
                        (host, port),
                        timeout=float(role_d_concurrency.PROXY_TIMEOUT),
                    ) as upstream:
                        upstream.settimeout(float(role_d_concurrency.PROXY_TIMEOUT))
                        client_socket.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        sent = True
                        self.sync.record_https_tunnel()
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

            # 3) [Role D Lock + Role C] Normalized LRU cache lookup
            use_cache = (not self.disable_cache) and (method == "GET")
            cache_key = self._resolve_cache_key(url_key) if use_cache else None
            if cache_key is not None:
                cached_bytes = self.sync.safe_cache_get(cache_key)
                if cached_bytes is not None:
                    client_socket.sendall(cached_bytes)
                    elapsed_ms = (time.perf_counter() - t_start) * 1000.0
                    self.sync.record_hit(elapsed_ms, len(cached_bytes))
                    self._log(
                        "[CACHE HIT]",
                        f"{cache_key} ({elapsed_ms:.2f} ms, {len(cached_bytes)} bytes)",
                    )
                    return

            # 4) [Role A] Cache Miss -> forward to origin server
            try:
                result = self.forward_to_origin(host, port, request_bytes)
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

            # 5) [Role D Lock + Role C] Enforce cache policy & store
            cache_status = "BYPASS"
            if cache_key is not None and response_bytes:
                if self.is_cacheable(method, response_bytes):
                    stored = self.sync.safe_cache_put(cache_key, response_bytes)
                    if stored:
                        cache_status = "CACHED"
                    else:
                        cache_status = "REJECTED_OVERSIZE"
                        self.sync.record_cache_rejected()
                else:
                    cache_status = "UNCACHEABLE"
                    self.sync.record_cache_uncacheable()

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


class Role4BenchmarkRunner(role_d_concurrency.BenchmarkRunner):
    """Extends BenchmarkRunner with thread-limit sweep and cache-capacity sweep benchmarks."""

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
        """Compare Single-Thread, Multi-Thread, and Multi-Thread + LRU Cache modes."""
        configs = [
            ("1. Single-Thread (No Cache)", True, True),
            ("2. Multi-Thread  (No Cache)", False, True),
            ("3. Multi-Thread + LRU Cache", False, False),
        ]
        results = []
        for title, single_threaded, disable_cache in configs:
            srv = Role4IntegratedProxyServer(
                host="127.0.0.1",
                port=0,
                cache_max_bytes=cache_max_bytes,
                cache_max_item_bytes=cache_max_item_bytes,
                single_threaded=single_threaded,
                disable_cache=disable_cache,
                parser_fn=parser_fn,
                forward_fn=forward_fn,
            )
            srv_thread = threading.Thread(target=srv.start_server, daemon=True)
            srv_thread.start()
            bound_port = srv.wait_until_ready()

            load_res = self.run_concurrent_load("127.0.0.1", bound_port, urls, host_header, concurrency)
            report = srv.sync.get_benchmark_report()
            srv.stop()

            results.append({"title": title, "load": load_res, "report": report})
        return results

    def compare_thread_limits(
        self,
        urls: list,
        host_header: str,
        thread_limits: tuple = (4, 8, 16, 32, 64),
        concurrency: int = 32,
        cache_max_bytes: int = 10 * 1024 * 1024,
        cache_max_item_bytes: int = None,
        disable_cache: bool = True,
        parser_fn=None,
        forward_fn=None,
    ) -> list:
        """Sweep BoundedSemaphore max_threads limits and measure throughput/latency."""
        results = []
        for limit in thread_limits:
            srv = Role4IntegratedProxyServer(
                host="127.0.0.1",
                port=0,
                cache_max_bytes=cache_max_bytes,
                cache_max_item_bytes=cache_max_item_bytes,
                max_threads=limit,
                single_threaded=False,
                disable_cache=disable_cache,
                parser_fn=parser_fn,
                forward_fn=forward_fn,
            )
            srv_thread = threading.Thread(target=srv.start_server, daemon=True)
            srv_thread.start()
            bound_port = srv.wait_until_ready()

            load_res = self.run_concurrent_load("127.0.0.1", bound_port, urls, host_header, concurrency)
            report = srv.sync.get_benchmark_report()
            srv.stop()

            results.append({"max_threads": limit, "load": load_res, "report": report})
        return results

    def compare_cache_sizes(
        self,
        urls: list,
        host_header: str,
        cache_sizes_bytes: tuple,
        concurrency: int = 16,
        max_threads: int = 64,
        parser_fn=None,
        forward_fn=None,
    ) -> list:
        """Sweep LRU cache max_bytes capacity and measure hit ratio and evictions."""
        results = []
        for max_bytes in cache_sizes_bytes:
            srv = Role4IntegratedProxyServer(
                host="127.0.0.1",
                port=0,
                cache_max_bytes=max_bytes,
                cache_max_item_bytes=max_bytes,
                max_threads=max_threads,
                single_threaded=False,
                disable_cache=False,
                parser_fn=parser_fn,
                forward_fn=forward_fn,
            )
            srv_thread = threading.Thread(target=srv.start_server, daemon=True)
            srv_thread.start()
            bound_port = srv.wait_until_ready()

            load_res = self.run_concurrent_load("127.0.0.1", bound_port, urls, host_header, concurrency)
            report = srv.sync.get_benchmark_report()
            srv.stop()

            results.append({"cache_max_bytes": max_bytes, "load": load_res, "report": report})
        return results


def _load_dotenv_file(env_path: str = None) -> bool:
    """Load environment variables from .env without overwriting existing env vars."""
    loader = getattr(role_d_concurrency, "load_dotenv_file", None)
    if callable(loader):
        return loader(env_path) if env_path is not None else loader()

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


def load_optional_mitm_hooks():
    """
    Auto-discover teammates' Role 1/2/3 modules (cert_manager, tls_session, cache_policy).
    Returns (cert_manager, should_mitm_fn, mitm_handler_fn) or (None, None, None).
    """
    try:
        import cert_manager  # type: ignore
        import tls_session  # type: ignore
        import cache_policy  # type: ignore
    except ImportError:
        return None, None, None

    cert_cls = getattr(cert_manager, "CertManager", None)
    cert_instance = cert_cls() if callable(cert_cls) else cert_manager
    should_mitm_fn = getattr(cache_policy, "should_mitm", None)
    mitm_handler_fn = getattr(tls_session, "handle_https_connect", None)
    if not callable(should_mitm_fn) or not callable(mitm_handler_fn):
        return None, None, None
    return cert_instance, should_mitm_fn, mitm_handler_fn


def find_chrome_executable():
    """Return the installed Google Chrome / Chromium executable path, or None."""
    candidates = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        os.path.join(os.environ.get("LOCALAPPDATA", ""), r"Google\Chrome\Application\chrome.exe"),
    ]
    for path in candidates:
        if path and os.path.isfile(path):
            return path
    for name in ("chrome", "google-chrome", "chromium", "chromium-browser"):
        found = shutil.which(name)
        if found:
            return found
    return None


def build_chrome_command(
    chrome_path: str,
    proxy_host: str,
    proxy_port: int,
    start_url: str,
    profile_dir: str,
    spki_pin: str = None,
) -> list:
    """Build Chrome CLI arguments routing HTTP and HTTPS traffic through the proxy."""
    cmd = [
        chrome_path,
        f"--user-data-dir={profile_dir}",
        f"--proxy-server=http={proxy_host}:{proxy_port};https={proxy_host}:{proxy_port}",
        "--proxy-bypass-list=<-loopback>",
        "--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable,HttpsFirstModeV2ForEngagedSites,HttpsFirstModeV2ForTypicallySecureUsers",
        "--disable-background-mode",
        "--no-first-run",
        "--no-default-browser-check",
    ]
    if spki_pin:
        cmd.append(f"--ignore-certificate-errors-spki-list={spki_pin.strip()}")
    cmd.append(start_url)
    return cmd


def launch_chrome(
    proxy_host: str,
    proxy_port: int,
    start_url: str = DEFAULT_START_URL,
    spki_pin: str = None,
):
    """Launch an isolated Chrome window configured to use the proxy server."""
    chrome_path = find_chrome_executable()
    if not chrome_path:
        return None, None, None

    profile_dir = tempfile.mkdtemp(prefix=f"http_proxy_chrome_{proxy_port}_")
    cmd = build_chrome_command(
        chrome_path,
        proxy_host,
        proxy_port,
        start_url,
        profile_dir,
        spki_pin=spki_pin,
    )
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return chrome_path, proc, profile_dir


def build_integrated_server(
    host: str = proxy.LISTEN_HOST,
    port: int = proxy.LISTEN_PORT,
    max_bytes: int = 10 * 1024 * 1024,
    max_item_bytes: int = None,
    max_threads: int = 64,
    single_threaded: bool = False,
    disable_cache: bool = False,
    verbose: bool = True,
    should_mitm_fn=None,
    mitm_handler_fn=None,
    cert_manager=None,
) -> Role4IntegratedProxyServer:
    """Create a Role4IntegratedProxyServer wired to all 4 role modules and optional MITM hooks."""
    if not role_d_concurrency._HAS_ROLE_A_PROXY:
        raise RuntimeError("역할 A 모듈(proxy.py)이 연결되지 않았습니다.")

    cache_engine = lru_cache.LRUCache(
        max_bytes=max_bytes,
        max_item_bytes=max_item_bytes,
    )
    return Role4IntegratedProxyServer(
        host=host,
        port=port,
        cache_max_bytes=max_bytes,
        cache_max_item_bytes=max_item_bytes,
        max_threads=max_threads,
        single_threaded=single_threaded,
        disable_cache=disable_cache,
        verbose=verbose,
        parser_fn=http_parser.parse_http_request,
        forward_fn=role_d_concurrency.forward_to_origin,
        cache_engine=cache_engine,
        is_cacheable_fn=lru_cache.is_cacheable,
        key_from_url_fn=lru_cache.key_from_url,
        recv_fn=proxy.recv_request,
        send_error_fn=proxy.send_error,
        tunnel_fn=getattr(proxy, "tunnel", None),
        should_mitm_fn=should_mitm_fn,
        mitm_handler_fn=mitm_handler_fn,
        cert_manager=cert_manager,
    )


def _start_local_echo_server():
    """Local TCP echo server for verifying CONNECT tunnel pass-through in self-tests."""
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


def run_role4_self_tests() -> None:
    """Verify Role 4 integration, selective HTTPS MITM dispatch, sweeps, and Chrome CLI flags."""

    def check(name: str, cond: bool) -> None:
        status = "PASS" if cond else "FAIL"
        print(f"[{status}] {name}")
        if not cond:
            raise AssertionError(f"Role 4 self-test failed: {name}")

    origin, origin_port, origin_state = role_d_concurrency._start_mock_origin(delay_sec=0.01)
    echo_srv, echo_port = _start_local_echo_server()
    mitm_calls = []

    def mock_should_mitm(target_host: str) -> bool:
        return target_host == "avatars.githubusercontent.com"

    def mock_mitm_handler(client_sock: socket.socket, target_host: str, target_port: int, srv) -> None:
        mitm_calls.append((target_host, target_port))
        client_sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\nMITM-OK")
        srv.sync.record_https_hit(0.5, 1024)

    srv = build_integrated_server(
        host="127.0.0.1",
        port=0,
        max_bytes=64 * 1024,
        max_threads=32,
        verbose=False,
        should_mitm_fn=mock_should_mitm,
        mitm_handler_fn=mock_mitm_handler,
    )
    srv_thread = threading.Thread(target=srv.start_server, daemon=True)
    srv_thread.start()
    proxy_port = srv.wait_until_ready()

    try:
        # 1. HTTP E2E MISS -> HIT
        r1 = role_d_concurrency._send_raw_proxy_request(
            proxy_port,
            f"GET http://127.0.0.1:{origin_port}/ok HTTP/1.1",
            f"Host: 127.0.0.1:{origin_port}\r\n",
        )
        r2 = role_d_concurrency._send_raw_proxy_request(
            proxy_port,
            f"GET http://127.0.0.1:{origin_port}/ok HTTP/1.1",
            f"Host: 127.0.0.1:{origin_port}\r\n",
        )
        check(
            "1. HTTP E2E MISS->HIT (origin called once)",
            b"ok:/ok" in r1 and r1 == r2 and origin_state["calls"] == 1,
        )

        # 2. Role B blacklist 403
        r_blk = role_d_concurrency._send_raw_proxy_request(
            proxy_port, "CONNECT game.com:443 HTTP/1.1", "Host: game.com:443\r\n"
        )
        check("2. Role B blacklist CONNECT -> 403 Forbidden", r_blk.startswith(b"HTTP/1.1 403 Forbidden"))

        # 3. Selective HTTPS MITM vs CONNECT tunnel fallback
        r_mitm = role_d_concurrency._send_raw_proxy_request(
            proxy_port,
            "CONNECT avatars.githubusercontent.com:443 HTTP/1.1",
            "Host: avatars.githubusercontent.com:443\r\n",
        )
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=5.0) as ts:
            ts.sendall(
                f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n".encode()
            )
            t_head = ts.recv(1024)
            ts.sendall(b"ping-tunnel")
            t_echo = ts.recv(1024)

        rep = srv.sync.get_benchmark_report()
        check(
            "3. Selective HTTPS MITM hook vs CONNECT tunnel fallback",
            mitm_calls == [("avatars.githubusercontent.com", 443)]
            and b"MITM-OK" in r_mitm
            and t_head.startswith(b"HTTP/1.1 200 Connection Established")
            and t_echo == b"ECHO:ping-tunnel"
            and rep["https_mitm_requests"] == 1
            and rep["https_cache_hits"] == 1
            and rep["https_tunnel_requests"] >= 1
            and rep["max_threads"] == 32,
        )

        # 4. Thread-limit sweep & cache-size sweep
        runner = Role4BenchmarkRunner()
        urls = [f"http://127.0.0.1:{origin_port}/s{i % 4}" for i in range(12)]
        thread_res = runner.compare_thread_limits(
            urls=urls,
            host_header=f"127.0.0.1:{origin_port}",
            thread_limits=(4, 16),
            concurrency=8,
            disable_cache=True,
        )
        cache_res = runner.compare_cache_sizes(
            urls=urls,
            host_header=f"127.0.0.1:{origin_port}",
            cache_sizes_bytes=(128, 64 * 1024),
            concurrency=8,
        )
        check(
            "4. Role4BenchmarkRunner thread_limits & cache_sizes sweeps",
            len(thread_res) == 2
            and thread_res[0]["max_threads"] == 4
            and thread_res[1]["report"]["max_threads"] == 16
            and len(cache_res) == 2
            and cache_res[1]["report"]["hit_ratio_pct"] >= cache_res[0]["report"]["hit_ratio_pct"],
        )

        # 5. Chrome SPKI pin command formatting
        cmd = build_chrome_command(
            "chrome.exe",
            "127.0.0.1",
            8888,
            "https://github.com",
            "/tmp/prof",
            spki_pin="AbCdEf123456=",
        )
        check(
            "5. build_chrome_command flags (--disable-background-mode, --ignore-certificate-errors-spki-list)",
            "--disable-background-mode" in cmd
            and "--proxy-bypass-list=<-loopback>" in cmd
            and "--ignore-certificate-errors-spki-list=AbCdEf123456=" in cmd,
        )

        srv.stop()
        check("Graceful shutdown idle", srv.sync.wait_for_idle(timeout=1.0))
    finally:
        origin.shutdown()
        origin.server_close()
        echo_srv.close()

    print("ALL 5 ROLE-4 SELF-TESTS PASSED!")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Role 4 Integrated HTTP/HTTPS Selective MITM Proxy Server"
    )
    parser.add_argument("--host", default=proxy.LISTEN_HOST, help=f"Listen host (default: {proxy.LISTEN_HOST})")
    parser.add_argument("--port", type=int, default=proxy.LISTEN_PORT, help=f"Listen port (default: {proxy.LISTEN_PORT})")
    parser.add_argument("--max-bytes", type=int, default=10 * 1024 * 1024, help="LRU max bytes (default: 10MB)")
    parser.add_argument("--max-item-bytes", type=int, default=None, help="LRU max single item bytes")
    parser.add_argument("--max-threads", type=int, default=64, help="Max concurrent worker threads (default: 64)")
    parser.add_argument("--single-thread", action="store_true", help="Run sequentially in single-thread mode")
    parser.add_argument("--no-cache", action="store_true", help="Disable LRU cache")
    parser.add_argument("--url", default=DEFAULT_START_URL, help=f"Initial Chrome URL (default: {DEFAULT_START_URL})")
    parser.add_argument("--no-browser", action="store_true", help="Do not auto-launch Chrome window")
    parser.add_argument("--quiet", action="store_true", help="Suppress per-request proxy logs")
    parser.add_argument(
        "--enable-mitm",
        action="store_true",
        help="Enable selective HTTPS MITM caching when Role 1/2/3 modules are present",
    )
    parser.add_argument(
        "--spki-pin",
        default=None,
        help="Base64 SHA-256 SPKI pin passed to Chrome --ignore-certificate-errors-spki-list",
    )
    parser.add_argument(
        "--save-report",
        default=None,
        help="Optional path to save the shutdown benchmark report JSON",
    )
    parser.add_argument("--self-test", action="store_true", help="Run Role 4 integration self-tests")
    args = parser.parse_args()

    if args.self_test:
        run_role4_self_tests()
        return

    _load_dotenv_file()

    cert_mgr, should_mitm_fn, mitm_handler_fn = (None, None, None)
    if args.enable_mitm:
        cert_mgr, should_mitm_fn, mitm_handler_fn = load_optional_mitm_hooks()

    server = build_integrated_server(
        host=args.host,
        port=args.port,
        max_bytes=args.max_bytes,
        max_item_bytes=args.max_item_bytes,
        max_threads=args.max_threads,
        single_threaded=args.single_thread,
        disable_cache=args.no_cache,
        verbose=not args.quiet,
        should_mitm_fn=should_mitm_fn,
        mitm_handler_fn=mitm_handler_fn,
        cert_manager=cert_mgr,
    )

    srv_thread = threading.Thread(target=server.start_server, daemon=True)
    srv_thread.start()
    bound_port = server.wait_until_ready()

    print(
        f"Proxy listening on http://{args.host}:{bound_port} "
        "(Role 4 integration: proxy + http_parser + lru_cache + role_d_concurrency)"
    )
    if not args.enable_mitm:
        print("Selective HTTPS MITM: DISABLED (use --enable-mitm when Role 1/2/3 modules are ready)")
    elif mitm_handler_fn is not None:
        print("Selective HTTPS MITM: ENABLED (cert_manager + tls_session + cache_policy wired)")
    else:
        print("Selective HTTPS MITM: STANDBY (awaiting Role 1/2/3 modules; falling back to CONNECT tunnel)")

    solar_model = os.environ.get("UPSTAGE_MODEL") or "solar-pro4"
    if os.environ.get("UPSTAGE_API_KEY"):
        print(f"Upstage Solar Agent: ENABLED (model: {solar_model})")
    else:
        print("Upstage Solar Agent: LOCAL FALLBACK (UPSTAGE_API_KEY not set)")

    chrome_proc = None
    chrome_profile_dir = None
    if not args.no_browser:
        chrome_path, chrome_proc, chrome_profile_dir = launch_chrome(
            args.host, bound_port, args.url, spki_pin=args.spki_pin
        )
        if chrome_path:
            print(f"Chrome launched -> {args.url} ({chrome_path})")
            print("Close the Chrome window (or press Ctrl+C) to stop the proxy.")
        else:
            print("Chrome executable not found; proxy server is still running.")

    shutdown_reason = "Shutting down..."
    try:
        while srv_thread.is_alive() and not server._stop_event.is_set():
            if chrome_proc is not None and chrome_proc.poll() is not None:
                shutdown_reason = "Chrome window closed. Shutting down..."
                break
            time.sleep(0.3)
    except KeyboardInterrupt:
        pass
    finally:
        print(f"\n{shutdown_reason}")
        server.stop()
        report = server.sync.get_benchmark_report()
        report_json = json.dumps(report, indent=2, ensure_ascii=False)
        print(report_json)
        if args.save_report:
            report_dir = os.path.dirname(os.path.abspath(args.save_report))
            if report_dir:
                os.makedirs(report_dir, exist_ok=True)
            with open(args.save_report, "w", encoding="utf-8") as fp:
                fp.write(report_json + "\n")
            print(f"Saved benchmark report -> {args.save_report}")
        print("\n[Upstage Solar Agent Diagnosis]")
        try:
            agent_res = role_d_concurrency.SolarProxyAgent(server=server, model=solar_model).run()
            print(f"Mode: {agent_res.get('mode')} | Tools: {agent_res.get('tool_calls')}")
            print(agent_res.get("summary", ""))
        except Exception as exc:
            print(f"Solar Agent 진단 호출 실패 (로컬 폴백 대체): {exc}")
            print(
                role_d_concurrency.SolarProxyAgent(
                    server=server, api_key="", model=solar_model
                ).run().get("summary", "")
            )
        if chrome_profile_dir:
            shutil.rmtree(chrome_profile_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
