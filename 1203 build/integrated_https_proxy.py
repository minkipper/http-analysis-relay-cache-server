#!/usr/bin/env python3
"""
4-Role Unified HTTP & Selective-Domain HTTPS Caching Proxy (integrated_https_proxy.py).

Combines all teammate modules without modifying their source files:
  - Role A (proxy.py)              : TCP socket framing, upstream HTTP relay, blind tunnel
  - Role B (http_parser.py)        : Request-Line parser and domain blocklist
  - Role C (lru_cache.py)          : Byte-bounded O(1) LRU cache engine
  - Role D (role_d_concurrency.py) : Thread pool, mutex synchronization, Solar Agent diagnostics
  - Role 1 (pki.py)                : Local dev CA & per-host certificate issuance
  - Role 2 (tls_session.py)        : HTTP/1.1 TLS session handler & keep-alive framing
  - Role 3 (cache_policy.py)       : Target domain allowlist, static MIME filter & RFC 9111 rules
"""

from __future__ import annotations

import argparse
import inspect
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

# Allow running from a subfolder (e.g., "1203 build/integrated_https_proxy.py") while importing repo-root modules.
_THIS_DIR = Path(__file__).resolve().parent
_PARENT_DIR = _THIS_DIR.parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))
if (_PARENT_DIR / "proxy.py").is_file() and str(_PARENT_DIR) not in sys.path:
    sys.path.append(str(_PARENT_DIR))

import cache_policy
import http_parser
import lru_cache
import pki
import proxy
import role_d_concurrency
import tls_session

DEFAULT_START_URL = "http://www.arngren.net/"
_WIN_DRIVE_RE = re.compile(r"^([A-Za-z]):[\\/](.*)$")
_BASE_PROXY_CLS = role_d_concurrency.MultiThreadedProxyServer


def _to_wsl_arg(arg: str) -> str:
    """Translate Windows drive paths (C:\\foo\\bar) into WSL /mnt/c/foo/bar paths."""
    match = _WIN_DRIVE_RE.match(arg)
    if not match:
        return arg
    drive = match.group(1).lower()
    rest = match.group(2).replace("\\", "/")
    return f"/mnt/{drive}/{rest}"


def enable_wsl_openssl_bridge() -> str:
    """
    Use native openssl if installed on PATH; otherwise bridge pki._openssl to WSL openssl
    at runtime so pki.py works unmodified from Windows Python.
    """
    native = shutil.which("openssl")
    if native:
        return f"native ({native})"

    if shutil.which("wsl") is None:
        return "unavailable (install Git for Windows / OpenSSL or WSL)"

    def _wsl_openssl(*args: str) -> None:
        converted = [_to_wsl_arg(str(a)) for a in args]
        res = subprocess.run(
            ["wsl", "--exec", "openssl", *converted],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            raise RuntimeError(f"openssl {args[0]} failed: {res.stderr.strip()}")

    pki._openssl = _wsl_openssl
    return "wsl-bridge (wsl --exec openssl)"


class UnifiedSynchronizer(role_d_concurrency.ThreadSafeSynchronizer):
    """Extends ThreadSafeSynchronizer with HTTPS session/cache counters and policy stats."""

    def __init__(
        self,
        cache_engine,
        max_threads: int = 64,
        policy_obj: cache_policy.HTTPSCachePolicy | None = None,
    ):
        super().__init__(cache_engine=cache_engine, max_threads=max_threads)
        self.max_threads = max_threads
        self.policy_obj = policy_obj
        with self.stats_lock:
            self._stats.update(
                {
                    "https_tunnel_sessions": 0,
                    "https_tls_sessions": 0,
                    "https_cache_hits": 0,
                    "https_cache_misses": 0,
                    "https_policy_skipped": 0,
                }
            )

    def record_https_tunnel(self) -> None:
        with self.stats_lock:
            self._stats["total_requests"] += 1
            self._stats["https_tunnel_sessions"] += 1

    def record_https_tls_session(self) -> None:
        with self.stats_lock:
            self._stats["https_tls_sessions"] += 1

    def record_https_hit(self, latency_ms: float, byte_len: int) -> None:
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
        policy_skipped: bool = False,
    ) -> None:
        with self.stats_lock:
            self._stats["total_requests"] += 1
            self._stats["cache_misses"] += 1
            self._stats["https_cache_misses"] += 1
            if policy_skipped:
                self._stats["cache_uncacheable"] += 1
                self._stats["https_policy_skipped"] += 1
            self._stats["miss_latencies_ms"].append(round(latency_ms, 3))
            self._stats["handshake_rtts_ms"].append(round(handshake_rtt_ms, 3))

    def get_benchmark_report(self) -> dict:
        report = super().get_benchmark_report()
        with self.stats_lock:
            report["max_threads"] = self.max_threads
            report["https_tunnel_sessions"] = self._stats["https_tunnel_sessions"]
            report["https_tls_sessions"] = self._stats["https_tls_sessions"]
            report["https_cache_hits"] = self._stats["https_cache_hits"]
            report["https_cache_misses"] = self._stats["https_cache_misses"]
            report["https_policy_skipped"] = self._stats["https_policy_skipped"]
        if self.policy_obj is not None:
            report["cache_policy_stats"] = self.policy_obj.stats()
        return report


class PolicyTlsSession(tls_session.MitmSession):
    """
    Subclasses Role 2's MitmSession to pass full request context (method, path, head)
    into Role 3's HTTPSCachePolicy (can_lookup / can_store) without editing tls_session.py.
    """

    def __init__(
        self,
        policy: cache_policy.HTTPSCachePolicy,
        cert_for=pki.get_cert_for,
        upstream_cafile: str | None = None,
        verbose: bool = True,
    ):
        self.policy = policy
        super().__init__(
            targets=policy.is_target_domain,
            cert_for=cert_for,
            upstream_cafile=upstream_cafile,
            verbose=verbose,
        )

    def handle(self, client_sock, host, port, server, early_data: bytes = b"") -> None:
        if hasattr(server.sync, "record_https_tls_session"):
            server.sync.record_https_tls_session()
        super().handle(client_sock, host, port, server, early_data=early_data)

    def _serve_one(self, tls, host, port, server, head: bytes, body: bytes) -> bool:
        t_start = time.perf_counter()
        try:
            method, target, version = head.split(b"\r\n", 1)[0].decode("latin-1").split(" ", 2)
        except ValueError:
            server.send_error(tls, 400, "Bad Request")
            return False

        path = tls_session._origin_path(target)
        if path is None:
            server.send_error(tls, 400, "Bad Request")
            return False

        url = tls_session.https_key(host, port, path)
        client_keep_alive = (
            version.strip() == "HTTP/1.1"
            and tls_session._header_value(head, b"connection") != b"close"
        )
        cache_enabled = not server.disable_cache
        lookup_decision = (
            self.policy.can_lookup(method=method, path=path, request_head=head)
            if cache_enabled
            else cache_policy.CacheDecision(False, "deny:cache_disabled")
        )

        if cache_enabled and lookup_decision.allowed:
            cached = server.sync.safe_cache_get(url)
            if cached is not None:
                out, keep = tls_session.for_client(cached, method, client_keep_alive)
                tls.sendall(out)
                elapsed_ms = (time.perf_counter() - t_start) * 1000.0
                if hasattr(server.sync, "record_https_hit"):
                    server.sync.record_https_hit(elapsed_ms, len(cached))
                else:
                    server.sync.record_hit(elapsed_ms, len(cached))
                self._log(f"[HTTPS HIT ] {method} {url} ({elapsed_ms:.2f} ms)")
                return keep

        try:
            response, rtt_ms = self._forward(host, port, head, body, method, path, version)
        except ssl.SSLCertVerificationError as exc:
            server.sync.record_error()
            self._log(f"[HTTPS] {host}: upstream certificate check failed ({exc.verify_message}) -> 502")
            server.send_error(tls, 502, "Bad Gateway")
            return False
        except socket.timeout:
            server.sync.record_error()
            server.send_error(tls, 504, "Gateway Timeout")
            return False
        except OSError as exc:
            server.sync.record_error()
            self._log(f"[HTTPS] {host}: upstream connection error ({exc!r}) -> 502")
            server.send_error(tls, 502, "Bad Gateway")
            return False

        if not response:
            server.sync.record_error()
            server.send_error(tls, 502, "Bad Gateway")
            return False

        policy_skipped = False
        reason_tag = lookup_decision.reason
        if cache_enabled:
            if lookup_decision.allowed:
                store_decision = self.policy.can_store(
                    method=method,
                    path=path,
                    response_bytes=response,
                    request_head=head,
                )
                reason_tag = store_decision.reason
                if store_decision.allowed:
                    if not server.sync.safe_cache_put(url, response):
                        server.sync.record_cache_rejected()
                        reason_tag = "deny:oversize"
                else:
                    policy_skipped = True
            else:
                policy_skipped = True

        out, keep = tls_session.for_client(response, method, client_keep_alive)
        tls.sendall(out)
        elapsed_ms = (time.perf_counter() - t_start) * 1000.0
        if hasattr(server.sync, "record_https_miss"):
            server.sync.record_https_miss(elapsed_ms, rtt_ms, policy_skipped=policy_skipped)
        else:
            if policy_skipped:
                server.sync.record_cache_uncacheable()
            server.sync.record_miss(elapsed_ms, rtt_ms)
        self._log(f"[HTTPS MISS] {method} {url} ({elapsed_ms:.2f} ms | {reason_tag})")
        return keep


class UnifiedHttpsProxyServer(role_d_concurrency.MultiThreadedProxyServer):
    """
    Unified server supporting Role 2's `mitm_session` contract, Role 3's normalized
    blocklist matching (`GAME.COM.`, `www.game.com`), and Role 4's telemetry.
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8888,
        cache_max_bytes: int = 10 * 1024 * 1024,
        cache_max_item_bytes: int | None = None,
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
        policy_obj: cache_policy.HTTPSCachePolicy | None = None,
        blacklist=None,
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
        self.tunnel = tunnel_fn or getattr(self, "tunnel", None) or getattr(proxy, "tunnel", None)
        self.mitm_session = mitm_session
        self.blacklist = set(blacklist) if blacklist is not None else set(http_parser.BLACKLIST)
        self.sync = UnifiedSynchronizer(
            cache_engine=self.sync.cache_engine,
            max_threads=max_threads,
            policy_obj=policy_obj,
        )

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
        t_start = time.perf_counter()
        self.sync.on_thread_start()
        try:
            client_socket.settimeout(float(role_d_concurrency.PROXY_TIMEOUT))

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
            is_blocked = bool(info["is_blocked"]) or cache_policy.is_blacklisted_host(
                host, self.blacklist
            )

            # Optional self-loop guard if proxy.is_self_target is available
            is_self_fn = getattr(proxy, "is_self_target", None)
            if callable(is_self_fn) and is_self_fn(host, port, self.host, self.bound_port):
                self.sync.record_error()
                self.send_error(client_socket, 508, "Loop Detected")
                return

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
                    self._log("[HTTPS TARGET]", f"{host}:{port}")
                    self.mitm_session.handle(client_socket, host, port, self, early_data=body)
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

            # Plain HTTP path (Roles A + B + C + D)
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


def _load_dotenv_file(env_path: str | None = None) -> bool:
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
            key, val = key.strip(), val.strip().strip("'\"")
            if key:
                os.environ.setdefault(key, val)
                loaded = True
    return loaded


def find_chrome_executable() -> str | None:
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
) -> list[str]:
    return [
        chrome_path,
        f"--user-data-dir={profile_dir}",
        f"--proxy-server=http={proxy_host}:{proxy_port};https={proxy_host}:{proxy_port}",
        "--proxy-bypass-list=<-loopback>",
        "--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable,HttpsFirstModeV2ForEngagedSites,HttpsFirstModeV2ForTypicallySecureUsers",
        "--disable-background-mode",
        "--no-first-run",
        "--no-default-browser-check",
        start_url,
    ]


def launch_chrome(proxy_host: str, proxy_port: int, start_url: str):
    chrome_path = find_chrome_executable()
    if not chrome_path:
        return None, None, None
    profile_dir = tempfile.mkdtemp(prefix=f"http_proxy_chrome_{proxy_port}_")
    cmd = build_chrome_command(chrome_path, proxy_host, proxy_port, start_url, profile_dir)
    startupinfo = None
    if os.name == "nt":
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startupinfo.wShowWindow = 1  # SW_SHOWNORMAL (prevents inheriting SW_HIDE from background shells)
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        startupinfo=startupinfo,
    )
    return chrome_path, proc, profile_dir


def build_unified_server(
    host: str = proxy.LISTEN_HOST,
    port: int = proxy.LISTEN_PORT,
    max_bytes: int = 10 * 1024 * 1024,
    max_item_bytes: int | None = None,
    max_threads: int = 64,
    single_threaded: bool = False,
    disable_cache: bool = False,
    verbose: bool = True,
    target_spec: str | None = None,
    include_default_targets: bool = True,
    enable_https_cache: bool = True,
    allow_html: bool = False,
    allow_request_cookie: bool = False,
    upstream_cafile: str | None = None,
) -> UnifiedHttpsProxyServer:
    """Assemble Role 1 + Role 2 + Role 3 + Role 4 into one ready-to-start proxy server."""
    policy_obj = None
    session_obj = None
    if enable_https_cache:
        policy_obj = cache_policy.HTTPSCachePolicy.from_spec(
            spec=target_spec or "",
            include_defaults=include_default_targets if not target_spec else False,
            allow_html=allow_html,
            block_request_cookie=not allow_request_cookie,
        )
        session_obj = PolicyTlsSession(
            policy=policy_obj,
            cert_for=pki.get_cert_for,
            upstream_cafile=upstream_cafile,
            verbose=verbose,
        )

    cache_engine = lru_cache.LRUCache(
        max_bytes=max_bytes,
        max_item_bytes=max_item_bytes,
    )
    return UnifiedHttpsProxyServer(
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
        mitm_session=session_obj,
        policy_obj=policy_obj,
    )


# ==============================================================================
# Unified 4-Role Self-Test Suite (--self-test)
# ==============================================================================
def _start_rich_https_origin(cert_path: str, key_path: str):
    """Local HTTPS test origin serving CSS, HTML, Set-Cookie, and plain endpoints."""
    import http.server

    calls: dict[str, int] = {}

    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):
            clean = self.path.split("?", 1)[0]
            calls[clean] = calls.get(clean, 0) + 1
            if clean.endswith(".css"):
                body = b"body { background: #111; color: #eee; }"
                ctype = "text/css; charset=utf-8"
            elif clean.endswith(".png"):
                body = b"\x89PNG\r\n\x1a\nfake-png-payload"
                ctype = "image/png"
            else:
                body = b"<html><body>dynamic page</body></html>"
                ctype = "text/html; charset=utf-8"

            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "public, max-age=600")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_path, key_path)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, httpd.server_address[1], calls


def _https_get_raw(tls_sock: ssl.SSLSocket, host: str, path: str, extra_headers: str = "") -> tuple[bytes, bytes]:
    req = f"GET {path} HTTP/1.1\r\nHost: {host}\r\n{extra_headers}\r\n".encode("latin-1")
    tls_sock.sendall(req)
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = tls_sock.recv(4096)
        if not chunk:
            return data, b""
        data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    length = int(tls_session._header_value(head, b"content-length") or b"0")
    while len(body) < length:
        chunk = tls_sock.recv(4096)
        if not chunk:
            break
        body += chunk
    return head, body


def run_all_self_tests() -> bool:
    """Run Role 3 self-tests, Role 2 self-tests, and Unified 4-Role E2E verification."""
    import pathlib

    openssl_mode = enable_wsl_openssl_bridge()
    print(f"[OpenSSL Mode] {openssl_mode}")

    print("\n================ [Stage 1] Role 3 cache_policy --self-test ================")
    ok_policy = cache_policy._run_self_tests()

    print("\n================ [Stage 2] Role 2 tls_session --self-test =================")
    orig_srv_cls = role_d_concurrency.MultiThreadedProxyServer
    try:
        role_d_concurrency.MultiThreadedProxyServer = UnifiedHttpsProxyServer
        ok_tls = tls_session._self_test()
    finally:
        role_d_concurrency.MultiThreadedProxyServer = orig_srv_cls

    print("\n================ [Stage 3] Unified 4-Role E2E Integration =================")
    checks: list[bool] = []

    def check(name: str, cond: bool) -> None:
        checks.append(bool(cond))
        print(f"[{'PASS' if cond else 'FAIL'}] {name}")

    saved = (pki.CERT_DIR, pki.CA_CERT, pki.CA_KEY, pki.LEAF_KEY, pki.HOST_DIR, dict(pki._issued))
    with tempfile.TemporaryDirectory() as tmp:
        base = pathlib.Path(tmp)
        pki.CERT_DIR, pki.CA_CERT, pki.CA_KEY = base, base / "ca.crt", base / "ca.key"
        pki.LEAF_KEY, pki.HOST_DIR = base / "leaf.key", base / "hosts"
        pki._issued.clear()
        try:
            ca_file = pki.ensure_ca()
            origin, oport, calls = _start_rich_https_origin(*pki.get_cert_for("localhost"))
            srv = build_unified_server(
                host="127.0.0.1",
                port=0,
                verbose=False,
                target_spec="localhost, .google.com",
                enable_https_cache=True,
                upstream_cafile=ca_file,
            )
            threading.Thread(target=srv.start_server, daemon=True).start()
            pport = srv.wait_until_ready()
            try:
                # 1) Static CSS over HTTPS keep-alive: 1st MISS -> 2nd HIT (origin called once)
                _, tls = tls_session._connect(pport, "localhost", oport, ca_file)
                _, b1 = _https_get_raw(tls, "localhost", "/assets/main.css")
                _, b2 = _https_get_raw(tls, "localhost", "/assets/main.css")
                check(
                    "1. HTTPS 정적 CSS 1차 MISS -> 2차 HIT (원 서버 1회 호출)",
                    b1 == b2 and b"background" in b1 and calls.get("/assets/main.css") == 1,
                )

                # 2) Dynamic HTML rejected by Role 3 static_only=True
                _https_get_raw(tls, "localhost", "/index.html")
                _https_get_raw(tls, "localhost", "/index.html")
                check(
                    "2. HTTPS 동적 HTML(text/html)은 정적 리소스 정책으로 캐시 제외 (원 서버 2회 호출)",
                    calls.get("/index.html") == 2,
                )

                # 3) Request Cookie / sensitive path / sensitive query bypassed by Role 3 can_lookup
                _https_get_raw(tls, "localhost", "/assets/main.css", "Cookie: sid=abc\r\n")
                _https_get_raw(tls, "localhost", "/login/theme.css")
                _https_get_raw(tls, "localhost", "/assets/logo.png?token=secret123")
                tls.close()

                rep = srv.sync.get_benchmark_report()
                pstats = rep["cache_policy_stats"]
                check(
                    "3. Role 3 요청 단계 보안 차단(Cookie / /login / ?token) 및 사유별 통계 집계 확인",
                    calls.get("/assets/main.css") == 2  # Cookie request bypassed cache and hit origin
                    and pstats["lookup_decisions"].get("deny:request_cookie", 0) == 1
                    and pstats["lookup_decisions"].get("deny:sensitive_path:login", 0) == 1
                    and pstats["lookup_decisions"].get("deny:sensitive_query:token", 0) == 1
                    and rep["https_cache_hits"] == 1
                    and rep["https_tls_sessions"] == 1,
                )

                # 4) Normalized blocklist (www.GAME.COM. -> 403 Forbidden)
                r_blk_http = role_d_concurrency._send_raw_proxy_request(
                    pport, "GET http://www.GAME.COM./play HTTP/1.1", "Host: www.GAME.COM.\r\n"
                )
                r_blk_https = role_d_concurrency._send_raw_proxy_request(
                    pport, "CONNECT GAME.COM.:443 HTTP/1.1", "Host: GAME.COM.:443\r\n"
                )
                check(
                    "4. 10·11주차 이월 과제 해결: 대소문자·www.·끝 점 블랙리스트 우회 403 차단",
                    r_blk_http.startswith(b"HTTP/1.1 403 Forbidden")
                    and r_blk_https.startswith(b"HTTP/1.1 403 Forbidden"),
                )

                # 5) Never-MITM safety net (accounts.google.com excluded even when .google.com is in targets)
                check(
                    "5. Never-MITM 안전망: .google.com 타겟이어도 accounts.google.com 은 복호화 제외",
                    not srv.mitm_session.wants("accounts.google.com"),
                )
            finally:
                srv.stop()
                origin.shutdown()
        finally:
            pki.CERT_DIR, pki.CA_CERT, pki.CA_KEY, pki.LEAF_KEY, pki.HOST_DIR = saved[:5]
            pki._issued.clear()
            pki._issued.update(saved[5])

    ok_e2e = all(checks)
    print(f"\nSummary: Role3={'PASS' if ok_policy else 'FAIL'} | Role2={'PASS' if ok_tls else 'FAIL'} | UnifiedE2E={sum(checks)}/{len(checks)} PASS")
    return ok_policy and ok_tls and ok_e2e


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Unified 4-Role HTTP & Selective-Domain HTTPS Caching Proxy"
    )
    parser.add_argument("--host", default=proxy.LISTEN_HOST, help=f"Listen host (default: {proxy.LISTEN_HOST})")
    parser.add_argument("--port", type=int, default=proxy.LISTEN_PORT, help=f"Listen port (default: {proxy.LISTEN_PORT})")
    parser.add_argument(
        "--mitm",
        default="",
        help="Comma-separated HTTPS target domains (empty = Role 3 DEFAULT_TARGET_DOMAINS)",
    )
    parser.add_argument(
        "--no-https-cache",
        action="store_true",
        help="Disable selective HTTPS TLS caching and pass all CONNECT traffic through blind tunnel",
    )
    parser.add_argument("--allow-html", action="store_true", help="Also allow text/html responses on target HTTPS domains")
    parser.add_argument(
        "--allow-request-cookie",
        action="store_true",
        help="Allow static asset caching even when the browser sends non-auth Cookie headers",
    )
    parser.add_argument("--max-bytes", type=int, default=10 * 1024 * 1024, help="LRU max bytes (default: 10MB)")
    parser.add_argument("--max-item-bytes", type=int, default=None, help="LRU max single item bytes")
    parser.add_argument("--max-threads", type=int, default=64, help="Max concurrent worker threads (default: 64)")
    parser.add_argument("--single-thread", action="store_true", help="Run sequentially in single-thread mode")
    parser.add_argument("--no-cache", action="store_true", help="Disable all LRU caching")
    parser.add_argument("--url", default="", help="Initial URL to open in Chrome")
    parser.add_argument("--no-browser", action="store_true", help="Do not auto-launch Chrome window")
    parser.add_argument("--quiet", action="store_true", help="Suppress per-request logs")
    parser.add_argument("--save-report", default=None, help="Save final benchmark & policy report JSON to path")
    parser.add_argument("--self-test", action="store_true", help="Run Role 2, Role 3, and Unified 4-Role self-tests")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(0 if run_all_self_tests() else 1)

    _load_dotenv_file()
    openssl_mode = enable_wsl_openssl_bridge()
    enable_https_cache = not args.no_https_cache
    ca_cert_path = None
    if enable_https_cache:
        ca_cert_path = pki.ensure_ca()

    start_url = args.url or (
        "https://docs.python.org/3/" if enable_https_cache else DEFAULT_START_URL
    )

    server = build_unified_server(
        host=args.host,
        port=args.port,
        max_bytes=args.max_bytes,
        max_item_bytes=args.max_item_bytes,
        max_threads=args.max_threads,
        single_threaded=args.single_thread,
        disable_cache=args.no_cache,
        verbose=not args.quiet,
        target_spec=args.mitm,
        include_default_targets=not bool(args.mitm),
        enable_https_cache=enable_https_cache,
        allow_html=args.allow_html,
        allow_request_cookie=args.allow_request_cookie,
    )

    srv_thread = threading.Thread(target=server.start_server, daemon=True)
    srv_thread.start()
    bound_port = server.wait_until_ready()

    print(f"Unified Proxy listening on http://{args.host}:{bound_port}")
    print(f"OpenSSL Backend : {openssl_mode}")
    if enable_https_cache and server.sync.policy_obj is not None:
        print(f"HTTPS Targets   : {', '.join(server.sync.policy_obj.domains.targets)}")
        print(f"Root CA Cert    : {ca_cert_path} (register as trusted root for browser HTTPS)")
    else:
        print("HTTPS Targets   : DISABLED (all HTTPS traffic uses blind CONNECT tunnel)")

    solar_model = os.environ.get("UPSTAGE_MODEL") or "solar-pro4"
    if os.environ.get("UPSTAGE_API_KEY"):
        print(f"Solar Agent     : ENABLED (model: {solar_model})")
    else:
        print("Solar Agent     : LOCAL FALLBACK (UPSTAGE_API_KEY not set)")

    chrome_proc = None
    chrome_profile_dir = None
    if not args.no_browser:
        chrome_path, chrome_proc, chrome_profile_dir = launch_chrome(args.host, bound_port, start_url)
        if chrome_path:
            print(f"Chrome launched -> {start_url}")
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
            out_dir = os.path.dirname(os.path.abspath(args.save_report))
            if out_dir:
                os.makedirs(out_dir, exist_ok=True)
            with open(args.save_report, "w", encoding="utf-8") as fp:
                fp.write(report_json + "\n")
            print(f"Saved report -> {args.save_report}")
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
