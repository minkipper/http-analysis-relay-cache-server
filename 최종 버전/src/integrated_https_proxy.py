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
from collections import deque
import hashlib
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
    Use native openssl if installed on PATH (or common Windows Git/MSYS2 locations);
    otherwise bridge pki._openssl to WSL openssl at runtime so pki.py works unmodified.
    """
    native = shutil.which("openssl")
    if native:
        return f"native ({native})"

    if os.name == "nt":
        for candidate in (
            r"C:\Program Files\Git\usr\bin\openssl.exe",
            r"C:\Program Files\Git\mingw64\bin\openssl.exe",
            r"C:\msys64\ucrt64\bin\openssl.exe",
            r"C:\msys64\usr\bin\openssl.exe",
        ):
            if os.path.isfile(candidate):
                def _win_openssl(*args: str, _exe: str = candidate) -> None:
                    res = subprocess.run(
                        [_exe, *(str(a) for a in args)],
                        capture_output=True,
                        text=True,
                    )
                    if res.returncode != 0:
                        raise RuntimeError(f"openssl {args[0]} failed: {res.stderr.strip()}")

                pki._openssl = _win_openssl
                return f"native ({candidate})"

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


def _decode_cli_bytes(data: bytes | str | None) -> str:
    """Decode subprocess bytes safely across UTF-8 and Windows CP949/OEM locales."""
    if not data:
        return ""
    if isinstance(data, str):
        return data.strip()
    import locale

    candidates = ["utf-8"]
    pref = locale.getpreferredencoding(False)
    if pref and pref.lower() != "utf-8":
        candidates.append(pref)
    if "cp949" not in {c.lower() for c in candidates}:
        candidates.append("cp949")
    for enc in candidates:
        try:
            return data.decode(enc).strip()
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace").strip()


def _cert_sha1_thumbprint(ca_cert_path: str | None) -> str | None:
    """Return lowercase SHA-1 hex thumbprint of a PEM certificate (stdlib only)."""
    if not ca_cert_path:
        return None
    try:
        pem = Path(ca_cert_path).read_text(encoding="utf-8")
        der = ssl.PEM_cert_to_DER_cert(pem)
        return hashlib.sha1(der).hexdigest().lower()
    except Exception:
        return None


def _set_pki_cert_dir(base_dir: Path) -> None:
    """Point pki module paths at base_dir cleanly and reset in-memory issued map."""
    (base_dir / "hosts").mkdir(parents=True, exist_ok=True)
    pki.CERT_DIR = base_dir
    pki.CA_CERT = base_dir / "ca.crt"
    pki.CA_KEY = base_dir / "ca.key"
    pki.LEAF_KEY = base_dir / "leaf.key"
    pki.HOST_DIR = base_dir / "hosts"
    pki._issued.clear()


def _configure_runtime_cert_dir() -> None:
    """Use a persistent writable CA dir for frozen EXE and reuse an already-trusted CA if present."""
    if not getattr(sys, "frozen", False):
        return
    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        target_dir = Path(local_app) / "LRUProxyServer" / "certs"
    else:
        target_dir = Path(sys.executable).resolve().parent / "certs"

    exe_dir = Path(sys.executable).resolve().parent
    candidates = [
        target_dir,
        exe_dir / "certs",
        exe_dir.parent / "certs",
    ]
    for cand in candidates:
        ca_crt = cand / "ca.crt"
        ca_key = cand / "ca.key"
        if ca_crt.exists() and ca_key.exists():
            if is_root_ca_installed(pki.CA_NAME, str(ca_crt)) is True:
                if cand.resolve() != target_dir.resolve():
                    target_dir.mkdir(parents=True, exist_ok=True)
                    old_thumb = _cert_sha1_thumbprint(str(target_dir / "ca.crt"))
                    new_thumb = _cert_sha1_thumbprint(str(ca_crt))
                    shutil.copy2(ca_crt, target_dir / "ca.crt")
                    shutil.copy2(ca_key, target_dir / "ca.key")
                    if (cand / "leaf.key").exists():
                        shutil.copy2(cand / "leaf.key", target_dir / "leaf.key")
                    if old_thumb != new_thumb and (target_dir / "hosts").exists():
                        for old_host_crt in (target_dir / "hosts").glob("*.crt"):
                            old_host_crt.unlink(missing_ok=True)
                _set_pki_cert_dir(target_dir)
                return

    _set_pki_cert_dir(target_dir)


def is_root_ca_installed(
    ca_name: str = pki.CA_NAME,
    ca_cert_path: str | None = None,
) -> bool | None:
    """Return True only if the exact Root CA (matching SHA-1 when path given) is trusted by OS store."""
    try:
        if os.name == "nt":
            thumb = _cert_sha1_thumbprint(ca_cert_path)
            query = thumb if thumb else ca_name
            res = subprocess.run(
                ["certutil", "-user", "-store", "Root", query],
                capture_output=True,
            )
            return res.returncode == 0
        if sys.platform == "darwin":
            res = subprocess.run(
                ["security", "find-certificate", "-c", ca_name],
                capture_output=True,
            )
            return res.returncode == 0
    except OSError:
        return None
    return None


def install_root_ca(ca_cert_path: str) -> tuple[bool, str]:
    """Install the Root CA certificate into the current user's OS Trusted Root store."""
    try:
        if os.name == "nt":
            if (
                is_root_ca_installed(pki.CA_NAME, None) is True
                and is_root_ca_installed(pki.CA_NAME, ca_cert_path) is False
            ):
                subprocess.run(
                    ["certutil", "-user", "-delstore", "Root", pki.CA_NAME],
                    capture_output=True,
                )
            res = subprocess.run(
                ["certutil", "-user", "-addstore", "Root", ca_cert_path],
                capture_output=True,
            )
            msg = _decode_cli_bytes(res.stdout or res.stderr)
            return res.returncode == 0, msg
        if sys.platform == "darwin":
            keychain = os.path.expanduser("~/Library/Keychains/login.keychain-db")
            res = subprocess.run(
                ["security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", keychain, ca_cert_path],
                capture_output=True,
            )
            msg = _decode_cli_bytes(res.stdout or res.stderr)
            return res.returncode == 0, msg
    except OSError as exc:
        return False, str(exc)
    return False, f"자동 등록을 지원하지 않는 OS입니다. 직접 등록하세요: {ca_cert_path}"


def uninstall_root_ca(ca_name: str = pki.CA_NAME) -> tuple[bool, str]:
    """Remove our Root CA certificate from the OS Trusted Root store."""
    try:
        if os.name == "nt":
            res = subprocess.run(
                ["certutil", "-user", "-delstore", "Root", ca_name],
                capture_output=True,
            )
            msg = _decode_cli_bytes(res.stdout or res.stderr)
            return res.returncode == 0, msg
    except OSError as exc:
        return False, str(exc)
    return False, f"이 OS에서는 수동으로 '{ca_name}' 인증서를 제거하세요."


def ensure_root_ca_trusted(
    ca_cert_path: str,
    interactive: bool = True,
    input_fn=input,
) -> bool | None:
    """Check whether this exact Root CA is trusted; offer immediate installation if interactive."""
    installed = is_root_ca_installed(pki.CA_NAME, ca_cert_path)
    if installed is True:
        print(f"[CA] 신뢰할 수 있는 루트 저장소에 '{pki.CA_NAME}' 등록 확인됨.")
        return True
    if installed is None:
        print(f"[CA] 이 OS에서는 자동 확인이 지원되지 않습니다. 필요 시 수동 등록하세요: {ca_cert_path}")
        return None

    manual_hint = (
        f'certutil -user -addstore Root "{ca_cert_path}"'
        if os.name == "nt"
        else f"Root CA 수동 등록 필요: {ca_cert_path}"
    )
    if not interactive:
        print(f"[경고] '{pki.CA_NAME}' Root CA가 OS 신뢰 저장소에 등록되지 않았습니다 (net::ERR_CERT_AUTHORITY_INVALID 발생 가능).")
        print(f"       등록 명령어: {manual_hint}")
        return False

    print(f"\n[주의] '{pki.CA_NAME}' Root CA가 아직 신뢰할 수 있는 루트 인증 기관에 등록되어 있지 않습니다.")
    print("       등록하지 않으면 HTTPS 대상 사이트 접속 시 net::ERR_CERT_AUTHORITY_INVALID 오류가 발생합니다.")
    try:
        ans = input_fn("Root CA 인증서를 지금 신뢰할 수 있는 루트 저장소에 등록할까요? [Y/n]: ").strip().lower()
    except EOFError:
        ans = "n"

    if ans == "" or ans.startswith("y"):
        ok, msg = install_root_ca(ca_cert_path)
        if ok:
            print("[CA] Root CA 등록 완료.")
            return True
        print(f"[CA] Root CA 등록 실패: {msg}")
        print(f"     수동 등록 명령어: {manual_hint}")
        return False

    print(f"[CA] 등록을 건너뛰었습니다. 필요 시 실행하세요: {manual_hint}")
    return False


class UnifiedSynchronizer(role_d_concurrency.ThreadSafeSynchronizer):
    """Extends ThreadSafeSynchronizer with HTTPS session/cache counters and policy stats."""

    def __init__(
        self,
        cache_engine,
        max_threads: int = 64,
        policy_obj: cache_policy.HTTPSCachePolicy | None = None,
        max_latency_samples: int = role_d_concurrency.MAX_LATENCY_SAMPLES,
    ):
        super().__init__(
            cache_engine=cache_engine,
            max_threads=max_threads,
            max_latency_samples=max_latency_samples,
        )
        self.max_threads = max_threads
        self.policy_obj = policy_obj
        with self.stats_lock:
            self._stats.update(
                {
                    "https_tunnel_sessions": 0,
                    "https_tls_sessions": 0,
                    "https_cache_hits": 0,
                    "https_cache_misses": 0,
                    "https_revalidated_304": 0,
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

    def record_https_revalidated_304(
        self,
        latency_ms: float,
        byte_len: int,
        handshake_rtt_ms: float = 0.0,
    ) -> None:
        with self.stats_lock:
            self._stats["total_requests"] += 1
            self._stats["cache_hits"] += 1
            self._stats["https_cache_hits"] += 1
            self._stats["cache_revalidated_304"] = self._stats.get("cache_revalidated_304", 0) + 1
            self._stats["https_revalidated_304"] += 1
            self._stats["saved_bytes"] += byte_len
            self._stats["hit_latencies_ms"].append(round(latency_ms, 3))
            self._stats["handshake_rtts_ms"].append(round(handshake_rtt_ms, 3))

    def get_benchmark_report(self) -> dict:
        report = super().get_benchmark_report()
        with self.stats_lock:
            report["max_threads"] = self.max_threads
            report["https_tunnel_sessions"] = self._stats["https_tunnel_sessions"]
            report["https_tls_sessions"] = self._stats["https_tls_sessions"]
            report["https_cache_hits"] = self._stats["https_cache_hits"]
            report["https_cache_misses"] = self._stats["https_cache_misses"]
            report["https_revalidated_304"] = self._stats["https_revalidated_304"]
            report["https_policy_skipped"] = self._stats["https_policy_skipped"]
        if self.policy_obj is not None:
            report["cache_policy_stats"] = self.policy_obj.stats()
        if getattr(self, "_http_pool", None) is not None:
            report["upstream_http_pool"] = self._http_pool.stats()
        if getattr(self, "_mitm_session", None) is not None and hasattr(
            self._mitm_session, "upstream_pool_stats"
        ):
            report["upstream_tls_pool"] = self._mitm_session.upstream_pool_stats()
        return report


def _strip_browser_cache_headers(raw: bytes) -> bytes:
    """Prevent browser L1 cache from hoarding responses so proxy L2 cache serves reloads directly."""
    sep = raw.find(b"\r\n\r\n")
    if sep == -1:
        return raw
    head, rest = raw[:sep], raw[sep:]
    lines = head.split(b"\r\n")
    if not lines:
        return raw
    drop = {b"cache-control", b"expires", b"etag", b"last-modified", b"pragma"}
    kept = [lines[0]]
    for ln in lines[1:]:
        name = ln.split(b":", 1)[0].strip().lower()
        if name not in drop:
            kept.append(ln)
    kept.append(b"Cache-Control: no-store, no-cache, must-revalidate, max-age=0")
    kept.append(b"Pragma: no-cache")
    kept.append(b"Expires: 0")
    return b"\r\n".join(kept) + rest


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
        enable_upstream_pool: bool = True,
        prevent_browser_cache: bool = False,
    ):
        self.policy = policy
        self.dashboard = None
        self.prevent_browser_cache = bool(prevent_browser_cache)
        super().__init__(
            targets=policy.is_target_domain,
            cert_for=cert_for,
            upstream_cafile=upstream_cafile,
            verbose=verbose,
            enable_upstream_pool=enable_upstream_pool,
        )

    def _log(self, message: str) -> None:
        if not self.verbose:
            return
        if self.dashboard is not None:
            ts = time.strftime("%H:%M:%S")
            self.dashboard.add_log(f"[{ts}] {message}")
            return
        print(message, flush=True)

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
        cache_key = cache_policy.vary_cache_key(url, head)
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

        stale_cached = None
        revalidation_injected = False
        forward_head = head

        if cache_enabled and lookup_decision.allowed:
            cache_state, cached, entry_meta = server.sync.safe_cache_get_entry(cache_key)
            if cache_state == "FRESH" and cached is not None:
                aged = cache_policy.inject_age_header(cached, (entry_meta or {}).get("age", 0))
                out, keep = tls_session.for_client(aged, method, client_keep_alive)
                if self.prevent_browser_cache:
                    out = _strip_browser_cache_headers(out)
                tls.sendall(out)
                elapsed_ms = (time.perf_counter() - t_start) * 1000.0
                if hasattr(server.sync, "record_https_hit"):
                    server.sync.record_https_hit(elapsed_ms, len(cached))
                else:
                    server.sync.record_hit(elapsed_ms, len(cached))
                self._log(f"[HTTPS HIT ] {method} {url} ({elapsed_ms:.2f} ms)")
                return keep
            if cache_state == "STALE" and cached is not None:
                stale_cached = cached
                meta = entry_meta or {}
                forward_head, revalidation_injected = cache_policy.add_conditional_headers(
                    head,
                    etag=meta.get("etag"),
                    last_modified=meta.get("last_modified"),
                )

        try:
            response, rtt_ms = self._forward(host, port, forward_head, body, method, path, version)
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

        # STALE 조건부 재검증 -> 304 Not Modified 수신 시 기존 본문 + 최신 헤더 병합 반환
        if (
            revalidation_injected
            and stale_cached is not None
            and cache_policy.parse_status_code(response) == 304
        ):
            merged = cache_policy.merge_304_response(stale_cached, response)
            new_meta = cache_policy.extract_cache_metadata(merged)
            server.sync.safe_cache_put(
                cache_key,
                merged,
                ttl=new_meta["ttl"],
                etag=new_meta["etag"],
                last_modified=new_meta["last_modified"],
            )
            out, keep = tls_session.for_client(merged, method, client_keep_alive)
            if self.prevent_browser_cache:
                out = _strip_browser_cache_headers(out)
            tls.sendall(out)
            elapsed_ms = (time.perf_counter() - t_start) * 1000.0
            if hasattr(server.sync, "record_https_revalidated_304"):
                server.sync.record_https_revalidated_304(elapsed_ms, len(stale_cached), rtt_ms)
            else:
                server.sync.record_hit(elapsed_ms, len(stale_cached))
            self._log(f"[HTTPS 304 ] {method} {url} ({elapsed_ms:.2f} ms | revalidated)")
            return keep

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
                    put_meta = cache_policy.extract_cache_metadata(response)
                    if not server.sync.safe_cache_put(
                        cache_key,
                        response,
                        ttl=put_meta["ttl"],
                        etag=put_meta["etag"],
                        last_modified=put_meta["last_modified"],
                    ):
                        server.sync.record_cache_rejected()
                        reason_tag = "deny:oversize"
                else:
                    if stale_cached is not None:
                        server.sync.safe_cache_delete(cache_key)
                    policy_skipped = True
            else:
                policy_skipped = True

        out, keep = tls_session.for_client(response, method, client_keep_alive)
        if self.prevent_browser_cache:
            out = _strip_browser_cache_headers(out)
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
        enable_upstream_pool: bool = True,
        prevent_browser_cache: bool = False,
    ):
        self.prevent_browser_cache = bool(prevent_browser_cache)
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
        if "enable_upstream_pool" in init_params:
            base_kwargs["enable_upstream_pool"] = enable_upstream_pool

        super().__init__(**base_kwargs)
        self.verbose = verbose
        self._log_lock = getattr(self, "_log_lock", threading.Lock())
        self.dashboard = None
        self.show_tunnel_logs = False
        self.tunnel = tunnel_fn or getattr(self, "tunnel", None) or getattr(proxy, "tunnel", None)
        self.mitm_session = mitm_session
        self._blacklist_lock = threading.Lock()
        self.blacklist = set(blacklist) if blacklist is not None else set(http_parser.BLACKLIST)
        self.sync = UnifiedSynchronizer(
            cache_engine=self.sync.cache_engine,
            max_threads=max_threads,
            policy_obj=policy_obj,
        )
        self.sync._http_pool = getattr(self, "upstream_pool", None)
        self.sync._mitm_session = mitm_session

    @staticmethod
    def _normalize_blacklist_domain(raw: str) -> str:
        norm = cache_policy.normalize_host(raw)
        if norm.startswith("www.") and len(norm) > 4:
            norm = norm[4:]
        return norm

    def get_blacklist(self) -> list[str]:
        with self._blacklist_lock:
            return sorted(self.blacklist)

    def add_blacklist(self, raw_domain: str) -> tuple[bool, str, list[str]]:
        try:
            domain = self._normalize_blacklist_domain(raw_domain)
        except ValueError as exc:
            return False, f"유효하지 않은 도메인: {exc}", self.get_blacklist()
        with self._blacklist_lock:
            already = domain in self.blacklist
            self.blacklist.add(domain)
            items = sorted(self.blacklist)
        if already:
            return True, f"이미 차단 목록에 있습니다: {domain}", items
        self._log("[BLACKLIST +]", f"실시간 차단 추가: {domain}")
        return True, f"차단 추가 완료: {domain}", items

    def remove_blacklist(self, raw_domain: str) -> tuple[bool, str, list[str]]:
        try:
            domain = self._normalize_blacklist_domain(raw_domain)
        except ValueError as exc:
            return False, f"유효하지 않은 도메인: {exc}", self.get_blacklist()
        with self._blacklist_lock:
            existed = domain in self.blacklist
            self.blacklist.discard(domain)
            items = sorted(self.blacklist)
        if not existed:
            return False, f"차단 목록에 없는 도메인입니다: {domain}", items
        self._log("[BLACKLIST -]", f"실시간 차단 해제: {domain}")
        return True, f"차단 해제 완료: {domain}", items

    def _log(self, tag: str, detail: str) -> None:
        """Thread-safe per-request logger compatible with live dashboard and plain stdout."""
        if tag == "[HTTPS TUNNEL]" and not self.show_tunnel_logs:
            return
        if self.verbose:
            ts = time.strftime("%H:%M:%S")
            if self.dashboard is not None:
                self.dashboard.add_log(f"[{ts}] {tag} {detail}")
                return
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
            except ValueError as exc:
                self.sync.record_error()
                self.send_error(
                    client_socket,
                    getattr(exc, "status_code", 400),
                    getattr(exc, "reason", "Bad Request"),
                )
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
            with self._blacklist_lock:
                blacklist_snapshot = set(self.blacklist)
            is_blocked = bool(info["is_blocked"]) or cache_policy.is_blacklisted_host(
                host, blacklist_snapshot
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
                    out_http = (
                        _strip_browser_cache_headers(cached_bytes)
                        if self.prevent_browser_cache
                        else cached_bytes
                    )
                    client_socket.sendall(out_http)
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
                out_http = (
                    _strip_browser_cache_headers(response_bytes)
                    if self.prevent_browser_cache
                    else response_bytes
                )
                client_socket.sendall(out_http)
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
    candidates: list[str] = []
    if env_path is not None:
        candidates.append(env_path)
    else:
        base_dir = Path(sys.executable if getattr(sys, "frozen", False) else __file__).resolve().parent
        candidates.extend([
            str(base_dir / ".env"),
            str(base_dir.parent / ".env"),
            str(Path.cwd() / ".env"),
        ])

    seen: set[str] = set()
    for target in candidates:
        norm = os.path.normcase(os.path.abspath(target))
        if norm in seen or not os.path.isfile(target):
            continue
        seen.add(norm)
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
        if loaded:
            return True
    return False


_BROWSER_SPECS = (
    {
        "id": "chrome",
        "name": "Google Chrome",
        "win_paths": (
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe",
        ),
        "mac_paths": ("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",),
        "which_names": ("chrome", "google-chrome"),
    },
    {
        "id": "edge",
        "name": "Microsoft Edge",
        "win_paths": (
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"%LOCALAPPDATA%\Microsoft\Edge\Application\msedge.exe",
        ),
        "mac_paths": ("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",),
        "which_names": ("msedge", "microsoft-edge"),
    },
    {
        "id": "brave",
        "name": "Brave",
        "win_paths": (
            r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
            r"C:\Program Files (x86)\BraveSoftware\Brave-Browser\Application\brave.exe",
            r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\Application\brave.exe",
        ),
        "mac_paths": ("/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",),
        "which_names": ("brave", "brave-browser"),
    },
    {
        "id": "chromium",
        "name": "Chromium",
        "win_paths": (),
        "mac_paths": ("/Applications/Chromium.app/Contents/MacOS/Chromium",),
        "which_names": ("chromium", "chromium-browser"),
    },
)


def find_installed_browsers() -> list[dict[str, str]]:
    """Discover installed Chromium-based browsers (Chrome, Edge, Brave, Chromium) without duplicates."""
    found: list[dict[str, str]] = []
    seen_paths: set[str] = set()
    for spec in _BROWSER_SPECS:
        candidates: list[str] = []
        if os.name == "nt":
            candidates.extend(os.path.expandvars(p) for p in spec["win_paths"])
        elif sys.platform == "darwin":
            candidates.extend(spec["mac_paths"])
        for name in spec["which_names"]:
            resolved = shutil.which(name)
            if resolved:
                candidates.append(resolved)

        for path in candidates:
            if not path or not os.path.isfile(path):
                continue
            norm = os.path.normcase(os.path.abspath(path))
            if norm in seen_paths:
                continue
            seen_paths.add(norm)
            found.append({"id": spec["id"], "name": spec["name"], "path": path})
            break
    return found


def find_chrome_executable() -> str | None:
    for browser in find_installed_browsers():
        if browser["id"] == "chrome":
            return browser["path"]
    return None


def build_chrome_command(
    chrome_path: str,
    proxy_host: str,
    proxy_port: int,
    start_url: str,
    profile_dir: str,
    disable_browser_cache: bool = True,
) -> list[str]:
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
    if disable_browser_cache:
        cmd.extend([
            "--disable-http-cache",
            "--disk-cache-size=1",
            "--media-cache-size=1",
            "--aggressive-cache-discard",
        ])
    cmd.append(start_url)
    return cmd


def launch_browser(
    browser_info: dict[str, str],
    proxy_host: str,
    proxy_port: int,
    start_url: str,
    disable_browser_cache: bool = True,
):
    browser_path = browser_info.get("path")
    if not browser_path:
        return None, None, None
    browser_id = browser_info.get("id", "browser")
    profile_dir = tempfile.mkdtemp(prefix=f"http_proxy_{browser_id}_{proxy_port}_")
    cmd = build_chrome_command(
        browser_path,
        proxy_host,
        proxy_port,
        start_url,
        profile_dir,
        disable_browser_cache=disable_browser_cache,
    )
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
    return browser_path, proc, profile_dir


def launch_chrome(
    proxy_host: str,
    proxy_port: int,
    start_url: str,
    disable_browser_cache: bool = True,
):
    chrome_path = find_chrome_executable()
    if not chrome_path:
        return None, None, None
    return launch_browser(
        {"id": "chrome", "name": "Google Chrome", "path": chrome_path},
        proxy_host,
        proxy_port,
        start_url,
        disable_browser_cache=disable_browser_cache,
    )


def select_browser_interactive(
    browsers: list[dict[str, str]],
    requested: str = "",
    interactive: bool = True,
    input_fn=input,
) -> dict[str, str] | None:
    """Resolve --browser option or prompt user to pick an installed browser (or proxy-only)."""
    req = (requested or "").strip().lower()
    if req in ("none", "off", "no"):
        return None
    if not browsers:
        return None
    if req == "auto":
        return browsers[0]
    if req:
        for browser in browsers:
            if browser["id"] == req or req in browser["name"].lower():
                return browser
        available = ", ".join(b["id"] for b in browsers)
        print(f"[브라우저] '{requested}'을(를) 찾을 수 없습니다. 사용 가능: {available}, none")
        return None
    if not interactive:
        return browsers[0]

    print("\n실행할 브라우저를 선택하세요:")
    for idx, browser in enumerate(browsers, start=1):
        suffix = " (기본값)" if idx == 1 else ""
        print(f"  [{idx}] {browser['name']}{suffix}")
    none_idx = len(browsers) + 1
    print(f"  [{none_idx}] 브라우저 실행 안 함 (프록시만 실행 — curl/수동 설정용)")

    while True:
        try:
            choice = input_fn("실행할 브라우저 번호 선택 [1]: ").strip()
        except EOFError:
            return browsers[0]
        if choice == "":
            return browsers[0]
        if choice == "0" or choice.lower() in ("n", "none", "no"):
            return None
        if choice.isdigit():
            num = int(choice)
            if 1 <= num <= len(browsers):
                return browsers[num - 1]
            if num == none_idx:
                return None
        print(f"1~{none_idx} 사이의 번호를 입력하세요.")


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
    enable_upstream_pool: bool = True,
    prevent_browser_cache: bool = False,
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
            enable_upstream_pool=enable_upstream_pool,
            prevent_browser_cache=prevent_browser_cache,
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
        forward_fn=None if enable_upstream_pool else role_d_concurrency.forward_to_origin,
        cache_engine=cache_engine,
        is_cacheable_fn=lru_cache.is_cacheable,
        key_from_url_fn=lru_cache.key_from_url,
        recv_fn=proxy.recv_request,
        send_error_fn=proxy.send_error,
        tunnel_fn=getattr(proxy, "tunnel", None),
        mitm_session=session_obj,
        policy_obj=policy_obj,
        enable_upstream_pool=enable_upstream_pool,
        prevent_browser_cache=prevent_browser_cache,
    )


# ==============================================================================
# Unified 4-Role Self-Test Suite (--self-test)
# ==============================================================================
def _start_rich_https_origin(cert_path: str, key_path: str):
    """Local HTTPS test origin serving CSS, HTML, Set-Cookie, and plain endpoints."""
    import http.server

    calls: dict[str, int] = {}

    class _Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            return

        def do_GET(self):
            clean = self.path.split("?", 1)[0]
            calls[clean] = calls.get(clean, 0) + 1
            if clean == "/ttl.css":
                inm = (self.headers.get("If-None-Match") or "").strip()
                if inm == '"css-v1"':
                    self.send_response(304)
                    self.send_header("ETag", '"css-v1"')
                    self.send_header("Cache-Control", "public, max-age=600")
                    self.end_headers()
                    return
                body = b"body { color: #0f0; }"
                self.send_response(200)
                self.send_header("Content-Type", "text/css; charset=utf-8")
                self.send_header("ETag", '"css-v1"')
                self.send_header("Cache-Control", "public, max-age=1")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if clean == "/vary.css":
                ae = (self.headers.get("Accept-Encoding") or "identity").strip().lower()
                body = f"/* ae={ae} */".encode("latin-1")
                self.send_response(200)
                self.send_header("Content-Type", "text/css; charset=utf-8")
                self.send_header("Vary", "Accept-Encoding")
                self.send_header("Cache-Control", "public, max-age=600")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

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

                # 6) Upstream TLS + HTTP connection pooling check
                tls_pool_stats = srv.mitm_session.upstream_pool_stats()
                import http.server as _http_server
                http_conns = [0]

                class _KeepAliveHttpHandler(_http_server.BaseHTTPRequestHandler):
                    protocol_version = "HTTP/1.1"

                    def setup(self):
                        super().setup()
                        http_conns[0] += 1

                    def log_message(self, *args):
                        return

                    def do_GET(self):
                        body_b = f"http:{self.path}".encode()
                        self.send_response(200)
                        self.send_header("Content-Length", str(len(body_b)))
                        self.send_header("Cache-Control", "public, max-age=60")
                        self.end_headers()
                        self.wfile.write(body_b)

                http_origin = _http_server.ThreadingHTTPServer(("127.0.0.1", 0), _KeepAliveHttpHandler)
                http_port = http_origin.server_address[1]
                threading.Thread(target=http_origin.serve_forever, daemon=True).start()
                try:
                    role_d_concurrency._send_raw_proxy_request(
                        pport, f"GET http://127.0.0.1:{http_port}/p1 HTTP/1.1", f"Host: 127.0.0.1:{http_port}\r\n"
                    )
                    role_d_concurrency._send_raw_proxy_request(
                        pport, f"GET http://127.0.0.1:{http_port}/p2 HTTP/1.1", f"Host: 127.0.0.1:{http_port}\r\n"
                    )
                finally:
                    http_origin.shutdown()
                rep_pool = srv.sync.get_benchmark_report()
                check(
                    "6. 업스트림 연결 풀링: HTTP(단일 TCP 2요청) 및 HTTPS(TLS 풀 재사용) 동작 확인",
                    http_conns[0] == 1
                    and rep_pool.get("upstream_http_pool", {}).get("hits", 0) >= 1
                    and tls_pool_stats.get("hits", 0) >= 1,
                )

                # 7) ControlServer live stats & dynamic blacklist (block -> 403 -> unblock)
                ctrl = ControlServer(srv)
                ctrl_port = ctrl.start()
                try:
                    st = _control_rpc(ctrl_port, {"cmd": "stats"})
                    add_res = _control_rpc(ctrl_port, {"cmd": "block", "domain": "www.DYNAMIC-BLOCK.example."})
                    blk_resp = role_d_concurrency._send_raw_proxy_request(
                        pport,
                        "GET http://dynamic-block.example/test HTTP/1.1",
                        "Host: dynamic-block.example\r\n",
                    )
                    rm_res = _control_rpc(ctrl_port, {"cmd": "unblock", "domain": "dynamic-block.example"})
                    check(
                        "7. 제어 소켓(ControlServer): 실시간 통계 조회 및 블랙리스트 동적 추가(403)·해제",
                        st.get("ok") is True
                        and "report" in st
                        and add_res.get("ok") is True
                        and "dynamic-block.example" in add_res.get("blacklist", [])
                        and blk_resp.startswith(b"HTTP/1.1 403 Forbidden")
                        and rm_res.get("ok") is True
                        and "dynamic-block.example" not in rm_res.get("blacklist", []),
                    )
                finally:
                    ctrl.stop()

                # 8) HTTPS TTL 만료 + ETag 조건부 재검증 (MISS -> FRESH HIT -> sleep -> STALE 304 -> FRESH HIT)
                _, s_ttl = tls_session._connect(pport, "localhost", oport, ca_file)
                try:
                    h_m1, b_m1 = _https_get_raw(s_ttl, "localhost", "/ttl.css")
                    h_h1, b_h1 = _https_get_raw(s_ttl, "localhost", "/ttl.css")
                    time.sleep(1.15)
                    h_304, b_304 = _https_get_raw(s_ttl, "localhost", "/ttl.css")
                    h_h2, b_h2 = _https_get_raw(s_ttl, "localhost", "/ttl.css")
                finally:
                    s_ttl.close()
                rep_ttl = srv.sync.get_benchmark_report()
                check(
                    "8. TTL 만료 + ETag 조건부 재검증(304 Not Modified -> 200 OK 복원 및 TTL 연장)",
                    b"200 OK" in h_m1
                    and b"200 OK" in h_h1
                    and b"Age:" in h_h1
                    and b"200 OK" in h_304
                    and b_304 == b_m1
                    and b"200 OK" in h_h2
                    and b_h2 == b_m1
                    and calls.get("/ttl.css") == 2
                    and rep_ttl.get("https_revalidated_304", 0) >= 1,
                )

                # 9) proxy.recv_request() Transfer-Encoding: chunked 요청 본문 수신 및 불완전 요청 거부
                c_ok_a, c_ok_b = socket.socketpair()
                try:
                    c_ok_a.sendall(
                        b"POST /upload HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n"
                        b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
                    )
                    c_ok_a.shutdown(socket.SHUT_WR)
                    req_h, req_b = proxy.recv_request(c_ok_b)
                finally:
                    c_ok_a.close()
                    c_ok_b.close()

                c_bad_a, c_bad_b = socket.socketpair()
                bad_chunked_rejected = False
                try:
                    c_bad_a.sendall(
                        b"POST /upload HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n"
                        b"5\r\nhel"
                    )
                    c_bad_a.shutdown(socket.SHUT_WR)
                    try:
                        proxy.recv_request(c_bad_b)
                    except ValueError:
                        bad_chunked_rejected = True
                finally:
                    c_bad_a.close()
                    c_bad_b.close()
                check(
                    "9. 요청 측 Transfer-Encoding: chunked 정상 수신 및 불완전 chunked 거부",
                    b"POST /upload HTTP/1.1" in req_h
                    and req_b == b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
                    and bad_chunked_rejected,
                )

                # 10) Accept-Encoding (Vary) 캐시 키 분리 E2E (gzip vs br 분리, 순서 무관 동일 적중)
                _, s_vary = tls_session._connect(pport, "localhost", oport, ca_file)
                try:
                    _, b_gz1 = _https_get_raw(s_vary, "localhost", "/vary.css", "Accept-Encoding: gzip\r\n")
                    _, b_br1 = _https_get_raw(s_vary, "localhost", "/vary.css", "Accept-Encoding: br\r\n")
                    _, b_gz2 = _https_get_raw(s_vary, "localhost", "/vary.css", "Accept-Encoding: gzip\r\n")
                    _, b_mix1 = _https_get_raw(s_vary, "localhost", "/vary.css", "Accept-Encoding: gzip, br\r\n")
                    _, b_mix2 = _https_get_raw(s_vary, "localhost", "/vary.css", "Accept-Encoding: br, gzip\r\n")
                finally:
                    s_vary.close()
                check(
                    "10. Accept-Encoding(Vary) 캐시 키 분리: gzip/br 격리 및 순서 무관 HIT",
                    b_gz1 == b"/* ae=gzip */"
                    and b_br1 == b"/* ae=br */"
                    and b_gz2 == b_gz1
                    and b_mix2 == b_mix1
                    and calls.get("/vary.css") == 3,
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


def _enable_windows_ansi() -> None:
    """Enable ANSI escape sequences on Windows 10/11 consoles (best-effort)."""
    if os.name != "nt":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:
        pass


def _minimize_console_window() -> None:
    """Minimize the current Windows console window (best-effort)."""
    if os.name != "nt":
        return
    try:
        import ctypes

        hwnd = ctypes.windll.kernel32.GetConsoleWindow()
        if hwnd:
            ctypes.windll.user32.ShowWindow(hwnd, 6)  # SW_MINIMIZE
    except Exception:
        pass


def _restore_and_focus_console_window() -> None:
    """Restore and bring the current Windows console window to the foreground (best-effort)."""
    if os.name != "nt":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        user32 = ctypes.windll.user32
        hwnd = kernel32.GetConsoleWindow()
        if not hwnd:
            return
        user32.ShowWindow(hwnd, 9)  # SW_RESTORE
        fg_hwnd = user32.GetForegroundWindow()
        fg_tid = user32.GetWindowThreadProcessId(fg_hwnd, None) if fg_hwnd else 0
        cur_tid = kernel32.GetCurrentThreadId()
        attached = False
        if fg_tid and fg_tid != cur_tid:
            attached = bool(user32.AttachThreadInput(fg_tid, cur_tid, True))
        try:
            user32.BringWindowToTop(hwnd)
            user32.SetForegroundWindow(hwnd)
        finally:
            if attached:
                user32.AttachThreadInput(fg_tid, cur_tid, False)
    except Exception:
        pass


def _clear_console_screen() -> None:
    """Clear the terminal viewport and scrollback buffer."""
    _enable_windows_ansi()
    sys.stdout.write("\033[2J\033[3J\033[H")
    sys.stdout.flush()


class LiveDashboard:
    """Flicker-free terminal live dashboard showing cache/tunnel/pool metrics & recent logs."""

    def __init__(
        self,
        server: UnifiedHttpsProxyServer,
        listen_addr: str,
        targets_label: str,
        browser_label: str,
        max_logs: int = 200,
    ):
        self.server = server
        self.listen_addr = listen_addr
        self.targets_label = targets_label
        self.browser_label = browser_label
        self._logs: deque[str] = deque(maxlen=max_logs)
        self._log_lock = threading.Lock()
        self._started_at = time.monotonic()
        self._active = False

    def add_log(self, line: str) -> None:
        with self._log_lock:
            self._logs.append(line)

    def start(self) -> None:
        _enable_windows_ansi()
        self._active = True
        sys.stdout.write("\033[?25l\033[2J\033[H")
        sys.stdout.flush()
        self.refresh()

    def stop(self) -> None:
        if not self._active:
            return
        self.refresh()
        self._active = False
        sys.stdout.write("\033[?25h\n")
        sys.stdout.flush()

    @staticmethod
    def _char_width(ch: str) -> int:
        import unicodedata

        return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1

    @classmethod
    def _display_width(cls, text: str) -> int:
        return sum(cls._char_width(ch) for ch in text)

    @classmethod
    def _fit(cls, text: str, width: int, keep_tail: bool = False) -> str:
        if cls._display_width(text) <= width:
            return text
        if width <= 4:
            return text[:width]
        if keep_tail:
            # Keep the status/reason suffix at the end (e.g., "(35.30 ms | ok:static_mime:...)")
            tail_budget = min(max(24, width // 3), width - 10)
            head_budget = width - tail_budget - 3
            head_chars = []
            hw = 0
            for ch in text:
                cw = cls._char_width(ch)
                if hw + cw > head_budget:
                    break
                head_chars.append(ch)
                hw += cw
            tail_chars = []
            tw = 0
            for ch in reversed(text):
                cw = cls._char_width(ch)
                if tw + cw > tail_budget:
                    break
                tail_chars.append(ch)
                tw += cw
            return "".join(head_chars) + "..." + "".join(reversed(tail_chars))

        out = []
        cur = 0
        limit = width - 3
        for ch in text:
            cw = cls._char_width(ch)
            if cur + cw > limit:
                break
            out.append(ch)
            cur += cw
        return "".join(out) + "..."

    def refresh(self) -> None:
        if not self._active:
            return
        term = shutil.get_terminal_size((120, 32))
        w = max(60, term.columns - 1)
        log_rows = max(5, term.lines - 15)
        rep = self.server.sync.get_benchmark_report()
        eng = rep.get("cache_engine_stats") or {}
        hp = rep.get("upstream_http_pool") or {}
        tp = rep.get("upstream_tls_pool") or {}

        used_mb = eng.get("bytes_used", 0) / (1024 * 1024)
        max_mb = eng.get("max_bytes", 0) / (1024 * 1024)
        saved_kb = rep.get("saved_bandwidth_bytes", 0) / 1024.0
        elapsed = int(time.monotonic() - self._started_at)
        mm, ss = divmod(elapsed, 60)

        border = "=" * w
        thin = "-" * w
        lines = [
            border,
            self._fit(f"  Unified HTTP/HTTPS Caching Proxy (1212 Live Dashboard)  |  Uptime {mm:02d}:{ss:02d}", w),
            border,
            self._fit(f"  Listen  : {self.listen_addr}  |  Browser : {self.browser_label}", w),
            self._fit(f"  Targets : {self.targets_label}", w),
            thin,
            self._fit(
                f"  Cache Items : {eng.get('items', 0):>4}개 ({used_mb:4.2f}/{max_mb:4.2f}MB)"
                f"  | Evictions : {eng.get('evictions', 0):>4}"
                f"  | Blocked : {rep.get('blocked_requests', 0):>4}",
                w,
            ),
            self._fit(
                f"  Cache HIT   : {rep.get('cache_hits', 0):>4} ({rep.get('hit_ratio_pct', 0.0):5.1f}%)"
                f"     | Cache MISS: {rep.get('cache_misses', 0):>4}"
                f"  | Saved   : {saved_kb:6.1f} KB",
                w,
            ),
            self._fit(
                f"  HTTPS MITM  : {rep.get('https_tls_sessions', 0):>4} sessions"
                f" (HIT {rep.get('https_cache_hits', 0)} / MISS {rep.get('https_cache_misses', 0)})"
                f"  | Tunnel Pass: {rep.get('https_tunnel_sessions', 0):>4}",
                w,
            ),
            self._fit(
                f"  HTTP Pool   : reuse {hp.get('hits', 0):>3} / new {hp.get('misses', 0):<3}"
                f"  | TLS Pool : reuse {tp.get('hits', 0):>3} / new {tp.get('misses', 0):<3}"
                f"  | Threads: {rep.get('active_threads', 0)}/{rep.get('peak_concurrent_threads', 0)}",
                w,
            ),
            thin,
            self._fit("  Recent Activity (터널 통과는 숫자만 집계, --verbose-tunnel 시 로그 표시):", w),
        ]
        with self._log_lock:
            recent = list(self._logs)
        visible = recent[-log_rows:]
        for idx in range(log_rows):
            if idx < len(visible):
                lines.append(self._fit(f"    {visible[idx]}", w, keep_tail=True))
            else:
                lines.append("    (waiting...)" if idx == 0 and not visible else "")
        lines.append(border)
        lines.append(self._fit("  종료하려면 브라우저 창을 닫거나 Ctrl+C 를 누르세요.", w))

        frame = "\033[H" + "\n".join(line + "\033[K" for line in lines) + "\033[J"
        sys.stdout.write(frame)
        sys.stdout.flush()


class ControlServer:
    """Localhost-only JSON-line RPC server for the separate control/stats terminal window."""

    def __init__(self, proxy_server: UnifiedHttpsProxyServer, host: str = "127.0.0.1", port: int = 0):
        self.proxy_server = proxy_server
        self.host = host
        self.port = port
        self._sock: socket.socket | None = None
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self.bound_port: int | None = None

    def start(self) -> int:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.host, self.port))
        srv.listen(16)
        srv.settimeout(0.5)
        self._sock = srv
        self.bound_port = srv.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self.bound_port

    def stop(self) -> None:
        self._stop_event.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass

    def _serve(self) -> None:
        assert self._sock is not None
        while not self._stop_event.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(conn,), daemon=True).start()

    def _handle_client(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(3.0)
            data = bytearray()
            while b"\n" not in data and len(data) < 8192:
                try:
                    chunk = conn.recv(4096)
                except OSError:
                    return
                if not chunk:
                    break
                data.extend(chunk)
            line = bytes(data).split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
            if not line:
                return
            try:
                req = json.loads(line)
            except json.JSONDecodeError:
                resp = {"ok": False, "message": "잘못된 JSON 요청"}
            else:
                resp = self._dispatch(req)
            try:
                conn.sendall((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
            except OSError:
                pass

    def _dispatch(self, req: dict) -> dict:
        cmd = str(req.get("cmd", "")).strip().lower()
        if cmd == "stats":
            return {
                "ok": True,
                "report": self.proxy_server.sync.get_benchmark_report(),
                "blacklist": self.proxy_server.get_blacklist(),
            }
        if cmd == "block":
            ok, msg, bl = self.proxy_server.add_blacklist(str(req.get("domain", "")))
            return {"ok": ok, "message": msg, "blacklist": bl}
        if cmd == "unblock":
            ok, msg, bl = self.proxy_server.remove_blacklist(str(req.get("domain", "")))
            return {"ok": ok, "message": msg, "blacklist": bl}
        if cmd == "clear_cache":
            self.proxy_server.sync.safe_cache_clear()
            return {"ok": True, "message": "LRU 캐시를 초기화했습니다."}
        return {"ok": False, "message": f"알 수 없는 명령: {cmd}"}


def _control_rpc(port: int, payload: dict, timeout: float = 2.0) -> dict:
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall((json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8"))
        buf = bytearray()
        while b"\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf.extend(chunk)
    text = bytes(buf).decode("utf-8", errors="replace").strip()
    return json.loads(text) if text else {"ok": False, "message": "빈 응답"}


def run_control_console(control_port: int) -> None:
    """Separate terminal UI: live cache/performance metrics + real-time blacklist commands."""
    _enable_windows_ansi()
    has_msvcrt = os.name == "nt"
    msvcrt = None
    if has_msvcrt:
        try:
            import msvcrt as _msvcrt

            msvcrt = _msvcrt
        except ImportError:
            has_msvcrt = False

    buf: list[str] = []
    status_msg = "명령 예시: block naver.com | unblock naver.com | clear | quit"
    started_at = time.monotonic()

    if has_msvcrt and msvcrt is not None:
        sys.stdout.write("\033[2J\033[H")
        sys.stdout.flush()

    def _execute_cmd(raw: str) -> bool:
        nonlocal status_msg
        cmdline = raw.strip()
        if not cmdline:
            return True
        parts = cmdline.split()
        verb = parts[0].lower()
        arg = parts[1] if len(parts) > 1 else ""
        if verb in ("quit", "exit", "q"):
            return False
        if verb in ("help", "?"):
            status_msg = "명령: block <도메인> | unblock <도메인> | list | clear | quit"
            return True
        if verb in ("list", "ls"):
            res = _control_rpc(control_port, {"cmd": "stats"})
            bl = res.get("blacklist", [])
            status_msg = f"블랙리스트 ({len(bl)}개): {', '.join(bl) if bl else '(비어 있음)'}"
            return True
        if verb in ("block", "add"):
            if not arg:
                status_msg = "사용법: block <도메인>  (예: block naver.com)"
                return True
            res = _control_rpc(control_port, {"cmd": "block", "domain": arg})
            status_msg = str(res.get("message", ""))
            return True
        if verb in ("unblock", "del", "rm", "remove"):
            if not arg:
                status_msg = "사용법: unblock <도메인>  (예: unblock game.com)"
                return True
            res = _control_rpc(control_port, {"cmd": "unblock", "domain": arg})
            status_msg = str(res.get("message", ""))
            return True
        if verb == "clear":
            res = _control_rpc(control_port, {"cmd": "clear_cache"})
            status_msg = str(res.get("message", ""))
            return True
        status_msg = f"알 수 없는 명령 '{verb}' (help 입력 시 안내)"
        return True

    def _render(snapshot: dict) -> None:
        term = shutil.get_terminal_size((100, 30))
        w = max(60, term.columns - 1)
        rep = snapshot.get("report") or {}
        eng = rep.get("cache_engine_stats") or {}
        hp = rep.get("upstream_http_pool") or {}
        tp = rep.get("upstream_tls_pool") or {}
        bl = snapshot.get("blacklist") or []

        used_bytes = eng.get("bytes_used", 0)
        max_bytes = eng.get("max_bytes", 1) or 1
        used_kb = used_bytes / 1024.0
        max_mb = max_bytes / (1024 * 1024)
        used_pct = (used_bytes / max_bytes) * 100.0
        saved_kb = rep.get("saved_bandwidth_bytes", 0) / 1024.0
        elapsed = int(time.monotonic() - started_at)
        mm, ss = divmod(elapsed, 60)

        border = "=" * w
        thin = "-" * w
        lines = [
            border,
            LiveDashboard._fit(
                f"  Proxy Performance & Blacklist Control Console (1212v2)  |  Uptime {mm:02d}:{ss:02d}",
                w,
            ),
            border,
            LiveDashboard._fit(
                f"  Cache Storage : {eng.get('items', 0):>4}개  |  {used_kb:8.1f} KB / {max_mb:5.2f} MB ({used_pct:4.1f}%)"
                f"  |  Evictions: {eng.get('evictions', 0)}",
                w,
            ),
            LiveDashboard._fit(
                f"  Cache Perf    : HIT {rep.get('cache_hits', 0):>4} ({rep.get('hit_ratio_pct', 0.0):5.1f}%)"
                f"  |  MISS {rep.get('cache_misses', 0):>4}  |  Saved: {saved_kb:7.1f} KB",
                w,
            ),
            LiveDashboard._fit(
                f"  Latency (avg) : HIT {rep.get('avg_hit_latency_ms', 0.0):6.2f} ms"
                f"  |  MISS {rep.get('avg_miss_latency_ms', 0.0):7.2f} ms"
                f"  |  Speedup: {rep.get('cache_speedup_factor', 0.0):5.1f}x",
                w,
            ),
            LiveDashboard._fit(
                f"  HTTPS / Pool  : MITM {rep.get('https_tls_sessions', 0)} (HIT {rep.get('https_cache_hits', 0)} / MISS {rep.get('https_cache_misses', 0)})"
                f"  |  Tunnel {rep.get('https_tunnel_sessions', 0)}"
                f"  |  Pool(H/T): {hp.get('hits', 0)}/{tp.get('hits', 0)}",
                w,
            ),
            LiveDashboard._fit(
                f"  Blocked Count : {rep.get('blocked_requests', 0):>4}건"
                f"  |  Threads: active {rep.get('active_threads', 0)} / peak {rep.get('peak_concurrent_threads', 0)}",
                w,
            ),
            thin,
            LiveDashboard._fit(f"  Blacklist ({len(bl)}개):", w),
        ]
        if bl:
            for item in bl[: max(3, term.lines - 18)]:
                lines.append(LiveDashboard._fit(f"    - {item}", w))
            if len(bl) > max(3, term.lines - 18):
                lines.append(f"    ... (+{len(bl) - max(3, term.lines - 18)} more)")
        else:
            lines.append("    (차단 도메인 없음)")
        lines.extend([
            thin,
            LiveDashboard._fit(f"  [안내] {status_msg}", w),
            border,
            f"  Command > {''.join(buf)}",
        ])
        frame = "\033[H" + "\n".join(line + "\033[K" for line in lines[:-1]) + "\n" + lines[-1] + "\033[K\033[J"
        sys.stdout.write(frame)
        sys.stdout.flush()

    if not has_msvcrt or msvcrt is None:
        while True:
            try:
                snap = _control_rpc(control_port, {"cmd": "stats"})
            except OSError:
                break
            _render(snap)
            try:
                line = input()
            except EOFError:
                break
            if not _execute_cmd(line):
                break
        return

    last_refresh = 0.0
    try:
        while True:
            now = time.monotonic()
            dirty = False
            while msvcrt.kbhit():
                ch = msvcrt.getwch()
                if ch in ("\r", "\n"):
                    cmdline = "".join(buf)
                    buf.clear()
                    try:
                        keep = _execute_cmd(cmdline)
                    except OSError:
                        return
                    if not keep:
                        return
                    dirty = True
                elif ch == "\x08":
                    if buf:
                        buf.pop()
                        dirty = True
                elif ch == "\x03":
                    return
                elif ch in ("\x00", "\xe0"):
                    if msvcrt.kbhit():
                        msvcrt.getwch()
                elif ch >= " ":
                    buf.append(ch)
                    dirty = True

            if dirty or (now - last_refresh) >= 0.4:
                try:
                    snap = _control_rpc(control_port, {"cmd": "stats"})
                except OSError:
                    break
                _render(snap)
                last_refresh = now
            time.sleep(0.05)
    except KeyboardInterrupt:
        pass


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
    parser.add_argument(
        "--no-upstream-pool",
        action="store_true",
        help="Disable upstream HTTP/TLS Keep-Alive connection pooling (use Connection: close)",
    )
    parser.add_argument("--url", default="", help="Initial URL to open in browser")
    parser.add_argument(
        "--browser",
        default="",
        help="Browser to launch (chrome, edge, brave, chromium, auto, none; prompts if omitted)",
    )
    parser.add_argument("--no-browser", action="store_true", help="Do not auto-launch browser window")
    parser.add_argument(
        "--keep-browser-cache",
        action="store_true",
        help="Keep Chromium built-in disk/media cache enabled (default disables it so proxy cache hits show clearly)",
    )
    parser.add_argument("--install-ca", action="store_true", help="Generate/ensure Root CA and install into OS Trusted Root store")
    parser.add_argument("--uninstall-ca", action="store_true", help="Remove Root CA from OS Trusted Root store")
    parser.add_argument("--quiet", action="store_true", help="Suppress per-request logs")
    parser.add_argument(
        "--no-control-console",
        action="store_true",
        help="Do not open the separate performance & blacklist control terminal window",
    )
    parser.add_argument(
        "--control-console",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--control-port",
        type=int,
        default=0,
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--verbose-tunnel",
        action="store_true",
        help="Also show non-target [HTTPS TUNNEL] entries in activity logs",
    )
    parser.add_argument(
        "--agent-interval",
        type=float,
        default=30.0,
        help="Seconds between cache-tuning agent rounds while running (default: 30, 0 = off)",
    )
    parser.add_argument("--save-report", default=None, help="Save final benchmark & policy report JSON to path")
    parser.add_argument("--self-test", action="store_true", help="Run Role 2, Role 3, and Unified 4-Role self-tests")
    args = parser.parse_args()

    if args.control_console:
        run_control_console(args.control_port)
        return

    if args.self_test:
        sys.exit(0 if run_all_self_tests() else 1)

    _load_dotenv_file()
    openssl_mode = enable_wsl_openssl_bridge()
    _configure_runtime_cert_dir()

    if args.uninstall_ca:
        ok, msg = uninstall_root_ca(pki.CA_NAME)
        print(f"[CA] 제거 {'성공' if ok else '실패'}: {msg or pki.CA_NAME}")
        sys.exit(0 if ok else 1)

    if args.install_ca:
        ca_cert_path = pki.ensure_ca()
        ok, msg = install_root_ca(ca_cert_path)
        print(f"[CA] 등록 {'성공' if ok else '실패'}: {ca_cert_path}" + (f"\n{msg}" if msg else ""))
        sys.exit(0 if ok else 1)

    is_tty = bool(sys.stdin and sys.stdin.isatty())
    enable_https_cache = not args.no_https_cache
    ca_cert_path = None
    ca_trusted = None
    if enable_https_cache:
        ca_cert_path = pki.ensure_ca()
        ca_trusted = ensure_root_ca_trusted(ca_cert_path, interactive=is_tty)

    start_url = args.url or (
        "https://docs.python.org/3/" if enable_https_cache else DEFAULT_START_URL
    )

    selected_browser = None
    skip_browser = args.no_browser or args.browser.strip().lower() in ("none", "off", "no")
    if not skip_browser:
        browsers = find_installed_browsers()
        selected_browser = select_browser_interactive(
            browsers,
            requested=args.browser,
            interactive=is_tty,
        )
        if not browsers:
            print("[브라우저] 실행 가능한 Chromium 계열 브라우저를 찾지 못해 프록시만 실행합니다.")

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
        enable_upstream_pool=not args.no_upstream_pool,
        prevent_browser_cache=not args.keep_browser_cache,
    )

    srv_thread = threading.Thread(target=server.start_server, daemon=True)
    srv_thread.start()
    bound_port = server.wait_until_ready()

    print(f"Unified Proxy listening on http://{args.host}:{bound_port}")
    print(f"OpenSSL Backend : {openssl_mode}")
    if enable_https_cache and server.sync.policy_obj is not None:
        print(f"HTTPS Targets   : {', '.join(server.sync.policy_obj.domains.targets)}")
        trust_note = "trusted in OS store" if ca_trusted is True else "NOT trusted in OS store yet"
        print(f"Root CA Cert    : {ca_cert_path} ({trust_note})")
    else:
        print("HTTPS Targets   : DISABLED (all HTTPS traffic uses blind CONNECT tunnel)")

    solar_model = os.environ.get("UPSTAGE_MODEL") or "solar-pro4"
    if os.environ.get("UPSTAGE_API_KEY"):
        print(f"Solar Agent     : ENABLED (model: {solar_model})")
    else:
        print("Solar Agent     : LOCAL FALLBACK (UPSTAGE_API_KEY not set)")

    server.show_tunnel_logs = bool(args.verbose_tunnel)

    tuning_agent = None
    if args.agent_interval > 0 and not args.no_cache:
        tuning_agent = role_d_concurrency.CacheTuningAgent(
            server=server, model=solar_model, interval_sec=args.agent_interval
        )
        tuning_agent.start()
        print(f"Cache Tuning    : every {args.agent_interval:g}s ({'Solar' if tuning_agent.api_key else 'rule'})")

    control_server = ControlServer(server)
    control_port = control_server.start()
    control_proc = None
    if os.name == "nt" and not args.quiet and not args.no_control_console:
        try:
            control_cmd = (
                [sys.executable, "--control-console", "--control-port", str(control_port)]
                if getattr(sys, "frozen", False)
                else [
                    sys.executable,
                    os.path.abspath(__file__),
                    "--control-console",
                    "--control-port",
                    str(control_port),
                ]
            )
            control_proc = subprocess.Popen(
                control_cmd,
                creationflags=subprocess.CREATE_NEW_CONSOLE,
            )
            print(f"Control Console : launched in new terminal window (RPC port {control_port})")
        except OSError as exc:
            print(f"Control Console : failed to launch ({exc})")

    browser_proc = None
    browser_profile_dir = None
    browser_name = selected_browser["name"] if selected_browser else "Browser"
    if selected_browser is not None:
        browser_path, browser_proc, browser_profile_dir = launch_browser(
            selected_browser,
            args.host,
            bound_port,
            start_url,
            disable_browser_cache=not args.keep_browser_cache,
        )
        if browser_path:
            print(f"{browser_name} launched -> {start_url}")
            print(f"Close the {browser_name} window (or press Ctrl+C) to stop the proxy.")
        else:
            print(f"{browser_name} executable not found; proxy server is still running.")

    if control_proc is not None and bool(sys.stdout and sys.stdout.isatty()):
        _minimize_console_window()

    shutdown_reason = "Shutting down..."
    try:
        while srv_thread.is_alive() and not server._stop_event.is_set():
            if browser_proc is not None and browser_proc.poll() is not None:
                shutdown_reason = f"{browser_name} window closed. Shutting down..."
                break
            time.sleep(0.3)
    except KeyboardInterrupt:
        pass
    finally:
        if tuning_agent is not None:
            tuning_agent.stop()
        control_server.stop()
        if control_proc is not None and control_proc.poll() is None:
            try:
                if os.name == "nt":
                    subprocess.run(
                        ["taskkill", "/F", "/T", "/PID", str(control_proc.pid)],
                        capture_output=True,
                    )
                else:
                    control_proc.terminate()
            except OSError:
                pass
        server.stop()
        if not args.quiet and bool(sys.stdout and sys.stdout.isatty()):
            _clear_console_screen()
            _restore_and_focus_console_window()
        print(f"{shutdown_reason}\n", flush=True)
        report = server.sync.get_benchmark_report()
        if tuning_agent is not None:
            report["agent_history"] = list(tuning_agent.history)
        report_json = json.dumps(report, indent=2, ensure_ascii=False)
        print(report_json, flush=True)
        if args.save_report:
            out_dir = os.path.dirname(os.path.abspath(args.save_report))
            if out_dir:
                os.makedirs(out_dir, exist_ok=True)
            with open(args.save_report, "w", encoding="utf-8") as fp:
                fp.write(report_json + "\n")
            print(f"Saved report -> {args.save_report}", flush=True)
        print("\n[Upstage Solar Agent Diagnosis] 분석 중... (잠시 기다려 주세요)", flush=True)
        try:
            agent_res = role_d_concurrency.SolarProxyAgent(server=server, model=solar_model).run()
            print(f"Mode: {agent_res.get('mode')} | Tools: {agent_res.get('tool_calls')}", flush=True)
            print(agent_res.get("summary", ""), flush=True)
        except Exception as exc:
            print(f"Solar Agent 진단 호출 실패 (로컬 폴백 대체): {exc}", flush=True)
            print(
                role_d_concurrency.SolarProxyAgent(
                    server=server, api_key="", model=solar_model
                ).run().get("summary", ""),
                flush=True,
            )
        if browser_profile_dir:
            shutil.rmtree(browser_profile_dir, ignore_errors=True)
        if getattr(sys, "frozen", False) and bool(sys.stdin and sys.stdin.isatty()):
            print("\n" + "=" * 68, flush=True)
            try:
                input("분석이 완료되었습니다. 창을 닫으려면 Enter를 누르세요...")
            except EOFError:
                pass


if __name__ == "__main__":
    try:
        main()
    except Exception as _fatal_exc:
        import traceback
        traceback.print_exc()
        if getattr(sys, "frozen", False) and bool(sys.stdin and sys.stdin.isatty()):
            try:
                input("\n오류가 발생했습니다. 창을 닫으려면 Enter를 누르세요...")
            except EOFError:
                pass
        sys.exit(1)
