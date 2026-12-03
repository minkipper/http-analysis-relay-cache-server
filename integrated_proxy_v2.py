#!/usr/bin/env python3
"""
Updated 4-Role Integrated HTTP Relay Cache Server (v2):
  - Role A (proxy.py): recv_request, build_upstream_request, send_error, tunnel
  - Role B (http_parser.py): parse_http_request, BLACKLIST
  - Role C (lru_cache.py): LRUCache, is_cacheable, key_from_url
  - Role D (role_d_concurrency.py): MultiThreadedProxyServer, forward_to_origin

Includes Chrome-close auto-shutdown, per-run isolated temp Chrome profile cleanup,
--proxy-bypass-list=<-loopback>, .env loading, and cross-version compatibility.
"""

import argparse
import inspect
import json
import os
import shutil
import subprocess
import tempfile
import threading
import time

import http_parser
import lru_cache
import pki
import proxy
import role_d_concurrency
import tls_session

DEFAULT_START_URL = "http://example.com"


def _load_dotenv_file(env_path: str = None) -> bool:
    """Load environment variables from .env without overriding existing env vars."""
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
) -> list:
    """Build Chrome CLI arguments forcing HTTP and HTTPS traffic through the local proxy."""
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


def launch_chrome(
    proxy_host: str,
    proxy_port: int,
    start_url: str = DEFAULT_START_URL,
):
    """Launch an isolated Chrome window configured to use the proxy server."""
    chrome_path = find_chrome_executable()
    if not chrome_path:
        return None, None, None

    profile_dir = tempfile.mkdtemp(prefix=f"http_proxy_chrome_{proxy_port}_")
    cmd = build_chrome_command(chrome_path, proxy_host, proxy_port, start_url, profile_dir)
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
    mitm_hosts: str = "",
) -> role_d_concurrency.MultiThreadedProxyServer:
    """Create a MultiThreadedProxyServer explicitly wired to the 4 teammate modules."""
    if not role_d_concurrency._HAS_ROLE_A_PROXY:
        raise RuntimeError("역할 A 모듈(proxy.py)이 연결되지 않았습니다.")

    cache_engine = lru_cache.LRUCache(
        max_bytes=max_bytes,
        max_item_bytes=max_item_bytes,
    )

    init_params = inspect.signature(
        role_d_concurrency.MultiThreadedProxyServer.__init__
    ).parameters

    kwargs = {
        "host": host,
        "port": port,
        "cache_max_bytes": max_bytes,
        "cache_max_item_bytes": max_item_bytes,
        "max_threads": max_threads,
        "single_threaded": single_threaded,
        "disable_cache": disable_cache,
        "parser_fn": http_parser.parse_http_request,
        "forward_fn": role_d_concurrency.forward_to_origin,
        "cache_engine": cache_engine,
        "is_cacheable_fn": lru_cache.is_cacheable,
        "key_from_url_fn": lru_cache.key_from_url,
        "recv_fn": proxy.recv_request,
        "send_error_fn": proxy.send_error,
    }
    if "verbose" in init_params:
        kwargs["verbose"] = verbose
    if "tunnel_fn" in init_params and hasattr(proxy, "tunnel"):
        kwargs["tunnel_fn"] = proxy.tunnel
    if "make_key_fn" in init_params and hasattr(lru_cache, "make_key"):
        kwargs["make_key_fn"] = lru_cache.make_key
    # Role ② (tls_session.py): decrypt and cache HTTPS only for these domains, tunnel every other HTTPS site
    if mitm_hosts and "mitm_session" in init_params:
        kwargs["mitm_session"] = tls_session.MitmSession(
            tls_session.parse_targets(mitm_hosts), verbose=verbose
        )

    return role_d_concurrency.MultiThreadedProxyServer(**kwargs)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Updated 4-Role Integrated HTTP Relay Cache Server (v2)"
    )
    parser.add_argument(
        "--host",
        default=proxy.LISTEN_HOST,
        help=f"Listen host (default: {proxy.LISTEN_HOST})",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=proxy.LISTEN_PORT,
        help=f"Listen port (default: {proxy.LISTEN_PORT})",
    )
    parser.add_argument(
        "--max-bytes",
        type=int,
        default=10 * 1024 * 1024,
        help="LRU max bytes (default: 10MB)",
    )
    parser.add_argument(
        "--max-item-bytes",
        type=int,
        default=None,
        help="LRU max single item bytes",
    )
    parser.add_argument(
        "--max-threads",
        type=int,
        default=64,
        help="Max concurrent worker threads (default: 64)",
    )
    parser.add_argument(
        "--single-thread",
        action="store_true",
        help="Run sequentially in single-thread mode",
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Disable LRU cache",
    )
    parser.add_argument(
        "--url",
        default=DEFAULT_START_URL,
        help=f"Initial URL to open in Chrome (default: {DEFAULT_START_URL})",
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not auto-launch Chrome window",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress per-request cache/tunnel logs",
    )
    parser.add_argument(
        "--mitm",
        default="",
        help="Comma-separated HTTPS domains to decrypt and cache, e.g. example.com,.wikipedia.org "
        "(a leading dot includes subdomains; requires trusting certs/ca.crt, see docs/CA_GUIDE.md)",
    )
    args = parser.parse_args()

    _load_dotenv_file()

    server = build_integrated_server(
        host=args.host,
        port=args.port,
        max_bytes=args.max_bytes,
        max_item_bytes=args.max_item_bytes,
        max_threads=args.max_threads,
        single_threaded=args.single_thread,
        disable_cache=args.no_cache,
        verbose=not args.quiet,
        mitm_hosts=args.mitm,
    )

    srv_thread = threading.Thread(target=server.start_server, daemon=True)
    srv_thread.start()
    bound_port = server.wait_until_ready()

    print(
        f"Proxy listening on http://{args.host}:{bound_port} "
        "(wired: proxy.py + http_parser.py + lru_cache.py + role_d_concurrency.py)"
    )
    if args.mitm:
        targets = ", ".join(sorted(tls_session.parse_targets(args.mitm)))
        print(f"HTTPS MITM cache: {targets} (other HTTPS sites: tunnel)")
        print(f"  trust this CA in the browser first: {pki.ensure_ca()}  (docs/CA_GUIDE.md)")
    solar_model = os.environ.get("UPSTAGE_MODEL") or "solar-pro4"
    if os.environ.get("UPSTAGE_API_KEY"):
        print(f"Upstage Solar Agent: ENABLED (model: {solar_model})")
    else:
        print("Upstage Solar Agent: LOCAL FALLBACK (UPSTAGE_API_KEY not set)")

    chrome_proc = None
    chrome_profile_dir = None
    if not args.no_browser:
        chrome_path, chrome_proc, chrome_profile_dir = launch_chrome(args.host, bound_port, args.url)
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
        print(
            json.dumps(
                server.sync.get_benchmark_report(),
                indent=2,
                ensure_ascii=False,
            )
        )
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
