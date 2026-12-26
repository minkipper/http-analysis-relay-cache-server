#!/usr/bin/env python3
"""
Reproducible measurements for the caching proxy (Python standard library only).

    python3 bench/measure.py              # load + page + crowd
    python3 bench/measure.py load         # latency distribution at several request rates
    python3 bench/measure.py page         # full page load over a long-RTT path
    python3 bench/measure.py page --url http://example.org/   # same, against a real HTTP site
    python3 bench/measure.py crowd        # many users asking for the same new file at once

Every run writes raw samples, per-run summaries and the environment to
data/measurements/<timestamp>/. The full default run takes about 17 minutes;
add --reps 1 for a quick check.

How it measures
- The origin, the proxy and this client are separate processes on one machine.
  The proxy is started through its normal command line, with a cold cache each run.
- The local origin emulates distance by sleeping one RTT when a connection opens
  (TCP handshake) and one RTT per request. In `crowd` all bodies also share one
  emulated link, so they are sent one after another. Packet loss and TCP slow start
  are NOT emulated, and `load` and `page` have no bandwidth limit.
- `load` is open-loop: requests are sent on a fixed schedule and latency counts from
  the scheduled time, so queueing delay under overload is not hidden.
- In `load`, every client request opens a new connection, in every condition. In `page`,
  each worker keeps its connection open when the server allows it, like a browser.
- Conditions are run in a shuffled order inside each repetition, so slow drift of
  the machine does not favour one condition.
"""

import argparse
import csv
import gzip
import hashlib
import html.parser
import http.client
import http.server
import json
import os
import platform
import queue
import random
import socket
import statistics
import subprocess
import sys
import threading
import time
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROXY = ROOT / "src" / "integrated_https_proxy.py"
HOST = "127.0.0.1"
USER_AGENT = "cache-proxy-bench/1.0"
TIMEOUT = 10.0
BROWSER_CONNECTIONS = 6  # connections per host used by common browsers

# Proxy flags per condition. None = no proxy.
CONDITIONS = {
    "direct": None,
    "proxy_plain": ["--no-cache", "--no-upstream-pool"],
    "proxy_pool": ["--no-cache"],
    "proxy_pool_cache": [],
}


# ---------------------------------------------------------------- local origin
class Origin(http.server.ThreadingHTTPServer):
    request_queue_size = 1024
    daemon_threads = True
    rtt = 0.0
    assets = 0
    size = 0
    link_mbps = 0.0  # 0 = unlimited
    link = threading.Lock()
    lock = threading.Lock()
    counts = {"requests": 0, "connections": 0}


class OriginHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def log_message(self, *args):
        pass

    def handle_one_request(self):
        self.first = not hasattr(self, "first")
        super().handle_one_request()

    def do_GET(self):
        server = self.server
        if self.path == "/__counts":
            with server.lock:
                body = json.dumps(server.counts).encode()
            return self.reply(body, "application/json")
        with server.lock:
            server.counts["requests"] += 1
            server.counts["connections"] += self.first
        time.sleep(server.rtt * (2 if self.first else 1))
        if self.path == "/":
            tags = "".join(f'<img src="/asset/{i}.png">' for i in range(server.assets))
            return self.reply(f"<html><body>{tags}</body></html>".encode(), "text/html")
        if server.link_mbps:
            with server.link:
                time.sleep(server.size * 8 / (server.link_mbps * 1e6))
        return self.reply(b"x" * server.size, "image/png")

    def reply(self, body, content_type):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "public, max-age=3600")
        self.end_headers()
        self.wfile.write(body)


def serve_origin(rtt_ms, assets, size, link_mbps):
    server = Origin((HOST, 0), OriginHandler)
    server.rtt, server.assets, server.size, server.link_mbps = rtt_ms / 1000, assets, size, link_mbps
    print(server.server_address[1], flush=True)
    server.serve_forever()


# ------------------------------------------------------------------- processes
def start_origin(rtt_ms, assets, size, link_mbps=0):
    proc = subprocess.Popen(
        [sys.executable, __file__, "_origin", str(rtt_ms), str(assets), str(size), str(link_mbps)],
        stdout=subprocess.PIPE,
        text=True,
    )
    return proc, int(proc.stdout.readline())


def start_proxy(flags, https=False):
    with socket.socket() as probe:
        probe.bind((HOST, 0))
        port = probe.getsockname()[1]
    proc = subprocess.Popen(
        [sys.executable, str(PROXY), "--port", str(port), "--no-browser", "--no-control-console",
         "--quiet", "--agent-interval", "0",
         # The local origin is a loopback address, which the proxy refuses by default.
         *([] if https else ["--no-https-cache", "--allow-private-targets"]), *flags],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env={**os.environ, "UPSTAGE_API_KEY": ""},  # never call Solar while measuring
    )
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline and proc.poll() is None:
        try:
            socket.create_connection((HOST, port), timeout=0.2).close()
            return proc, port
        except OSError:
            time.sleep(0.05)
    stop(proc)
    raise RuntimeError("proxy did not start")


def stop(proc):
    # terminate(), not Ctrl+C: skips the proxy's end-of-run Solar diagnosis.
    if proc is not None:
        proc.terminate()
        proc.wait()
        if proc.stdout:
            proc.stdout.close()


def origin_counts(port):
    conn = http.client.HTTPConnection(HOST, port, timeout=TIMEOUT)
    conn.request("GET", "/__counts")
    counts = json.loads(conn.getresponse().read())
    conn.close()
    return counts


# ----------------------------------------------------------------- experiment 1
def fetch_once(address, target, host_header):
    """One GET on a new connection. Returns the body length, or raises OSError/ValueError."""
    with socket.create_connection(address, timeout=TIMEOUT) as sock:
        sock.sendall(
            f"GET {target} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: {USER_AGENT}\r\n"
            "Connection: close\r\n\r\n".encode()
        )
        response = http.client.HTTPResponse(sock)
        response.begin()
        body = response.read()
        response.close()
        if response.status != 200:
            raise ValueError(f"status {response.status}")
        return len(body)


def run_rate(address, prefix, host_header, rate, args, seed):
    """Sends rate*duration requests on schedule; returns [(scheduled_s, latency_ms, error)]."""
    total = int(rate * args.duration)
    weights = [1 / (rank + 1) for rank in range(args.objects)]  # Zipf-like popularity
    keys = random.Random(seed).choices(range(args.objects), weights, k=total)
    jobs, samples = queue.SimpleQueue(), []
    start = time.perf_counter() + 0.2

    def worker():
        while True:
            job = jobs.get()
            if job is None:
                return
            due, key = job
            error = ""
            try:
                if fetch_once(address, f"{prefix}/asset/{key}.png", host_header) != args.size:
                    error = "short body"
            except (OSError, ValueError, http.client.HTTPException) as exc:
                error = str(exc) or type(exc).__name__
            samples.append((due, (time.perf_counter() - start - due) * 1000, error))

    workers = [threading.Thread(target=worker, daemon=True) for _ in range(args.clients)]
    for thread in workers:
        thread.start()
    for i, key in enumerate(keys):
        due = i / rate
        delay = start + due - time.perf_counter()
        if delay > 0:
            time.sleep(delay)
        jobs.put((due, key))
    for _ in workers:
        jobs.put(None)
    for thread in workers:
        thread.join()
    return samples


def percentile(values, pct):
    ordered = sorted(values)
    rank = pct / 100 * (len(ordered) - 1)
    low = int(rank)
    high = min(low + 1, len(ordered) - 1)
    return ordered[low] + (ordered[high] - ordered[low]) * (rank - low)


def measure_load(args, out):
    runs = []
    with gzip.open(out / "load_samples.csv.gz", "wt", newline="") as fp:
        raw = csv.writer(fp)
        raw.writerow(["rep", "condition", "rate_rps", "scheduled_s", "latency_ms", "error"])
        for rep in range(1, args.reps + 1):
            plan = [(cond, rate) for cond in CONDITIONS for rate in args.rates]
            random.Random(rep).shuffle(plan)
            for cond, rate in plan:
                origin = proxy = None
                try:
                    origin, origin_port = start_origin(args.rtt_ms, 0, args.size)
                    host = f"{HOST}:{origin_port}"
                    address, prefix = (HOST, origin_port), ""
                    if CONDITIONS[cond] is not None:
                        proxy, proxy_port = start_proxy(CONDITIONS[cond])
                        address, prefix = (HOST, proxy_port), f"http://{host}"
                    # Same seed for every condition: all of them get the same request sequence.
                    samples = run_rate(address, prefix, host, rate, args, seed=rep)
                    counts = origin_counts(origin_port)
                finally:
                    stop(proxy)
                    stop(origin)
                raw.writerows([rep, cond, rate, f"{d:.4f}", f"{ms:.3f}", err] for d, ms, err in samples)
                good = [ms for _, ms, err in samples if not err]
                finished = max(due + ms / 1000 for due, ms, _ in samples)
                runs.append({
                    "rep": rep, "condition": cond, "rate_rps": rate, "sent": len(samples),
                    "p50_ms": round(percentile(good, 50), 2) if good else "",
                    "p95_ms": round(percentile(good, 95), 2) if good else "",
                    "p99_ms": round(percentile(good, 99), 2) if good else "",
                    "throughput_rps": round(len(good) / finished, 1),
                    "loss_pct": round(100 * (1 - len(good) / len(samples)), 2),
                    "origin_requests": counts["requests"],
                    "origin_connections": counts["connections"],
                })
                print("  load", runs[-1], flush=True)
    write_csv(out / "load_runs.csv", runs)
    return summarize(runs, ["condition", "rate_rps"],
                     ["p50_ms", "p95_ms", "p99_ms", "throughput_rps", "loss_pct",
                      "origin_requests", "origin_connections"])


# ----------------------------------------------------------------- experiment 2
class AssetParser(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in ("img", "script"):
            self.links.append(attrs.get("src"))
        elif tag == "link" and "stylesheet" in (attrs.get("rel") or "").lower():
            self.links.append(attrs.get("href"))


class Fetcher:
    """Keep-alive client for one worker, talking to the site directly or through the proxy."""

    def __init__(self, site, proxy_port):
        self.site, self.via_proxy = site, proxy_port is not None
        host, port = (HOST, proxy_port) if self.via_proxy else (site.hostname, site.port or 80)
        self.conn = http.client.HTTPConnection(host, port, timeout=30)

    def get(self, path):
        target = f"http://{self.site.netloc}{path}" if self.via_proxy else path
        headers = {"Host": self.site.netloc, "User-Agent": USER_AGENT}
        for attempt in (1, 2):
            try:
                self.conn.request("GET", target, headers=headers)
                response = self.conn.getresponse()
                return response.status, response.read()
            except (http.client.HTTPException, OSError):
                self.conn.close()
                if attempt == 2:  # one retry: a kept-alive connection may have been closed
                    raise


def load_page(site, proxy_port):
    """Loads the HTML and its same-host assets over six connections, like a browser."""
    start = time.perf_counter()
    first = Fetcher(site, proxy_port)
    status, body = first.get(site.path or "/")
    if status != 200:
        raise SystemExit(f"{site.geturl()} answered {status}; choose a site that allows scripted access.")
    parser = AssetParser()
    parser.feed(body.decode("utf-8", "replace"))
    paths = queue.SimpleQueue()
    wanted = set()
    for link in filter(None, parser.links):
        url = urllib.parse.urlsplit(urllib.parse.urljoin(site.geturl(), link))
        path = urllib.parse.quote(url.path, safe="/%") + (f"?{url.query}" if url.query else "")
        if url.scheme == "http" and url.netloc == site.netloc and path not in wanted:
            wanted.add(path)
            paths.put(path)
    sizes, failures = [len(body)], []

    def worker(fetcher):
        try:
            while True:
                path = paths.get_nowait()
                try:
                    code, data = fetcher.get(path)
                    sizes.append(len(data))
                    if code != 200:
                        failures.append(path)
                except (http.client.HTTPException, OSError):
                    failures.append(path)
        except queue.Empty:
            fetcher.conn.close()

    fetchers = [first] + [Fetcher(site, proxy_port) for _ in range(BROWSER_CONNECTIONS - 1)]
    threads = [threading.Thread(target=worker, args=(fetcher,)) for fetcher in fetchers]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return {
        "load_s": round(time.perf_counter() - start, 3),
        "resources": len(wanted) + 1,
        "bytes": sum(sizes),
        "failed": len(failures),
    }


def time_phases(site):
    """Splits one direct HTML request into DNS, connect, server wait and download (ms)."""
    marks = [time.perf_counter()]
    address = socket.getaddrinfo(site.hostname, site.port or 80, type=socket.SOCK_STREAM)[0][4]
    marks.append(time.perf_counter())
    with socket.create_connection(address[:2], timeout=30) as sock:
        marks.append(time.perf_counter())
        sock.sendall(
            f"GET {site.path or '/'} HTTP/1.1\r\nHost: {site.netloc}\r\n"
            f"User-Agent: {USER_AGENT}\r\nConnection: close\r\n\r\n".encode()
        )
        sock.recv(1)
        marks.append(time.perf_counter())
        while sock.recv(65536):
            pass
        marks.append(time.perf_counter())
    names = ["dns_ms", "connect_ms", "wait_ms", "download_ms"]
    return {name: round((b - a) * 1000, 2) for name, a, b in zip(names, marks, marks[1:])}


def measure_page(args, out):
    runs, phases = [], []
    for rep in range(1, args.reps + 1):
        plan = list(CONDITIONS)
        random.Random(rep).shuffle(plan)
        for cond in plan:
            origin = proxy = proxy_port = None
            try:
                if args.url:
                    site = urllib.parse.urlsplit(args.url)
                else:
                    origin, origin_port = start_origin(args.page_rtt_ms, args.page_assets, args.page_size)
                    site = urllib.parse.urlsplit(f"http://{HOST}:{origin_port}/")
                if CONDITIONS[cond] is not None:
                    proxy, proxy_port = start_proxy(CONDITIONS[cond])
                elif args.url:
                    phases.append({"rep": rep, **time_phases(site)})
                # With the cache on, load twice: first visit (cold), then a repeat visit (warm).
                visits = ["cold", "warm"] if cond == "proxy_pool_cache" else ["-"]
                for visit in visits:
                    runs.append({"rep": rep, "condition": cond, "visit": visit, **load_page(site, proxy_port)})
                    print("  page", runs[-1], flush=True)
            finally:
                stop(proxy)
                stop(origin)
            if args.url:
                time.sleep(2)  # be gentle with a site that is not ours
    write_csv(out / "page_runs.csv", runs)
    if phases:
        write_csv(out / "page_phases.csv", phases)
    return summarize(runs, ["condition", "visit"], ["load_s", "resources", "bytes", "failed"])


# ----------------------------------------------------------------- experiment 3
CROWD_CONDITIONS = {
    "direct": None,
    "proxy_no_coalesce": ["--no-coalesce"],
    "proxy_coalesce": [],
}


def rush(users, address, target, host_header, size):
    """All users request the same file at the same moment; returns [(latency_ms, error)]."""
    barrier, results = threading.Barrier(users), []

    def user():
        barrier.wait()
        start, error = time.perf_counter(), ""
        try:
            if fetch_once(address, target, host_header) != size:
                error = "short body"
        except (OSError, ValueError, http.client.HTTPException) as exc:
            error = str(exc) or type(exc).__name__
        results.append(((time.perf_counter() - start) * 1000, error))

    threads = [threading.Thread(target=user) for _ in range(users)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return results


def measure_crowd(args, out):
    runs, raw = [], []
    for rep in range(1, args.reps + 1):
        plan = [(cond, users) for cond in CROWD_CONDITIONS for users in args.users]
        random.Random(rep).shuffle(plan)
        for cond, users in plan:
            origin = proxy = None
            try:
                origin, origin_port = start_origin(args.rtt_ms, 0, args.crowd_size, args.link_mbps)
                host = f"{HOST}:{origin_port}"
                address, target = (HOST, origin_port), "/asset/new.png"
                visits = ["-"]
                if CROWD_CONDITIONS[cond] is not None:
                    proxy, proxy_port = start_proxy(CROWD_CONDITIONS[cond])
                    address, target = (HOST, proxy_port), f"http://{host}{target}"
                    visits = ["cold", "warm"]
                before = 0
                for visit in visits:
                    results = rush(users, address, target, host, args.crowd_size)
                    total = origin_counts(origin_port)["requests"]
                    good = [ms for ms, error in results if not error]
                    raw += [{"rep": rep, "condition": cond, "visit": visit, "users": users,
                             "latency_ms": round(ms, 3), "error": error} for ms, error in results]
                    runs.append({
                        "rep": rep, "condition": cond, "visit": visit, "users": users,
                        "p50_ms": round(percentile(good, 50), 2) if good else "",
                        "p95_ms": round(percentile(good, 95), 2) if good else "",
                        "failed": users - len(good), "origin_requests": total - before,
                    })
                    before = total
                    print("  crowd", runs[-1], flush=True)
            finally:
                stop(proxy)
                stop(origin)
    write_csv(out / "crowd_runs.csv", runs)
    write_csv(out / "crowd_samples.csv", raw)
    return summarize(runs, ["condition", "visit", "users"], ["p50_ms", "p95_ms", "failed", "origin_requests"])


# --------------------------------------------------------------------- reporting
def write_csv(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as fp:
        writer = csv.DictWriter(fp, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def summarize(runs, keys, metrics):
    """Median across repetitions, with min and max so overlapping conditions are visible."""
    groups = {}
    for run in runs:
        groups.setdefault(tuple(run[key] for key in keys), []).append(run)
    rows = []
    for group in sorted(groups):
        row = dict(zip(keys, group), reps=len(groups[group]))
        for metric in metrics:
            values = [run[metric] for run in groups[group] if run[metric] != ""]
            row[metric] = (
                {"median": round(statistics.median(values), 3), "min": min(values), "max": max(values)}
                if values else None
            )
        rows.append(row)
    return rows


def source_hash():
    """Identifies the measured code even when it is not committed yet."""
    digest = hashlib.sha256()
    for path in sorted(PROXY.parent.glob("*.py")):
        digest.update(path.name.encode() + path.read_bytes().replace(b"\r\n", b"\n"))
    return digest.hexdigest()


def git_commit():
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True,
                              text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def main():
    if sys.argv[1:2] == ["_origin"]:
        serve_origin(float(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), float(sys.argv[5]))
        return
    parser = argparse.ArgumentParser(description="Reproducible proxy measurements")
    parser.add_argument("what", nargs="?", choices=["all", "load", "page", "crowd"], default="all")
    parser.add_argument("--reps", type=int, default=5)
    parser.add_argument("--rates", type=int, nargs="+", default=[100, 600, 800, 1200, 1600], help="requests per second")
    parser.add_argument("--duration", type=float, default=5.0, help="seconds per load run")
    parser.add_argument("--clients", type=int, default=400, help="max requests in flight")
    parser.add_argument("--objects", type=int, default=200, help="distinct URLs in the load test")
    parser.add_argument("--size", type=int, default=20_000, help="bytes per object in the load test")
    parser.add_argument("--rtt-ms", type=float, default=50.0, help="emulated RTT in the load test")
    parser.add_argument("--url", help="measure this real http:// page instead of the local one")
    parser.add_argument("--page-assets", type=int, default=204)
    parser.add_argument("--page-size", type=int, default=10_000, help="bytes per page asset")
    parser.add_argument("--page-rtt-ms", type=float, default=341.0)
    parser.add_argument("--users", type=int, nargs="+", default=[1, 2, 5, 10, 30, 50], help="simultaneous users")
    parser.add_argument("--crowd-size", type=int, default=100_000, help="bytes of the file everyone requests")
    parser.add_argument("--link-mbps", type=float, default=100.0, help="shared link to the origin in crowd")
    args = parser.parse_args()
    if args.url and urllib.parse.urlsplit(args.url).scheme != "http":
        parser.error("--url must start with http://")
    if args.reps < 1 or args.duration <= 0 or min(args.rates + args.users) < 1:
        parser.error("--reps, --duration, --rates and --users must be positive")

    out = ROOT / "data" / "measurements" / time.strftime("%Y%m%d-%H%M%S")
    out.mkdir(parents=True)
    result = {
        "environment": {
            "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "platform": platform.platform(),
            "python": platform.python_version(),
            "git_commit": git_commit(),
            "source_sha256": source_hash(),
        },
        "settings": vars(args),
        "conditions": {**CONDITIONS, **CROWD_CONDITIONS},
    }
    if args.what in ("all", "load"):
        result["load"] = measure_load(args, out)
    if args.what in ("all", "page"):
        result["page"] = measure_page(args, out)
    if args.what in ("all", "crowd"):
        result["crowd"] = measure_crowd(args, out)
    (out / "summary.json").write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Saved -> {out}")


if __name__ == "__main__":
    main()
