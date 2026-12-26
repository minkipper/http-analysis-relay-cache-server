#!/usr/bin/env python3
"""
Page load time in real Chrome, with and without the proxy (Python standard library only).

    python3 bench/browser.py                       # docs.python.org (near) and www.haskell.org (far)
    python3 bench/browser.py --url https://www.haskell.org/ --sets 1

Each "user" is a new Chrome process with an empty profile, so the browser cache never
helps. Users visit one after another. With the proxy on, user 1 finds an empty proxy
cache and later users find what earlier users left there. A new proxy is started for
every set, and the direct/proxy order is shuffled.

The proxy's certificate is accepted by this Chrome only (a command line flag); nothing
is installed in the system. Needs Chrome, openssl, and macOS or Linux.
Results go to data/measurements/<timestamp>-browser/.
"""

import argparse
import base64
import hashlib
import json
import os
import platform
import random
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.parse

import measure

sys.path.insert(0, str(measure.PROXY.parent))
import pki

CHROME_PATHS = [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "google-chrome", "google-chrome-stable", "chromium", "chromium-browser",
]
TIMING_JS = """(() => {
  const nav = performance.getEntriesByType('navigation')[0];
  const files = performance.getEntriesByType('resource');
  return JSON.stringify({load_ms: nav.loadEventEnd, ttfb_ms: nav.responseStart,
    protocol: nav.nextHopProtocol, resources: files.length + 1, status: nav.responseStatus, url: location.href});
})()"""


class Chrome:
    """Headless Chrome driven through --remote-debugging-pipe (NUL-separated JSON)."""

    def __init__(self, binary, flags):
        self.profile = tempfile.mkdtemp(prefix="bench-chrome-")
        child_in, self.to_chrome = os.pipe()
        self.from_chrome, child_out = os.pipe()
        # Chrome reads commands from descriptor 3 and writes replies to 4.
        self.proc = subprocess.Popen(
            ["/bin/sh", "-c", f'exec "$@" 3<&{child_in} 4>&{child_out}', "sh", binary,
             "--headless=new", "--remote-debugging-pipe", f"--user-data-dir={self.profile}",
             "--no-first-run", "--disable-background-networking", "--disable-component-update",
             "--disable-sync", "--disable-extensions", *flags, "about:blank"],
            pass_fds=(child_in, child_out), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        os.close(child_in)
        os.close(child_out)
        self.buffer, self.next_id, self.session = b"", 0, None
        target = self.call("Target.createTarget", url="about:blank")["targetId"]
        self.session = self.call("Target.attachToTarget", targetId=target, flatten=True)["sessionId"]
        self.call("Page.enable")

    def _read(self):
        while b"\0" not in self.buffer:
            chunk = os.read(self.from_chrome, 65536)
            if not chunk:
                raise RuntimeError("Chrome exited")
            self.buffer += chunk
        message, _, self.buffer = self.buffer.partition(b"\0")
        return json.loads(message)

    def call(self, method, **params):
        self.next_id += 1
        message = {"id": self.next_id, "method": method, "params": params}
        if self.session:
            message["sessionId"] = self.session
        os.write(self.to_chrome, json.dumps(message).encode() + b"\0")
        while True:
            reply = self._read()
            if reply.get("id") == self.next_id:
                if "error" in reply:
                    raise RuntimeError(reply["error"])
                return reply["result"]

    def visit(self, url):
        error = self.call("Page.navigate", url=url).get("errorText")
        if error:
            raise RuntimeError(f"{url}: {error}")
        while True:  # the load event may already have fired while waiting for a reply
            result = json.loads(self.call("Runtime.evaluate", expression=TIMING_JS)["result"]["value"])
            if result["load_ms"] > 0 and result["url"].startswith("http"):
                if result["status"] != 200:
                    raise RuntimeError(f"{url} answered {result['status']}")
                return result
            time.sleep(0.05)

    def close(self):
        self.proc.kill()
        self.proc.wait()
        os.close(self.to_chrome)
        os.close(self.from_chrome)
        shutil.rmtree(self.profile, ignore_errors=True)


def leaf_key_hash(host):
    cert, _ = pki.get_cert_for(host)
    pem = subprocess.run(["openssl", "x509", "-in", str(cert), "-pubkey", "-noout"],
                         capture_output=True, check=True).stdout
    der = base64.b64decode(b"".join(pem.splitlines()[1:-1]))
    return base64.b64encode(hashlib.sha256(der).digest()).decode()


def run_set(binary, url, use_proxy, users):
    """Visits by `users` new users in a row; returns (results, proxy report or None)."""
    host = urllib.parse.urlsplit(url).hostname
    proxy, flags, results, report = None, [], [], None
    with tempfile.TemporaryDirectory() as tmp:
        try:
            if use_proxy:
                proxy, port = measure.start_proxy(
                    ["--mitm", host, "--allow-html", "--save-report", f"{tmp}/report.json"], https=True)
                flags = [f"--proxy-server=http://{measure.HOST}:{port}",
                         f"--ignore-certificate-errors-spki-list={leaf_key_hash(host)}"]
            for _ in range(users):
                chrome = Chrome(binary, flags)
                try:
                    results.append(chrome.visit(url))
                finally:
                    chrome.close()
            if proxy:
                proxy.send_signal(signal.SIGINT)  # a normal stop writes the report
                proxy.wait(20)
                with open(f"{tmp}/report.json", encoding="utf-8") as fp:
                    report = json.load(fp)
        finally:
            if proxy and proxy.poll() is None:
                measure.stop(proxy)
    return results, report


def main():
    parser = argparse.ArgumentParser(description="Page load in real Chrome with and without the proxy")
    parser.add_argument("--url", nargs="+", default=["https://docs.python.org/3/", "https://www.haskell.org/"])
    parser.add_argument("--sets", type=int, default=5)
    parser.add_argument("--users", type=int, default=4, help="users per set")
    args = parser.parse_args()
    binary = next(filter(None, map(shutil.which, CHROME_PATHS)), None)
    if binary is None:
        parser.error("Chrome was not found")

    out = measure.ROOT / "data" / "measurements" / time.strftime("%Y%m%d-%H%M%S-browser")
    out.mkdir(parents=True)
    runs, reports = [], []
    for number in range(1, args.sets + 1):
        plan = [(url, use_proxy) for url in args.url for use_proxy in (False, True)]
        random.Random(number).shuffle(plan)
        for url, use_proxy in plan:
            condition = "proxy" if use_proxy else "direct"
            results, report = run_set(binary, url, use_proxy, args.users)
            for user, result in enumerate(results, 1):
                runs.append({"set": number, "site": url, "condition": condition, "user": user,
                             "visitor": "first" if user == 1 else "later",
                             "load_ms": round(result["load_ms"], 1), "ttfb_ms": round(result["ttfb_ms"], 1),
                             "resources": result["resources"], "protocol": result["protocol"]})
                print("  browser", runs[-1], flush=True)
            if report:
                reports.append({"set": number, "site": url, **{
                    key: report[key] for key in
                    ("cache_hits", "cache_misses", "cache_uncacheable", "hit_ratio_pct", "errors", "saved_bandwidth_bytes")}})
    measure.write_csv(out / "browser_runs.csv", runs)
    measure.write_csv(out / "proxy_reports.csv", reports)
    summary = {
        "environment": {
            "finished": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "platform": platform.platform(),
            "python": platform.python_version(),
            "chrome": subprocess.run([binary, "--version"], capture_output=True, text=True).stdout.strip(),
            "git_commit": measure.git_commit(),
            "source_sha256": measure.source_hash(),
        },
        "settings": vars(args),
        "browser": measure.summarize(runs, ["site", "condition", "visitor"], ["load_ms", "ttfb_ms", "resources"]),
        "proxy": measure.summarize(reports, ["site"], ["hit_ratio_pct", "errors", "saved_bandwidth_bytes"]),
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"Saved -> {out}")


if __name__ == "__main__":
    main()
