#!/usr/bin/env python3
"""
Does the Solar agent manage the cache better than doing nothing or a simple rule?

    python3 bench/agent.py                 # needs UPSTAGE_API_KEY (environment or src/.env)
    python3 bench/agent.py --reps 1

Three deciders get the same traffic, the same metrics and the same safety limits:
- fixed: never changes the starting settings
- rule:  doubles a limit when responses are rejected or evicted ones come back
- solar: Upstage Solar chooses through tool calls

Requests go through the real proxy to a local origin, one after another, in windows of
200. After each window the decider acts once. Hit ratio does not depend on timing, so
runs are executed in parallel. Scenarios marked "development" were used while designing
the agent; "unseen" ones were written afterwards and run only once the agent was final.
Results go to data/measurements/<timestamp>-agent/.
"""

import argparse
import concurrent.futures
import json
import platform
import random
import sys
import threading
import time

import measure

sys.path.insert(0, str(measure.PROXY.parent))
import integrated_https_proxy
import role_d_concurrency

KB, MB = 1024, 1024 * 1024
WINDOWS, REQUESTS = 12, 200


def zipf(rng, items):
    return rng.choices(items, [1 / (rank + 1) for rank in range(len(items))], k=REQUESTS)


def popular(rng, window):
    """Many pages of different sizes, some much more popular than others (about 9 MB)."""
    return zipf(rng, [(f"page{i}", (8 + i * 7 % 33) * KB) for i in range(400)])


def one_time(rng, window):
    """Every URL is requested once: no cache size can help."""
    return [(f"once{window}-{i}", 24 * KB) for i in range(REQUESTS)]


def big_files(rng, window):
    """Small pages plus a few popular files that are larger than the per-item limit."""
    return zipf(rng, [(f"mix{i}", 700 * KB if i % 8 == 1 else 20 * KB) for i in range(46)])


def shift(rng, window):
    """A small set of pages, then a different and larger set from window 6 on."""
    count, name = (60, "early") if window <= 5 else (250, "late")
    return rng.choices([(f"{name}{i}", 24 * KB) for i in range(count)], k=REQUESTS)


def oversized(rng, window):
    """A small set of pages in a cache that is far larger than needed."""
    return rng.choices([(f"few{i}", 24 * KB) for i in range(60)], k=REQUESTS)


def news(rng, window):
    """Popularity drifts: every window 20 old pages leave and 20 new ones appear."""
    return zipf(rng, [(f"news{window * 20 + i}", (10 + i * 11 % 41) * KB) for i in range(200)])


def crawler(rng, window):
    """Half of the requests are a crawler's one-time URLs, half are popular pages."""
    pages = zipf(rng, [(f"page{i}", 24 * KB) for i in range(120)])
    return [(f"crawl{window}-{i}", 24 * KB) if i % 2 else page for i, page in enumerate(pages)]


def downloads(rng, window):
    """Popular 900 KB downloads among small pages."""
    return zipf(rng, [(f"dl{i}", 900 * KB if i % 4 == 2 else 16 * KB) for i in range(40)])


def after_rush(rng, window):
    """A busy period with many pages (windows 1-5), then a quiet one with few."""
    count = 300 if window <= 5 else 40
    return rng.choices([(f"rush{i}", 24 * KB) for i in range(count)], k=REQUESTS)


def loop(rng, window):
    """The same 120 files in the same order, over and over: the worst case for LRU."""
    return [(f"loop{((window - 1) * REQUESTS + i) % 120}", 30 * KB) for i in range(REQUESTS)]


# name: (traffic, starting max_bytes, starting max_item_bytes, group)
SCENARIOS = {
    "popular": (popular, 2 * MB, 512 * KB, "development"),
    "one_time": (one_time, 2 * MB, 512 * KB, "development"),
    "big_files": (big_files, 8 * MB, 256 * KB, "development"),
    "shift": (shift, 2 * MB, 512 * KB, "development"),
    "oversized": (oversized, 64 * MB, 1 * MB, "development"),
    "news": (news, 2 * MB, 512 * KB, "unseen"),
    "crawler": (crawler, 2 * MB, 512 * KB, "unseen"),
    "downloads": (downloads, 16 * MB, 256 * KB, "unseen"),
    "after_rush": (after_rush, 2 * MB, 512 * KB, "unseen"),
    "loop": (loop, 1 * MB, 256 * KB, "unseen"),
}


class SizedHandler(measure.OriginHandler):
    def do_GET(self):  # /<size>/<name>
        self.reply(b"x" * int(self.path.split("/")[1]), "image/png")


def run_one(scenario, decider, rep, origin_port):
    traffic, max_bytes, max_item, _ = SCENARIOS[scenario]
    rng = random.Random(f"{scenario}-{rep}")  # the same requests for every decider
    proxy = integrated_https_proxy.build_unified_server(
        port=0, max_bytes=max_bytes, max_item_bytes=max_item, verbose=False,
        enable_https_cache=False, allow_private_targets=True)
    threading.Thread(target=proxy.start_server, daemon=True).start()
    port = proxy.wait_until_ready()
    host = f"{measure.HOST}:{origin_port}"
    agent = role_d_concurrency.CacheTuningAgent(proxy, api_key=None if decider == "solar" else "")
    rows, engine = [], proxy.sync.cache_engine
    try:
        for window in range(1, WINDOWS + 1):
            config, before = engine.max_bytes, proxy.sync.safe_cache_stats()["hits"]
            for name, size in traffic(rng, window):
                if measure.fetch_once((measure.HOST, port), f"http://{host}/{size}/{name}", host) != size:
                    raise RuntimeError("wrong response size")
            hits = proxy.sync.safe_cache_stats()["hits"] - before
            rows.append({"scenario": scenario, "decider": decider, "rep": rep, "window": window,
                         "hit_ratio_pct": round(100 * hits / REQUESTS, 2),
                         "max_bytes": config, "bytes_used": proxy.sync.safe_cache_stats()["bytes_used"]})
            if decider != "fixed":
                agent.tick()
    finally:
        proxy.stop()
    decisions = [{"scenario": scenario, "rep": rep, **entry} for entry in agent.history]
    actions = [entry["action"] for entry in agent.history]
    run = {"scenario": scenario, "decider": decider, "rep": rep,
           "hit_ratio_pct": round(sum(r["hit_ratio_pct"] for r in rows) / WINDOWS, 2),
           "last3_hit_ratio_pct": round(sum(r["hit_ratio_pct"] for r in rows[-3:]) / 3, 2),
           "avg_cache_mb": round(sum(r["max_bytes"] for r in rows) / WINDOWS / MB, 2),
           "final_cache_mb": round(engine.max_bytes / MB, 2),
           "changes": actions.count("tune"), "rollbacks": actions.count("rollback"),
           "errors": actions.count("error")}
    print("  agent", run, flush=True)
    return rows, decisions, run


def main():
    parser = argparse.ArgumentParser(description="Compare fixed settings, a simple rule and Solar")
    parser.add_argument("--reps", type=int, default=5)
    parser.add_argument("--parallel", type=int, default=8)
    parser.add_argument("--group", choices=["development", "unseen"], help="run only one group")
    args = parser.parse_args()
    origin = measure.Origin((measure.HOST, 0), SizedHandler)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    probe = role_d_concurrency.SolarProxyAgent()
    if not probe.api_key:
        parser.error("UPSTAGE_API_KEY is not set")

    out = measure.ROOT / "data" / "measurements" / time.strftime("%Y%m%d-%H%M%S-agent")
    out.mkdir(parents=True)
    jobs = [(scenario, decider, rep, origin.server_address[1])
            for rep in range(1, args.reps + 1) for scenario, spec in SCENARIOS.items()
            if args.group in (None, spec[3])
            for decider in ("fixed", "rule", "solar")]
    with concurrent.futures.ThreadPoolExecutor(args.parallel) as pool:
        results = list(pool.map(lambda job: run_one(*job), jobs))
    runs = [run for _, _, run in results]
    measure.write_csv(out / "agent_windows.csv", [row for rows, _, _ in results for row in rows])
    measure.write_csv(out / "agent_runs.csv", runs)
    with open(out / "agent_decisions.jsonl", "w", encoding="utf-8") as fp:
        for _, decisions, _ in results:
            for decision in decisions:
                fp.write(json.dumps(decision, ensure_ascii=False) + "\n")
    summary = {
        "environment": {
            "finished": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "platform": platform.platform(),
            "python": platform.python_version(),
            "model": probe.model,
            "git_commit": measure.git_commit(),
            "source_sha256": measure.source_hash(),
        },
        "settings": vars(args),
        "scenarios": {name: {"group": spec[3], "traffic": spec[0].__doc__} for name, spec in SCENARIOS.items()},
        "agent": measure.summarize(runs, ["scenario", "decider"], [
            "hit_ratio_pct", "last3_hit_ratio_pct", "avg_cache_mb", "final_cache_mb",
            "changes", "rollbacks", "errors"]),
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Saved -> {out}")


if __name__ == "__main__":
    main()
