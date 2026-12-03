#!/usr/bin/env python3
"""
Role 4 Analysis Suite:
  - Live GitHub/HTTPS candidate domain header probing (--probe-domains)
  - 3-Mode, Thread-Limit Sweep & Cache-Capacity Sweep benchmarks (--bench)
  - Vector SVG charts & standalone HTML performance dashboard (--charts)
  - Wireshark 3-scene capture guide & tshark .pcapng analyzer (--wireshark-guide / --analyze-pcap)
  - End-to-end runner (--all)

Uses 100% Python 3 standard library. Outputs are written to out/role4/.
"""

from __future__ import annotations

import argparse
import csv
import html
import http.server
import json
import os
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import lru_cache
import role4_integration

BASE_DIR = Path(__file__).resolve().parent
OUT_DIR = BASE_DIR / "out" / "role4"

CANDIDATE_URLS = [
    (
        "GitHub 저장소 HTML",
        "https://github.com/minkipper/http-analysis-relay-cache-server",
    ),
    (
        "GitHub 정적 에셋 (SVG)",
        "https://github.githubassets.com/favicons/favicon.svg",
    ),
    (
        "GitHub 아바타 이미지",
        "https://avatars.githubusercontent.com/u/151636160?v=4",
    ),
    (
        "GitHub Raw (README.md)",
        "https://raw.githubusercontent.com/minkipper/http-analysis-relay-cache-server/main/README.md",
    ),
    (
        "GitHub Raw (10주차 보고서)",
        "https://raw.githubusercontent.com/minkipper/http-analysis-relay-cache-server/main/10%EC%A3%BC%EC%B0%A8/10%EC%A3%BC%EC%B0%A8_%EB%B3%B4%EA%B3%A0%EC%84%9C.md",
    ),
    (
        "GitHub REST API JSON",
        "https://api.github.com/repos/minkipper/http-analysis-relay-cache-server",
    ),
]


# =====================================================================
# 1. Candidate HTTPS Domain Header Probing (--probe-domains)
# =====================================================================
def probe_candidate_domains(urls: list[tuple[str, str]] | None = None) -> list[dict]:
    """Probe live HTTPS candidate URLs and evaluate cacheability via Role C policy."""
    targets = urls or CANDIDATE_URLS
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    results: list[dict] = []

    for label, url in targets:
        host = urllib.parse.urlsplit(url).netloc
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "Mozilla/5.0 (Role4-HTTPS-Probe)"},
        )
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                body = resp.read()
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                status = int(resp.status)
                cc = resp.headers.get("Cache-Control", "")
                sc = resp.headers.get("Set-Cookie", "")
                ct = (resp.headers.get("Content-Type", "") or "").split(";")[0].strip()
                cl = resp.headers.get("Content-Length", "")
                te = resp.headers.get("Transfer-Encoding", "")
                hsts = bool(resp.headers.get("Strict-Transport-Security"))

                # Reconstruct synthetic HTTP/1.1 response for Role C is_cacheable evaluation
                hdr_lines = [f"HTTP/1.1 {status} OK"]
                if cc:
                    hdr_lines.append(f"Cache-Control: {cc}")
                if sc:
                    hdr_lines.append(f"Set-Cookie: {sc}")
                hdr_lines.append(f"Content-Length: {len(body)}")
                synth_raw = ("\r\n".join(hdr_lines) + "\r\n\r\n").encode("latin-1") + body
                cacheable = bool(lru_cache.is_cacheable("GET", synth_raw))

                results.append(
                    {
                        "label": label,
                        "host": host,
                        "url": url,
                        "status": status,
                        "bytes": len(body),
                        "latency_ms": elapsed_ms,
                        "cache_control": cc or "-",
                        "has_set_cookie": bool(sc),
                        "content_type": ct or "-",
                        "content_length_hdr": cl or "-",
                        "transfer_encoding": te or "-",
                        "hsts": hsts,
                        "is_cacheable": cacheable,
                        "recommendation": (
                            "MITM_CACHE_TARGET" if cacheable else "TUNNEL_ONLY_NO_CACHE"
                        ),
                    }
                )
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            results.append(
                {
                    "label": label,
                    "host": host,
                    "url": url,
                    "status": 0,
                    "bytes": 0,
                    "latency_ms": elapsed_ms,
                    "cache_control": f"ERROR: {exc}",
                    "has_set_cookie": False,
                    "content_type": "-",
                    "content_length_hdr": "-",
                    "transfer_encoding": "-",
                    "hsts": False,
                    "is_cacheable": False,
                    "recommendation": "PROBE_FAILED",
                }
            )

    json_path = OUT_DIR / "domain_probe.json"
    csv_path = OUT_DIR / "domain_probe.csv"
    json_path.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")

    fieldnames = list(results[0].keys()) if results else []
    with csv_path.open("w", newline="", encoding="utf-8-sig") as fp:
        writer = csv.DictWriter(fp, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)

    print("\n[후보 HTTPS 도메인 실측 결과]")
    print("| 구분 | 호스트 | Status | 크기(B) | 지연(ms) | Cache-Control | Set-Cookie | 캐시 가능 | 판정 |")
    print("| :--- | :--- | ---: | ---: | ---: | :--- | :---: | :---: | :--- |")
    for row in results:
        sc_txt = "YES" if row["has_set_cookie"] else "NO"
        ok_txt = "YES" if row["is_cacheable"] else "NO"
        print(
            f"| {row['label']} | {row['host']} | {row['status']} | {row['bytes']} | "
            f"{row['latency_ms']} | {row['cache_control']} | {sc_txt} | {ok_txt} | {row['recommendation']} |"
        )
    print(f"Saved: {json_path} & {csv_path}")
    return results


# =====================================================================
# 2. Realistic Multi-Asset Benchmark Suite (--bench)
# =====================================================================
def _start_multi_asset_origin(delay_sec: float = 0.02):
    """Start a local multi-asset HTTP origin server (16 KB - 96 KB assets) for benchmarks."""
    asset_sizes = {
        "/asset_0": 16 * 1024,
        "/asset_1": 32 * 1024,
        "/asset_2": 48 * 1024,
        "/asset_3": 64 * 1024,
        "/asset_4": 80 * 1024,
        "/asset_5": 96 * 1024,
    }
    payloads = {k: (f"{k}:".encode() + (b"X" * (sz - len(k) - 1))) for k, sz in asset_sizes.items()}

    class _AssetHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format, *args):  # noqa: A003
            return

        def do_GET(self):
            if delay_sec > 0:
                time.sleep(delay_sec)
            body = payloads.get(self.path, b"default-asset-payload")
            self.send_response(200, "OK")
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Cache-Control", "public, max-age=300")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

    class _ThreadedOrigin(http.server.ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True

    srv = _ThreadedOrigin(("127.0.0.1", 0), _AssetHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port


def run_benchmarks() -> dict:
    """Run 3-mode comparison, thread-limit sweep, and cache-capacity sweep."""
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    origin, origin_port = _start_multi_asset_origin(delay_sec=0.02)
    runner = role4_integration.Role4BenchmarkRunner()
    host_hdr = f"127.0.0.1:{origin_port}"

    try:
        mode_urls = [f"http://127.0.0.1:{origin_port}/asset_{i % 6}" for i in range(30)]
        mode_results = runner.compare_modes(
            urls=mode_urls,
            host_header=host_hdr,
            concurrency=10,
            cache_max_bytes=2 * 1024 * 1024,
        )

        thread_urls = [f"http://127.0.0.1:{origin_port}/asset_{i % 6}" for i in range(32)]
        thread_results = runner.compare_thread_limits(
            urls=thread_urls,
            host_header=host_hdr,
            thread_limits=(4, 8, 16, 32, 64),
            concurrency=32,
            disable_cache=True,
        )

        cache_urls = [f"http://127.0.0.1:{origin_port}/asset_{i % 6}" for i in range(36)]
        cache_results = runner.compare_cache_sizes(
            urls=cache_urls,
            host_header=host_hdr,
            cache_sizes_bytes=(128 * 1024, 256 * 1024, 512 * 1024, 2 * 1024 * 1024),
            concurrency=16,
            max_threads=64,
        )
    finally:
        origin.shutdown()
        origin.server_close()

    bundle = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "origin_delay_ms": 20,
        "working_set_kb": 336,
        "mode_comparison": mode_results,
        "thread_limit_sweep": thread_results,
        "cache_size_sweep": cache_results,
    }

    json_path = OUT_DIR / "benchmark_results.json"
    csv_path = OUT_DIR / "benchmark_summary.csv"
    json_path.write_text(json.dumps(bundle, indent=2, ensure_ascii=False), encoding="utf-8")

    with csv_path.open("w", newline="", encoding="utf-8-sig") as fp:
        writer = csv.writer(fp)
        writer.writerow(
            [
                "experiment",
                "label",
                "requests",
                "concurrency",
                "total_wall_sec",
                "throughput_rps",
                "avg_latency_ms",
                "p50_latency_ms",
                "p95_latency_ms",
                "hit_ratio_pct",
                "evictions",
                "saved_bandwidth_kb",
            ]
        )
        for m in mode_results:
            ld, rp = m["load"], m["report"]
            eng = rp.get("cache_engine_stats") or {}
            writer.writerow(
                [
                    "mode_comparison",
                    m["title"],
                    ld["requests"],
                    ld["concurrency"],
                    ld["total_wall_sec"],
                    ld["throughput_rps"],
                    ld["avg_latency_ms"],
                    ld["p50_latency_ms"],
                    ld["p95_latency_ms"],
                    rp["hit_ratio_pct"],
                    eng.get("evictions", 0),
                    round(rp["saved_bandwidth_bytes"] / 1024.0, 1),
                ]
            )
        for t in thread_results:
            ld, rp = t["load"], t["report"]
            writer.writerow(
                [
                    "thread_limit_sweep",
                    f"max_threads={t['max_threads']}",
                    ld["requests"],
                    ld["concurrency"],
                    ld["total_wall_sec"],
                    ld["throughput_rps"],
                    ld["avg_latency_ms"],
                    ld["p50_latency_ms"],
                    ld["p95_latency_ms"],
                    rp["hit_ratio_pct"],
                    0,
                    0.0,
                ]
            )
        for c in cache_results:
            ld, rp = c["load"], c["report"]
            eng = rp.get("cache_engine_stats") or {}
            kb = c["cache_max_bytes"] // 1024
            writer.writerow(
                [
                    "cache_size_sweep",
                    f"{kb} KB",
                    ld["requests"],
                    ld["concurrency"],
                    ld["total_wall_sec"],
                    ld["throughput_rps"],
                    ld["avg_latency_ms"],
                    ld["p50_latency_ms"],
                    ld["p95_latency_ms"],
                    rp["hit_ratio_pct"],
                    eng.get("evictions", 0),
                    round(rp["saved_bandwidth_bytes"] / 1024.0, 1),
                ]
            )

    print("\n[1. 3-모드 성능 비교]")
    runner.print_comparison_table(mode_results)

    print("\n[2. 스레드 한도(BoundedSemaphore) 튜닝 결과 (Concurrency=32)]")
    for item in thread_results:
        ld = item["load"]
        rp = item["report"]
        print(
            f"max_threads={item['max_threads']:>2d} | wall={ld['total_wall_sec']:.3f}s | "
            f"RPS={ld['throughput_rps']:>6.2f} | avg={ld['avg_latency_ms']:>6.2f}ms | "
            f"p95={ld['p95_latency_ms']:>6.2f}ms | peak={rp['peak_concurrent_threads']}"
        )

    print("\n[3. 캐시 용량(max_bytes) 변화 결과 (Working Set=336 KB)]")
    for item in cache_results:
        ld = item["load"]
        rp = item["report"]
        eng = rp.get("cache_engine_stats") or {}
        print(
            f"max_bytes={item['cache_max_bytes'] // 1024:>4d} KB | hit_ratio={rp['hit_ratio_pct']:>5.1f}% | "
            f"evictions={eng.get('evictions', 0):>2d} | saved={rp['saved_bandwidth_bytes'] / 1024.0:>6.1f} KB | "
            f"RPS={ld['throughput_rps']:>6.2f}"
        )
    print(f"\nSaved: {json_path} & {csv_path}")
    return bundle


# =====================================================================
# 3. Pure-Python Vector SVG Chart & HTML Report Generator (--charts)
# =====================================================================
def _svg_header(width: int, height: int, title: str, subtitle: str) -> list[str]:
    return [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" role="img">',
        '<rect width="100%" height="100%" rx="12" fill="#0f172a" stroke="#334155" stroke-width="1.5"/>',
        f'<text x="28" y="34" fill="#f8fafc" font-size="16" font-weight="700" font-family="Malgun Gothic, sans-serif">{html.escape(title)}</text>',
        f'<text x="28" y="54" fill="#94a3b8" font-size="12" font-family="Malgun Gothic, sans-serif">{html.escape(subtitle)}</text>',
    ]


def build_modes_svg(mode_results: list[dict]) -> str:
    """Create grouped bar chart for 3-mode Avg/p95 Latency with Throughput RPS badges."""
    w, h = 860, 380
    pad_l, pad_r, pad_t, pad_b = 76, 40, 88, 68
    plot_w = w - pad_l - pad_r
    plot_h = h - pad_t - pad_b

    max_lat = max(
        max(m["load"]["avg_latency_ms"], m["load"]["p95_latency_ms"]) for m in mode_results
    )
    y_max = max(10.0, max_lat * 1.25)

    lines = _svg_header(
        w,
        h,
        "1. 실행 모드별 응답 지연 (Avg / p95 ms) 및 처리량(RPS)",
        "Single-Thread vs Multi-Thread vs Multi-Thread + LRU Cache",
    )
    # Top-right legend
    lines.extend(
        [
            '<rect x="590" y="22" width="12" height="12" rx="2" fill="#38bdf8"/>',
            '<text x="608" y="32" fill="#e2e8f0" font-size="11.5" font-family="Malgun Gothic, sans-serif">Avg Latency (ms)</text>',
            '<rect x="720" y="22" width="12" height="12" rx="2" fill="#f59e0b"/>',
            '<text x="738" y="32" fill="#e2e8f0" font-size="11.5" font-family="Malgun Gothic, sans-serif">p95 Latency (ms)</text>',
        ]
    )

    for step in range(5):
        frac = step / 4.0
        yv = y_max * frac
        yp = pad_t + plot_h - frac * plot_h
        lines.append(
            f'<line x1="{pad_l}" y1="{yp:.1f}" x2="{w - pad_r}" y2="{yp:.1f}" stroke="#1e293b" stroke-width="1"/>'
        )
        lines.append(
            f'<text x="{pad_l - 10}" y="{yp + 4:.1f}" text-anchor="end" fill="#94a3b8" font-size="11" font-family="sans-serif">{yv:.0f} ms</text>'
        )

    short_labels = ["Single-Thread\n(No Cache)", "Multi-Thread\n(No Cache)", "Multi-Thread\n+ LRU Cache"]
    group_w = plot_w / len(mode_results)
    bar_w = 54

    for idx, item in enumerate(mode_results):
        ld = item["load"]
        cx = pad_l + group_w * (idx + 0.5)
        avg_v = ld["avg_latency_ms"]
        p95_v = ld["p95_latency_ms"]
        rps = ld["throughput_rps"]
        hit_pct = item["report"]["hit_ratio_pct"]

        h1 = (avg_v / y_max) * plot_h
        h2 = (p95_v / y_max) * plot_h
        x1 = cx - bar_w - 6
        x2 = cx + 6
        y1 = pad_t + plot_h - h1
        y2 = pad_t + plot_h - h2

        lines.append(f'<rect x="{x1:.1f}" y="{y1:.1f}" width="{bar_w}" height="{h1:.1f}" rx="4" fill="#38bdf8"/>')
        lines.append(
            f'<text x="{x1 + bar_w / 2:.1f}" y="{y1 - 6:.1f}" text-anchor="middle" fill="#7dd3fc" font-size="11" font-weight="700" font-family="sans-serif">{avg_v:.1f}</text>'
        )
        lines.append(f'<rect x="{x2:.1f}" y="{y2:.1f}" width="{bar_w}" height="{h2:.1f}" rx="4" fill="#f59e0b"/>')
        lines.append(
            f'<text x="{x2 + bar_w / 2:.1f}" y="{y2 - 6:.1f}" text-anchor="middle" fill="#fcd34d" font-size="11" font-weight="700" font-family="sans-serif">{p95_v:.1f}</text>'
        )

        # RPS & Hit pill above group
        badge_txt = f"{rps:.1f} r/s | Hit {hit_pct:.0f}%"
        lines.append(
            f'<rect x="{cx - 72:.1f}" y="{pad_t - 24:.1f}" width="144" height="20" rx="10" fill="#172554" stroke="#38bdf8" stroke-width="1"/>'
        )
        lines.append(
            f'<text x="{cx:.1f}" y="{pad_t - 10:.1f}" text-anchor="middle" fill="#e0f2fe" font-size="10.5" font-weight="700" font-family="sans-serif">{badge_txt}</text>'
        )

        lbl_parts = short_labels[idx].split("\n")
        lines.append(
            f'<text x="{cx:.1f}" y="{pad_t + plot_h + 22}" text-anchor="middle" fill="#e2e8f0" font-size="12" font-weight="700" font-family="Malgun Gothic, sans-serif">{html.escape(lbl_parts[0])}</text>'
        )
        lines.append(
            f'<text x="{cx:.1f}" y="{pad_t + plot_h + 38}" text-anchor="middle" fill="#94a3b8" font-size="11" font-family="Malgun Gothic, sans-serif">{html.escape(lbl_parts[1])}</text>'
        )

    lines.append("</svg>")
    return "\n".join(lines)


def build_threads_svg(thread_results: list[dict]) -> str:
    """Create dual-axis chart for BoundedSemaphore max_threads vs RPS & p95 latency."""
    w, h = 860, 370
    pad_l, pad_r, pad_t, pad_b = 76, 76, 86, 62
    plot_w = w - pad_l - pad_r
    plot_h = h - pad_t - pad_b

    max_rps = max(t["load"]["throughput_rps"] for t in thread_results) * 1.25
    max_p95 = max(t["load"]["p95_latency_ms"] for t in thread_results) * 1.25
    max_rps = max(10.0, max_rps)
    max_p95 = max(10.0, max_p95)

    lines = _svg_header(
        w,
        h,
        "2. 스레드 한도(BoundedSemaphore)별 처리량(RPS) 및 p95 지연",
        "동시 요청 32건(Concurrency=32, No Cache) 조건에서 워커 스레드 상한 튜닝 결과",
    )
    lines.extend(
        [
            '<rect x="575" y="42" width="12" height="12" rx="2" fill="#0284c7"/>',
            '<text x="593" y="52" fill="#e2e8f0" font-size="11.5" font-family="Malgun Gothic, sans-serif">Throughput (req/s)</text>',
            '<line x1="715" y1="48" x2="735" y2="48" stroke="#f59e0b" stroke-width="3"/>',
            '<circle cx="725" cy="48" r="4" fill="#f59e0b"/>',
            '<text x="742" y="52" fill="#e2e8f0" font-size="11.5" font-family="Malgun Gothic, sans-serif">p95 Latency (ms)</text>',
        ]
    )

    for step in range(5):
        frac = step / 4.0
        yp = pad_t + plot_h - frac * plot_h
        lines.append(
            f'<line x1="{pad_l}" y1="{yp:.1f}" x2="{w - pad_r}" y2="{yp:.1f}" stroke="#1e293b" stroke-width="1"/>'
        )
        lines.append(
            f'<text x="{pad_l - 10}" y="{yp + 4:.1f}" text-anchor="end" fill="#7dd3fc" font-size="11" font-family="sans-serif">{max_rps * frac:.0f} r/s</text>'
        )
        lines.append(
            f'<text x="{w - pad_r + 10}" y="{yp + 4:.1f}" text-anchor="start" fill="#fcd34d" font-size="11" font-family="sans-serif">{max_p95 * frac:.0f} ms</text>'
        )

    group_w = plot_w / len(thread_results)
    bar_w = 52
    pts = []

    for idx, item in enumerate(thread_results):
        ld = item["load"]
        cx = pad_l + group_w * (idx + 0.5)
        rps = ld["throughput_rps"]
        p95 = ld["p95_latency_ms"]

        bh = (rps / max_rps) * plot_h
        bx = cx - bar_w / 2
        by = pad_t + plot_h - bh
        lines.append(f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w}" height="{bh:.1f}" rx="4" fill="#0284c7" opacity="0.88"/>')
        lines.append(
            f'<text x="{cx:.1f}" y="{pad_t + plot_h - 8:.1f}" text-anchor="middle" fill="#e0f2fe" font-size="10.5" font-weight="700" font-family="sans-serif">{rps:.1f}</text>'
        )

        py = pad_t + plot_h - (p95 / max_p95) * plot_h
        pts.append((cx, py, p95))
        lines.append(
            f'<text x="{cx:.1f}" y="{pad_t + plot_h + 24}" text-anchor="middle" fill="#e2e8f0" font-size="12" font-weight="700" font-family="sans-serif">limit={item["max_threads"]}</text>'
        )

    poly = " ".join(f"{x:.1f},{y:.1f}" for x, y, _ in pts)
    lines.append(f'<polyline fill="none" stroke="#f59e0b" stroke-width="3" points="{poly}"/>')
    for cx, py, p95 in pts:
        lines.append(f'<circle cx="{cx:.1f}" cy="{py:.1f}" r="5" fill="#f59e0b" stroke="#0f172a" stroke-width="1.5"/>')
        lines.append(
            f'<text x="{cx:.1f}" y="{py - 10:.1f}" text-anchor="middle" fill="#fde68a" font-size="11" font-weight="700" font-family="sans-serif">{p95:.1f}ms</text>'
        )

    lines.append("</svg>")
    return "\n".join(lines)


def build_cache_size_svg(cache_results: list[dict]) -> str:
    """Create dual-axis chart for LRU max_bytes vs Hit Ratio (%) and Evictions."""
    w, h = 860, 370
    pad_l, pad_r, pad_t, pad_b = 76, 76, 86, 62
    plot_w = w - pad_l - pad_r
    plot_h = h - pad_t - pad_b

    max_evict = max(
        [1] + [(c["report"].get("cache_engine_stats") or {}).get("evictions", 0) for c in cache_results]
    ) * 1.25

    lines = _svg_header(
        w,
        h,
        "3. 캐시 용량 상한(max_bytes)별 적중률(%) 및 축출(Evictions) 변화",
        "Working Set 336 KB (6종 리소스 x 36회 요청) 기준 바이트 용량별 LRU 효율",
    )
    lines.extend(
        [
            '<rect x="575" y="42" width="12" height="12" rx="2" fill="#10b981"/>',
            '<text x="593" y="52" fill="#e2e8f0" font-size="11.5" font-family="Malgun Gothic, sans-serif">Hit Ratio (%)</text>',
            '<line x1="695" y1="48" x2="715" y2="48" stroke="#ef4444" stroke-width="3"/>',
            '<circle cx="705" cy="48" r="4" fill="#ef4444"/>',
            '<text x="722" y="52" fill="#e2e8f0" font-size="11.5" font-family="Malgun Gothic, sans-serif">Evictions (count)</text>',
        ]
    )

    for step in range(5):
        frac = step / 4.0
        yp = pad_t + plot_h - frac * plot_h
        lines.append(
            f'<line x1="{pad_l}" y1="{yp:.1f}" x2="{w - pad_r}" y2="{yp:.1f}" stroke="#1e293b" stroke-width="1"/>'
        )
        lines.append(
            f'<text x="{pad_l - 10}" y="{yp + 4:.1f}" text-anchor="end" fill="#6ee7b7" font-size="11" font-family="sans-serif">{100 * frac:.0f}%</text>'
        )
        lines.append(
            f'<text x="{w - pad_r + 10}" y="{yp + 4:.1f}" text-anchor="start" fill="#fca5a5" font-size="11" font-family="sans-serif">{max_evict * frac:.0f}</text>'
        )

    group_w = plot_w / len(cache_results)
    bar_w = 58
    pts = []

    for idx, item in enumerate(cache_results):
        rp = item["report"]
        eng = rp.get("cache_engine_stats") or {}
        hit_pct = rp["hit_ratio_pct"]
        evicts = eng.get("evictions", 0)
        kb = item["cache_max_bytes"] // 1024
        label = f"{kb // 1024} MB" if kb >= 1024 else f"{kb} KB"

        cx = pad_l + group_w * (idx + 0.5)
        bh = (hit_pct / 100.0) * plot_h
        bx = cx - bar_w / 2
        by = pad_t + plot_h - bh
        lines.append(f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w}" height="{bh:.1f}" rx="4" fill="#10b981" opacity="0.88"/>')
        lines.append(
            f'<text x="{cx:.1f}" y="{by - 8:.1f}" text-anchor="middle" fill="#6ee7b7" font-size="11" font-weight="700" font-family="sans-serif">{hit_pct:.1f}%</text>'
        )

        py = pad_t + plot_h - (evicts / max_evict) * plot_h
        pts.append((cx, py, evicts))
        lines.append(
            f'<text x="{cx:.1f}" y="{pad_t + plot_h + 24}" text-anchor="middle" fill="#e2e8f0" font-size="12" font-weight="700" font-family="sans-serif">{label}</text>'
        )

    poly = " ".join(f"{x:.1f},{y:.1f}" for x, y, _ in pts)
    lines.append(f'<polyline fill="none" stroke="#ef4444" stroke-width="3" points="{poly}"/>')
    for cx, py, evicts in pts:
        lines.append(f'<circle cx="{cx:.1f}" cy="{py:.1f}" r="5" fill="#ef4444" stroke="#0f172a" stroke-width="1.5"/>')
        lines.append(
            f'<text x="{cx:.1f}" y="{py - 11:.1f}" text-anchor="middle" fill="#fecaca" font-size="11" font-weight="700" font-family="sans-serif">{evicts}건</text>'
        )

    lines.append("</svg>")
    return "\n".join(lines)


def generate_charts_and_dashboard() -> Path:
    """Read benchmark & probe JSON outputs and emit SVG charts + HTML report."""
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    bench_path = OUT_DIR / "benchmark_results.json"
    if not bench_path.exists():
        raise FileNotFoundError(f"Benchmark JSON not found: {bench_path}. Run --bench first.")
    bench = json.loads(bench_path.read_text(encoding="utf-8"))

    probe_path = OUT_DIR / "domain_probe.json"
    probes = json.loads(probe_path.read_text(encoding="utf-8")) if probe_path.exists() else []

    svg_modes = build_modes_svg(bench["mode_comparison"])
    svg_threads = build_threads_svg(bench["thread_limit_sweep"])
    svg_cache = build_cache_size_svg(bench["cache_size_sweep"])

    (OUT_DIR / "chart_modes.svg").write_text(svg_modes, encoding="utf-8")
    (OUT_DIR / "chart_threads.svg").write_text(svg_threads, encoding="utf-8")
    (OUT_DIR / "chart_cache_size.svg").write_text(svg_cache, encoding="utf-8")

    probe_rows_html = []
    for p in probes:
        badge_cls = "tag-ok" if p["is_cacheable"] else "tag-no"
        probe_rows_html.append(
            f"<tr>"
            f"<td>{html.escape(p['label'])}</td>"
            f"<td><code>{html.escape(p['host'])}</code></td>"
            f"<td>{p['status']}</td>"
            f"<td>{p['bytes']:,}</td>"
            f"<td>{p['latency_ms']} ms</td>"
            f"<td><code>{html.escape(p['cache_control'])}</code></td>"
            f"<td>{'YES' if p['has_set_cookie'] else 'NO'}</td>"
            f"<td><span class='{badge_cls}'>{html.escape(p['recommendation'])}</span></td>"
            f"</tr>"
        )

    mode_rows_html = []
    for m in bench["mode_comparison"]:
        ld, rp = m["load"], m["report"]
        mode_rows_html.append(
            f"<tr>"
            f"<td><strong>{html.escape(m['title'])}</strong></td>"
            f"<td>{ld['total_wall_sec']:.3f} s</td>"
            f"<td>{ld['throughput_rps']:.2f} r/s</td>"
            f"<td>{ld['avg_latency_ms']:.2f} ms</td>"
            f"<td>{ld['p95_latency_ms']:.2f} ms</td>"
            f"<td>{rp['hit_ratio_pct']:.1f}%</td>"
            f"<td>{rp['saved_bandwidth_bytes'] / 1024.0:.1f} KB</td>"
            f"</tr>"
        )

    dashboard_html = f"""<!DOCTYPE html>
<html lang="ko">
<head>
  <meta charset="utf-8" />
  <title>역할 ④ 통합 성능 분석 &amp; 후보 도메인 실측 리포트</title>
  <style>
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 28px 24px 48px;
      background: #020617;
      color: #f1f5f9;
      font-family: "Malgun Gothic", "Noto Sans KR", -apple-system, sans-serif;
    }}
    .wrap {{ max-width: 1120px; margin: 0 auto; }}
    h1 {{ margin: 0 0 6px; font-size: 1.55rem; color: #f8fafc; }}
    .sub {{ margin: 0 0 22px; color: #94a3b8; font-size: 0.9rem; }}
    h2 {{ margin: 26px 0 12px; font-size: 1.15rem; color: #7dd3fc; border-bottom: 1px solid #1e293b; padding-bottom: 6px; }}
    .chart-box {{ margin-bottom: 20px; }}
    .chart-box svg {{ width: 100%; height: auto; display: block; }}
    table {{
      width: 100%;
      border-collapse: collapse;
      background: #0f172a;
      border: 1px solid #334155;
      border-radius: 10px;
      overflow: hidden;
      font-size: 0.85rem;
      margin-bottom: 18px;
    }}
    th, td {{ padding: 9px 11px; border-bottom: 1px solid #1e293b; text-align: left; }}
    th {{ background: #1e293b; color: #cbd5e1; font-weight: 700; }}
    code {{ background: #1e293b; padding: 2px 5px; border-radius: 4px; color: #bae6fd; font-size: 0.82em; }}
    .tag-ok {{ background: rgba(16, 185, 129, 0.18); color: #6ee7b7; padding: 3px 7px; border-radius: 6px; font-weight: 700; font-size: 0.78em; }}
    .tag-no {{ background: rgba(245, 158, 11, 0.18); color: #fde68a; padding: 3px 7px; border-radius: 6px; font-weight: 700; font-size: 0.78em; }}
    .ws-box {{
      background: #0f172a;
      border: 1px solid #334155;
      border-left: 4px solid #38bdf8;
      border-radius: 10px;
      padding: 14px 18px;
      font-size: 0.88rem;
      line-height: 1.6;
    }}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>역할 ④ 통합·성능 분석 &amp; 선택적 HTTPS 캐시 실측 대시보드</h1>
    <p class="sub">생성 시각: {html.escape(bench['generated_at'])} · Origin 지연 {bench['origin_delay_ms']} ms · Working Set {bench['working_set_kb']} KB</p>

    <h2>성능 비교 요약표</h2>
    <table>
      <thead>
        <tr><th>시나리오</th><th>총 시간</th><th>처리량</th><th>평균 지연</th><th>p95 지연</th><th>적중률</th><th>절감 대역폭</th></tr>
      </thead>
      <tbody>{''.join(mode_rows_html)}</tbody>
    </table>

    <div class="chart-box">{svg_modes}</div>
    <div class="chart-box">{svg_threads}</div>
    <div class="chart-box">{svg_cache}</div>

    <h2>GitHub 후보 도메인 실측 결과 (선택적 MITM 대상 선정 근거)</h2>
    <table>
      <thead>
        <tr><th>대상</th><th>호스트</th><th>Status</th><th>크기(B)</th><th>지연</th><th>Cache-Control</th><th>Set-Cookie</th><th>권장 분기</th></tr>
      </thead>
      <tbody>{''.join(probe_rows_html) if probe_rows_html else '<tr><td colspan="8">domain_probe.json 없음 (--probe-domains 실행 필요)</td></tr>'}</tbody>
    </table>

    <h2>Wireshark 패킷 분석 검증 3장면 체크리스트</h2>
    <div class="ws-box">
      1. <strong>비대상 도메인(Tunnel)</strong>: <code>CONNECT</code> → <code>200 Connection Established</code> 이후 Client ↔ Proxy ↔ Origin 양방향 TLS 암호화 터널 중계 확인<br/>
      2. <strong>지정 도메인 1차 요청(Cache MISS)</strong>: Client ↔ Proxy TLS 세션과 함께 <strong>Proxy ↔ Origin TLS Handshake 및 데이터 패킷 발생</strong> 확인<br/>
      3. <strong>지정 도메인 2차 요청(Cache HIT)</strong>: Client ↔ Proxy TLS 응답만 발생하고 <strong>Proxy ↔ Origin 구간 패킷 0건</strong> (원서버 미접속 입증)
    </div>
  </div>
</body>
</html>
"""
    report_path = OUT_DIR / "performance_report.html"
    report_path.write_text(dashboard_html, encoding="utf-8")
    print(f"Saved SVG charts & HTML dashboard -> {report_path}")
    return report_path


# =====================================================================
# 4. Wireshark Capture Guide & tshark .pcapng Analyzer
# =====================================================================
def write_wireshark_guide() -> Path:
    """Write a practical Wireshark & tshark packet verification guide under out/role4/."""
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    guide = """# 역할 ④ Wireshark 패킷 분석 가이드 (선택적 HTTPS MITM vs CONNECT 터널)

## 1. 캡처 환경 준비
- **인터페이스**: Loopback 캡처 시 `Adapter for loopback traffic capture (Npcap)` 선택 (프록시 포트 `8888`), 외부 Origin 구간은 기본 이더넷/Wi-Fi 인터페이스 동시 캡처
- **기본 디스플레이 필터**:
  - 프록시 수신 트래픽 전체: `tcp.port == 8888`
  - HTTPS TLS 핸드셰이크만 보기: `tls.handshake.type == 1`
  - 특정 SNI 도메인 필터: `tls.handshake.extensions_server_name contains "githubusercontent.com"`
  - HTTP CONNECT 요청 확인: `http.request.method == "CONNECT"`
- **(선택) 복호화 키 로그 연동**:
  - 프록시/테스트 실행 전 `SSLKEYLOGFILE` 환경변수를 지정하고, Wireshark `Edit -> Preferences -> Protocols -> TLS -> (Pre)-Master-Secret log filename`에 연결하면 TLS 내부의 `HTTP/1.1 200 OK` 및 `Cache-Control` 헤더까지 평문으로 확인할 수 있습니다.

## 2. 발표·보고서용 핵심 비교 3장면
| 장면 | 확인 대상 | Wireshark 관찰 포인트 | 입증 내용 |
| :--- | :--- | :--- | :--- |
| **장면 1** | 비대상 HTTPS 도메인 | `CONNECT` 이후 `Proxy ↔ Origin` 암호화 터널 스트림 지속 | 일반 HTTPS 사이트는 복호화 없이 안전하게 터널링 |
| **장면 2** | 지정 도메인 1차 요청 (**MISS**) | `Client ↔ Proxy` + `Proxy ↔ Origin:443` **TLS Handshake 및 App Data 패킷 다수 발생** | 프록시가 원서버에서 정적 리소스를 받아와 캐시에 적재 |
| **장면 3** | 지정 도메인 2차 요청 (**HIT**) | `Client ↔ Proxy` 응답 패킷만 존재, **`Proxy ↔ Origin:443` 패킷 0건** | 원서버에 재접속하지 않고 `LRUCache`에서 즉시 응답 |

## 3. 자동 요약 CLI (`tshark` 설치 시)
```powershell
python role4_analysis.py --analyze-pcap capture.pcapng --proxy-port 8888
```
"""
    guide_path = OUT_DIR / "wireshark_analysis_guide.md"
    guide_path.write_text(guide, encoding="utf-8")
    print(f"Saved Wireshark guide -> {guide_path}")
    return guide_path


def find_tshark_executable() -> str | None:
    """Locate Wireshark's tshark CLI on Windows or PATH."""
    candidates = [
        r"C:\Program Files\Wireshark\tshark.exe",
        r"C:\Program Files (x86)\Wireshark\tshark.exe",
    ]
    for c in candidates:
        if os.path.isfile(c):
            return c
    return shutil.which("tshark")


def analyze_pcap_file(pcap_path: str, proxy_port: int = 8888) -> dict:
    """Summarize proxy-port vs origin-443 packets and TLS SNI hosts using tshark."""
    target = Path(pcap_path)
    if not target.is_file():
        raise FileNotFoundError(f"Capture file not found: {target}")

    tshark = find_tshark_executable()
    if not tshark:
        raise RuntimeError(
            "tshark executable not found. Install Wireshark (with TShark) or add it to PATH."
        )

    def _run_tshark(display_filter: str, fields: list[str]) -> list[list[str]]:
        cmd = [tshark, "-r", str(target), "-Y", display_filter, "-T", "fields"]
        for f in fields:
            cmd.extend(["-e", f])
        proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
        rows = []
        for line in proc.stdout.splitlines():
            if line.strip():
                rows.append(line.split("\t"))
        return rows

    proxy_rows = _run_tshark(f"tcp.port == {proxy_port}", ["frame.len"])
    origin_rows = _run_tshark("tcp.port == 443", ["frame.len"])
    sni_rows = _run_tshark(
        "tls.handshake.extensions_server_name",
        ["tls.handshake.extensions_server_name"],
    )

    proxy_bytes = sum(int(r[0]) for r in proxy_rows if r and r[0].isdigit())
    origin_bytes = sum(int(r[0]) for r in origin_rows if r and r[0].isdigit())
    sni_counts: dict[str, int] = {}
    for row in sni_rows:
        host = row[0].strip() if row else ""
        if host:
            sni_counts[host] = sni_counts.get(host, 0) + 1

    summary = {
        "pcap_file": str(target),
        "proxy_port": proxy_port,
        "proxy_packets": len(proxy_rows),
        "proxy_bytes": proxy_bytes,
        "origin_443_packets": len(origin_rows),
        "origin_443_bytes": origin_bytes,
        "tls_sni_counts": dict(sorted(sni_counts.items(), key=lambda kv: (-kv[1], kv[0]))),
    }
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Role 4 Analysis Suite: Domain Probing, Benchmarks, SVG Charts & Wireshark Tools"
    )
    parser.add_argument("--probe-domains", action="store_true", help="Probe live GitHub/HTTPS candidate URLs")
    parser.add_argument("--bench", action="store_true", help="Run 3-mode, thread-limit, and cache-size benchmarks")
    parser.add_argument("--charts", action="store_true", help="Generate SVG charts and HTML report from benchmark JSON")
    parser.add_argument("--wireshark-guide", action="store_true", help="Write Wireshark 3-scene analysis guide")
    parser.add_argument("--analyze-pcap", default=None, help="Analyze a .pcap/.pcapng capture using tshark")
    parser.add_argument("--proxy-port", type=int, default=8888, help="Proxy port for --analyze-pcap (default: 8888)")
    parser.add_argument("--all", action="store_true", help="Run domain probe, benchmarks, charts, and Wireshark guide")
    args = parser.parse_args()

    if not any(
        [
            args.all,
            args.probe_domains,
            args.bench,
            args.charts,
            args.wireshark_guide,
            args.analyze_pcap,
        ]
    ):
        parser.print_help()
        return

    if args.all or args.probe_domains:
        probe_candidate_domains()
    if args.all or args.bench:
        run_benchmarks()
    if args.all or args.charts:
        generate_charts_and_dashboard()
    if args.all or args.wireshark_guide:
        write_wireshark_guide()
    if args.analyze_pcap:
        analyze_pcap_file(args.analyze_pcap, proxy_port=args.proxy_port)


if __name__ == "__main__":
    main()
