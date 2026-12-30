#!/usr/bin/env python3
"""
Draws the report figures from data/measurements (Python standard library only).

    python3 bench/charts.py        # writes docs/figures/*.svg

For each experiment the newest result folder is used, so running the measurements
again and then this script updates every figure.
"""

import csv
import json
from html import escape
from statistics import median

from measure import ROOT

DATA, OUT = ROOT / "data" / "measurements", ROOT / "docs" / "figures"
GRAY, ORANGE, AQUA, BLUE = "#8a8a8a", "#f47230", "#00a383", "#257de0"
INK, MUTED, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"
WIDTH, LEFT, RIGHT = 860, 190, 70


def newest(filename, **settings):
    """Rows of the newest result file whose run settings match."""
    for path in sorted(DATA.glob(f"*/{filename}"), reverse=True):
        used = json.loads((path.parent / "summary.json").read_text(encoding="utf-8"))["settings"]
        if all(used.get(key) == value for key, value in settings.items()):
            with open(path, newline="", encoding="utf-8") as fp:
                return list(csv.DictReader(fp))
    raise SystemExit(f"No result found for {filename}")


def values(rows, column, **where):
    return [float(row[column]) for row in rows if all(row[key] == value for key, value in where.items())]


class Svg:
    def __init__(self, title, note, height):
        self.height = height
        self.parts = [f'<rect width="{WIDTH}" height="{height}" fill="#ffffff"/>']
        self.text(24, 34, title, size=19, weight=700)
        self.text(24, 57, note, size=13, fill=MUTED)
        self.label = title

    def text(self, x, y, text, size=13, fill=INK, anchor="start", weight=400):
        self.parts.append(f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size}" fill="{fill}" '
                          f'text-anchor="{anchor}" font-weight="{weight}">{escape(str(text))}</text>')

    def line(self, x1, y1, x2, y2, color=GRID, width=1):
        self.parts.append(f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
                          f'stroke="{color}" stroke-width="{width}"/>')

    def dot(self, x, y, color, radius=4.5, opacity=1):
        self.parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{radius}" fill="{color}" '
                          f'fill-opacity="{opacity}" stroke="#ffffff" stroke-width="1.5"/>')

    def bar(self, x, y, width, height, color):
        r = min(4, width / 2)
        self.parts.append(f'<path d="M{x:.1f} {y:.1f}h{width - r:.1f}q{r} 0 {r} {r}v{height - 2 * r:.1f}'
                          f'q0 {r} {-r} {r}h{-(width - r):.1f}z" fill="{color}"/>')

    def legend(self, items, y=80):
        x = 24
        for name, color in items:
            self.parts.append(f'<rect x="{x}" y="{y - 10}" width="12" height="12" rx="3" fill="{color}"/>')
            self.text(x + 18, y, name, fill=MUTED)
            x += 40 + sum(13 if ord(c) > 127 else 7.5 for c in name)

    def x_axis(self, top, bottom, ticks, scale, unit):
        for tick in ticks:
            self.line(scale(tick), top, scale(tick), bottom, AXIS if tick == 0 else GRID)
            self.text(scale(tick), bottom + 18, f"{tick:g}", size=12, fill=MUTED, anchor="middle")
        self.text(scale(ticks[-1]), bottom + 36, unit, size=12, fill=MUTED, anchor="end")

    def save(self, name):
        OUT.mkdir(parents=True, exist_ok=True)
        (OUT / name).write_text(
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {self.height}" role="img" '
            f'aria-label="{escape(self.label)}" font-family="Pretendard, \'Apple SD Gothic Neo\', '
            f'\'Malgun Gothic\', \'Noto Sans KR\', sans-serif">\n' + "\n".join(self.parts) + "\n</svg>\n",
            encoding="utf-8")
        print("wrote", (OUT / name).relative_to(ROOT))


def horizontal(limit):
    return lambda value: LEFT + value / limit * (WIDTH - LEFT - RIGHT)


def browser_figure():
    rows = newest("browser_runs.csv")
    sites = [("https://www.haskell.org/", "haskell.org (먼 서버)", [0, 1, 2, 3, 4, 5]),
             ("https://docs.python.org/3/", "docs.python.org (가까운 서버)", [0, 0.1, 0.2, 0.3, 0.4, 0.5])]
    conditions = [("직접 접속", GRAY, {"condition": "direct"}),
                  ("프록시, 첫 방문자", ORANGE, {"condition": "proxy", "visitor": "first"}),
                  ("프록시, 다음 방문자", BLUE, {"condition": "proxy", "visitor": "later"})]
    svg = Svg("다음 방문자부터는 빨라지지만, 첫 방문자는 더 느리다",
              "실제 Chrome의 페이지 로딩 시간. 점 하나가 새 브라우저의 방문 한 번이고, 굵은 선이 중앙값입니다.", 470)
    y = 92
    for site, name, ticks in sites:
        svg.text(24, y, name, size=14, weight=700)
        scale, top = horizontal(ticks[-1]), y + 12
        svg.x_axis(top, top + 114, ticks, scale, "초")
        for i, (label, color, where) in enumerate(conditions):
            row_y = top + 20 + i * 37
            seconds = [ms / 1000 for ms in values(rows, "load_ms", site=site, **where)]
            svg.text(LEFT - 12, row_y + 4, label, anchor="end")
            for value in seconds:
                svg.dot(scale(value), row_y, color, opacity=0.55)
            middle = median(seconds)
            svg.line(scale(middle), row_y - 12, scale(middle), row_y + 12, INK, 3)
            svg.text(scale(max(seconds)) + 12, row_y + 4, f"{middle:.2f}초", weight=700)
        y += 190
    svg.save("1_browser.svg")


def page_figure():
    rows = newest("page_runs.csv", url=None)
    conditions = [("직접 접속", GRAY, {"condition": "direct"}),
                  ("프록시만", ORANGE, {"condition": "proxy_plain"}),
                  ("+ 연결 재사용", AQUA, {"condition": "proxy_pool"}),
                  ("+ 캐시, 첫 방문", BLUE, {"condition": "proxy_pool_cache", "visit": "cold"}),
                  ("+ 캐시, 재방문", BLUE, {"condition": "proxy_pool_cache", "visit": "warm"})]
    medians = [median(values(rows, "load_s", **where)) for _, _, where in conditions]
    svg = Svg(f"프록시만 붙이면 {medians[1] / medians[0]:.1f}배 느려지고, 연결을 재사용하면 회복된다",
              "파일 205개(약 2MB)를 받는 시간, 5회의 중앙값. 왕복 지연 341ms를 흉내 낸 로컬 원 서버.", 340)
    scale = horizontal(25)
    svg.x_axis(80, 285, [0, 5, 10, 15, 20, 25], scale, "초")
    for i, ((label, color, _), middle) in enumerate(zip(conditions, medians)):
        y = 90 + i * 39
        svg.text(LEFT - 12, y + 16, label, anchor="end")
        svg.bar(LEFT, y, max(scale(middle) - LEFT, 3), 22, color)
        svg.text(max(scale(middle), LEFT + 3) + 8, y + 16, f"{middle:.2f}초", weight=700)
    svg.save("2_page.svg")


def line_figure(name, title, note, series, x_ticks, y_ticks, x_unit, y_unit, peak_of=None):
    svg = Svg(title, note, 440)
    svg.legend([(label, color) for label, color, _ in series], y=84)
    left, right, top, bottom = 70, WIDTH - 90, 118, 380
    x_of = lambda v: left + v / x_ticks[-1] * (right - left)
    y_of = lambda v: bottom - v / y_ticks[-1] * (bottom - top)
    for tick in y_ticks:
        svg.line(left, y_of(tick), right, y_of(tick), AXIS if tick == 0 else GRID)
        svg.text(left - 10, y_of(tick) + 4, f"{tick:,}", size=12, fill=MUTED, anchor="end")
    for tick in x_ticks:
        svg.text(x_of(tick), bottom + 20, f"{tick:,}", size=12, fill=MUTED, anchor="middle")
    svg.text(left - 46, top - 12, y_unit, size=12, fill=MUTED)
    svg.text(right, bottom + 42, x_unit, size=12, fill=MUTED, anchor="end")
    for _, color, points in series:
        path = " ".join(f"{x_of(x):.1f},{y_of(y):.1f}" for x, y in points)
        svg.parts.append(f'<polyline points="{path}" fill="none" stroke="{color}" stroke-width="2.5" '
                         'stroke-linejoin="round" stroke-linecap="round"/>')
        for x, y in points:
            svg.dot(x_of(x), y_of(y), color)
    for label, color, points in series:
        if label == peak_of:
            x, y = max(points, key=lambda point: point[1])
            svg.text(x_of(x), y_of(y) + 26, f"최대 {y:,.0f}", fill=color, anchor="middle", weight=700)
    used = []
    # End labels, highest first, moved down when two lines end close together.
    for x, y in sorted((points[-1] for _, _, points in series), key=lambda point: -point[1]):
        label_y = y_of(y) + 4
        while any(abs(label_y - other) < 16 for other in used):
            label_y += 4
        used.append(label_y)
        svg.text(x_of(x) + 12, label_y, f"{y:,.0f}", weight=700)
    svg.save(name)


def load_figure():
    rows = newest("load_runs.csv")
    rates = sorted({int(row["rate_rps"]) for row in rows})
    series = [(label, color, [(rate, median(values(rows, "throughput_rps", condition=condition, rate_rps=str(rate))))
                              for rate in rates])
              for label, color, condition in [("프록시만", ORANGE, "proxy_plain"),
                                              ("+ 연결 재사용", AQUA, "proxy_pool"),
                                              ("+ 캐시", BLUE, "proxy_pool_cache")]]
    limits = [max(y for _, y in points) for _, _, points in series]
    line_figure("3_load.svg", f"연결 재사용은 처리 한계를 초당 {limits[0]:.0f}건에서 {limits[1]:,.0f}건으로 높인다",
                "보낸 요청률에 따른 실제 처리율, 5회의 중앙값. 왕복 지연 50ms를 흉내 낸 로컬 원 서버.",
                series, [0, 400, 800, 1200, 1600], [0, 400, 800, 1200, 1600], "보낸 요청 (건/초)", "처리한 요청 (건/초)",
                peak_of="+ 연결 재사용")


def crowd_figure():
    rows = newest("crowd_runs.csv")
    users = sorted({int(row["users"]) for row in rows})
    series = [(label, color, [(n, median(values(rows, "p50_ms", users=str(n), **where))) for n in users])
              for label, color, where in [
                  ("직접 접속", GRAY, {"condition": "direct"}),
                  ("프록시, 요청 병합 끔", ORANGE, {"condition": "proxy_no_coalesce", "visit": "cold"}),
                  ("프록시, 요청 병합 켬", BLUE, {"condition": "proxy_coalesce", "visit": "cold"})]]
    line_figure("4_crowd.svg", "동시에 몰려도 요청을 하나로 합치면 응답시간이 거의 늘지 않는다",
                "빈 캐시에 같은 100KB 파일을 동시에 요청, 응답시간 중앙값의 5회 중앙값. 왕복 50ms, 공유 회선 100Mbps를 흉내 냄.",
                series, [0, 10, 20, 30, 40, 50], [0, 100, 200, 300, 400], "동시 사용자 (명)", "응답시간 (ms)")


def shared_cache_figure():
    rows = newest("crowd_runs.csv")
    users = sorted({int(row["users"]) for row in rows})
    series = [(label, color, [(n, median(values(rows, "p50_ms", users=str(n), **where))) for n in users])
              for label, color, where in [
                  ("직접 접속", GRAY, {"condition": "direct"}),
                  ("프록시, 이미 저장된 파일", BLUE, {"condition": "proxy_coalesce", "visit": "warm"})]]
    line_figure("6_shared_cache.svg", "이미 저장된 파일은 50명이 몰려도 빠르게 돌려준다",
                "같은 100KB 파일을 동시에 요청, 응답시간 중앙값의 5회 중앙값. 왕복 50ms, 공유 회선 100Mbps를 흉내 냄.",
                series, [0, 10, 20, 30, 40, 50], [0, 100, 200, 300, 400], "동시 사용자 (명)", "응답시간 (ms)")


def agent_figure():
    rows = newest("agent_runs.csv")
    names = {"after_rush": "붐볐다가 한산해짐", "downloads": "큰 파일 다운로드", "crawler": "절반이 일회성 요청",
             "loop": "같은 순서로 반복", "news": "인기가 계속 바뀜"}
    deciders = [("고정 설정", GRAY, "fixed"), ("단순 규칙", ORANGE, "rule"), ("Solar", BLUE, "solar")]
    svg = Svg("처음 보는 상황에서 Solar는 단순 규칙만큼 적중률을 낸다",
              "개발에 쓰지 않은 상황 5가지, 12개 구간의 평균 적중률, 5회의 중앙값.", 510)
    svg.legend([(label, color) for label, color, _ in deciders], y=84)
    scale = horizontal(100)
    svg.x_axis(100, 455, [0, 20, 40, 60, 80, 100], scale, "적중률 (%)")
    for i, (scenario, name) in enumerate(names.items()):
        y = 108 + i * 70
        svg.text(LEFT - 12, y + 32, name, anchor="end")
        for j, (_, color, decider) in enumerate(deciders):
            middle = median(values(rows, "hit_ratio_pct", scenario=scenario, decider=decider))
            svg.bar(LEFT, y + j * 18, max(scale(middle) - LEFT, 3), 16, color)
            svg.text(max(scale(middle), LEFT + 3) + 7, y + j * 18 + 12.5, f"{middle:.0f}", size=12, weight=700)
    svg.save("5_agent.svg")


if __name__ == "__main__":
    browser_figure()
    page_figure()
    load_figure()
    crowd_figure()
    shared_cache_figure()
    agent_figure()
