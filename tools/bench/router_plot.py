#!/usr/bin/env python3
"""Rebuild README router charts in the original borderless, theme-aware SVG style.

Requires only Python 3 stdlib. Reads original JSONL (not the historical
host-only baseline) and plots the median and range of three UDP capacity
runs. Earlier versions show only the median. Failed starts stay in the report.
"""

import argparse
import json
import math
import statistics
from dataclasses import dataclass
from pathlib import Path
from xml.sax.saxutils import escape


# Borderless, theme-aware plots based on the earlier README charts.
LEFT, RIGHT, TOP, BOTTOM = 150, 1120, 70, 402
X_MIN = 76


def logarithmic_divisions(low, high):
    """(coordinate, tier) for full log-paper 1..9 divisions of each decade."""
    for power in range(math.floor(math.log10(low)) - 1,
                       math.ceil(math.log10(high)) + 1):
        decade = 10 ** power
        for digit in range(1, 10):
            position = digit * decade
            if low <= position <= high:
                tier = "major" if digit == 1 else "mid" if digit in (2, 5) else "minor"
                yield position, tier

# Keep the existing measurement units and log-scaled axes: the real-router
# results span orders of magnitude, unlike the three-point historic plots.
CHARTS = (
    ("rps", "Пропускная способность DNS", "Успешные запросы / с",
     "benchmark-throughput.svg", 15, 1600, (20, 50, 100, 200, 500, 1000)),
    ("cost", "CPU на один успешный DNS-запрос", "CPU демона, мс / запрос",
     "benchmark-cpu.svg", 0.48, 160, (1, 2, 5, 10, 20, 50, 100)),
    ("rss", "Потребление памяти (RSS)", "RSS демона, МиБ",
     "benchmark-memory.svg", 2, 40, (3, 5, 10, 20, 30)),
)


def num(n):
    """Stable, compact numeric SVG attributes."""
    return f"{n:.3f}".rstrip("0").rstrip(".")


def text(x, y, label, css="", extra=""):
    return (f'<text x="{num(x)}" y="{num(y)}" class="{css}" {extra}>'
            f'{escape(str(label))}</text>')


def measured(row, kind):
    if kind == "rps":
        return row["rps"]
    if kind == "rss":
        return row["after"]["VmRSS"] / 1024
    # CPU pct: 100% means one full logical core. Successful answers only in
    # denominator, while CPU also includes processing failed requests.
    return (row["cpu_pct"] / 100 * row["cpu_interval_sec"]
            / row["ok"] * 1000)


def readable_value(kind, value):
    if kind == "rps":
        return f"{value:.0f}"
    return f"{value:.2f}".replace(".", ",")


@dataclass
class Run:
    loads: list
    labels: dict


def draw_chart(runs, kind, title, ylabel, min_y, max_y, y_ticks):
    x_max = 1.55 * max(r["rules"] for run in runs for r in run.loads)
    values = [measured(row, kind) for run in runs for row in run.loads]
    if kind == "rss" and max(values) >= 35:
        max_y, y_ticks = 180, (3, 5, 10, 20, 50, 100)
    if not min_y <= min(values) <= max(values) <= max_y:
        raise ValueError(f"{kind} values outside plot bounds")

    def x_pos(value):
        return LEFT + math.log(value / X_MIN) / math.log(x_max / X_MIN) * (RIGHT - LEFT)

    def y_pos(value):
        return BOTTOM - math.log(value / min_y) / math.log(max_y / min_y) * (BOTTOM - TOP)

    svg = []
    put = svg.append
    put('<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="490" '
        'viewBox="0 0 1200 490" role="img" aria-labelledby="title desc">')
    put(f'  <title id="title">{escape(title)} — mt-c и MagiTrickle</title>')
    put('  <desc id="desc">MT7621, UDP, 10 клиентов. Медианы трёх прогонов по 20 с. '
        'Отрезки показывают диапазон для текущих версий. Логарифмические оси.</desc>')
    put('''  <style>
    :root {
      color-scheme: light dark;
      --ink: #424750;
      --muted: #6b7280;
      --axis: #97a1af;
      --grid-major: #d5dce6;
      --grid-mid: #edf0f4;
      --mt: #315fc1;
      --go: #13847e;
      --mt-old: #a4b9e3;
      --go-old: #8ec8bf;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --ink: #c9cdd3;
        --muted: #a6abb3;
        --axis: #737d89;
        --grid-major: #36404c;
        --grid-mid: #222b36;
        --mt: #80a3ff;
        --go: #53cebb;
        --mt-old: #495f8e;
        --go-old: #376f6b;
      }
    }
    text { font-family: Inter, ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; fill: var(--ink); }
    .axis-label { font-size: 17px; font-weight: 600; }
    .tick { font-size: 16px; }
    .tick text { fill: var(--muted); }
    .legend { font-size: 18px; font-weight: 600; }
    .value { font-size: 17px; font-weight: 600; }
    .previous { --mt: var(--mt-old); --go: var(--go-old); }
    .previous .legend { fill: var(--muted); font-weight: 400; }
    .series { fill: none; stroke-width: 4; stroke-linecap: round; stroke-linejoin: round; }
    .previous .series { stroke-width: 2.5; }
    .axis { stroke: var(--axis); stroke-width: 1.3; }
    .grid-major { stroke: var(--grid-major); }
    .grid-mid { stroke: var(--grid-mid); }
    .c-line { stroke: var(--mt); }
    .go-line { stroke: var(--go); }
    .c-point, .c-point text { fill: var(--mt); }
    .go-point, .go-point text { fill: var(--go); }
  </style>''')
    # Keep versions of the same project next to each other in one row.
    legend = {"mt-c": (185, 365), "original": (600, 835)} if len(runs) == 2 else {
        "mt-c": (400,), "original": (620,)}
    for backend, xs in legend.items():
        key = "c" if backend == "mt-c" else "go"
        for i, x in enumerate(xs):
            put(f'<g class="{"previous" if i else "current"}">')
            put(f'<path d="M{x} 29 h40" class="series {key}-line"/>')
            if not i:
                put(f'<circle cx="{x+20}" cy="29" r="5" class="{key}-point"/>')
            put(text(x+52, 35, runs[i].labels[backend], "legend"))
            put('</g>')

    # Grid lines at 1, 2 and 5 per decade. Keep minor ticks on the axes only.
    put('<g aria-hidden="true">')
    for value, tier in logarithmic_divisions(X_MIN, x_max):
        if tier == "minor":
            continue
        xx = num(x_pos(value))
        put(f'  <line class="grid-{tier}" x1="{xx}" y1="{TOP}" '
            f'x2="{xx}" y2="{BOTTOM}"/>')
    for value, tier in logarithmic_divisions(min_y, max_y):
        if tier == "minor":
            continue
        yy = num(y_pos(value))
        put(f'  <line class="grid-{tier}" x1="{LEFT}" y1="{yy}" '
            f'x2="{RIGHT}" y2="{yy}"/>')
    put('</g>')

    # Axis strokes and minor/major ticks live above the grid.
    put(f'<line class="axis" x1="{LEFT}" y1="{TOP}" x2="{LEFT}" y2="{BOTTOM}"/>')
    put(f'<line class="axis" x1="{LEFT}" y1="{BOTTOM}" x2="{RIGHT}" y2="{BOTTOM}"/>')
    put('<g class="axis" aria-hidden="true">')
    for value, tier in logarithmic_divisions(X_MIN, x_max):
        xx = num(x_pos(value))
        tick_length = 9 if tier == "major" else 6 if tier == "mid" else 3
        put(f'  <line x1="{xx}" y1="{BOTTOM}" x2="{xx}" '
            f'y2="{BOTTOM+tick_length}"/>')
    for value, tier in logarithmic_divisions(min_y, max_y):
        yy = num(y_pos(value))
        tick_length = 9 if tier == "major" else 6 if tier == "mid" else 3
        put(f'  <line x1="{LEFT-tick_length}" y1="{yy}" '
            f'x2="{LEFT}" y2="{yy}"/>')
    put('</g>')
    put('<g class="tick" text-anchor="end">')
    for tick in y_ticks:
        put('  ' + text(132, y_pos(tick) + 5, f"{tick:g}"))
    put('</g>')
    put('<g class="tick" text-anchor="middle">')
    for tick, tier in logarithmic_divisions(X_MIN, x_max):
        if tier == "major" or tick in (20000, 500000):
            put('  ' + text(x_pos(tick), BOTTOM+31, f"{tick:,}".replace(",", "\u202f")))
    put('</g>')
    put(text(635, BOTTOM+66, "Количество правил", "axis-label", 'text-anchor="middle"'))
    center = (TOP + BOTTOM) // 2
    put(text(56, center, ylabel, "axis-label",
             f'text-anchor="middle" transform="rotate(-90 56 {center})"'))

    def draw_series(run, backend, previous):
        loads = run.loads
        line_class = "go-line" if backend == "original" else "c-line"
        point_class = "go-point" if backend == "original" else "c-point"
        sizes = sorted({r["rules"] for r in loads if r["backend"] == backend})
        points = []
        for size in sizes:
            trials = [r for r in loads if r["backend"] == backend and r["rules"] == size]
            if len(trials) != 3:
                raise ValueError(f"expected three repeats for {backend}, {size}")
            values = sorted(measured(r, kind) for r in trials)
            points.append((size, values[0], statistics.median(values), values[-1]))
        d = ' '.join(("M" if i == 0 else "L") + f'{num(x_pos(size))} {num(y_pos(mid))}'
                     for i, (size, _, mid, _) in enumerate(points))
        put(f'<path d="{d}" class="series {line_class}"/>')
        if previous:
            return
        put(f'<g class="{line_class}" stroke-width="1.6" opacity="0.6" fill="none">')
        for size, minimum, _, maximum in points:
            xx, high, low = x_pos(size), y_pos(maximum), y_pos(minimum)
            put(f'<path d="M{num(xx)} {num(high)} V{num(low)} '
                f'M{num(xx-4)} {num(high)} H{num(xx+4)} '
                f'M{num(xx-4)} {num(low)} H{num(xx+4)}"/>')
        put('</g>')
        # Label the README comparison point and the last measured value.
        put(f'<g class="{point_class} value">')
        for size, minimum, median, maximum in points:
            x, y = x_pos(size), y_pos(median)
            put(f'<circle cx="{num(x)}" cy="{num(y)}" r="5"/>')
            if size == sizes[-1]:
                put(text(x + 14, y + 6, readable_value(kind, median)))
            elif size == 1000:
                below = (kind, backend) in (("rps", "original"), ("cost", "mt-c"))
                label_y = y_pos(minimum) + 27 if below else y_pos(maximum) - 16
                put(text(x, label_y, readable_value(kind, median), extra='text-anchor="middle"'))
        put('</g>')

    for i, run in reversed(list(enumerate(runs))):
        put(f'<g class="{"previous" if i else "current"}">')
        for backend in ("original", "mt-c"):
            draw_series(run, backend, i > 0)
        put('</g>')
    put('</svg>')
    return '\n'.join(svg) + '\n'


def read_run(sources):
    measurements = [json.loads(line) for path in sources
                    for line in path.read_text(encoding="utf-8").splitlines()
                    if line.strip()]
    failures = [r for r in measurements if r["metric"] == "failure"
                and r["scenario"] == "capacity" and r["proto"] == "udp"]
    rows = [r for r in measurements if r["metric"] == "load"
            and r["scenario"] == "capacity" and r["proto"] == "udp"]
    if any(r["duration_sec"] != 20 or r["concurrency"] != 10 for r in rows):
        raise ValueError("expected 20 s and 10 clients")
    sizes = {r["rules"] for r in rows + failures}
    for size in sizes:
        if len({r["config_sha256"] for r in rows + failures if r["rules"] == size}) != 1:
            raise ValueError(f"config mismatch at {size} rules")
    for backend in ("original", "mt-c"):
        stopped = {r["rules"] for r in failures if r["backend"] == backend}
        for size in sizes:
            reps = sorted(r["rep"] for r in rows if r["backend"] == backend and r["rules"] == size)
            failed = sorted(r["rep"] for r in failures if r["backend"] == backend and r["rules"] == size)
            if not reps and not failed and stopped and size > min(stopped):
                continue
            if (reps, failed) not in (([0, 1, 2], []), ([], [0, 1, 2])):
                raise ValueError(f"incomplete samples: {backend}, {size} (loads {reps}, failures {failed})")
    labels = {"mt-c": "mt-c", "original": "MagiTrickle"}
    metadata = sources[0].parent / "packages.json"
    if metadata.is_file():
        packages = json.loads(metadata.read_text(encoding="utf-8"))
        for backend in labels:
            version = packages[backend.replace("-", "_")]["version"]
            labels[backend] += " " + version.split("~")[0].split("-")[0]
    return Run(rows, labels)


def plot(sources, output, previous=None):
    runs = [read_run(sources)]
    if previous:
        runs.append(read_run(previous))
    output.mkdir(parents=True, exist_ok=True)
    for kind, title, ylabel, filename, min_y, max_y, ticks in CHARTS:
        (output / filename).write_text(
            draw_chart(runs, kind, title, ylabel, min_y, max_y, ticks),
            encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path, nargs="+")
    parser.add_argument("--output", type=Path, default=Path("img"))
    parser.add_argument("--previous", type=Path, nargs="+", help="earlier JSONL files for comparison")
    args = parser.parse_args()
    plot(args.results, args.output, args.previous)
