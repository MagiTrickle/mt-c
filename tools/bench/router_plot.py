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
LEFT, RIGHT, TOP, BOTTOM = 135, 1145, 76, 426
X_MIN = 80


def logarithmic_divisions(low, high):
    """Yield each tick and whether it starts a new decade."""
    for power in range(math.floor(math.log10(low)), math.floor(math.log10(high)) + 1):
        decade = 10 ** power
        for digit in range(1, 10):
            position = digit * decade
            if low <= position <= high:
                yield position, digit == 1


# Keep the existing measurement units and log-scaled axes: the real-router
# results span orders of magnitude, unlike the three-point historic plots.
CHARTS = (
    ("rps", "Пропускная способность DNS", "Успешных ответов в секунду",
     "benchmark-throughput.svg", 15, 1600, (20, 50, 100, 200, 500, 1000)),
    ("cost", "CPU на один успешный DNS-запрос", "Время CPU на запрос, мс",
     "benchmark-cpu.svg", 0.48, 160, (1, 2, 5, 10, 20, 50, 100)),
    ("rss", "Потребление памяти (RSS)", "RSS после нагрузки, МиБ",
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
    x_max = 1.6 * max(r["rules"] for run in runs for r in run.loads)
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
    put('<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="520" '
        'viewBox="0 0 1200 520" role="img" aria-labelledby="title desc">')
    put(f'  <title id="title">{escape(title)} (mt-c и MagiTrickle)</title>')
    put('  <desc id="desc">MT7621, UDP, 10 клиентов. Медианы трёх прогонов по 20 с. '
        'Отрезки показывают диапазон для текущих версий.</desc>')
    put('''  <style>
    :root {
      color-scheme: light dark;
      --ink: #171717;
      --muted: #656565;
      --mt: #1f4e94;
      --go: #539af8;
      --mt-old: #92a6c4;
      --go-old: #acd4ff;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --ink: #f3f3f3;
        --muted: #afafaf;
        --mt: #a4cdfb;
        --go: #3a83f7;
        --mt-old: #587499;
        --go-old: #254b88;
      }
    }
    text {
      font-family: "Helvetica Neue", "Noto Sans Display", Aptos, Helvetica, sans-serif;
      font-weight: 400;
      font-size: 18px;
      letter-spacing: -0.02em;
      fill: var(--ink);
    }
    .legend, .axis-label { font-size: 20px; }
    .previous { --mt: var(--mt-old); --go: var(--go-old); }
    .previous .legend { fill: var(--muted); }
    .mt { color: var(--mt); }
    .go { color: var(--go); }
    .series { stroke: currentColor; stroke-width: 2.4; stroke-linejoin: round; fill: none; }
    .previous .series { stroke-width: 1.8; }
    .range { stroke: currentColor; stroke-width: 1.4; opacity: 0.65; fill: none; }
    circle { fill: currentColor; }
    .axis { stroke: var(--ink); stroke-width: 1.3; fill: none; }
  </style>''')

    # List both current versions first, then their predecessors in the same order.
    for i, run in enumerate(runs):
        for backend, key, offset in (("mt-c", "mt", 0), ("original", "go", 184)):
            x = LEFT + offset + i * 470
            put(f'<g class="{key} {"previous" if i else "current"}">')
            put(f'<circle cx="{x}" cy="29" r="8"/>')
            put(text(x + 19, 36, run.labels[backend], "legend"))
            put('</g>')

    put(f'<path class="axis" d="M{LEFT} {TOP} V{BOTTOM} H{RIGHT}"/>')
    for tick in y_ticks:
        y = y_pos(tick)
        put(f'<path class="axis" d="M{LEFT} {num(y)} h-7"/>')
        put(text(LEFT-18, y+6, f"{tick:,}".replace(",", "\u202f"), "tick", 'text-anchor="end"'))
    for tick, major in logarithmic_divisions(X_MIN, x_max):
        x = x_pos(tick)
        show = major or tick in (20000, 500000)
        put(f'<path class="axis" d="M{num(x)} {BOTTOM} v{8 if show else 4}"/>')
        if show:
            put(text(x, BOTTOM+32, f"{tick:,}".replace(",", "\u202f"), "tick", 'text-anchor="middle"'))
    put(text((LEFT+RIGHT)//2, BOTTOM+70, "Количество правил", "axis-label", 'text-anchor="middle"'))
    center = (TOP + BOTTOM) // 2
    put(text(38, center, ylabel, "axis-label",
             f'text-anchor="middle" transform="rotate(-90 38 {center})"'))

    def draw_series(run, backend, previous):
        loads = run.loads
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
        put(f'<path d="{d}" class="series"/>')
        if previous:
            return
        put('<g class="range">')
        for size, minimum, _, maximum in points:
            xx, high, low = x_pos(size), y_pos(maximum), y_pos(minimum)
            put(f'<path d="M{num(xx)} {num(high)} V{num(low)} '
                f'M{num(xx-4)} {num(high)} H{num(xx+4)} '
                f'M{num(xx-4)} {num(low)} H{num(xx+4)}"/>')
        put('</g>')
        # Label the README comparison point and the last measured value.
        for size, minimum, median, maximum in points:
            x, y = x_pos(size), y_pos(median)
            put(f'<circle cx="{num(x)}" cy="{num(y)}" r="5.8"/>')
            if size == sizes[-1]:
                put(text(x + 14, y + 6, readable_value(kind, median), "value"))
            elif size == 1000:
                below = (kind, backend) in (("rps", "original"), ("cost", "mt-c"))
                label_y = y_pos(minimum) + 27 if below else y_pos(maximum) - 16
                put(text(x, label_y, readable_value(kind, median), "value", 'text-anchor="middle"'))

    for i, run in reversed(list(enumerate(runs))):
        for backend, key in (("original", "go"), ("mt-c", "mt")):
            put(f'<g class="{key} {"previous" if i else "current"}">')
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
