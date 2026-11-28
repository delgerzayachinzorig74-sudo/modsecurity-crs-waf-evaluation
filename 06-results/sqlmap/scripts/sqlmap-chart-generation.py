#!/usr/bin/env python3

import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[3]
RESULTS = ROOT / "06-results/sqlmap"
TABLES = RESULTS / "tables"
CHARTS = RESULTS / "charts"

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 10,
    "axes.titlesize": 12,
    "axes.labelsize": 11,
    "xtick.labelsize": 10,
    "ytick.labelsize": 10,
    "legend.fontsize": 9,
    "figure.figsize": (8, 4.8),
    "figure.facecolor": "white",
    "axes.facecolor": "white",
    "axes.spines.top": False,
    "axes.spines.right": False,
    "pdf.fonttype": 42,
    "savefig.dpi": 300
})

BLUE = "#356DA4"
GRAY = "#8795A1"
GREEN = "#438A65"
RED = "#B84C4C"
ORANGE = "#D49A36"

NAMES = [
    "01-http-status-distribution",
    "02-crs-rule-group-occurrences",
    "03-anomaly-score-distribution",
    "04-threshold-and-blocking"
]

assert CHARTS.is_dir()

for name in NAMES:
    for extension in ("png", "pdf"):
        assert not (
            CHARTS / f"{name}.{extension}"
        ).exists()


def read_csv(filename):

    with (TABLES / filename).open(
        newline="", encoding="utf-8"
    ) as f:

        return list(csv.DictReader(f))


def save_chart(fig, name):

    fig.tight_layout()

    for extension in ("png", "pdf"):

        path = CHARTS / f"{name}.{extension}"

        fig.savefig(
            path,
            dpi=300,
            bbox_inches="tight",
            facecolor="white"
        )

        print("Created:", path.relative_to(ROOT))

    plt.close(fig)


def configure_grid(ax, axis="y"):

    ax.set_axisbelow(True)

    ax.grid(
        axis=axis,
        linestyle="--",
        linewidth=0.6,
        alpha=0.3
    )


# ==================================================
# CHART 01: HTTP STATUS DISTRIBUTION
# ==================================================

rows = read_csv(
    "sqlmap-http-status-summary.csv"
)

assert len(rows) == 4

labels = [
    r["experiment_id"] + "\n" + r["waf_mode"]
    for r in rows
]

http200 = np.array([
    int(r["http_200"]) for r in rows
])

http403 = np.array([
    int(r["http_403"]) for r in rows
])

http404 = np.array([
    int(r["http_404"]) for r in rows
])

totals = http200 + http403 + http404

assert totals.tolist() == [35, 52, 26, 21]
assert int(totals.sum()) == 134

x = np.arange(len(rows))

fig, ax = plt.subplots()

ax.bar(
    x, http200, width=0.55,
    label="HTTP 200", color=GREEN
)

ax.bar(
    x, http404, width=0.55,
    bottom=http200,
    label="HTTP 404", color=ORANGE
)

ax.bar(
    x, http403, width=0.55,
    bottom=http200 + http404,
    label="HTTP 403", color=RED
)

for i in range(len(rows)):

    bottom = 0

    for count in (
        http200[i], http404[i], http403[i]
    ):

        if count > 0:

            ax.text(
                i, bottom + count / 2,
                str(count),
                ha="center", va="center",
                color="white",
                fontweight="bold"
            )

        bottom += count

    ax.text(
        i, totals[i] + 1,
        f"n={totals[i]}",
        ha="center", va="bottom"
    )

ax.set_xticks(x, labels)
ax.set_ylabel("Number of HTTP requests")
ax.set_title("HTTP Status Distribution by Experiment")
ax.set_ylim(0, 64)

ax.legend(
    loc="upper center",
    ncol=3,
    frameon=False
)

configure_grid(ax)

save_chart(fig, NAMES[0])


# ==================================================
# CHART 02: CRS RULE GROUP OCCURRENCES
# ==================================================

rows = read_csv(
    "sqlmap-rule-group-summary.csv"
)

assert len(rows) == 7

labels = [
    r["rule_group"] + " - " + r["rule_group_name"]
    for r in rows
]

counts = [
    int(r["rule_occurrences"])
    for r in rows
]

assert sum(counts) == 527

colors = [
    BLUE if r["rule_group"] == "942"
    else GRAY
    for r in rows
]

fig, ax = plt.subplots(figsize=(8, 4.8))

bars = ax.barh(
    labels, counts,
    color=colors,
    height=0.6
)

ax.bar_label(
    bars, padding=4, fontsize=10
)

ax.invert_yaxis()

ax.set_xlabel("Rule occurrences")
ax.set_title("CRS Rule Group Occurrences (n=527)")
ax.set_xlim(0, 240)

configure_grid(ax, axis="x")

save_chart(fig, NAMES[1])


# ==================================================
# CHART 03: ANOMALY SCORE DISTRIBUTION
# ==================================================

rows = [
    r for r in read_csv(
        "sqlmap-anomaly-score-distribution.csv"
    )
    if r["scope"] == "combined"
]

assert len(rows) == 7

scores = [
    int(r["anomaly_score"])
    for r in rows
]

counts = [
    int(r["request_count"])
    for r in rows
]

assert sum(counts) == 134

assert sum(
    score * count
    for score, count in zip(scores, counts)
) == 1985

x = np.arange(len(scores))

colors = [
    ORANGE if score == 5 else BLUE
    for score in scores
]

fig, ax = plt.subplots()

bars = ax.bar(
    x, counts,
    width=0.58,
    color=colors
)

ax.bar_label(
    bars, padding=4, fontsize=10
)

ax.set_xticks(x, [str(s) for s in scores])

ax.set_xlabel("Inbound anomaly score")
ax.set_ylabel("Number of HTTP requests")
ax.set_title("Inbound Anomaly Score Distribution (n=134)")
ax.set_ylim(0, 90)

ax.text(
    0.98, 0.95,
    "Inbound threshold = 5\n"
    "Mean = 14.81\n"
    "Median = 10",
    transform=ax.transAxes,
    ha="right",
    va="top",
    fontsize=10
)

configure_grid(ax)

save_chart(fig, NAMES[2])


# ==================================================
# CHART 04: THRESHOLD AND BLOCKING DECISIONS
# ==================================================

rows = [
    r for r in read_csv(
        "sqlmap-anomaly-threshold-summary.csv"
    )
    if r["scope"] == "waf_mode"
]

assert len(rows) == 2

labels = [
    r["waf_mode"] for r in rows
]

reached = [
    int(r["threshold_reached"])
    for r in rows
]

blocked = [
    int(r["verified_blocking_decisions"])
    for r in rows
]

assert reached == [87, 47]
assert blocked == [0, 47]

x = np.arange(len(rows))
width = 0.32

fig, ax = plt.subplots()

bars1 = ax.bar(
    x - width / 2,
    reached,
    width,
    label="Threshold reached",
    color=BLUE
)

bars2 = ax.bar(
    x + width / 2,
    blocked,
    width,
    label="Verified blocking decisions",
    color=RED
)

ax.bar_label(bars1, padding=4)
ax.bar_label(bars2, padding=4)

ax.set_xticks(x, labels)
ax.set_ylabel("Number of HTTP requests")
ax.set_title("Anomaly Threshold and Blocking Decisions")
ax.set_ylim(0, 108)

ax.legend(
    loc="upper center",
    ncol=2,
    frameon=False
)

configure_grid(ax)

save_chart(fig, NAMES[3])


# ==================================================
# OUTPUT VERIFICATION
# ==================================================

files = sorted(CHARTS.iterdir())

assert len(files) == 8

for path in files:

    assert path.is_file()
    assert path.stat().st_size > 0

    with path.open("rb") as f:
        signature = f.read(8)

    if path.suffix == ".png":
        assert signature == b"\x89PNG\r\n\x1a\n"

    elif path.suffix == ".pdf":
        assert signature.startswith(b"%PDF-")

    else:
        raise ValueError(
            f"Unexpected file: {path}"
        )

print()
print("=" * 60)
print("CHART GENERATION SUMMARY")
print("=" * 60)
print("Charts:", len(NAMES))
print("PNG files:", len(list(CHARTS.glob("*.png"))))
print("PDF files:", len(list(CHARTS.glob("*.pdf"))))
print("Total chart files:", len(files))
print("File format verification: PASSED")
print("Chart generation: PASSED")
