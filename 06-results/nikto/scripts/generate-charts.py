from pathlib import Path
import csv

import matplotlib
matplotlib.use("Agg")

import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator

ROOT = Path(__file__).resolve().parent.parent
TABLES = ROOT / "tables"
OUT = ROOT / "charts"

OUT.mkdir(parents=True, exist_ok=True)

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 10,
    "axes.titlesize": 12,
    "axes.labelsize": 11,
    "legend.fontsize": 9,
    "pdf.fonttype": 42,
    "ps.fonttype": 42
})

MODES = ["Direct", "DetectionOnly", "On"]

COLORS = {
    "Direct": "#64748b",
    "DetectionOnly": "#2563a6",
    "On": "#c65d32"
}

def load(name):
    with (TABLES / name).open(encoding="utf-8") as f:
        return list(csv.DictReader(f))

def save(fig, name):

    for extension in ("png", "pdf"):

        path = OUT / f"{name}.{extension}"

        fig.savefig(
            path,
            dpi=300,
            bbox_inches="tight",
            facecolor="white"
        )

        print(f"Created: {path.name}")

    plt.close(fig)

def grouped_chart(
    name,
    title,
    labels,
    series,
    xlabel,
    ylabel="Number of requests",
    note=None
):

    fig, ax = plt.subplots(figsize=(8, 4.8))

    positions = list(range(len(labels)))

    width = 0.75 / len(series)

    maximum = max(
        value
        for _, values, _ in series
        for value in values
    )

    for i, (label, values, color) in enumerate(series):

        offset = (
            i - (len(series) - 1) / 2
        ) * width

        bars = ax.bar(
            [x + offset for x in positions],
            values,
            width=width,
            label=label,
            color=color,
            edgecolor="black",
            linewidth=0.4
        )

        ax.bar_label(
            bars,
            padding=3,
            fontsize=9
        )

    ax.set_title(title, pad=14)
    ax.set_xlabel(xlabel)
    ax.set_ylabel(ylabel)

    ax.set_xticks(positions)
    ax.set_xticklabels(labels)

    ax.set_ylim(0, max(1, maximum * 1.25))

    ax.yaxis.set_major_locator(
        MaxNLocator(integer=True)
    )

    ax.grid(
        axis="y",
        linestyle="--",
        alpha=0.25
    )

    ax.set_axisbelow(True)

    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    ax.legend(
        loc="upper center",
        bbox_to_anchor=(0.5, -0.18),
        ncol=len(series),
        frameon=False
    )

    if note:

        fig.text(
            0.5,
            0.01,
            note,
            ha="center",
            fontsize=8,
            color="#555555"
        )

        fig.tight_layout(
            rect=[0, 0.07, 1, 1]
        )

    else:

        fig.tight_layout()

    save(fig, name)

# Load experiment summary

summary = {
    r["metric"]: r
    for r in load(
        "table-01-experiment-summary.csv"
    )
}

def summary_values(metric, modes):
    return [
        int(summary[metric][mode])
        for mode in modes
    ]

# Figure 01: HTTP request processing

nikto = summary_values(
    "nikto_requests", MODES
)

apache = summary_values(
    "apache_requests", MODES
)

assert nikto == [41, 42, 42]
assert apache == [41, 36, 32]

grouped_chart(
    "figure-01-http-request-processing",
    "HTTP Request Processing",
    MODES,
    [
        ("Nikto requests", nikto, "#2563a6"),
        ("Apache requests", apache, "#64748b")
    ],
    "Experiment condition",
    note="Counts are based on Nikto output and Apache logs."
)

# Figure 02: HTTP status distribution

status = [
    r for r in load("table-02-http-status.csv")
    if r["http_status"] != "Total"
]

codes = [
    r["http_status"] for r in status
]

assert codes == ["302", "400", "403", "404", "405"]

status_series = [
    (
        mode,
        [int(r[mode]) for r in status],
        COLORS[mode]
    )
    for mode in MODES
]

assert [
    sum(values)
    for _, values, _ in status_series
] == [41, 42, 42]

grouped_chart(
    "figure-02-http-status-distribution",
    "HTTP Status Code Distribution",
    codes,
    status_series,
    "HTTP status code",
    note="Direct: Apache logs; WAF conditions: NGINX logs."
)

# Figure 03: Inbound anomaly score distribution

scores = load(
    "table-04-anomaly-scores.csv"
)

score_labels = [
    r["inbound_score"] for r in scores
]

assert score_labels == ["0", "5"]

score_series = [
    (
        mode,
        [
            int(r[f"{mode}_count"])
            for r in scores
        ],
        COLORS[mode]
    )
    for mode in ("DetectionOnly", "On")
]

assert [
    sum(values)
    for _, values, _ in score_series
] == [36, 36]

grouped_chart(
    "figure-03-anomaly-score-distribution",
    "Inbound Anomaly Score Distribution",
    score_labels,
    score_series,
    "Inbound anomaly score",
    note="Audited transactions only: n = 36 per condition."
)

# Figure 04: Threshold and blocking decisions

waf_modes = ["DetectionOnly", "On"]

threshold = summary_values(
    "threshold_reached", waf_modes
)

blocked = summary_values(
    "waf_blocking_actions", waf_modes
)

assert threshold == [4, 4]
assert blocked == [0, 4]

grouped_chart(
    "figure-04-threshold-and-blocking",
    "Anomaly Threshold and Blocking Decisions",
    waf_modes,
    [
        (
            "Threshold reached",
            threshold,
            "#2563a6"
        ),
        (
            "WAF blocked",
            blocked,
            "#c65d32"
        )
    ],
    "ModSecurity mode",
    note="PL1; inbound threshold = 5; outbound threshold = 4."
)

# Figure 05: HTTP 403 response origins

origins = {
    r["response_origin"]: r
    for r in load(
        "table-07-http-403-origin.csv"
    )
}

apache_403 = [
    int(origins["Apache"][mode])
    for mode in waf_modes
]

waf_403 = [
    int(origins["WAF"][mode])
    for mode in waf_modes
]

assert apache_403 == [1, 1]
assert waf_403 == [0, 4]

grouped_chart(
    "figure-05-http-403-origins",
    "HTTP 403 Response Origins",
    waf_modes,
    [
        ("Apache", apache_403, "#64748b"),
        ("WAF", waf_403, "#c65d32")
    ],
    "ModSecurity mode",
    note="WAF blocking actions verified using audit and error logs."
)

print()
print("Generated figures: 5")
print("Output formats: PNG, PDF")
print("CHART GENERATION: PASSED")
