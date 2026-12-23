"""Per-round outcome breakdown for the clock-glitch recovery run.

Parses the per-round summary lines of logs/clock_glitch.txt and plots, for each
glitched round (31, 30, 29, 28), the share of correct / no-response / faulty
trials plus the count of distinct single-byte faults. Round 31 is swept on a full
grid; the deeper rounds replay round 31's useful delays. Similar fault yields
across rounds are the evidence that the four S-box stores sit at the same
trigger-relative delays every round, which is what makes the replay work.

Run:  python analysis/clock_round_outcomes.py
Out:  analysis/results/glitch/clock_round_outcomes.{png,svg}
"""
import os
import re

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
LOGS = os.path.join(HERE, "..", "logs")
OUT = os.path.join(HERE, "results", "glitch")
os.makedirs(OUT, exist_ok=True)

C_CORRECT = "#4c6ef5"   # blue  = no effect (too weak)
C_RESET = "#b03a3a"     # red   = reset / no-response (too strong)
C_FAULT = "#17a398"     # teal  = fault landed


def per_round(text):
    """List of (round, correct, no_response, fault, distinct) from the log."""
    rows = []
    for m in re.finditer(
        r"Round (\d+): (\d+) distinct fault\(s\) from (\d+) trials "
        r"\(correct=(\d+), no-response=(\d+), invalid=(\d+)\)", text):
        rnd, distinct, trials, correct, nores, _ = map(int, m.groups())
        rows.append((rnd, correct, nores, trials - correct - nores, distinct))
    return rows


def main():
    text = open(os.path.join(LOGS, "clock_glitch.txt"), encoding="utf-8").read()
    rows = per_round(text)
    assert rows, "no per-round summary lines found in clock_glitch.txt"

    rounds = [f"round {r[0]}" for r in rows]
    correct = [r[1] for r in rows]
    nores = [r[2] for r in rows]
    fault = [r[3] for r in rows]
    distinct = [r[4] for r in rows]
    x = range(len(rows))

    fig, ax = plt.subplots(figsize=(8.4, 4.4))
    ax.bar(x, correct, 0.6, label="correct (too weak)", color=C_CORRECT)
    ax.bar(x, nores, 0.6, bottom=correct, label="no-response / reset (too strong)", color=C_RESET)
    bottoms = [c + n for c, n in zip(correct, nores)]
    ax.bar(x, fault, 0.6, bottom=bottoms, label="faulty", color=C_FAULT)

    for i, (tot, d) in enumerate(zip([c + n + f for c, n, f in zip(correct, nores, fault)], distinct)):
        ax.text(i, tot + 1.5, f"{d} single-byte", ha="center", fontsize=9, color="#17a398")

    ax.set_xticks(list(x))
    ax.set_xticklabels(rounds)
    ax.set_ylabel("trials")
    ax.set_title("Clock glitch: per-round outcome (round 31 full grid, 30/29/28 replayed)")
    ax.legend(loc="upper right", fontsize=9, framealpha=0.9)
    ax.margins(y=0.15)
    fig.tight_layout()
    for ext in ("png", "svg"):
        fig.savefig(os.path.join(OUT, f"clock_round_outcomes.{ext}"), dpi=150, bbox_inches="tight")
    print("wrote", os.path.join(OUT, "clock_round_outcomes.png"))


if __name__ == "__main__":
    main()
