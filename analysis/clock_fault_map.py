"""Clock-glitch fault-landing map for SM4 round 31.

Parses the live recovery log (logs/clock_glitch.txt) and, for every faulty
ciphertext, recovers which S-box output byte the glitch corrupted by inverting
the data linear transform L on the newest-word difference. Plotting the
corrupted byte against the trigger delay shows the four S-box stores happening
in sequence down the instruction stream: a single-byte (usable) fault lands only
when the pulse coincides with one store; between stores the pulse smears several
bytes and the fault is rejected.

Run:  python analysis/clock_fault_map.py
Out:  analysis/results/glitch/clock_fault_map.{png,svg}
"""
import os
import re
import struct
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
import piret_sm4

LOGS = os.path.join(HERE, "..", "logs")
OUT = os.path.join(HERE, "results", "glitch")
os.makedirs(OUT, exist_ok=True)

C_SINGLE = "#17a398"   # teal  = usable single-byte fault
C_MULTI = "#b03a3a"    # red   = multi-byte fault (rejected by the solver)


def corrupted_bytes(baseline, faulty):
    """Return the list of round-31 S-box output bytes the fault changed, or None
    if the fault touched more than the newest word (not a last-round data fault)."""
    cc = struct.unpack(">4I", baseline)
    ff = struct.unpack(">4I", faulty)
    if cc[1:] != ff[1:] or cc[0] == ff[0]:
        return None
    delta_b = piret_sm4.inverse_linear(cc[0] ^ ff[0])
    return [b for b in range(4) if (delta_b >> (24 - 8 * b)) & 255]


def parse_faults(text):
    """(delay, [bytes]) for every round-31 fault line in the recovery log."""
    baseline = bytes.fromhex(re.search(r"Clean baseline: ([0-9A-F]+)", text).group(1))
    out = []
    for m in re.finditer(r"round 31 .*?delay=(\d+): fault ([0-9A-F]+)", text):
        bytes_hit = corrupted_bytes(baseline, bytes.fromhex(m.group(2)))
        if bytes_hit:
            out.append((int(m.group(1)), bytes_hit))
    return out


def main():
    text = open(os.path.join(LOGS, "clock_glitch.txt"), encoding="utf-8").read()
    faults = parse_faults(text)

    fig, ax = plt.subplots(figsize=(9.2, 3.6))
    for delay, hit in faults:
        if len(hit) == 1:
            ax.scatter(delay, hit[0], s=90, color=C_SINGLE, zorder=3,
                       edgecolor="white", linewidth=0.8)
        else:
            for b in hit:
                ax.scatter(delay, b, s=55, marker="x", color=C_MULTI, zorder=2, linewidth=1.6)

    ax.set_yticks(range(4))
    ax.set_yticklabels([f"S-box byte {b}" for b in range(4)])
    ax.set_ylim(-0.6, 3.6)
    ax.invert_yaxis()  # byte 0 stored first -> top
    ax.set_xlabel("trigger-relative glitch delay (target-clock cycles)")
    ax.set_title("Clock glitch on SM4 round 31: which delay corrupts which S-box store")
    ax.grid(axis="x", alpha=0.25)

    from matplotlib.lines import Line2D
    ax.legend(handles=[
        Line2D([0], [0], marker="o", color="w", markerfacecolor=C_SINGLE,
               markersize=10, label="single-byte fault (usable)"),
        Line2D([0], [0], marker="x", color=C_MULTI, markersize=9, linestyle="none",
               label="multi-byte fault (rejected)"),
    ], loc="upper left", framealpha=0.9, fontsize=9)

    fig.tight_layout()
    for ext in ("png", "svg"):
        fig.savefig(os.path.join(OUT, f"clock_fault_map.{ext}"), dpi=150, bbox_inches="tight")
    print("wrote", os.path.join(OUT, "clock_fault_map.png"))

    # Self-check: the four S-box bytes must each be reachable by some single-byte
    # fault, matching the log's "have bytes [0, 1, 2, 3]" coverage line.
    singles = {hit[0] for _, hit in faults if len(hit) == 1}
    assert singles == {0, 1, 2, 3}, f"missing single-byte coverage: {sorted(singles)}"
    print("coverage OK: single-byte faults reach all four bytes")


if __name__ == "__main__":
    main()
