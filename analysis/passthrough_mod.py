"""Illustrative structural change: remove SM4's clean pass-through.

In a standard SM4 round, X[i+1], X[i+2], X[i+3] pass straight to the output
window, so the three unchanged ciphertext words give the DFA its public combiner
q for free. This diagram shows the proposed change -- routing those three carried
words through an added output-mixing block M so no word appears verbatim. It is
NOT an effective DFA defence (it only forces the attacker to fault an earlier
round, as the AES DFA shows, and it breaks SM4 compatibility); the diagram is for
the report's discussion of why structural changes are not countermeasures.

Run:  python analysis/passthrough_mod.py
Out:  analysis/results/glitch/passthrough_mod.{png,svg}
"""
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch, Circle

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results", "glitch")
os.makedirs(OUT, exist_ok=True)

NAVY = "#0E2841"
GRAY = "#8a8a8a"
TEAL = "#17a398"
RED = "#b03a3a"


def box(ax, xy, w, h, text, fc, ec=NAVY, tc="white", fs=10, lw=1.4):
    x, y = xy
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.05",
                                linewidth=lw, edgecolor=ec, facecolor=fc))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", color=tc, fontsize=fs, zorder=6)


def xor(ax, xy, r=0.14):
    c = Circle(xy, r, fill=True, facecolor="white", edgecolor=NAVY, linewidth=1.3, zorder=5)
    ax.add_patch(c)
    ax.text(xy[0], xy[1], "+", ha="center", va="center", fontsize=11, color=NAVY, zorder=6)


def arrow(ax, p1, p2, color=NAVY, lw=1.4, style="-|>"):
    ax.add_patch(FancyArrowPatch(p1, p2, arrowstyle=style, mutation_scale=13,
                                 linewidth=lw, color=color, shrinkA=1, shrinkB=1))


def main():
    fig, ax = plt.subplots(figsize=(10.2, 4.6))
    ax.set_xlim(0, 12)
    ax.set_ylim(0, 6)
    ax.axis("off")
    ax.set_title("Proposed structural change: no clean pass-through (illustrative, not a DFA defence)",
                 color=NAVY, fontsize=12, fontweight="bold")

    # input labels
    for y, name in [(5.3, "Xi"), (4.3, "Xi+1"), (3.5, "Xi+2"), (2.7, "Xi+3")]:
        ax.text(0.2, y, name, ha="left", va="center", fontsize=10, color=NAVY)

    # round function core (unchanged): XOR tree -> rk -> SBox -> L -> new word
    box(ax, (2.2, 3.1), 1.3, 1.1, "XOR\nXi+1..3", "#dfe6f5", tc=NAVY)
    xor(ax, (4.0, 3.65))
    ax.text(4.0, 3.15, "rki", ha="center", fontsize=8, color=NAVY)
    box(ax, (4.5, 3.25), 1.0, 0.8, "SBox", "#dfe6f5", tc=NAVY)
    box(ax, (6.0, 3.15), 1.7, 1.0, "Linear\nTransform L", "#dfe6f5", tc=NAVY)
    xor(ax, (8.2, 3.65))
    box(ax, (9.0, 3.3), 1.6, 0.7, "new word\nXi+4", "#dfe6f5", tc=NAVY)

    arrow(ax, (1.1, 3.6), (2.2, 3.65))      # carried words into xor tree (schematic)
    arrow(ax, (3.5, 3.65), (3.86, 3.65))
    arrow(ax, (4.14, 3.65), (4.5, 3.65))
    arrow(ax, (5.5, 3.65), (6.0, 3.65))
    arrow(ax, (7.7, 3.65), (8.06, 3.65))
    arrow(ax, (8.34, 3.65), (9.0, 3.65))
    arrow(ax, (0.9, 5.3), (8.2, 5.3))        # Xi line to top
    arrow(ax, (8.2, 5.3), (8.2, 3.79))       # Xi down into the xor -> Xi+4

    # THE CHANGE: the three carried words are tapped onto a vertical bus and
    # routed through an added mixing block M, instead of straight to the output.
    box(ax, (5.6, 0.6), 1.9, 1.3, "M\noutput mixing\n(added)", "#d7f0ec", ec=TEAL, tc=NAVY, lw=2.2)
    bus_x = 1.55
    for y in (4.3, 3.5, 2.7):                                  # tap each carried word
        ax.add_patch(FancyArrowPatch((0.9, y), (bus_x, y), arrowstyle="-", color=TEAL, linewidth=1.4))
        ax.add_patch(Circle((bus_x, y), 0.05, color=TEAL, zorder=5))
    ax.add_patch(FancyArrowPatch((bus_x, 4.3), (bus_x, 1.25), arrowstyle="-", color=TEAL, linewidth=1.6))
    arrow(ax, (bus_x, 1.25), (5.6, 1.25), color=TEAL)          # bus into M

    # output
    box(ax, (9.0, 0.95), 2.4, 0.9, "mixed words\n(q hidden)", "#d7f0ec", ec=TEAL, tc=NAVY)
    arrow(ax, (7.5, 1.25), (9.0, 1.4), color=TEAL)

    # annotation
    ax.text(6.0, 0.15, "Standard SM4: these three words would pass straight to the ciphertext (giving q).",
            ha="center", fontsize=8.5, color=RED, style="italic")

    fig.tight_layout()
    for ext in ("png", "svg"):
        fig.savefig(os.path.join(OUT, f"passthrough_mod.{ext}"), dpi=150, bbox_inches="tight")
    print("wrote", os.path.join(OUT, "passthrough_mod.png"))


if __name__ == "__main__":
    main()
