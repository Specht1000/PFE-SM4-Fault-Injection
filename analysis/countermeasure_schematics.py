"""Schematic flow diagrams of the three SM4 DFA countermeasures.

Draws detect-and-suppress and infective (how a transient fault on one pass is
caught by a fault-free redundant pass and then suppressed or diffused), and
masking (how a masked share turns a stuck value V into the unknown V XOR m).
Mirrors src/sm4_countermeasures.py.

Run:  python analysis/countermeasure_schematics.py
Out:  analysis/results/glitch/cm_detect.{png,svg}, cm_infective.{png,svg}, cm_masking.{png,svg}
"""
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results", "glitch")
os.makedirs(OUT, exist_ok=True)

NAVY = "#0E2841"
BLUE = "#4c6ef5"
TEAL = "#17a398"
RED = "#b03a3a"
GREEN = "#2a7d2a"


def box(ax, xy, w, h, text, fc, ec=NAVY, tc="white", fs=11):
    x, y = xy
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.06",
                                linewidth=1.4, edgecolor=ec, facecolor=fc))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", color=tc, fontsize=fs, zorder=5)


def arrow(ax, p1, p2, color=NAVY, label=None, lc=NAVY):
    ax.add_patch(FancyArrowPatch(p1, p2, arrowstyle="-|>", mutation_scale=16,
                                 linewidth=1.5, color=color, shrinkA=2, shrinkB=2))
    if label:
        mx, my = (p1[0] + p2[0]) / 2, (p1[1] + p2[1]) / 2
        ax.text(mx, my + 0.12, label, ha="center", va="bottom", color=lc, fontsize=9)


def base_scene(ax, title):
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 6)
    ax.axis("off")
    ax.set_title(title, color=NAVY, fontsize=13, fontweight="bold")
    box(ax, (0.3, 2.6), 1.6, 0.8, "plaintext\nP", "#dfe6f5", tc=NAVY)
    box(ax, (2.6, 3.9), 2.4, 0.85, "SM4 encrypt\n(glitched pass)", RED)
    box(ax, (2.6, 1.25), 2.4, 0.85, "SM4 encrypt\n(clean pass)", BLUE)
    box(ax, (5.7, 2.55), 1.5, 0.9, "compare\nC1 = C2 ?", "#f0e6c8", tc=NAVY)
    arrow(ax, (1.9, 3.3), (2.6, 4.3))
    arrow(ax, (1.9, 2.7), (2.6, 1.7))
    arrow(ax, (5.0, 4.3), (5.9, 3.45), label="C1")
    arrow(ax, (5.0, 1.7), (5.9, 2.55), label="C2")


def draw_detect():
    fig, ax = plt.subplots(figsize=(8.6, 4.2))
    base_scene(ax, "Detect and suppress")
    box(ax, (8.0, 3.3), 1.7, 0.8, "release C", "#dfe6f5", tc=GREEN)
    box(ax, (8.0, 1.6), 1.7, 0.8, "suppress\n(no output)", "#f3d9d9", tc=RED)
    arrow(ax, (7.2, 3.1), (8.0, 3.7), color=GREEN, label="equal", lc=GREEN)
    arrow(ax, (7.2, 2.9), (8.0, 2.0), color=RED, label="differ", lc=RED)
    for ext in ("png", "svg"):
        fig.savefig(os.path.join(OUT, f"cm_detect.{ext}"), dpi=150, bbox_inches="tight")
    plt.close(fig)


def draw_infective():
    fig, ax = plt.subplots(figsize=(8.6, 4.2))
    base_scene(ax, "Infective computation")
    box(ax, (7.9, 3.3), 1.8, 0.8, "release C", "#dfe6f5", tc=GREEN)
    box(ax, (7.7, 1.5), 2.1, 0.95, "re-encrypt C1\nscrambled output", TEAL)
    arrow(ax, (7.2, 3.1), (7.9, 3.7), color=GREEN, label="equal", lc=GREEN)
    arrow(ax, (7.2, 2.9), (7.7, 2.1), color=TEAL, label="differ", lc=TEAL)
    for ext in ("png", "svg"):
        fig.savefig(os.path.join(OUT, f"cm_infective.{ext}"), dpi=150, bbox_inches="tight")
    plt.close(fig)


def draw_masking():
    fig, ax = plt.subplots(figsize=(8.6, 4.2))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 6)
    ax.axis("off")
    ax.set_title("Boolean masking", color=NAVY, fontsize=13, fontweight="bold")

    box(ax, (0.3, 2.55), 1.5, 0.9, "plaintext\nP", "#dfe6f5", tc=NAVY)
    box(ax, (2.3, 2.4), 2.6, 1.2, "SM4 encrypt\nstate carried as\nshare  s $\\oplus$ m", TEAL)
    box(ax, (5.5, 3.5), 2.3, 1.0, "glitch forces\nshare byte $\\to$ V", RED)
    box(ax, (5.3, 1.1), 2.7, 1.1, "unmask: byte =\nV $\\oplus$ m  (random m,\nunknown to attacker)", "#f0e6c8", tc=NAVY, fs=10)
    box(ax, (8.3, 1.25), 1.5, 0.85, "release C\n(1 byte, value\nunknown)", "#dfe6f5", tc=GREEN, fs=9)

    arrow(ax, (1.8, 3.0), (2.3, 3.0))
    arrow(ax, (4.9, 3.3), (5.5, 3.8), color=RED, label="fault", lc=RED)
    arrow(ax, (4.9, 2.8), (5.3, 2.0), label="per-run m")
    arrow(ax, (6.65, 3.5), (6.65, 2.2), color=RED)
    arrow(ax, (8.0, 1.65), (8.3, 1.65), color=GREEN)
    ax.text(5.0, 0.35, "stuck-at guess V$\\in\\{00,\\mathrm{FF}\\}$ $\\Rightarrow$ wrong key byte every trace",
            ha="center", fontsize=10, color=RED, style="italic")
    for ext in ("png", "svg"):
        fig.savefig(os.path.join(OUT, f"cm_masking.{ext}"), dpi=150, bbox_inches="tight")
    plt.close(fig)


def main():
    draw_detect()
    draw_infective()
    draw_masking()
    print("wrote", os.path.join(OUT, "cm_detect.png"), "cm_infective.png and cm_masking.png")


if __name__ == "__main__":
    main()
