"""Equation panel for the masking appendix slide: why the stuck-at votes die.

Renders the three load-bearing steps (vote formula, plain-stuck fixed point,
masked uniform noise) as a clean mathtext figure. Mirrors Appendix A of the
report and src/sm4_countermeasures.py.

Run:  python analysis/masking_vote_math.py
Out:  analysis/results/glitch/masking_vote_math.{png,svg}
"""
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results", "glitch")
os.makedirs(OUT, exist_ok=True)

NAVY = "#0E2841"
GREEN = "#2a7d2a"
RED = "#b03a3a"

# (y, text, color, fontsize)
LINES = [
    (0.93, r"$\mathrm{Vote\ cast\ per\ fault:}\quad \mathrm{cand}=S^{-1}\!\left[\,d\oplus V^{*}\,\right]\oplus q_b$", NAVY, 15),
    (0.80, r"$\mathrm{with}\ \ d=(\Delta B)_b=S(a_b)\oplus B'_b,\quad a_b=q_b\oplus rk_b$", NAVY, 12),

    (0.635, r"$\mathbf{Plain\ stuck}$-$\mathbf{at}\!:\ \ B'_b=V\ \ (V\in\{00,\mathrm{FF}\}\ \mathrm{known})$", NAVY, 13),
    (0.525, r"$\mathrm{cand}=S^{-1}\!\left[S(a_b)\oplus V\oplus V\right]\oplus q_b=a_b\oplus q_b=rk_b$", GREEN, 15),
    (0.445, r"$\Rightarrow\ rk_b\ \mathrm{is\ the\ fixed\ point\ every\ fault\ hits\ \longrightarrow\ it\ leads\ the\ ballot}$", GREEN, 12),

    (0.285, r"$\mathbf{Masked\ share:}\ \ B'_b=V\oplus m,\quad m\sim\mathcal{U}\{0,\ldots,255\}\ \mathrm{(fresh,\ secret)}$", NAVY, 13),
    (0.175, r"$\mathrm{cand}=S^{-1}\!\left[S(a_b)\oplus r\right]\oplus q_b,\quad r=V\oplus m\oplus V^{*}\ \mathrm{uniform}$", RED, 15),
    (0.095, r"$S^{-1}\mathrm{\ bijection}\Rightarrow\mathrm{cand\ uniform},\ \ \Pr[\mathrm{cand}=k\mid rk_b]=\frac{1}{256},\ \ I(\mathrm{cand};rk_b)=0$", RED, 12.5),
]


def main():
    fig, ax = plt.subplots(figsize=(11.4, 5.2))
    ax.axis("off")
    # faint separators between the three blocks
    for y in (0.715, 0.365):
        ax.axhline(y, color="#cfd6e4", linewidth=1.0)
    for y, text, color, fs in LINES:
        ax.text(0.02, y, text, ha="left", va="center", fontsize=fs, color=color)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    fig.tight_layout()
    for ext in ("png", "svg"):
        fig.savefig(os.path.join(OUT, f"masking_vote_math.{ext}"), dpi=150, bbox_inches="tight")
    print("wrote", os.path.join(OUT, "masking_vote_math.png"))


if __name__ == "__main__":
    main()
