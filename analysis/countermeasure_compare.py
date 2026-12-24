"""Compare the two DFA countermeasures against the plain cipher.

Runs the same stuck-at fault campaign (rounds 31..28, every byte, both stuck
values) through the plain cipher and each countermeasure, and counts, per case,
how many faulty ciphertexts the attacker RECEIVES versus how many are USABLE
(clean single-byte faults the stuck-at solver can invert). The plain cipher leaks
usable faults and the key; detection releases nothing; infection releases blocks
with no usable structure. Mirrors tools/test_sm4_countermeasures.py.

Run:  python analysis/countermeasure_compare.py
Out:  analysis/results/glitch/countermeasure_compare.{png,svg}
"""
import os
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))
import piret_sm4
import sm4
import sm4_countermeasures as cm
from test_sm4_countermeasures import collect, KEY, PT, ROUNDS

OUT = os.path.join(HERE, "results", "glitch")
os.makedirs(OUT, exist_ok=True)

C_RELEASED = "#4c6ef5"   # blue = ciphertexts the attacker receives
C_USABLE = "#17a398"     # teal = clean single-byte faults (invertible)


def usable_count(faults, baseline):
    """Faults that fit the single-byte stuck-at model (what the solver can use)."""
    total = 0
    for number in ROUNDS:
        for f in faults[number]:
            for byte in range(4):
                try:
                    piret_sm4.sm4_stuck_at_candidates(baseline, f, byte)
                    total += 1
                    break
                except Exception:
                    continue
    return total


def measure():
    baseline = sm4.sm4_encrypt_block(PT, KEY)
    import random
    masked_rng = random.Random(0)
    cases = {
        "Plain cipher": lambda pt, key, observer=None: sm4.sm4_encrypt_block(pt, key, observer=observer),
        "Detect +\nsuppress": cm.encrypt_detect,
        "Infective": cm.encrypt_infective,
        "Masking": lambda pt, key, observer=None: cm.encrypt_masked(pt, key, observer=observer, rng=masked_rng),
    }
    rows = []
    for name, enc in cases.items():
        faults = collect(enc)
        released = sum(len(v) for v in faults.values())
        usable = usable_count(faults, baseline)
        recovered = piret_sm4.recover_stuck_at(PT, baseline, faults) == KEY
        rows.append((name, released, usable, recovered))
    return rows


def main():
    rows = measure()
    names = [r[0] for r in rows]
    released = [r[1] for r in rows]
    usable = [r[2] for r in rows]
    x = range(len(rows))
    w = 0.38

    fig, ax = plt.subplots(figsize=(8.6, 4.6))
    ax.bar([i - w / 2 for i in x], released, w, label="faulty ciphertexts received", color=C_RELEASED)
    ax.bar([i + w / 2 for i in x], usable, w, label="single-byte faults (right shape)", color=C_USABLE)

    for i, (_, rel, use, rec) in enumerate(rows):
        ax.text(i - w / 2, rel + 0.6, str(rel), ha="center", fontsize=9, color=C_RELEASED)
        ax.text(i + w / 2, use + 0.6, str(use), ha="center", fontsize=9, color=C_USABLE)
        ax.text(i, -3.2, "KEY RECOVERED" if rec else "blocked", ha="center", fontsize=9,
                color=("#b03a3a" if rec else "#2a7d2a"),
                fontweight="bold" if rec else "normal")

    ax.set_xticks(list(x))
    ax.set_xticklabels(names)
    ax.set_ylabel("count (over a 32-fault campaign)")
    ax.set_title("DFA countermeasures: what the attacker gets")
    ax.set_ylim(-5, max(released) + 5)
    ax.axhline(0, color="black", linewidth=0.8)
    ax.legend(loc="upper right", fontsize=9, framealpha=0.9)
    fig.tight_layout()
    for ext in ("png", "svg"):
        fig.savefig(os.path.join(OUT, f"countermeasure_compare.{ext}"), dpi=150, bbox_inches="tight")
    print("wrote", os.path.join(OUT, "countermeasure_compare.png"))

    # Self-check: no countermeasure recovers the key. Detect/infective also leave
    # zero usable single-byte faults; masking is the interesting case -- it DOES
    # release single-byte faults (right shape) yet still blocks recovery, because
    # their value is masked.
    by_name = {r[0]: r for r in rows}
    assert by_name["Plain cipher"][2] > 0 and by_name["Plain cipher"][3], "plain cipher should leak and recover"
    assert all(not r[3] for r in rows[1:]), "no countermeasure may recover the key"
    assert by_name["Detect +\nsuppress"][2] == 0 and by_name["Infective"][2] == 0, "detect/infective leave no usable faults"
    assert by_name["Masking"][2] > 0, "masking should release single-byte faults but still block recovery"
    print("check OK: no countermeasure recovers; masking releases single-byte faults yet blocks recovery")


if __name__ == "__main__":
    main()
