"""DFA countermeasures for SM4, modelled on top of the reference cipher.

The clock-glitch DFA in this project needs the target to RELEASE a ciphertext
that differs from the clean one in a single last-round S-box byte, AND to know
the forced value (0x00/0xFF) so it can invert the S-box. The three
countermeasures here each break one of those preconditions. The glitch is
modelled as a transient that hits only the primary computation (the `observer`);
the redundant pass is fault-free, exactly as a real second execution or a
duplicated final round would be.

- detect-and-suppress: recompute and compare; on mismatch, withhold the output.
  The attacker gets no faulty ciphertext at all.
- infective: on mismatch, re-encrypt the faulty block so the released value has
  full avalanche and no single-byte last-round structure for the solver to invert.
- masking: carry the state in a random masked share, so a forced stuck value
  becomes V XOR m after unmasking. The fault stays single-byte, but its VALUE is
  unknown to the attacker, so the stuck-at hypotheses (00/FF) never pin the key.
  This defeats the STUCK-AT model only; a differential/XOR fault cancels the mask
  ((s XOR m) XOR e XOR m = s XOR e) and still breaks masked SM4.

Detect/infective assume a single transient per encryption. A double fault that
corrupts the primary and the redundant pass identically defeats detection; that
is the known limit of duplication-based schemes, not a flaw in this model.
"""
import random

import sm4


def _differs(a, b):
    return a != b


def encrypt_detect(plaintext, key, observer=None):
    """Detect-and-suppress. Returns the ciphertext, or None when a fault is caught."""
    primary = sm4.sm4_encrypt_block(plaintext, key, observer=observer)
    redundant = sm4.sm4_encrypt_block(plaintext, key)  # fault-free reference pass
    if _differs(primary, redundant):
        return None
    return primary


def encrypt_infective(plaintext, key, observer=None):
    """Infective. On a detected fault, diffuse it by re-encrypting the faulty
    block, so the released value avalanches instead of leaking a clean byte."""
    primary = sm4.sm4_encrypt_block(plaintext, key, observer=observer)
    redundant = sm4.sm4_encrypt_block(plaintext, key)
    if _differs(primary, redundant):
        return sm4.sm4_encrypt_block(primary, key)
    return primary


def encrypt_masked(plaintext, key, observer=None, rng=random.SystemRandom()):
    """Boolean-masking model. Each round's S-box output is carried as a random
    masked share, so a fault that forces the share to a stuck value V surfaces as
    V XOR m once unmasked, with a fresh m per encryption the attacker never sees.
    The last-round fault is still a single byte, but its value is random, so the
    solver's stuck-at hypotheses (00/FF) point at the wrong key byte every time.
    With no fault the mask cancels and the ciphertext is the normal one.

    Defeats the stuck-at model only: an XOR/bit-flip fault e cancels the mask,
    (share XOR e) XOR m = s XOR e, so the differential solvers still work.

    shortcut: masks only the S-box-output share, which is where this project's
    glitch lands; full masking needs a masked S-box table and masked L too.
    """
    masks = [rng.getrandbits(32) for _ in range(sm4.N_ROUNDS)]  # fresh per call

    def masked(number, operation, word):
        if observer is None:
            return word
        if operation != "Sbox output":
            return observer(number, operation, word)
        share = word ^ masks[number]                 # what a masked register holds
        hit = observer(number, operation, share)
        return (share if hit is None else hit) ^ masks[number]

    return sm4.sm4_encrypt_block(plaintext, key, observer=masked)
