"""DFA countermeasures for SM4, modelled on top of the reference cipher.

The clock-glitch DFA in this project needs the target to RELEASE a ciphertext
that differs from the clean one in a single last-round S-box byte. Both
countermeasures here break that precondition. The glitch is modelled as a
transient that hits only the primary computation (the `observer`); the redundant
pass is fault-free, exactly as a real second execution or a duplicated final
round would be.

- detect-and-suppress: recompute and compare; on mismatch, withhold the output.
  The attacker gets no faulty ciphertext at all.
- infective: on mismatch, re-encrypt the faulty block so the released value has
  full avalanche and no single-byte last-round structure for the solver to invert.

Both assume a single transient per encryption. A double fault that corrupts the
primary and the redundant pass identically defeats detection; that is the known
limit of duplication-based schemes, not a flaw in this model.
"""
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
