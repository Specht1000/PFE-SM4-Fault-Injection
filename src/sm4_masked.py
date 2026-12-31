"""First-order Boolean-masked SM4 encryption (reference, not constant-time).

Every state word is carried as a share X XOR m together with its random mask m,
so no sensitive word ever appears unmasked. The linear steps (the round XOR tree
and L) are applied to the share and the mask separately, which is exact because L
is linear: L(X XOR m) = L(X) XOR L(m). The nonlinear S-box uses table
recomputation -- a per-byte table

    T[u] = S(u XOR m_in) XOR m_out        (u ranges over all 256, public)

is indexed by the masked input byte, giving S(a) XOR m_out without the secret a
ever being formed as a distinguished value. Fresh masks are drawn per encryption,
so the masks cancel at the end and the ciphertext equals plain SM4.

Against this project's stuck-at DFA: a glitch on the masked S-box output share
forces a byte to V, which unmasks to V XOR m_out (random), so the attacker cannot
know the forced value and the stuck-at vote never converges. Like any masking, it
is transparent to an XOR/bit-flip fault, which cancels the mask.

shortcut: first-order DATA masking only -- the key schedule is left unmasked (a
side-channel, not a fault, concern) and the table recomputation is not
constant-time. Upgrade to a shared / threshold S-box for real SCA resistance.
"""
import random
import struct

import sm4


def _masked_sbox_word(a_share, a_mask, b_mask):
    """Return S(A) XOR b_mask for a 32-bit word, A = a_share XOR a_mask, without
    forming A: each byte indexes a freshly recomputed masked S-box table."""
    out = 0
    for i in range(4):
        sh = 24 - 8 * i
        m_in = (a_mask >> sh) & 0xFF
        m_out = (b_mask >> sh) & 0xFF
        # u is a public loop counter, so the secret A byte is never a variable.
        table = [sm4.SBOX[u ^ m_in] ^ m_out for u in range(256)]
        out |= table[(a_share >> sh) & 0xFF] << sh
    return out


def sm4_encrypt_block_masked(plaintext, key, observer=None, rng=None):
    """Masked SM4 encryption. Same output as sm4.sm4_encrypt_block; the observer
    (if any) sees the masked S-box output share at operation "Sbox output"."""
    sm4.validate_block(plaintext)
    rng = rng or random.SystemRandom()
    round_keys = sm4.key_expansion(key)

    words = list(struct.unpack(">4I", plaintext))
    masks = [rng.getrandbits(32) for _ in range(4)]
    shares = [w ^ m for w, m in zip(words, masks)]

    for i in range(sm4.N_ROUNDS):
        a_share = shares[1] ^ shares[2] ^ shares[3] ^ round_keys[i]
        a_mask = masks[1] ^ masks[2] ^ masks[3]
        b_mask = rng.getrandbits(32)                      # fresh S-box output mask
        b_share = _masked_sbox_word(a_share, a_mask, b_mask)
        b_share = sm4.observe(observer, i, "Sbox output", b_share)

        new_share = shares[0] ^ sm4.linear(b_share)
        new_mask = masks[0] ^ sm4.linear(b_mask)
        shares = [shares[1], shares[2], shares[3], new_share]
        masks = [masks[1], masks[2], masks[3], new_mask]

    plain_words = [s ^ m for s, m in zip(shares, masks)]   # masks cancel here
    ciphertext = struct.pack(">4I", *plain_words[::-1])
    return sm4.observe(observer, sm4.N_ROUNDS, "Ciphertext", ciphertext)


def _self_check():
    key = bytes.fromhex(sm4.KEY)
    rng = random.Random(1234)
    for _ in range(64):
        pt = bytes(rng.randrange(256) for _ in range(16))
        assert sm4_encrypt_block_masked(pt, key, rng=rng) == sm4.sm4_encrypt_block(pt, key), \
            "masked SM4 must match plain SM4 for every input and mask"
    print("masked SM4 matches plain SM4 on 64 random blocks")


if __name__ == "__main__":
    _self_check()
