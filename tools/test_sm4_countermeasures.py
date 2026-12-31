"""Demonstrate that the SM4 DFA countermeasures stop this project's own solver.

Baseline: against the plain cipher, stuck-at faults on rounds 31..28 let
piret_sm4.recover_stuck_at rebuild and verify the master key. Each countermeasure
must take that away -- detection by withholding the faulty ciphertext, infection
by destroying its single-byte structure.
"""
import random
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import piret_sm4
import sm4
import sm4_countermeasures as cm

KEY = bytes.fromhex(sm4.KEY)
PT = bytes.fromhex(sm4.PLAINTEXT)
ROUNDS = (31, 30, 29, 28)


def stuck_observer(round_number, byte, value):
    """Force one S-box output byte to `value` in `round_number` (instruction-skip)."""
    def observer(number, operation, word):
        if number == round_number and operation == "Sbox output":
            return (word & ~(0xFF << (24 - 8 * byte))) | (value << (24 - 8 * byte))
        return word
    return observer


def xor_observer(round_number, byte, mask):
    """XOR a mask into one S-box output byte (a differential/bit-flip fault)."""
    def observer(number, operation, word):
        if number == round_number and operation == "Sbox output":
            return word ^ (mask << (24 - 8 * byte))
        return word
    return observer


def collect(encrypt):
    """Collect faulty ciphertexts for rounds 31..28 from an encryptor that takes
    an observer. Suppressed outputs (None) are dropped, as a real attacker sees."""
    faulty_by_round = {n: [] for n in ROUNDS}
    for number in ROUNDS:
        for byte in range(4):
            for value in (0x00, 0xFF):
                out = encrypt(PT, KEY, observer=stuck_observer(number, byte, value))
                if out is not None:
                    faulty_by_round[number].append(out)
    return faulty_by_round


class CountermeasureTests(unittest.TestCase):
    def test_plain_cipher_leaks_the_master_key(self):
        # Sanity: without a countermeasure the DFA recovers the verified key.
        faults = collect(lambda pt, key, observer=None: sm4.sm4_encrypt_block(pt, key, observer=observer))
        master = piret_sm4.recover_stuck_at(PT, sm4.sm4_encrypt_block(PT, KEY), faults)
        self.assertEqual(master, KEY)

    def test_detect_and_suppress_blocks_recovery(self):
        # Every faulted call is withheld, so the attacker has no data.
        faults = collect(cm.encrypt_detect)
        self.assertEqual(sum(len(v) for v in faults.values()), 0)
        self.assertIsNone(piret_sm4.recover_stuck_at(PT, sm4.sm4_encrypt_block(PT, KEY), faults))

    def test_infective_blocks_recovery(self):
        # Faulty ciphertexts are released but avalanched: no single-byte structure.
        faults = collect(cm.encrypt_infective)
        self.assertGreater(sum(len(v) for v in faults.values()), 0)  # outputs ARE released
        self.assertIsNone(piret_sm4.recover_stuck_at(PT, sm4.sm4_encrypt_block(PT, KEY), faults))

    def test_masked_cipher_matches_plain_on_random_blocks(self):
        # The masked S-box + masked L must reproduce plain SM4 for every mask.
        import sm4_masked
        rng = random.Random(7)
        for _ in range(50):
            pt = bytes(rng.randrange(256) for _ in range(16))
            k = bytes(rng.randrange(256) for _ in range(16))
            self.assertEqual(sm4_masked.sm4_encrypt_block_masked(pt, k, rng=rng),
                             sm4.sm4_encrypt_block(pt, k))

    def test_masking_blocks_recovery(self):
        # Faults ARE released and still single-byte, but masking randomises their
        # value, so the stuck-at solver's 00/FF votes never converge on the key.
        rng = random.Random(0)
        faults = collect(lambda pt, key, observer=None: cm.encrypt_masked(pt, key, observer=observer, rng=rng))
        self.assertGreater(sum(len(v) for v in faults.values()), 0)  # outputs ARE released
        self.assertIsNone(piret_sm4.recover_stuck_at(PT, sm4.sm4_encrypt_block(PT, KEY), faults))

    def test_masking_is_transparent_to_xor_faults(self):
        # Masking defeats stuck-at only: an XOR fault cancels the mask, so the
        # masked cipher yields exactly the same faulty ciphertext as the plain one.
        obs = xor_observer(31, 0, 0x01)
        self.assertEqual(cm.encrypt_masked(PT, KEY, observer=obs, rng=random.Random(1)),
                         sm4.sm4_encrypt_block(PT, KEY, observer=obs))

    def test_countermeasures_preserve_fault_free_ciphertext(self):
        # No fault -> every countermeasure returns the normal ciphertext.
        clean = sm4.sm4_encrypt_block(PT, KEY)
        self.assertEqual(cm.encrypt_detect(PT, KEY), clean)
        self.assertEqual(cm.encrypt_infective(PT, KEY), clean)
        self.assertEqual(cm.encrypt_masked(PT, KEY), clean)


if __name__ == "__main__":
    unittest.main()
