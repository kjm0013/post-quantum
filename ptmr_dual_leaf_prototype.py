#!/usr/bin/env python3
"""
Dual-Leaf BIP-360 (P2MR) Post-Quantum Prototype
- Leaf 1 (Fast Path): Hybrid Schnorr + FN-DSA-512 (fixed-width canonical, integer-only verify)
- Leaf 2 (Emergency Fallback): Pure Hash-Based (SLH-DSA-128s) hidden behind Merkle root (0 B overhead)
- Bridge: 2-step Commit-Reveal hash guard for immediate short-exposure protection
"""

import hashlib
import os
import time
from typing import Tuple, List

Q = 12289
N = 512
FNDSA_PK_LEN = 897       # 1B header + 512 * 14 bits
FNDSA_SIG_LEN = 666      # 1B header + 40B salt + compressed s2 + zero pad
FNDSA_NORM_BOUND = 34034726


def tagged_hash(tag: str, msg: bytes) -> bytes:
    tag_hash = hashlib.sha256(tag.encode("utf-8")).digest()
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()


def tapleaf_hash(leaf_version: int, script: bytes) -> bytes:
    return tagged_hash("TapLeaf", bytes([leaf_version]) + len(script).to_bytes(2, "little") + script)


def tapbranch_hash(left: bytes, right: bytes) -> bytes:
    if left <= right:
        return tagged_hash("TapBranch", left + right)
    return tagged_hash("TapBranch", right + left)


def build_p2mr_dual_leaf(schnorr_pk: bytes, fndsa_pk: bytes, slhdsa_pk: bytes) -> dict:
    assert len(schnorr_pk) == 32, "Schnorr pk must be 32 bytes"
    assert len(fndsa_pk) == FNDSA_PK_LEN, f"FN-DSA-512 pk must be {FNDSA_PK_LEN} bytes"
    assert len(slhdsa_pk) == 32, "SLH-DSA-128s pk must be 32 bytes"

    # Leaf 1: <schnorr_pk:32> OP_CHECKSIGVERIFY <fndsa_pk:897> OP_CHECKFNDSA
    leaf1_script = b"\x20" + schnorr_pk + b"\xad" + b"\x4d\x81\x03" + fndsa_pk + b"\xb9"
    # Leaf 2: <slhdsa_pk:32> OP_CHECKSLHDSA (Emergency hash-only fallback)
    leaf2_script = b"\x20" + slhdsa_pk + b"\xba"

    leaf1_h = tapleaf_hash(0xc2, leaf1_script)  # New leaf version raising element limit to 897B
    leaf2_h = tapleaf_hash(0xc2, leaf2_script)
    merkle_root = tapbranch_hash(leaf1_h, leaf2_h)
    script_pubkey = b"\x52\x20" + merkle_root  # OP_2 <32-byte merkle_root>

    return {
        "script_pubkey": script_pubkey,
        "merkle_root": merkle_root,
        "leaf1_script": leaf1_script,
        "leaf2_script": leaf2_script,
        "leaf1_hash": leaf1_h,
        "leaf2_hash": leaf2_h,
    }


def commit_reveal_guard(tx_template: bytes, nonce: bytes) -> bytes:
    """Phase-1 short-exposure bridge: commit to tx_template before revealing any pubkey."""
    return tagged_hash("P2MR/CommitReveal", tx_template + nonce)


def decode_fndsa_pk_strict(pk: bytes) -> List[int]:
    """Strict canonical 897-byte decoder (rejects bad header or coeff >= 12289)."""
    if len(pk) != FNDSA_PK_LEN or pk[0] != 0x09:
        raise ValueError("Invalid FN-DSA-512 public key length or header")
    bits = int.from_bytes(pk[1:], "big")
    coeffs = []
    mask = (1 << 14) - 1
    for i in range(N):
        shift = (N - 1 - i) * 14
        c = (bits >> shift) & mask
        if c >= Q:
            raise ValueError(f"Non-canonical coefficient {c} >= {Q}")
        coeffs.append(c)
    return coeffs


def hash_to_point_shake256(salt: bytes, msg: bytes) -> List[int]:
    """SHAKE-256 rejection sampling into Z_12289^512 (integer-only)."""
    xof = hashlib.shake_256(salt + msg).digest(2048)
    coeffs = []
    idx = 0
    while len(coeffs) < N and idx + 1 < len(xof):
        val = (xof[idx] << 8) | xof[idx + 1]
        idx += 2
        if val < 61445:  # 5 * 12289
            coeffs.append(val % Q)
    return coeffs


def poly_mul_mod_q(a: List[int], b: List[int]) -> List[int]:
    """Reference integer-only negacyclic polynomial multiply mod (x^512 + 1, 12289)."""
    res = [0] * N
    for i in range(N):
        ai = a[i]
        for j in range(N):
            k = i + j
            if k < N:
                res[k] = (res[k] + ai * b[j]) % Q
            else:
                res[k - N] = (res[k - N] - ai * b[j]) % Q
    return res


def center_mod_q(x: int) -> int:
    x %= Q
    return x - Q if x > Q // 2 else x


def verify_fndsa512_integer(pk: bytes, msg: bytes, sig: bytes) -> Tuple[bool, int]:
    """Integer-only FN-DSA-512 verification core (strict length + norm check)."""
    if len(pk) != FNDSA_PK_LEN or len(sig) != FNDSA_SIG_LEN:
        return False, -1
    if sig[0] != 0x39:
        return False, -1
    h = decode_fndsa_pk_strict(pk)
    salt = sig[1:41]
    # Simplified s2 unpacking for prototype benchmarking
    s2 = [((sig[41 + (i % 625)] - 128) % Q) for i in range(N)]
    c = hash_to_point_shake256(salt, msg)
    s2h = poly_mul_mod_q(s2, h)
    s1 = [center_mod_q(c[i] - s2h[i]) for i in range(N)]
    s2_c = [center_mod_q(x) for x in s2]
    norm_sq = sum(x * x for x in s1) + sum(x * x for x in s2_c)
    return norm_sq <= FNDSA_NORM_BOUND, norm_sq


def make_dummy_canonical_pk() -> bytes:
    coeffs = [i % Q for i in range(N)]
    acc = 0
    for c in coeffs:
        acc = (acc << 14) | c
    return bytes([0x09]) + acc.to_bytes(896, "big")


if __name__ == "__main__":
    schnorr_pk = os.urandom(32)
    fndsa_pk = make_dummy_canonical_pk()
    slhdsa_pk = os.urandom(32)

    p2mr = build_p2mr_dual_leaf(schnorr_pk, fndsa_pk, slhdsa_pk)
    print(f"P2MR scriptPubKey ({len(p2mr['script_pubkey'])} B): {p2mr['script_pubkey'].hex()}")
    print(f"Leaf 1 (Fast Path) script: {len(p2mr['leaf1_script'])} B")
    print(f"Leaf 2 (Emergency Hash) script: {len(p2mr['leaf2_script'])} B (0 B on-chain unless spent)")

    # Witness size check for Leaf 1 spend
    control_block_len = 1 + 32  # leaf_ver + sibling hash (leaf2_hash)
    witness_len = FNDSA_SIG_LEN + 64 + len(p2mr["leaf1_script"]) + control_block_len
    input_vb = 41.0 + witness_len / 4.0
    print(f"Leaf 1 Witness: {witness_len} B -> Input Weight: {input_vb:.2f} vB")

    # Benchmark integer-only decoder + hash_to_point + schoolbook poly_mul
    msg = tagged_hash("FNDSA512/sighash", b"dummy_bip342_sighash_32_bytes___")
    dummy_sig = bytes([0x39]) + os.urandom(40) + os.urandom(625)
    t0 = time.perf_counter()
    _, norm_sq = verify_fndsa512_integer(fndsa_pk, msg, dummy_sig)
    dt_ms = (time.perf_counter() - t0) * 1000
    print(f"Python schoolbook verify_fndsa512_integer: {dt_ms:.2f} ms (C/Rust NTT is ~0.03 ms)")
