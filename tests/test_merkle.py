"""Tests for the binary Merkle tree over Poseidon2 digests."""

from __future__ import annotations

import pytest

from poseidon2_goldilocks import (
    hash_no_pad,
    hash_bytes,
)
from poseidon2_goldilocks.merkle import (
    hash_pair,
    merkle_root,
    merkle_proof,
    verify_merkle_proof,
    EMPTY_DIGEST,
    _next_pow2,
    _pad_leaves,
)


def _leaves(n: int, seed: int = 0):
    """Deterministic distinct leaves for tests — hash a small counter each."""
    return [tuple(hash_no_pad([seed + i])) for i in range(n)]


def test_next_pow2_edge_cases():
    assert _next_pow2(0) == 1
    assert _next_pow2(1) == 1
    assert _next_pow2(2) == 2
    assert _next_pow2(3) == 4
    assert _next_pow2(4) == 4
    assert _next_pow2(5) == 8
    assert _next_pow2(16) == 16
    assert _next_pow2(17) == 32


def test_pad_leaves_pads_to_next_pow2():
    L = _leaves(3)
    padded = _pad_leaves(L)
    assert len(padded) == 4
    assert padded[:3] == L
    assert padded[3] == EMPTY_DIGEST


def test_hash_pair_is_deterministic_and_asymmetric():
    a = tuple(hash_no_pad([1]))
    b = tuple(hash_no_pad([2]))
    # Determinism
    assert hash_pair(a, b) == hash_pair(a, b)
    # Order matters
    assert hash_pair(a, b) != hash_pair(b, a)


def test_hash_pair_rejects_wrong_shape():
    good = tuple(hash_no_pad([1]))
    with pytest.raises(ValueError):
        hash_pair(good, (1, 2, 3))
    with pytest.raises(ValueError):
        hash_pair((1, 2, 3, 4, 5), good)


def test_single_leaf_root_is_the_leaf():
    leaf = tuple(hash_no_pad([42]))
    assert merkle_root([leaf]) == leaf


def test_two_leaf_root_matches_hash_pair():
    L = _leaves(2)
    assert merkle_root(L) == hash_pair(L[0], L[1])


def test_three_leaves_pads_with_empty_digest():
    L = _leaves(3)
    # Manual: level0 = [L0, L1, L2, EMPTY]; level1 = [H(L0,L1), H(L2,EMPTY)]; root = H(level1[0], level1[1])
    expected = hash_pair(hash_pair(L[0], L[1]), hash_pair(L[2], EMPTY_DIGEST))
    assert merkle_root(L) == expected


def test_four_leaves_binary_tree_root():
    L = _leaves(4)
    expected = hash_pair(hash_pair(L[0], L[1]), hash_pair(L[2], L[3]))
    assert merkle_root(L) == expected


def test_root_deterministic_over_larger_tree():
    L = _leaves(37)
    r1 = merkle_root(L)
    r2 = merkle_root(L)
    assert r1 == r2


def test_proof_verify_round_trip_every_leaf():
    L = _leaves(8)
    r = merkle_root(L)
    for i in range(8):
        p = merkle_proof(L, i)
        assert verify_merkle_proof(r, L[i], p, i) is True


def test_proof_verify_round_trip_odd_size_tree():
    L = _leaves(5)  # not a power of 2 — padded to 8
    r = merkle_root(L)
    for i in range(5):
        p = merkle_proof(L, i)
        assert verify_merkle_proof(r, L[i], p, i) is True


def test_proof_verify_rejects_wrong_leaf():
    L = _leaves(4)
    r = merkle_root(L)
    p = merkle_proof(L, 0)
    wrong_leaf = tuple(hash_no_pad([999]))
    assert verify_merkle_proof(r, wrong_leaf, p, 0) is False


def test_proof_verify_rejects_wrong_root():
    L = _leaves(4)
    p = merkle_proof(L, 0)
    fake_root = tuple(hash_no_pad([999]))
    assert verify_merkle_proof(fake_root, L[0], p, 0) is False


def test_proof_verify_rejects_wrong_index():
    """A proof generated for index 0 should not verify at index 1."""
    L = _leaves(4)
    r = merkle_root(L)
    p = merkle_proof(L, 0)
    assert verify_merkle_proof(r, L[0], p, 1) is False


def test_proof_verify_rejects_mutated_sibling():
    L = _leaves(4)
    r = merkle_root(L)
    p = list(merkle_proof(L, 0))
    # Corrupt the first sibling by adding 1 to its first felt
    (sib, side) = p[0]
    p[0] = ((sib[0] + 1, sib[1], sib[2], sib[3]), side)
    assert verify_merkle_proof(r, L[0], p, 0) is False


def test_proof_verify_rejects_swapped_side_labels():
    """If a proof's L/R labels are swapped, verify must reject."""
    L = _leaves(4)
    r = merkle_root(L)
    p = list(merkle_proof(L, 0))
    swapped = [(sib, "L" if side == "R" else "R") for (sib, side) in p]
    assert verify_merkle_proof(r, L[0], swapped, 0) is False


def test_proof_verify_rejects_bad_side_char():
    L = _leaves(4)
    r = merkle_root(L)
    p = list(merkle_proof(L, 0))
    (sib, _) = p[0]
    p[0] = (sib, "X")
    with pytest.raises(ValueError):
        verify_merkle_proof(r, L[0], p, 0)


def test_merkle_proof_on_empty_tree_raises():
    with pytest.raises(IndexError):
        merkle_proof([], 0)


def test_merkle_proof_out_of_range_raises():
    L = _leaves(4)
    with pytest.raises(IndexError):
        merkle_proof(L, 4)
    with pytest.raises(IndexError):
        merkle_proof(L, -1)


def test_single_leaf_proof_is_empty_and_verifies():
    leaf = tuple(hash_no_pad([7]))
    r = merkle_root([leaf])
    p = merkle_proof([leaf], 0)
    assert p == []
    assert verify_merkle_proof(r, leaf, p, 0) is True


def test_leaves_can_come_from_hash_bytes():
    """End-to-end: raw bytes -> hash_bytes -> Merkle -> verify."""
    from poseidon2_goldilocks.sponge import _bytes_to_felts_8

    raw_leaves = [b"alpha", b"beta", b"gamma", b"delta"]
    # Turn each byte string into a 4-felt digest via hash_bytes -> parse back
    def bytes_digest(data: bytes) -> tuple:
        d = hash_bytes(data)
        return tuple(int.from_bytes(d[i:i + 8], "little") for i in range(0, 32, 8))

    L = [bytes_digest(d) for d in raw_leaves]
    r = merkle_root(L)
    p = merkle_proof(L, 2)
    assert verify_merkle_proof(r, L[2], p, 2) is True

    # And a bad leaf still rejects
    bad = bytes_digest(b"gammax")
    assert verify_merkle_proof(r, bad, p, 2) is False
