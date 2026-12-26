"""Byte-for-byte compatibility tests against the qp-poseidon-core Rust reference.

The two `P3_*_RESULT` vectors are copied verbatim from the reference
implementation's own test suite (qp-poseidon-core-3.1.0
`src/poseidon2.rs::tests`). If this Python implementation agrees on
those, it agrees on every hash Plonky2 / Quantus produces.
"""

from __future__ import annotations

import pytest

from poseidon2_goldilocks import (
    GOLDILOCKS_PRIME,
    exp7,
    canonical,
    permute,
    permute_mut,
    external_linear_layer,
    hash_no_pad,
    hash_bytes,
    SPONGE_WIDTH,
    POSEIDON2_OUTPUT,
)


P3_ZERO_RESULT = (
    0xc9bc9432e1686884, 0x03ecbab0dcdd2189, 0x5e7ac885b3dc1215,
    0x6ac07513801d191f, 0xca5c593fb184dcfc, 0x414dec5f3e455287,
    0x1a17df170127ae41, 0xe7e592bd0af9b0a5, 0xc71a9b27edc66a4c,
    0x2728671759ac43c2, 0xb9969c20f7f672f9, 0xc5140b586823b92f,
)

P3_SEQ_RESULT = (
    0x7e9574e2a3d6c48b, 0x9d7bc16d282d2f2b, 0x798826626d94a498,
    0x0831011bb22304c7, 0xbdccb5931fffd16c, 0xe98687714dacbefc,
    0xc6a1ed29dd75e027, 0x1aec96681d15f765, 0xc74b2c710b170a23,
    0x5fb4aff45e9c24fb, 0x1fb3d228db0127eb, 0xe201a7e214b16e74,
)


def test_permute_all_zero_state_matches_reference() -> None:
    out = permute([0] * SPONGE_WIDTH)
    assert tuple(out) == P3_ZERO_RESULT


def test_permute_sequential_state_matches_reference() -> None:
    # Reference test vector uses [1..=12] (Goldilocks::from_u64((i+1) as u64) for i in 0..12).
    out = permute(list(range(1, SPONGE_WIDTH + 1)))
    assert tuple(out) == P3_SEQ_RESULT


def test_permute_mut_matches_permute() -> None:
    a = list(range(1, SPONGE_WIDTH + 1))
    b = list(range(1, SPONGE_WIDTH + 1))
    permute_mut(a)
    result = permute(b)
    assert a == result


def test_permute_rejects_wrong_input_width() -> None:
    with pytest.raises(ValueError):
        permute([0] * 11)
    with pytest.raises(ValueError):
        permute([0] * 13)


def test_permute_reduces_noncanonical_inputs() -> None:
    """Passing a value >= GOLDILOCKS_PRIME must not crash — should reduce."""
    state = [GOLDILOCKS_PRIME + 1] * SPONGE_WIDTH  # each element is (p+1) % p == 1
    ones = [1] * SPONGE_WIDTH
    assert permute(state) == permute(ones)


def test_exp7_matches_manual() -> None:
    assert exp7(0) == 0
    assert exp7(1) == 1
    # 2^7 = 128
    assert exp7(2) == 128
    # A value that overflows u64 when raised to the 7th
    x = 0xFFFF_FFFF_FFFF
    expected = pow(x, 7, GOLDILOCKS_PRIME)
    assert exp7(x) == expected


def test_exp7_matches_pow_over_random_sample() -> None:
    # Cross-check against Python's built-in pow-mod on a small deterministic
    # scatter of inputs — no rng dependency, no time-sensitive values.
    for x in (0, 1, 2, 100, 12345, GOLDILOCKS_PRIME - 1, GOLDILOCKS_PRIME >> 1):
        assert exp7(x) == pow(x, 7, GOLDILOCKS_PRIME), f"exp7 disagrees at x={x}"


def test_canonical_maps_negatives_and_multiples() -> None:
    assert canonical(0) == 0
    assert canonical(GOLDILOCKS_PRIME) == 0
    assert canonical(GOLDILOCKS_PRIME + 1) == 1
    assert canonical(-1) == GOLDILOCKS_PRIME - 1
    assert canonical(-GOLDILOCKS_PRIME) == 0


def test_external_linear_layer_on_zero_is_zero() -> None:
    state = [0] * SPONGE_WIDTH
    external_linear_layer(state)
    assert state == [0] * SPONGE_WIDTH


def test_hash_no_pad_produces_four_elements() -> None:
    d = hash_no_pad([1, 2, 3, 4, 5])
    assert len(d) == POSEIDON2_OUTPUT
    for x in d:
        assert 0 <= x < GOLDILOCKS_PRIME


def test_hash_no_pad_empty_input_is_deterministic() -> None:
    # Empty input hashes the all-zero state — result must match the first
    # four elements of P3_ZERO_RESULT (i.e. permute([0]*12)[:4]).
    d = hash_no_pad([])
    assert tuple(d) == P3_ZERO_RESULT[:POSEIDON2_OUTPUT]


def test_hash_no_pad_differs_for_different_inputs() -> None:
    assert hash_no_pad([1]) != hash_no_pad([2])
    # Note: because this is a no-pad sponge that zero-pads the last block
    # into fixed rate=8 lanes, trailing zeros WITHIN one rate block are
    # absorbed identically. To distinguish trailing zeros the caller must
    # add its own length framing. What DOES differ is crossing a rate
    # boundary — that's a whole extra permutation:
    long_input = list(range(1, 20))     # spans 3 blocks (8 + 8 + 3)
    short_input = list(range(1, 8))     # spans 1 block (fills 7 of 8 lanes)
    assert hash_no_pad(long_input) != hash_no_pad(short_input)


def test_hash_bytes_round_trip_length() -> None:
    d = hash_bytes(b"hello world")
    assert isinstance(d, bytes)
    assert len(d) == 32


def test_hash_bytes_zero_input_matches_permute() -> None:
    """32 zero-bytes → 4 zero-felt input → permute of zero state, squeeze 4."""
    d = hash_bytes(b"\x00" * 32)
    expected_felts = P3_ZERO_RESULT[:POSEIDON2_OUTPUT]
    expected_bytes = b"".join(int(v).to_bytes(8, "little") for v in expected_felts)
    assert d == expected_bytes


def test_hash_bytes_differs_from_zero_input() -> None:
    a = hash_bytes(b"\x00" * 32)
    b = hash_bytes(b"\x01" + b"\x00" * 31)
    assert a != b


def test_permute_is_deterministic() -> None:
    inputs = list(range(SPONGE_WIDTH))
    a = permute(inputs)
    b = permute(inputs)
    assert a == b
