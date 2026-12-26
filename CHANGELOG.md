# Changelog

## 0.2.0 — 2026-08-17

- New `merkle` module: binary Merkle tree over Poseidon2 digests.
  - `hash_pair(left, right)` — 4-felt + 4-felt → 4-felt via `hash_no_pad`.
  - `merkle_root(leaves)` — root of a tree padded to the next power of
    two with `EMPTY_DIGEST` (all-zero 4-tuple).
  - `merkle_proof(leaves, index)` — authentication path as a list of
    `(sibling_digest, "L"|"R")` pairs; empty path for a single-leaf
    tree, so `verify_merkle_proof(root, leaf, [], 0)` recovers the
    leaf-is-root convention.
  - `verify_merkle_proof(root, leaf, proof, index)` — replays the
    hash chain, cross-checks each sibling's `L`/`R` label against the
    corresponding bit of `index`, so a proof generated for a
    different position rejects even if it coincidentally hashes to
    the announced root.
- 21 new tests exercising: pow-of-two padding, hash-pair asymmetry,
  round-trip through 8-leaf and 5-leaf (non-power-of-2) trees, four
  distinct tamper cases (wrong leaf, wrong root, wrong index, mutated
  sibling), swapped `L`/`R` labels, malformed side character, empty
  tree, out-of-range index, single-leaf identity, and an end-to-end
  path from raw bytes via `hash_bytes` through Merkle build and
  verify. Full suite: 37/37 passing.
- Public API adds `hash_pair`, `merkle_root`, `merkle_proof`,
  `verify_merkle_proof`, `EMPTY_DIGEST`.

## 0.1.0 — 2026-08-17

Initial public release.

- Pure-Python Poseidon2 permutation over the Goldilocks field
  (`p = 2^64 - 2^32 + 1`), width=12, rate=8, capacity=4, S-box d=7,
  RF=8, RP=22. **Byte-for-byte compatible with qp-poseidon-core v3.1.0**
  as used by Plonky2 and the Quantus Substrate runtime.
- `permute` / `permute_mut` — full permutation on a 12-element state.
- `hash_no_pad` — plonky2-style variable-length sponge hash, 4-element
  digest.
- `hash_bytes` — bytes → 32-byte digest via 8-bytes-per-felt LE routing.
- `external_linear_layer`, `internal_linear_layer` — exposed for
  intermediate-value cross-checks.
- All Poseidon2 round constants, matrix-diagonal, and external round
  constants copied verbatim from the reference (originally generated
  by `qp-poseidon-constants` from seed `0x3141592653589793`).
- 16 tests: two exact-match vectors against reference `P3_ZERO_RESULT`
  / `P3_SEQ_RESULT`, S-box vs. `pow(x, 7, p)` cross-check, canonical
  reduction, in-place vs. functional equivalence, width validation,
  hash-no-pad determinism, hash-bytes round-trip, empty-input, and
  cross-block sponge distinction.
- Zero runtime dependencies. MIT license. Python 3.10+.
