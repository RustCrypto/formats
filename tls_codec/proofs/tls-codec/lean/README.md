# TlsCodec: Lean proofs of `tls_codec`

The `tls_codec` crate, extracted with hax (hax -> charon -> aeneas -> Lean 4; scenario
`tls-codec` of `../../../hax.toml`) and proved against its contracts: the trait-level
contracts of `Size`, `Serialize`, `Deserialize`, `SerializeBytes` and `DeserializeBytes`
(`../../../src/lib.rs`), which aeneas turns into one `Lawful` obligation per impl, the
function contracts, and the lemmas of `../../../src/spec.rs` (round trips, decoder
agreement). It also exports tactics for the derived and hand-written impls of downstream
crates (`Verification/Derive/`), used by the OpenMLS proofs.

## Scope

- Proved: every obligation of `TlsCodec/Extraction/ProofObligations.lean`, i.e. panic freedom
  and functional correctness of each function contract (281) and each per-impl `Lawful`
  (594), with the `mls` and `std` features, on 64-bit targets (`numBits_eq_64`). No `sorry`.
  A contract `ensures(|_| true)` states panic freedom only: its obligation is that the function
  terminates without panicking.
- The `std` path is verified for in-memory readers and writers: the `Read` / `Write` laws of
  `Assumptions/MissingCoreModels.lean` hold for `&[u8]`, `Vec<u8>`, `&mut R` and `Take<R>`,
  not for fixed-size buffers, files or sockets.
- Not proved: that serialization succeeds when the lengths fit (the contracts are partial:
  an always-`Err` codec would satisfy them); the byte layout against RFC 8446 / 9000 / 9420
  (the contracts relate encoders and decoders, lengths and consumed bytes); the configuration
  without `mls`; round-trip lemmas for some types (`TlsVecU*`, `SecretTlsVecU*`, `VLByteVec`,
  `Box<T>`, arrays other than `[u8; 4]`).
- Trusted (beyond Lean and the tools): `Assumptions/` (each assumed item has an `ASSUMED`
  docstring; `scripts/axiom_whitelist.txt` is the inventory, checked by
  `scripts/AxiomGate.lean`), the hand-translated bodies in `Assumptions/FunsExternal.lean`
  (items `hax.toml` makes opaque), and the patch of `scripts/post_extract.sh` (an aeneas bug).
  The `Vec` model never fails on capacity; every allocation in the crate is guarded. hax
  extracts the dev profile: `debug_assert!`s and `cfg(debug_assertions)` checks are in the
  model.

## Requirements

- Rust (rustup) and cargo-hax 0.5.0 (`cargo hax extract`; the tools `hax.toml` does not pin
  are the defaults of this release).
- Lean via elan (the toolchain of `lean-toolchain`, v4.35.0), `python3`.

## Replay

From `tls_codec/` (the crate directory):

    cargo hax extract tls-codec              # rewrites TlsCodec/Extraction/ and translation.json
    sh proofs/tls-codec/lean/scripts/post_extract.sh
    git status --short                       # extraction is byte-identical to the committed one

From this directory:

    lake exe cache get                       # mathlib cache
    lake build                               # the proofs
    lake env lean scripts/AxiomGate.lean     # axioms vs scripts/axiom_whitelist.txt
    python3 scripts/check_statements.py      # proved statements = generated obligations

`lake build` takes about a quarter of an hour once mathlib comes from its cache, and prints
many linter and deprecation warnings (mostly `mvcgen`, deprecated in Lean 4.35); it must end
without errors and without `declaration uses sorry`. Expected: the axiom gate reports 37 axioms
used, all whitelisted; `check_statements.py` reports 874 statements and 0 problems.

## Layout

| Path | Content |
|---|---|
| `TlsCodec/Extraction/` | aeneas output; only `scripts/post_extract.sh` patches it |
| `TlsCodec/Assumptions/` | models of core / std / third-party items CoreModels lacks (definitions where possible), crate items `hax.toml` makes opaque, and the few axioms |
| `TlsCodec/Verification/Helpers/`, `Std/` | lemmas for the bytes path and the `std` path |
| `TlsCodec/Verification/Derive/` | tactics for derived and hand-written impls of downstream crates |
| `TlsCodec/Tools/` | the `#axiom_gate` command, `mvcgen` support across universes |
| `TlsCodec/Verification/PanicFreedom.lean`, `FunctionalCorrectness.lean` | the two halves of each obligation |
| `TlsCodec/Verification/ProofObligations.lean` | every obligation of `Extraction/ProofObligations.lean`, from the two halves |
| `scripts/` | `post_extract.sh`, `AxiomGate.lean` and `axiom_whitelist.txt`, `check_statements.py` |
