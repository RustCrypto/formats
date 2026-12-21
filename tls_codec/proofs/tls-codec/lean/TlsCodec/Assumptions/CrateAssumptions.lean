/- Crate-specific assumptions (ASSUMED axioms about this crate's types). Crate-side:
they mention crate types, so they cannot be in the `-extra-includes` modules (those are
imported by `Types.lean`). Imported by `FunsExternal.lean`, hence visible from `Funs.lean`
on. Every proof using one shows it in `#print axioms`. -/
module

public import TlsCodec.Extraction.Types
@[expose] public section
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM

namespace CoreModels

/-- ASSUMED: `U24` is `struct U24([u8; 3])` without `#[repr]`, so Rust does not
    guarantee its size; rustc lays it out in 3 bytes. -/
axiom core.mem.size_of_U24 : core.mem.size_of tls_codec.U24 = ok 3#usize

end CoreModels

/-! ## Length-sum helpers (`lib.rs`)

`tls_codec::len_add` (`a.saturating_add(b)`) and `tls_codec::checked_len_add`
(`a.checked_add(b).ok_or(InvalidVectorLength)`) are extracted (one definition on every
target); their specs `len_add_spec` / `len_add_spec_sat` /
`checked_len_add_spec` are theorems in `Verification/Helpers.lean`. No assumption here. -/

/-! ## Platform width -/

/-- ASSUMED: `usize` is 64 bits (needed by the `U24` / `U32`
    cases). The crate is used on 64-bit targets; CoreModels'
    `usize` `from_be_bytes` / `to_be_bytes` work on 8 bytes while the ASSUMED
    `size_of_Usize` follows `numBits`, so the `U24` conversions need this.
    Consistent: `System.Platform.numBits` is defined from an `opaque` (`getNumBits`). -/
axiom numBits_eq_64 : System.Platform.numBits = 64
