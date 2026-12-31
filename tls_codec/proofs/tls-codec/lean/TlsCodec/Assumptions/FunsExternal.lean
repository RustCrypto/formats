-- [tls_codec]: external functions.
-- Seeded by hax from Extraction/FunsExternal_Template.lean: fill the holes.
-- hax never modifies this file; after re-extraction, compare it against the
-- regenerated template to see what changed.
module

public import Aeneas
public import CoreModels
public import TlsCodec.Extraction.Types
public import TlsCodec.Assumptions.CrateAssumptions
@[expose] public section
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error
open Std.Do
set_option linter.dupNamespace false
set_option linter.hashCommand false
set_option linter.unusedVariables false
set_option linter.style.whitespace false
set_option linter.style.setOption false
set_option linter.style.longLine false

/- You can set the `maxHeartbeats` value with the `-max-heartbeats` CLI option -/
set_option maxHeartbeats 1000000

/- You can set the `maxRecDepth` value with the `-max-recdepth` CLI option -/
set_option maxRecDepth 2048
open tls_codec

/-! Note (hand edit): the `fmt` axioms below were seeded by hax with the type
    `… → RustM ((Result Unit fmt.Error) × Formatter × (Formatter → Formatter))`.
    The extra backward function does not match `core.fmt.Debug`/`Display`'s
    `fmt` field in CoreModels (`… → RustM ((Result Unit fmt.Error) × Formatter)`),
    which is the type Extraction/Funs.lean uses them at, so it was dropped. -/

/-- [tls_codec::{impl core::fmt::Debug for tls_codec::Error}::fmt]:
    Source: 'tls_codec/src/lib.rs', lines 74:9-74:14
    Visibility: public -/
axiom Error.Insts.CoreFmtDebug.fmt
  :
  tls_codec.Error → core.fmt.Formatter → RustM ((core.result.Result Unit core.fmt.Error) ×
    core.fmt.Formatter)

/-- [tls_codec::{impl core::fmt::Display for tls_codec::Error}::fmt]:
    Source: 'tls_codec/src/lib.rs', lines 112:4-114:5
    Visibility: public -/
axiom Error.Insts.CoreFmtDisplay.fmt
  :
  tls_codec.Error → core.fmt.Formatter → RustM ((core.result.Result Unit core.fmt.Error) ×
    core.fmt.Formatter)

/-- [tls_codec::{impl core::fmt::Debug for tls_codec::U24}::fmt]:
    Source: 'tls_codec/src/lib.rs', lines 381:22-381:27
    Visibility: public -/
axiom U24.Insts.CoreFmtDebug.fmt
  :
  U24 → core.fmt.Formatter → RustM ((core.result.Result Unit core.fmt.Error) ×
    core.fmt.Formatter)

/-- [tls_codec::{impl core::fmt::Debug for tls_codec::U24OverflowError}::fmt]: derived for a
    unit struct, writes the struct name. A definition, not an axiom. -/
def U24OverflowError.Insts.CoreFmtDebug.fmt
  (_ : U24OverflowError) (f : core.fmt.Formatter) :
  RustM ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter) :=
  core.fmt.Formatter.write_str f (toStr "U24OverflowError")

/-- [tls_codec::{impl core::fmt::Display for tls_codec::U24OverflowError}::fmt]:
    `f.write_str("out of range conversion to U24 attempted")`. A definition, not an axiom. -/
def U24OverflowError.Insts.CoreFmtDisplay.fmt
  (_ : U24OverflowError) (f : core.fmt.Formatter) :
  RustM ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter) :=
  core.fmt.Formatter.write_str f (toStr "out of range conversion to U24 attempted")

/-- [tls_codec::quic_vec::write_hex]:
    Source: 'tls_codec/src/quic_vec.rs', lines 256:0-267:1 -/
axiom quic_vec.write_hex
  :
  core.fmt.Formatter → Slice Std.U8 → RustM ((core.result.Result Unit core.fmt.Error) ×
    core.fmt.Formatter)

/-- [tls_codec::quic_vec::{impl core::fmt::Debug for tls_codec::quic_vec::VLBytes}::fmt]:
    Source: 'tls_codec/src/quic_vec.rs', lines 272:12-276:13
    Visibility: public -/
axiom quic_vec.VLBytes.Insts.CoreFmtDebug.fmt
  :
  quic_vec.VLBytes → core.fmt.Formatter → RustM ((core.result.Result Unit core.fmt.Error) ×
    core.fmt.Formatter)

/-- [tls_codec::quic_vec::{impl core::fmt::Debug for tls_codec::quic_vec::VLByteVec}::fmt]:
    Source: 'tls_codec/src/quic_vec.rs', lines 272:12-276:13
    Visibility: public -/
axiom quic_vec.VLByteVec.Insts.CoreFmtDebug.fmt
  :
  quic_vec.VLByteVec → core.fmt.Formatter → RustM ((core.result.Result Unit core.fmt.Error) ×
    core.fmt.Formatter)

/-- [tls_codec::quic_vec::{impl core::fmt::Debug for tls_codec::quic_vec::VLByteSlice<'_0>}::fmt]:
    Source: 'tls_codec/src/quic_vec.rs', lines 616:4-620:5
    Visibility: public -/
axiom quic_vec.VLByteSlice.Insts.CoreFmtDebug.fmt
  :
  quic_vec.VLByteSlice → core.fmt.Formatter → RustM ((core.result.Result Unit core.fmt.Error) ×
    core.fmt.Formatter)

/-- [tls_codec::tls_vec::{impl core::fmt::Debug for tls_codec::tls_vec::TlsVecU8<T>}::fmt]:
    Source: 'tls_codec/src/tls_vec.rs', lines 528:21-528:26
    Visibility: public -/
axiom tls_vec.TlsVecU8.Insts.CoreFmtDebug.fmt
  {T : Type _} (corefmtDebugInst : core.fmt.Debug T) :
  tls_vec.TlsVecU8 T → core.fmt.Formatter → RustM ((core.result.Result Unit core.fmt.Error) ×
    core.fmt.Formatter)

/-- [tls_codec::tls_vec::{impl core::fmt::Debug for tls_codec::tls_vec::TlsVecU16<T>}::fmt]:
    Source: 'tls_codec/src/tls_vec.rs', lines 528:21-528:26
    Visibility: public -/
axiom tls_vec.TlsVecU16.Insts.CoreFmtDebug.fmt
  {T : Type _} (corefmtDebugInst : core.fmt.Debug T) :
  tls_vec.TlsVecU16 T → core.fmt.Formatter → RustM ((core.result.Result Unit core.fmt.Error) ×
    core.fmt.Formatter)

/-- [tls_codec::tls_vec::{impl core::fmt::Debug for tls_codec::tls_vec::TlsVecU24<T>}::fmt]:
    Source: 'tls_codec/src/tls_vec.rs', lines 528:21-528:26
    Visibility: public -/
axiom tls_vec.TlsVecU24.Insts.CoreFmtDebug.fmt
  {T : Type _} (corefmtDebugInst : core.fmt.Debug T) :
  tls_vec.TlsVecU24 T → core.fmt.Formatter → RustM ((core.result.Result Unit core.fmt.Error) ×
    core.fmt.Formatter)

/-- [tls_codec::tls_vec::{impl core::fmt::Debug for tls_codec::tls_vec::TlsVecU32<T>}::fmt]:
    Source: 'tls_codec/src/tls_vec.rs', lines 528:21-528:26
    Visibility: public -/
axiom tls_vec.TlsVecU32.Insts.CoreFmtDebug.fmt
  {T : Type _} (corefmtDebugInst : core.fmt.Debug T) :
  tls_vec.TlsVecU32 T → core.fmt.Formatter → RustM ((core.result.Result Unit core.fmt.Error) ×
    core.fmt.Formatter)

/-- [tls_codec::tls_vec::{impl core::fmt::Debug for tls_codec::tls_vec::SecretTlsVecU8<T>}::fmt]:
    Source: 'tls_codec/src/tls_vec.rs', lines 528:21-528:26
    Visibility: public -/
axiom tls_vec.SecretTlsVecU8.Insts.CoreFmtDebug.fmt
  {T : Type _} (corefmtDebugInst : core.fmt.Debug T) (zeroizeZeroizeInst :
  zeroize.Zeroize T) :
  tls_vec.SecretTlsVecU8 T → core.fmt.Formatter → RustM ((core.result.Result Unit core.fmt.Error) ×
    core.fmt.Formatter)

/-- [tls_codec::tls_vec::{impl core::fmt::Debug for tls_codec::tls_vec::SecretTlsVecU16<T>}::fmt]:
    Source: 'tls_codec/src/tls_vec.rs', lines 528:21-528:26
    Visibility: public -/
axiom tls_vec.SecretTlsVecU16.Insts.CoreFmtDebug.fmt
  {T : Type _} (corefmtDebugInst : core.fmt.Debug T) (zeroizeZeroizeInst :
  zeroize.Zeroize T) :
  tls_vec.SecretTlsVecU16 T → core.fmt.Formatter → RustM ((core.result.Result Unit core.fmt.Error) ×
    core.fmt.Formatter)

/-- [tls_codec::tls_vec::{impl core::fmt::Debug for tls_codec::tls_vec::SecretTlsVecU24<T>}::fmt]:
    Source: 'tls_codec/src/tls_vec.rs', lines 528:21-528:26
    Visibility: public -/
axiom tls_vec.SecretTlsVecU24.Insts.CoreFmtDebug.fmt
  {T : Type _} (corefmtDebugInst : core.fmt.Debug T) (zeroizeZeroizeInst :
  zeroize.Zeroize T) :
  tls_vec.SecretTlsVecU24 T → core.fmt.Formatter → RustM ((core.result.Result Unit core.fmt.Error) ×
    core.fmt.Formatter)

/-- [tls_codec::tls_vec::{impl core::fmt::Debug for tls_codec::tls_vec::SecretTlsVecU32<T>}::fmt]:
    Source: 'tls_codec/src/tls_vec.rs', lines 528:21-528:26
    Visibility: public -/
axiom tls_vec.SecretTlsVecU32.Insts.CoreFmtDebug.fmt
  {T : Type _} (corefmtDebugInst : core.fmt.Debug T) (zeroizeZeroizeInst :
  zeroize.Zeroize T) :
  tls_vec.SecretTlsVecU32 T → core.fmt.Formatter → RustM ((core.result.Result Unit core.fmt.Error) ×
    core.fmt.Formatter)

/-- [tls_codec::tls_vec::{impl core::fmt::Debug for tls_codec::tls_vec::TlsByteVecU8}::fmt]:
    Source: 'tls_codec/src/tls_vec.rs', lines 734:28-734:33
    Visibility: public -/
axiom tls_vec.TlsByteVecU8.Insts.CoreFmtDebug.fmt
  :
  tls_vec.TlsByteVecU8 → core.fmt.Formatter → RustM ((core.result.Result Unit core.fmt.Error) ×
    core.fmt.Formatter)

/-- [tls_codec::tls_vec::{impl core::fmt::Debug for tls_codec::tls_vec::TlsByteVecU16}::fmt]:
    Source: 'tls_codec/src/tls_vec.rs', lines 734:28-734:33
    Visibility: public -/
axiom tls_vec.TlsByteVecU16.Insts.CoreFmtDebug.fmt
  :
  tls_vec.TlsByteVecU16 → core.fmt.Formatter → RustM ((core.result.Result Unit core.fmt.Error) ×
    core.fmt.Formatter)

/-- [tls_codec::tls_vec::{impl core::fmt::Debug for tls_codec::tls_vec::TlsByteVecU24}::fmt]:
    Source: 'tls_codec/src/tls_vec.rs', lines 734:28-734:33
    Visibility: public -/
axiom tls_vec.TlsByteVecU24.Insts.CoreFmtDebug.fmt
  :
  tls_vec.TlsByteVecU24 → core.fmt.Formatter → RustM ((core.result.Result Unit core.fmt.Error) ×
    core.fmt.Formatter)

/-- [tls_codec::tls_vec::{impl core::fmt::Debug for tls_codec::tls_vec::TlsByteVecU32}::fmt]:
    Source: 'tls_codec/src/tls_vec.rs', lines 734:28-734:33
    Visibility: public -/
axiom tls_vec.TlsByteVecU32.Insts.CoreFmtDebug.fmt
  :
  tls_vec.TlsByteVecU32 → core.fmt.Formatter → RustM ((core.result.Result Unit core.fmt.Error) ×
    core.fmt.Formatter)

/-- [tls_codec::varint::{impl core::fmt::Debug for tls_codec::varint::TlsVarInt}::fmt]:
    Source: 'tls_codec/src/varint.rs', lines 6:9-6:14
    Visibility: public -/
axiom varint.TlsVarInt.Insts.CoreFmtDebug.fmt
  :
  varint.TlsVarInt → core.fmt.Formatter → RustM ((core.result.Result Unit core.fmt.Error) ×
    core.fmt.Formatter)

/-! ## Hand-translated body of an `opaque` crate item (not extracted)

`hax.toml` makes `<Box<T> as DeserializeBytes>::tls_deserialize_bytes` opaque because aeneas
fails on its `map` closure. The `def` below has exactly the name and type of the
signature-only `axiom` hax seeded in the template, and translates the Rust body by hand.
Build: `cfg(hax)` on, `cfg(fuzzing)` off, debug assertions on (hax extracts the dev
profile). -/

noncomputable section

/-- Hand-translated (not extracted):
    [tls_codec::primitives::{impl tls_codec::DeserializeBytes for alloc::boxed::Box<T>}::tls_deserialize_bytes],
    'tls_codec/src/primitives.rs', lines 441:4-443:5; aeneas fails on the `map`
    closure ("Can't end abstraction").

    ```rust
    impl<T: DeserializeBytes> DeserializeBytes for Box<T> {
        #[inline(always)]
        fn tls_deserialize_bytes(bytes: &[u8]) -> Result<(Self, &[u8]), Error> {
            T::tls_deserialize_bytes(bytes).map(|(v, r)| (Box::new(v), r))
        }
    }
    ```

    `Box` is erased by aeneas (`--treat-box-as-builtin`, `Box<T>` is `T`), so
    `Box::new` is the identity and the closure `|(v, r)| (Box::new(v), r)` is the
    identity on pairs; `Result::map` of it is written out as a `match` (the closure has
    no extracted `FnOnce` instance to pass to CoreModels' `Result::map`). -/
def Box.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes
  {T : Type _} (DeserializeBytesInst : DeserializeBytes T) (bytes : Slice Std.U8) :
  RustM (core.result.Result (T × (Slice Std.U8)) tls_codec.Error) := do
  let r ← DeserializeBytesInst.tls_deserialize_bytes bytes
  match r with
  | core.result.Result.Ok (v, r1) => ok (core.result.Result.Ok (v, r1))
  | core.result.Result.Err e => ok (core.result.Result.Err e)


/-! ## `std` feature: new crate axioms and hand-translated bodies -/

/-- [tls_codec::quic_vec::secret_bytes::{impl core::fmt::Debug for SecretVLBytes}::fmt]
    (template's backward `Formatter` function dropped, as for the other `fmt` axioms). -/
axiom quic_vec.secret_bytes.SecretVLBytes.Insts.CoreFmtDebug.fmt
  :
  quic_vec.secret_bytes.SecretVLBytes → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [tls_codec::quic_vec::secret_byte_vec::{impl core::fmt::Debug for SecretVLByteVec}::fmt]
    (template's backward `Formatter` function dropped). -/
axiom quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreFmtDebug.fmt
  :
  quic_vec.secret_byte_vec.SecretVLByteVec → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-! ### The `SecretVLBytes` / `SecretVLByteVec` accessors (aeneas bug workaround)

Opaque in `hax.toml` because aeneas prints the field access `self.0.vec` of the newtype
`SecretVLBytes(VLBytes)` (represented as `def SecretVLBytes := VLBytes`) as `self.vec`, which
Lean resolves to the method `SecretVLBytes.vec` (an aeneas bug). Below: the
same bodies with the projection qualified (`quic_vec.VLBytes.vec self`); otherwise the text
aeneas generates (cf. `quic_vec.VLBytes.vec_mut` in `Extraction/Funs.lean`).

```rust
        fn vec(&self) -> &[u8] { &self.0.vec }
        fn vec_mut(&mut self) -> &mut Vec<u8> { &mut self.0.vec }
```
(quic_vec.rs, `impl SecretVLBytes` and `impl SecretVLByteVec`). -/

/-- Hand-translated: [tls_codec::quic_vec::secret_bytes::{SecretVLBytes}::vec]. -/
def quic_vec.secret_bytes.SecretVLBytes.vec
  (self : quic_vec.secret_bytes.SecretVLBytes) : RustM (Slice Std.U8) := do
  alloc.vec.Vec.Insts.CoreOpsDerefDerefSlice.deref (quic_vec.VLBytes.vec self)

/-- Hand-translated: [tls_codec::quic_vec::secret_bytes::{SecretVLBytes}::vec_mut]. -/
def quic_vec.secret_bytes.SecretVLBytes.vec_mut
  (self : quic_vec.secret_bytes.SecretVLBytes) :
  RustM ((alloc.vec.Vec Std.U8) × (alloc.vec.Vec Std.U8 →
    quic_vec.secret_bytes.SecretVLBytes))
  := do
  let back := fun v => ({ vec := v } : quic_vec.VLBytes)
  ok (quic_vec.VLBytes.vec self, back)

/-- Hand-translated: [tls_codec::quic_vec::secret_byte_vec::{SecretVLByteVec}::vec]. -/
def quic_vec.secret_byte_vec.SecretVLByteVec.vec
  (self : quic_vec.secret_byte_vec.SecretVLByteVec) : RustM (Slice Std.U8) := do
  alloc.vec.Vec.Insts.CoreOpsDerefDerefSlice.deref (quic_vec.VLByteVec.vec self)

/-- Hand-translated: [tls_codec::quic_vec::secret_byte_vec::{SecretVLByteVec}::vec_mut]. -/
def quic_vec.secret_byte_vec.SecretVLByteVec.vec_mut
  (self : quic_vec.secret_byte_vec.SecretVLByteVec) :
  RustM ((alloc.vec.Vec Std.U8) × (alloc.vec.Vec Std.U8 →
    quic_vec.secret_byte_vec.SecretVLByteVec))
  := do
  let back := fun v => ({ vec := v } : quic_vec.VLByteVec)
  ok (quic_vec.VLByteVec.vec self, back)

/-! ## `std` path contracts: the ghost observers of `spec::io`

Opaque in `hax.toml` (they have no Rust body). They read the views of lawful writers / readers
(`MissingCoreModels.lean`, `Write.view` / `Read.view` / `Read.adv`); on an unlawful instance the
views are trivial, which no contract relies on (every spec takes the `…Lawful` hypothesis). -/

/-- [tls_codec::spec::io::sink]: the bytes written so far. -/
def spec.io.sink {W : Type _} (coreiowriteWriteInst : core.io.write.Write W) (writer : W) :
    RustM (alloc.vec.Vec Std.U8) :=
  ok (Slice.from (core.io.write.Write.view coreiowriteWriteInst writer)
    (core.io.write.Write.view_le coreiowriteWriteInst writer))

/-- [tls_codec::spec::io::stream]: the bytes still to come. -/
def spec.io.stream {R : Type _} (allocioreadReadInst : alloc.io.read.Read R) (reader : R) :
    RustM (alloc.vec.Vec Std.U8) :=
  ok (Slice.from (alloc.io.read.Read.view allocioreadReadInst reader)
    (alloc.io.read.Read.view_le allocioreadReadInst reader))

open Classical in
/-- [tls_codec::spec::io::advanced]: `after` is `before` advanced by at most its view. -/
def spec.io.advanced {R : Type _} (allocioreadReadInst : alloc.io.read.Read R) (before after : R) :
    RustM Bool :=
  ok (decide (∃ n, n ≤ (alloc.io.read.Read.view allocioreadReadInst before).length ∧
    after = alloc.io.read.Read.adv allocioreadReadInst before n))

/-- [tls_codec::spec::io::is_concat]: `whole = prefix ++ suffix` (the Rust body's meaning). -/
def spec.io.is_concat (pre suf whole : Slice Std.U8) : RustM Bool :=
  ok (decide (whole.val = pre.val ++ suf.val))

end -- noncomputable section
