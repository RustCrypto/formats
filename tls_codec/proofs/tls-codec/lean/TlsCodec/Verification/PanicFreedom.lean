/- Panic freedom: for every function spec `X.spec.proof` a total-correctness triple
`X.spec.panic_freedom`, and for every method field `m_spec` of a per-impl `I.Lawful`
obligation a triple `I.m_spec.panic_freedom`, with post `True`, under the same `pre`
hypotheses.

`⦃ ⌜ True ⌝ ⦄ f args ⦃ ⇓ _ => ⌜ True ⌝ ⦄` is `PostCond.noThrow`: `f args` returns `ok`.
For `RustM` this excludes both `fail` (panic, overflow) and `div`.
Functional correctness is in `FunctionalCorrectness.lean`; both are combined in
`ProofObligations.lean`. Hand-written proofs.
-/
import Aeneas
import CoreModels
import Hax
import TlsCodec.Extraction
import TlsCodec.Verification.Helpers
import TlsCodec.Verification.Std.Bridge
import TlsCodec.Verification.Std.Containers
import TlsCodec.Verification.Std.VecVarInt
import TlsCodec.Verification.Std.VecRoundTrip
import TlsCodec.Verification.Std.IntsWrappers
import TlsCodec.Verification.Std.TlsVecInst
import TlsCodec.Verification.Std.Misc
import TlsCodec.Verification.Std.VLByteVec
import TlsCodec.Verification.Std.String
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
set_option mvcgen.warning false
set_option hax_mvcgen.warnings false
set_option maxHeartbeats 1000000
set_option maxRecDepth 2048

noncomputable section

namespace tls_codec

/-! ## 1a. Function specs: monomorphic

Function specs without trait-instance arguments. Grouped by source area. -/

/-! ### Length arithmetic (lib.rs) -/

theorem checked_capacity.spec.panic_freedom (len : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  checked_capacity len
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [checked_capacity]

theorem checked_alloc_len.spec.panic_freedom (a : Std.Usize) (b : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  checked_alloc_len a b
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [checked_alloc_len, checked_capacity, CoreModels.core.num.Usize.saturating_add_spec]

/-! ### quic_vec (VLBytes, ContentLength, Vec/Slice/Str/String) -/

theorem quic_vec.tls_serialize_bytes_len.spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.tls_serialize_bytes_len bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [quic_vec.tls_serialize_bytes_len, CoreModels.core.slice.Slice.len_spec]
  -- one VC: the `+` cannot overflow; split on the `Ok`/`Err` of `from_usize` and of `map`
  casesm* core.result.Result _ _ <;> simp_all <;> scalar_tac

theorem quic_vec.ContentLength.new.spec.panic_freedom (value : varint.TlsVarInt) :
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.ContentLength.new value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [quic_vec.ContentLength.new, quic_vec.ContentLength.MAX, quic_vec.MAX_MLS_LEN_spec, varint.TlsVarInt.value, varint.TlsVarInt.MAX_spec]

theorem quic_vec.ContentLength.from_usize.spec.panic_freedom (value : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.ContentLength.from_usize value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [quic_vec.ContentLength.from_usize_spec]

theorem quic_vec.VLBytes.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec.panic_freedom   (self : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.VLBytes.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [quic_vec.VLBytes.serialize_char]

theorem quic_vec.VLBytes.as_slice.spec.panic_freedom (self : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.VLBytes.as_slice self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [quic_vec.VLBytes.as_slice, quic_vec.VLBytes.impl.vec]

theorem quic_vec.VLBytes.push.spec.panic_freedom (self : quic_vec.VLBytes) (value : Std.U8) :
  (quic_vec.VLBytes.push.pre self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.VLBytes.push self value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [quic_vec.VLBytes.push, quic_vec.VLBytes.as_slice, quic_vec.VLBytes.impl.vec, quic_vec.VLBytes.vec_mut]
  scalar_tac

theorem quic_vec.VLBytes.pop.spec.panic_freedom (self : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.VLBytes.pop self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [quic_vec.VLBytes.pop, quic_vec.VLBytes.vec_mut]

theorem quic_vec.VLByteVec.as_slice.spec.panic_freedom (self : quic_vec.VLByteVec) :
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.VLByteVec.as_slice self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [quic_vec.VLByteVec.as_slice, quic_vec.VLByteVec.impl.vec]

theorem quic_vec.VLByteVec.push.spec.panic_freedom (self : quic_vec.VLByteVec) (value : Std.U8) :
  (quic_vec.VLByteVec.push.pre self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.VLByteVec.push self value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [quic_vec.VLByteVec.push, quic_vec.VLByteVec.as_slice, quic_vec.VLByteVec.impl.vec, quic_vec.VLByteVec.vec_mut]
  scalar_tac

theorem quic_vec.VLByteVec.pop.spec.panic_freedom (self : quic_vec.VLByteVec) :
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.VLByteVec.pop self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [quic_vec.VLByteVec.pop, quic_vec.VLByteVec.vec_mut]

theorem quic_vec.VLByteSlice.as_slice.spec.panic_freedom (self : quic_vec.VLByteSlice) :
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.VLByteSlice.as_slice self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [quic_vec.VLByteSlice.as_slice]

theorem quic_vec.VLByteSlice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec.panic_freedom   (self : quic_vec.VLByteSlice) :
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.VLByteSlice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [quic_vec.VLByteSlice.serialize_char]

theorem alloc.string.String.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.panic_freedom   (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  alloc.string.String.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes
    bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [alloc.string.String.deserialize_char]

theorem quic_vec.secret_bytes.SecretVLBytes.as_slice.spec.panic_freedom   (self : quic_vec.secret_bytes.SecretVLBytes) :
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.secret_bytes.SecretVLBytes.as_slice self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact quic_vec.VLBytes.as_slice.spec.panic_freedom self

theorem quic_vec.secret_bytes.SecretVLBytes.push.spec.panic_freedom   (self : quic_vec.secret_bytes.SecretVLBytes) (value : Std.U8) :
  (quic_vec.secret_bytes.SecretVLBytes.push.pre self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.secret_bytes.SecretVLBytes.push self value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact quic_vec.VLBytes.push.spec.panic_freedom self value

theorem quic_vec.secret_bytes.SecretVLBytes.pop.spec.panic_freedom   (self : quic_vec.secret_bytes.SecretVLBytes) :
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.secret_bytes.SecretVLBytes.pop self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact quic_vec.VLBytes.pop.spec.panic_freedom self

theorem quic_vec.secret_byte_vec.SecretVLByteVec.as_slice.spec.panic_freedom   (self : quic_vec.secret_byte_vec.SecretVLByteVec) :
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.secret_byte_vec.SecretVLByteVec.as_slice self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact quic_vec.VLByteVec.as_slice.spec.panic_freedom self

theorem quic_vec.secret_byte_vec.SecretVLByteVec.push.spec.panic_freedom   (self : quic_vec.secret_byte_vec.SecretVLByteVec) (value : Std.U8) :
  (quic_vec.secret_byte_vec.SecretVLByteVec.push.pre self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.secret_byte_vec.SecretVLByteVec.push self value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact quic_vec.VLByteVec.push.spec.panic_freedom self value

theorem quic_vec.secret_byte_vec.SecretVLByteVec.pop.spec.panic_freedom   (self : quic_vec.secret_byte_vec.SecretVLByteVec) :
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.secret_byte_vec.SecretVLByteVec.pop self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact quic_vec.VLByteVec.pop.spec.panic_freedom self

/-! ### Round-trip lemmas (spec.rs) -/

theorem spec.u8_encode_decode.spec.panic_freedom (value : Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.u8_encode_decode value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [spec.u8_encode_decode, tls_codec.U8_deserialize_char]
  · rename_i r0 h0 cf0 v hx hcf0 s hs r1 h1 cf1 resid hx1
    obtain ⟨v0, rfl, hv0⟩ := h0
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf0
    subst hcf0 hs
    have hlen : s.val.length = 1 := by
      rw [hv0]; simpa using (Aeneas.Std.core.num.U8.to_be_bytes value).property
    obtain ⟨a, t, ha, ht, rfl⟩ := h1.1 (by omega)
    intro hb
    exfalso
    simp only [tls_codec.tryCF, reduceCtorEq] at hb
  · rename_i r0 h0 cf0 resid hx
    obtain ⟨v0, rfl, hv0⟩ := h0
    intro hb
    exfalso
    simp only [tls_codec.tryCF, reduceCtorEq] at hb

theorem spec.u8_decode_encode.spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.u8_decode_encode bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [spec.u8_decode_encode, tls_codec.U8_deserialize_char]
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 n3 hs1 hs2 r4 h4 cf4 resid hx4
    obtain ⟨v0, rfl, hv0⟩ := h4
    intro hb
    exfalso
    simp only [tls_codec.tryCF, reduceCtorEq] at hb
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 hlt
    have hl : 1 ≤ bytes.val.length := by
      by_contra hn
      rw [h0.2 (by omega)] at hcf0
      simp only [tls_codec.tryCF, reduceCtorEq] at hcf0
    obtain ⟨a, t, ha, ht, rfl⟩ := h0.1 hl
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf0
    subst hcf0
    have h1 : n1.val = bytes.val.length := by rw [hn1]; simp [Slice.len]
    have h2 : n2.val = t.val.length := by rw [hn2]; simp [Slice.len]
    have h3 : t.val.length = bytes.val.length - 1 := by rw [ht]; simp
    omega
  · apply tls_codec.try_break_vc
    intros
    mvcgen

theorem spec.u16_encode_decode.spec.panic_freedom (value : Std.U16) :
  ⦃ ⌜ True ⌝ ⦄
  spec.u16_encode_decode value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [spec.u16_encode_decode, tls_codec.U16_deserialize_char]
  · rename_i r0 h0 cf0 v hx hcf0 s hs r1 h1 cf1 resid hx1
    obtain ⟨v0, rfl, hv0⟩ := h0
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf0
    subst hcf0 hs
    have hlen : s.val.length = 2 := by
      rw [hv0]; simpa using (Aeneas.Std.core.num.U16.to_be_bytes value).property
    obtain ⟨a, t, ha, ht, rfl⟩ := h1.1 (by omega)
    intro hb
    exfalso
    simp only [tls_codec.tryCF, reduceCtorEq] at hb
  · rename_i r0 h0 cf0 resid hx
    obtain ⟨v0, rfl, hv0⟩ := h0
    intro hb
    exfalso
    simp only [tls_codec.tryCF, reduceCtorEq] at hb

theorem spec.u16_decode_encode.spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.u16_decode_encode bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [spec.u16_decode_encode, tls_codec.U16_deserialize_char]
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 n3 hs1 hs2 r4 h4 cf4 resid hx4
    obtain ⟨v0, rfl, hv0⟩ := h4
    intro hb
    exfalso
    simp only [tls_codec.tryCF, reduceCtorEq] at hb
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 hlt
    have hl : 2 ≤ bytes.val.length := by
      by_contra hn
      rw [h0.2 (by omega)] at hcf0
      simp only [tls_codec.tryCF, reduceCtorEq] at hcf0
    obtain ⟨a, t, ha, ht, rfl⟩ := h0.1 hl
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf0
    subst hcf0
    have h1 : n1.val = bytes.val.length := by rw [hn1]; simp [Slice.len]
    have h2 : n2.val = t.val.length := by rw [hn2]; simp [Slice.len]
    have h3 : t.val.length = bytes.val.length - 2 := by rw [ht]; simp
    omega
  · apply tls_codec.try_break_vc
    intros
    mvcgen

theorem spec.u32_encode_decode.spec.panic_freedom (value : Std.U32) :
  ⦃ ⌜ True ⌝ ⦄
  spec.u32_encode_decode value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [spec.u32_encode_decode, tls_codec.U32_deserialize_char]
  · rename_i r0 h0 cf0 v hx hcf0 s hs r1 h1 cf1 resid hx1
    obtain ⟨v0, rfl, hv0⟩ := h0
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf0
    subst hcf0 hs
    have hlen : s.val.length = 4 := by
      rw [hv0]; simpa using (Aeneas.Std.core.num.U32.to_be_bytes value).property
    obtain ⟨a, t, ha, ht, rfl⟩ := h1.1 (by omega)
    intro hb
    exfalso
    simp only [tls_codec.tryCF, reduceCtorEq] at hb
  · rename_i r0 h0 cf0 resid hx
    obtain ⟨v0, rfl, hv0⟩ := h0
    intro hb
    exfalso
    simp only [tls_codec.tryCF, reduceCtorEq] at hb

theorem spec.u32_decode_encode.spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.u32_decode_encode bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [spec.u32_decode_encode, tls_codec.U32_deserialize_char]
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 n3 hs1 hs2 r4 h4 cf4 resid hx4
    obtain ⟨v0, rfl, hv0⟩ := h4
    intro hb
    exfalso
    simp only [tls_codec.tryCF, reduceCtorEq] at hb
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 hlt
    have hl : 4 ≤ bytes.val.length := by
      by_contra hn
      rw [h0.2 (by omega)] at hcf0
      simp only [tls_codec.tryCF, reduceCtorEq] at hcf0
    obtain ⟨a, t, ha, ht, rfl⟩ := h0.1 hl
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf0
    subst hcf0
    have h1 : n1.val = bytes.val.length := by rw [hn1]; simp [Slice.len]
    have h2 : n2.val = t.val.length := by rw [hn2]; simp [Slice.len]
    have h3 : t.val.length = bytes.val.length - 4 := by rw [ht]; simp
    omega
  · apply tls_codec.try_break_vc
    intros
    mvcgen

theorem spec.u64_encode_decode.spec.panic_freedom (value : Std.U64) :
  ⦃ ⌜ True ⌝ ⦄
  spec.u64_encode_decode value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [spec.u64_encode_decode, tls_codec.U64_deserialize_char]
  · rename_i r0 h0 cf0 v hx hcf0 s hs r1 h1 cf1 resid hx1
    obtain ⟨v0, rfl, hv0⟩ := h0
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf0
    subst hcf0 hs
    have hlen : s.val.length = 8 := by
      rw [hv0]; simpa using (Aeneas.Std.core.num.U64.to_be_bytes value).property
    obtain ⟨a, t, ha, ht, rfl⟩ := h1.1 (by omega)
    intro hb
    exfalso
    simp only [tls_codec.tryCF, reduceCtorEq] at hb
  · rename_i r0 h0 cf0 resid hx
    obtain ⟨v0, rfl, hv0⟩ := h0
    intro hb
    exfalso
    simp only [tls_codec.tryCF, reduceCtorEq] at hb

theorem spec.u64_decode_encode.spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.u64_decode_encode bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [spec.u64_decode_encode, tls_codec.U64_deserialize_char]
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 n3 hs1 hs2 r4 h4 cf4 resid hx4
    obtain ⟨v0, rfl, hv0⟩ := h4
    intro hb
    exfalso
    simp only [tls_codec.tryCF, reduceCtorEq] at hb
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 hlt
    have hl : 8 ≤ bytes.val.length := by
      by_contra hn
      rw [h0.2 (by omega)] at hcf0
      simp only [tls_codec.tryCF, reduceCtorEq] at hcf0
    obtain ⟨a, t, ha, ht, rfl⟩ := h0.1 hl
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf0
    subst hcf0
    have h1 : n1.val = bytes.val.length := by rw [hn1]; simp [Slice.len]
    have h2 : n2.val = t.val.length := by rw [hn2]; simp [Slice.len]
    have h3 : t.val.length = bytes.val.length - 8 := by rw [ht]; simp
    omega
  · apply tls_codec.try_break_vc
    intros
    mvcgen

theorem spec.u24_encode_decode.spec.panic_freedom (value : U24) :
  ⦃ ⌜ True ⌝ ⦄
  spec.u24_encode_decode value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [spec.u24_encode_decode, tls_codec.U24_deserialize_char]
  · rename_i r0 h0 cf0 v hx hcf0 s hs r1 h1 cf1 resid hx1
    obtain ⟨v0, rfl, hv0⟩ := h0
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf0
    subst hcf0 hs
    have hlen : s.val.length = 3 := by
      rw [hv0]; exact value.property
    obtain ⟨a, t, ha, ht, rfl⟩ := h1.1 (by omega)
    intro hb
    exfalso
    simp only [tls_codec.tryCF, reduceCtorEq] at hb
  · rename_i r0 h0 cf0 resid hx
    obtain ⟨v0, rfl, hv0⟩ := h0
    intro hb
    exfalso
    simp only [tls_codec.tryCF, reduceCtorEq] at hb

theorem spec.u24_decode_encode.spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.u24_decode_encode bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [spec.u24_decode_encode, tls_codec.U24_deserialize_char]
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 n3 hs1 hs2 r4 h4 cf4 resid hx4
    obtain ⟨v0, rfl, hv0⟩ := h4
    intro hb
    exfalso
    simp only [tls_codec.tryCF, reduceCtorEq] at hb
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 hlt
    have hl : 3 ≤ bytes.val.length := by
      by_contra hn
      rw [h0.2 (by omega)] at hcf0
      simp only [tls_codec.tryCF, reduceCtorEq] at hcf0
    obtain ⟨a, t, ha, ht, rfl⟩ := h0.1 hl
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf0
    subst hcf0
    have h1 : n1.val = bytes.val.length := by rw [hn1]; simp [Slice.len]
    have h2 : n2.val = t.val.length := by rw [hn2]; simp [Slice.len]
    have h3 : t.val.length = bytes.val.length - 3 := by rw [ht]; simp
    omega
  · apply tls_codec.try_break_vc
    intros
    mvcgen

theorem spec.array4_encode_decode.spec.panic_freedom (value : Array Std.U8 4#usize) :
  ⦃ ⌜ True ⌝ ⦄
  spec.array4_encode_decode value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [spec.array4_encode_decode, ArrayU8LEN.Insts.Tls_codecSerializeBytes.tls_serialize_bytes]
  try_vcs

theorem spec.array4_decode_encode.spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.array4_decode_encode bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [spec.array4_decode_encode, ArrayU8LEN.Insts.Tls_codecSerializeBytes.tls_serialize_bytes]
  try_vcs
  -- the subtraction `bytes.len - remainder.len`: the decoder consumed 4 bytes
  exfalso
  simp only [continue_eq_tryCF] at *
  grind [tryCF]

theorem spec.option_u16_encode_decode.spec.panic_freedom (value : core.option.Option Std.U16) :
  ⦃ ⌜ True ⌝ ⦄
  spec.option_u16_encode_decode value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [spec.option_u16_encode_decode, tls_codec.Option_U16_serialize_char,
    tls_codec.Option_U16_deserialize_char]
  · rename_i r0 h0 cf0 v hx hcf0 s hs r1 h1 cf1 resid hx1
    obtain ⟨v0, rfl, hv0⟩ := h0
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf0
    subst hcf0 hs
    intro hb
    exfalso
    cases value with
    | none =>
      have hb0 : s.val = [0#u8] := hv0
      obtain ⟨t, ht, hr⟩ := h1.1 [] hb0
      rw [hr] at hb
      simp only [tls_codec.tryCF, reduceCtorEq] at hb
    | some x =>
      have hb1 : s.val = 1#u8 :: (Aeneas.Std.core.num.U16.to_be_bytes x).val := hv0
      have hlen : (Aeneas.Std.core.num.U16.to_be_bytes x).val.length = 2 := by simp
      obtain ⟨a, t, ha, ht, hr⟩ := h1.2.1 _ hb1 (by omega)
      rw [hr] at hb
      simp only [tls_codec.tryCF, reduceCtorEq] at hb
  · rename_i r0 h0 cf0 resid hx
    obtain ⟨v0, rfl, hv0⟩ := h0
    intro hb
    exfalso
    simp only [tls_codec.tryCF, reduceCtorEq] at hb

theorem spec.option_u16_decode_encode.spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.option_u16_decode_encode bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [spec.option_u16_decode_encode, tls_codec.Option_U16_serialize_char,
    tls_codec.Option_U16_deserialize_char]
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 n3 hs1 hs2 r4 h4 cf4 resid hx4
    obtain ⟨v0, rfl, hv0⟩ := h4
    intro hb
    exfalso
    simp only [tls_codec.tryCF, reduceCtorEq] at hb
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 hlt
    rw [tls_codec.continue_eq_tryCF] at hcf0
    have hchar := h0.2.2 p.1 p.2 (by rw [hcf0])
    have h1 : n1.val = bytes.val.length := by rw [hn1]; simp [Slice.len]
    have h2 : n2.val = p.2.val.length := by rw [hn2]; simp [Slice.len]
    rcases hchar with ⟨l, hbl, hp1, hp2⟩ | ⟨a, l, hbl, hp1, hp2⟩
    · rw [hbl] at h1; rw [hp2] at h2; simp at h1; omega
    · rw [hbl] at h1; rw [hp2] at h2; simp at h1; omega
  · apply tls_codec.try_break_vc
    intros
    mvcgen

theorem spec.varint_encode_decode.spec.panic_freedom (value : varint.TlsVarInt) :
  (spec.varint_encode_decode.pre value).holds →
  ⦃ ⌜ True ⌝ ⦄
  spec.varint_encode_decode value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro _
  mvcgen [spec.varint_encode_decode,
    varint.TlsVarInt.serialize_len_char, varint.TlsVarInt.deserialize_char]
  try_vcs

theorem spec.varint_decode_encode.spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.varint_decode_encode bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [spec.varint_decode_encode,
    varint.TlsVarInt.serialize_len_char, varint.TlsVarInt.deserialize_char]
  try_vcs
  -- `bytes.len() - remainder.len()` does not underflow
  rename_i r hP _ p _ hp _ hb _ hr hlt
  rw [continue_eq_tryCF] at hp
  have := (hP p.1 p.2 hp).2
  subst hb hr
  simp only [Slice.len_val, Slice.length] at hlt
  omega

theorem spec.vlbytes_encode_decode.spec.panic_freedom (value : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄
  spec.vlbytes_encode_decode value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [spec.vlbytes_encode_decode, quic_vec.VLBytes.serialize_char,
    quic_vec.VLBytes.deserialize_char]
  try_vcs

theorem spec.vlbytes_decode_encode.spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.vlbytes_decode_encode bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [spec.vlbytes_decode_encode, quic_vec.VLBytes.serialize_char,
    quic_vec.VLBytes.deserialize_char]
  try_vcs
  -- `bytes.len() - remainder.len()` does not underflow
  rename_i r hP _ p _ hp _ hb _ hr hlt
  rw [continue_eq_tryCF] at hp
  have := (hP p.1 p.2 hp).2
  subst hb hr
  simp only [Slice.len_val, Slice.length] at hlt
  omega

theorem spec.byte_vec_u8_encode_decode.spec.panic_freedom (value : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.byte_vec_u8_encode_decode value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [spec.byte_vec_u8_encode_decode,
    tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes,
    tls_vec.TlsByteVecU8.deserialize_char_le,
    tls_vec.TlsByteVecU8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes,
    tls_vec.TlsByteVecU8.serialize_bytes_bytes_char, CoreModels.core.slice.Slice.len_spec]
  try_vcs

theorem spec.byte_vec_u8_decode_encode.spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.byte_vec_u8_decode_encode bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [spec.byte_vec_u8_decode_encode,
    tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes,
    tls_vec.TlsByteVecU8.deserialize_char_le,
    tls_vec.TlsByteVecU8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes,
    tls_vec.TlsByteVecU8.serialize_bytes_bytes_char, CoreModels.core.slice.Slice.len_spec]
  try_vcs
  all_goals (try simp only [continue_eq_tryCF] at *)
  all_goals (subst_vars; simp_all [Slice.len]; grind)

theorem spec.byte_vec_u16_encode_decode.spec.panic_freedom (value : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄
  spec.byte_vec_u16_encode_decode value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [spec.byte_vec_u16_encode_decode,
    tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes,
    tls_vec.TlsByteVecU16.deserialize_char_le,
    tls_vec.TlsByteVecU16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes,
    tls_vec.TlsByteVecU16.serialize_bytes_bytes_char, CoreModels.core.slice.Slice.len_spec]
  try_vcs

theorem spec.byte_vec_u16_decode_encode.spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.byte_vec_u16_decode_encode bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [spec.byte_vec_u16_decode_encode,
    tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes,
    tls_vec.TlsByteVecU16.deserialize_char_le,
    tls_vec.TlsByteVecU16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes,
    tls_vec.TlsByteVecU16.serialize_bytes_bytes_char, CoreModels.core.slice.Slice.len_spec]
  try_vcs
  all_goals (try simp only [continue_eq_tryCF] at *)
  all_goals (subst_vars; simp_all [Slice.len]; grind)

theorem spec.byte_vec_u24_encode_decode.spec.panic_freedom (value : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄
  spec.byte_vec_u24_encode_decode value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [spec.byte_vec_u24_encode_decode,
    tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes,
    tls_vec.TlsByteVecU24.deserialize_char_le,
    tls_vec.TlsByteVecU24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes,
    tls_vec.TlsByteVecU24.serialize_bytes_bytes_char, CoreModels.core.slice.Slice.len_spec]
  try_vcs

theorem spec.byte_vec_u24_decode_encode.spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.byte_vec_u24_decode_encode bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [spec.byte_vec_u24_decode_encode,
    tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes,
    tls_vec.TlsByteVecU24.deserialize_char_le,
    tls_vec.TlsByteVecU24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes,
    tls_vec.TlsByteVecU24.serialize_bytes_bytes_char, CoreModels.core.slice.Slice.len_spec]
  try_vcs
  all_goals (try simp only [continue_eq_tryCF] at *)
  all_goals (subst_vars; simp_all [Slice.len]; grind)

theorem spec.byte_vec_u32_encode_decode.spec.panic_freedom (value : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄
  spec.byte_vec_u32_encode_decode value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [spec.byte_vec_u32_encode_decode,
    tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes,
    tls_vec.TlsByteVecU32.deserialize_char_le,
    tls_vec.TlsByteVecU32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes,
    tls_vec.TlsByteVecU32.serialize_bytes_bytes_char, CoreModels.core.slice.Slice.len_spec]
  try_vcs

theorem spec.byte_vec_u32_decode_encode.spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.byte_vec_u32_decode_encode bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [spec.byte_vec_u32_decode_encode,
    tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes,
    tls_vec.TlsByteVecU32.deserialize_char_le,
    tls_vec.TlsByteVecU32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes,
    tls_vec.TlsByteVecU32.serialize_bytes_bytes_char, CoreModels.core.slice.Slice.len_spec]
  try_vcs
  all_goals (try simp only [continue_eq_tryCF] at *)
  all_goals (subst_vars; simp_all [Slice.len]; grind)

theorem spec.vec_u16_encode_decode.spec.panic_freedom (value : alloc.vec.Vec Std.U16) :
  ⦃ ⌜ True ⌝ ⦄
  spec.vec_u16_encode_decode value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hs := fun v => alloc.vec.Vec.serialize_pf _ U16.serialize_lawful v
  have hd := fun b => alloc.vec.Vec.trait_pf _ U16.deserialize_lawful b
  mvcgen [spec.vec_u16_encode_decode, hs, hd, CoreModels.core.slice.Slice.len_spec]
  try_vcs

theorem spec.vec_u16_decode_encode.spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.vec_u16_decode_encode bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hs := fun v => alloc.vec.Vec.serialize_pf _ U16.serialize_lawful v
  have hd := fun b => alloc.vec.Vec.deserialize_bytes_char _ U16.deserialize_lawful b
  mvcgen [spec.vec_u16_decode_encode, hs, hd, CoreModels.core.slice.Slice.len_spec]
  try_vcs
  all_goals (try simp only [continue_eq_tryCF] at *)
  all_goals (subst_vars; simp_all [Slice.len])
  -- `bytes.len() - remainder.len()` does not underflow
  rename_i p hP hlt
  obtain ⟨n, -, hn⟩ := hP p.1 p.2 rfl
  omega

theorem spec.string_encode_decode.spec.panic_freedom (value : alloc.string.String) :
  ⦃ ⌜ True ⌝ ⦄
  spec.string_encode_decode value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [spec.string_encode_decode, alloc.string.String.Insts.Tls_codecSerializeBytes.tls_serialize_bytes,
    quic_vec.VLByteSlice.serialize_char, alloc.string.String.deserialize_char]
  try_vcs

theorem spec.string_decode_encode.spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.string_decode_encode bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [spec.string_decode_encode, alloc.string.String.Insts.Tls_codecSerializeBytes.tls_serialize_bytes,
    quic_vec.VLByteSlice.serialize_char, alloc.string.String.deserialize_char]
  try_vcs
  -- `bytes.len() - remainder.len()` does not underflow
  rename_i r hP _ p _ hp _ hb _ hr hlt
  rw [continue_eq_tryCF] at hp
  obtain ⟨raw, hraw, _⟩ := hP p.1 p.2 hp
  obtain ⟨r0, hr0, hQ⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (quic_vec.VLByteVec.deserialize_char bytes)
  rw [hraw] at hr0
  obtain rfl := RustM.ok_injective hr0
  have := (hQ raw p.2 rfl).2
  subst hb hr
  simp only [Slice.len_val, Slice.length] at hlt
  omega

/-! ### varint -/

theorem varint.check_min_len.spec.panic_freedom (_value : Std.U64) (_len : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  varint.check_min_len _value _len
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [varint.check_min_len]
  try_vcs

theorem varint.calculate_value.spec.panic_freedom (byte : Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  varint.calculate_value byte
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [varint.calculate_value, CoreModels.core.convert.Into.Blanket.into_spec,
    CoreModels.core.Usize.Insts.CoreConvertFromU8.from_spec]
  all_goals (simp only [varint.TlsVarInt.MAX_LOG] at *; scalar_tac)

theorem varint.TlsVarInt.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec.panic_freedom   (self : varint.TlsVarInt) :
  ⦃ ⌜ True ⌝ ⦄
  varint.TlsVarInt.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  obtain ⟨r, hr, _⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (varint.TlsVarInt.serialize_len_char self)
  rw [hr]
  apply RustM.ok_spec
  trivial

theorem varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.panic_freedom   (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_codec.varint.TlsVarInt.deserialize_char]

theorem varint.TlsVarInt.try_new.spec.panic_freedom (value : Std.U64) :
  ⦃ ⌜ True ⌝ ⦄
  varint.TlsVarInt.try_new value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [varint.TlsVarInt.try_new_spec]

theorem varint.TlsVarInt.value.spec.panic_freedom (self : varint.TlsVarInt) :
  ⦃ ⌜ True ⌝ ⦄
  varint.TlsVarInt.value self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [varint.TlsVarInt.value]

theorem varint.TlsVarInt.bytes_len.spec.panic_freedom (self : varint.TlsVarInt) :
  ⦃ ⌜ True ⌝ ⦄
  varint.TlsVarInt.bytes_len self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [varint.TlsVarInt.bytes_len_spec]

theorem varint.TlsVarInt.write_bytes.spec.panic_freedom   (self : varint.TlsVarInt) (buf : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  varint.TlsVarInt.write_bytes self buf
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  obtain ⟨v, hv, _⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (varint.TlsVarInt.write_bytes_spec self buf)
  rw [hv]
  apply RustM.ok_spec
  trivial

theorem varint.TlsVarInt.Insts.CoreConvertTryFromU64Error.try_from.spec.panic_freedom   (value : Std.U64) :
  ⦃ ⌜ True ⌝ ⦄
  varint.TlsVarInt.Insts.CoreConvertTryFromU64Error.try_from value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [varint.TlsVarInt.Insts.CoreConvertTryFromU64Error.try_from, varint.TlsVarInt.try_new.spec.panic_freedom]

theorem U64.Insts.CoreConvertFromTlsVarInt.from.spec.panic_freedom (value : varint.TlsVarInt) :
  ⦃ ⌜ True ⌝ ⦄
  U64.Insts.CoreConvertFromTlsVarInt.from value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [U64.Insts.CoreConvertFromTlsVarInt.from]

/-! ### U24 (lib.rs) -/

theorem U24.from_be_bytes.spec.panic_freedom (bytes : Array Std.U8 3#usize) :
  ⦃ ⌜ True ⌝ ⦄
  U24.from_be_bytes bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [U24.from_be_bytes]

theorem U24.to_be_bytes.spec.panic_freedom (self : U24) :
  ⦃ ⌜ True ⌝ ⦄
  U24.to_be_bytes self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [U24.to_be_bytes]

theorem Usize.Insts.CoreConvertFromU24.from.spec.panic_freedom (value : U24) :
  ⦃ ⌜ True ⌝ ⦄
  Usize.Insts.CoreConvertFromU24.from value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Usize.Insts.CoreConvertFromU24.from, FromUsizeU24.from.LEN,
    tls_codec.core.mem.size_of_Usize_spec, core.Array.Insts.CoreOpsIndexIndexMut.index_mut,
    core.array.Array.as_mut_slice, rust_primitives.slice.array_as_mut_slice,
    tls_codec.core.slice.Slice.copy_from_slice_U8_total, core.num.Usize.from_be_bytes,
    rust_primitives.arithmetic.from_be_bytes_usize]
  · rename_i n hn i1 hi1 hle
    have hnb := System.Platform.numBits_eq
    have : (Std.Array.to_slice_mut (Std.Array.repeat 8#usize 0#u8)).1.length = 8 := by
      simp [Std.Array.to_slice_mut, Std.Array.to_slice, Std.Array.repeat_val]
    scalar_tac
  · rename_i n hn i1 hi1 hle p back hp
    have hnb := System.Platform.numBits_eq
    obtain ⟨hp1, _⟩ := hp
    have hl2 : (Std.Array.to_slice value).val.length = 3 := by
      simp [Std.Array.to_slice]
    have hl1 : p.1.val.length = 8 - i1.val := by
      rw [hp1]; simp [Std.Array.to_slice_mut, Std.Array.to_slice, Std.Array.repeat_val]
    rw [hl1, hl2]
    have := numBits_eq_64
    scalar_tac
  · rename_i n hn hlt
    have hnb := System.Platform.numBits_eq
    simp at hlt
    omega

theorem U24.Insts.CoreConvertTryFromUsizeU24OverflowError.try_from.spec.panic_freedom   (value : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  U24.Insts.CoreConvertTryFromUsizeU24OverflowError.try_from value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact pf_of_total (U24.Insts.CoreConvertTryFromUsizeU24OverflowError.try_from_char value)

/-! ### Arrays (arrays.rs) -/

theorem ArrayU8LEN.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.panic_freedom   (LEN : Std.Usize) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  ArrayU8LEN.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes LEN bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen  -- `ArrayU8LEN…tls_deserialize_bytes_spec` (Helpers)

/-! ### Integer primitives (primitives.rs) -/

theorem U8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.panic_freedom   (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  U8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  obtain ⟨v, hv, _⟩ := Aeneas.Std.triple_iff_exists_ok.mp (U8_deserialize_char bytes)
  rw [hv]
  apply RustM.ok_spec
  trivial

theorem U16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.panic_freedom   (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  U16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  obtain ⟨v, hv, _⟩ := Aeneas.Std.triple_iff_exists_ok.mp (U16_deserialize_char bytes)
  rw [hv]
  apply RustM.ok_spec
  trivial

theorem U24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.panic_freedom   (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  U24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  obtain ⟨v, hv, _⟩ := Aeneas.Std.triple_iff_exists_ok.mp (U24_deserialize_char bytes)
  rw [hv]
  apply RustM.ok_spec
  trivial

theorem U32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.panic_freedom   (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  U32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  obtain ⟨v, hv, _⟩ := Aeneas.Std.triple_iff_exists_ok.mp (U32_deserialize_char bytes)
  rw [hv]
  apply RustM.ok_spec
  trivial

theorem U64.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.panic_freedom   (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  U64.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  obtain ⟨v, hv, _⟩ := Aeneas.Std.triple_iff_exists_ok.mp (U64_deserialize_char bytes)
  rw [hv]
  apply RustM.ok_spec
  trivial

/-! ### tls_vec: TlsVecU* -/

theorem tls_vec.TlsVecU8.new.spec.panic_freedom {T : Type _} (vec : alloc.vec.Vec T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU8.new vec
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU8.new]

theorem tls_vec.TlsVecU8.len.spec.panic_freedom {T : Type _} (self : tls_vec.TlsVecU8 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU8.len self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU8.len]

theorem tls_vec.TlsVecU8.is_empty.spec.panic_freedom {T : Type _} (self : tls_vec.TlsVecU8 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU8.is_empty self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU8.is_empty]

theorem tls_vec.TlsVecU8.into_vec.spec.panic_freedom {T : Type _} (self : tls_vec.TlsVecU8 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU8.into_vec self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU8.into_vec]

theorem tls_vec.TlsVecU8.push.spec.panic_freedom   {T : Type _} (self : tls_vec.TlsVecU8 T) (value : T) :
  (tls_vec.TlsVecU8.push.pre self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU8.push self value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU8.push, tls_vec.TlsVecU8.len]
  scalar_tac

theorem tls_vec.TlsVecU8.pop.spec.panic_freedom {T : Type _} (self : tls_vec.TlsVecU8 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU8.pop self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU8.pop]

theorem tls_vec.TlsVecU8.remove.spec.panic_freedom   {T : Type _} (self : tls_vec.TlsVecU8 T) (index : Std.Usize) :
  (tls_vec.TlsVecU8.remove.pre self index).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU8.remove self index
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU8.remove, tls_vec.TlsVecU8.len]
  scalar_tac

theorem tls_vec.TlsVecU8.get.spec.panic_freedom   {T : Type _} (self : tls_vec.TlsVecU8 T) (index : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU8.get self index
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU8.get]

theorem tls_vec.TlsVecU8.len_len.spec.panic_freedom (T : Type _) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU8.len_len T
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU8.len_len]

theorem tls_vec.TlsVecU8.Insts.CoreOpsIndexIndexUsizeT.index.spec.panic_freedom   {T : Type _} (self : tls_vec.TlsVecU8 T) (i : Std.Usize) :
  (tls_vec.TlsVecU8.Insts.CoreOpsIndexIndexUsizeT.index.pre self i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU8.Insts.CoreOpsIndexIndexUsizeT.index self i
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU8.Insts.CoreOpsIndexIndexUsizeT.index, tls_vec.TlsVecU8.len]
  scalar_tac

theorem tls_vec.TlsVecU8.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.panic_freedom   {T : Type _} (self : tls_vec.TlsVecU8 T) (i : Std.Usize) :
  (tls_vec.TlsVecU8.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.pre self
    i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU8.Insts.CoreOpsIndexIndexMutUsizeT.index_mut self i
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU8.Insts.CoreOpsIndexIndexMutUsizeT.index_mut, tls_vec.TlsVecU8.len]
  scalar_tac

theorem tls_vec.TlsVecU16.new.spec.panic_freedom {T : Type _} (vec : alloc.vec.Vec T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU16.new vec
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU16.new]

theorem tls_vec.TlsVecU16.len.spec.panic_freedom {T : Type _} (self : tls_vec.TlsVecU16 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU16.len self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU16.len]

theorem tls_vec.TlsVecU16.is_empty.spec.panic_freedom {T : Type _} (self : tls_vec.TlsVecU16 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU16.is_empty self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU16.is_empty]

theorem tls_vec.TlsVecU16.into_vec.spec.panic_freedom {T : Type _} (self : tls_vec.TlsVecU16 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU16.into_vec self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU16.into_vec]

theorem tls_vec.TlsVecU16.push.spec.panic_freedom   {T : Type _} (self : tls_vec.TlsVecU16 T) (value : T) :
  (tls_vec.TlsVecU16.push.pre self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU16.push self value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU16.push, tls_vec.TlsVecU16.len]
  scalar_tac

theorem tls_vec.TlsVecU16.pop.spec.panic_freedom {T : Type _} (self : tls_vec.TlsVecU16 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU16.pop self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU16.pop]

theorem tls_vec.TlsVecU16.remove.spec.panic_freedom   {T : Type _} (self : tls_vec.TlsVecU16 T) (index : Std.Usize) :
  (tls_vec.TlsVecU16.remove.pre self index).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU16.remove self index
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU16.remove, tls_vec.TlsVecU16.len]
  scalar_tac

theorem tls_vec.TlsVecU16.get.spec.panic_freedom   {T : Type _} (self : tls_vec.TlsVecU16 T) (index : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU16.get self index
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU16.get]

theorem tls_vec.TlsVecU16.len_len.spec.panic_freedom (T : Type _) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU16.len_len T
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU16.len_len]

theorem tls_vec.TlsVecU16.Insts.CoreOpsIndexIndexUsizeT.index.spec.panic_freedom   {T : Type _} (self : tls_vec.TlsVecU16 T) (i : Std.Usize) :
  (tls_vec.TlsVecU16.Insts.CoreOpsIndexIndexUsizeT.index.pre self i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU16.Insts.CoreOpsIndexIndexUsizeT.index self i
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU16.Insts.CoreOpsIndexIndexUsizeT.index, tls_vec.TlsVecU16.len]
  scalar_tac

theorem tls_vec.TlsVecU16.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.panic_freedom   {T : Type _} (self : tls_vec.TlsVecU16 T) (i : Std.Usize) :
  (tls_vec.TlsVecU16.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.pre self
    i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU16.Insts.CoreOpsIndexIndexMutUsizeT.index_mut self i
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU16.Insts.CoreOpsIndexIndexMutUsizeT.index_mut, tls_vec.TlsVecU16.len]
  scalar_tac

theorem tls_vec.TlsVecU24.new.spec.panic_freedom {T : Type _} (vec : alloc.vec.Vec T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU24.new vec
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU24.new]

theorem tls_vec.TlsVecU24.len.spec.panic_freedom {T : Type _} (self : tls_vec.TlsVecU24 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU24.len self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU24.len]

theorem tls_vec.TlsVecU24.is_empty.spec.panic_freedom {T : Type _} (self : tls_vec.TlsVecU24 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU24.is_empty self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU24.is_empty]

theorem tls_vec.TlsVecU24.into_vec.spec.panic_freedom {T : Type _} (self : tls_vec.TlsVecU24 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU24.into_vec self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU24.into_vec]

theorem tls_vec.TlsVecU24.push.spec.panic_freedom   {T : Type _} (self : tls_vec.TlsVecU24 T) (value : T) :
  (tls_vec.TlsVecU24.push.pre self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU24.push self value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU24.push, tls_vec.TlsVecU24.len]
  scalar_tac

theorem tls_vec.TlsVecU24.pop.spec.panic_freedom {T : Type _} (self : tls_vec.TlsVecU24 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU24.pop self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU24.pop]

theorem tls_vec.TlsVecU24.remove.spec.panic_freedom   {T : Type _} (self : tls_vec.TlsVecU24 T) (index : Std.Usize) :
  (tls_vec.TlsVecU24.remove.pre self index).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU24.remove self index
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU24.remove, tls_vec.TlsVecU24.len]
  scalar_tac

theorem tls_vec.TlsVecU24.get.spec.panic_freedom   {T : Type _} (self : tls_vec.TlsVecU24 T) (index : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU24.get self index
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU24.get]

theorem tls_vec.TlsVecU24.len_len.spec.panic_freedom (T : Type _) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU24.len_len T
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU24.len_len]

theorem tls_vec.TlsVecU24.Insts.CoreOpsIndexIndexUsizeT.index.spec.panic_freedom   {T : Type _} (self : tls_vec.TlsVecU24 T) (i : Std.Usize) :
  (tls_vec.TlsVecU24.Insts.CoreOpsIndexIndexUsizeT.index.pre self i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU24.Insts.CoreOpsIndexIndexUsizeT.index self i
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU24.Insts.CoreOpsIndexIndexUsizeT.index, tls_vec.TlsVecU24.len]
  scalar_tac

theorem tls_vec.TlsVecU24.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.panic_freedom   {T : Type _} (self : tls_vec.TlsVecU24 T) (i : Std.Usize) :
  (tls_vec.TlsVecU24.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.pre self
    i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU24.Insts.CoreOpsIndexIndexMutUsizeT.index_mut self i
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU24.Insts.CoreOpsIndexIndexMutUsizeT.index_mut, tls_vec.TlsVecU24.len]
  scalar_tac

theorem tls_vec.TlsVecU32.new.spec.panic_freedom {T : Type _} (vec : alloc.vec.Vec T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU32.new vec
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU32.new]

theorem tls_vec.TlsVecU32.len.spec.panic_freedom {T : Type _} (self : tls_vec.TlsVecU32 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU32.len self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU32.len]

theorem tls_vec.TlsVecU32.is_empty.spec.panic_freedom {T : Type _} (self : tls_vec.TlsVecU32 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU32.is_empty self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU32.is_empty]

theorem tls_vec.TlsVecU32.into_vec.spec.panic_freedom {T : Type _} (self : tls_vec.TlsVecU32 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU32.into_vec self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU32.into_vec]

theorem tls_vec.TlsVecU32.push.spec.panic_freedom   {T : Type _} (self : tls_vec.TlsVecU32 T) (value : T) :
  (tls_vec.TlsVecU32.push.pre self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU32.push self value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU32.push, tls_vec.TlsVecU32.len]
  scalar_tac

theorem tls_vec.TlsVecU32.pop.spec.panic_freedom {T : Type _} (self : tls_vec.TlsVecU32 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU32.pop self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU32.pop]

theorem tls_vec.TlsVecU32.remove.spec.panic_freedom   {T : Type _} (self : tls_vec.TlsVecU32 T) (index : Std.Usize) :
  (tls_vec.TlsVecU32.remove.pre self index).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU32.remove self index
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU32.remove, tls_vec.TlsVecU32.len]
  scalar_tac

theorem tls_vec.TlsVecU32.get.spec.panic_freedom   {T : Type _} (self : tls_vec.TlsVecU32 T) (index : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU32.get self index
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU32.get]

theorem tls_vec.TlsVecU32.len_len.spec.panic_freedom (T : Type _) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU32.len_len T
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU32.len_len]

theorem tls_vec.TlsVecU32.Insts.CoreOpsIndexIndexUsizeT.index.spec.panic_freedom   {T : Type _} (self : tls_vec.TlsVecU32 T) (i : Std.Usize) :
  (tls_vec.TlsVecU32.Insts.CoreOpsIndexIndexUsizeT.index.pre self i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU32.Insts.CoreOpsIndexIndexUsizeT.index self i
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU32.Insts.CoreOpsIndexIndexUsizeT.index, tls_vec.TlsVecU32.len]
  scalar_tac

theorem tls_vec.TlsVecU32.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.panic_freedom   {T : Type _} (self : tls_vec.TlsVecU32 T) (i : Std.Usize) :
  (tls_vec.TlsVecU32.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.pre self
    i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU32.Insts.CoreOpsIndexIndexMutUsizeT.index_mut self i
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU32.Insts.CoreOpsIndexIndexMutUsizeT.index_mut, tls_vec.TlsVecU32.len]
  scalar_tac

/-! ### tls_vec: TlsByteVecU* -/

theorem tls_vec.TlsByteVecU8.new.spec.panic_freedom (vec : alloc.vec.Vec Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.new vec
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU8.new]

theorem tls_vec.TlsByteVecU8.len.spec.panic_freedom (self : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.len self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU8.len]

theorem tls_vec.TlsByteVecU8.is_empty.spec.panic_freedom (self : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.is_empty self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU8.is_empty]

theorem tls_vec.TlsByteVecU8.into_vec.spec.panic_freedom (self : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.into_vec self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU8.into_vec]

theorem tls_vec.TlsByteVecU8.push.spec.panic_freedom   (self : tls_vec.TlsByteVecU8) (value : Std.U8) :
  (tls_vec.TlsByteVecU8.push.pre self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.push self value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU8.push, tls_vec.TlsByteVecU8.len]
  scalar_tac

theorem tls_vec.TlsByteVecU8.pop.spec.panic_freedom (self : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.pop self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU8.pop]

theorem tls_vec.TlsByteVecU8.remove.spec.panic_freedom   (self : tls_vec.TlsByteVecU8) (index : Std.Usize) :
  (tls_vec.TlsByteVecU8.remove.pre self index).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.remove self index
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU8.remove, tls_vec.TlsByteVecU8.len]
  scalar_tac

theorem tls_vec.TlsByteVecU8.get.spec.panic_freedom   (self : tls_vec.TlsByteVecU8) (index : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.get self index
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU8.get]

theorem tls_vec.TlsByteVecU8.len_len.spec.panic_freedom  :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.len_len
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU8.len_len]

theorem tls_vec.TlsByteVecU8.Insts.CoreOpsIndexIndexUsizeU8.index.spec.panic_freedom   (self : tls_vec.TlsByteVecU8) (i : Std.Usize) :
  (tls_vec.TlsByteVecU8.Insts.CoreOpsIndexIndexUsizeU8.index.pre self
    i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.Insts.CoreOpsIndexIndexUsizeU8.index self i
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU8.Insts.CoreOpsIndexIndexUsizeU8.index, tls_vec.TlsByteVecU8.len]
  scalar_tac

theorem tls_vec.TlsByteVecU8.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.spec.panic_freedom   (self : tls_vec.TlsByteVecU8) (i : Std.Usize) :
  (tls_vec.TlsByteVecU8.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.pre self
    i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut self i
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU8.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut, tls_vec.TlsByteVecU8.len]
  scalar_tac

theorem tls_vec.TlsByteVecU8.assert_written_bytes.spec.panic_freedom   (self : tls_vec.TlsByteVecU8) (tls_serialized_len : Std.Usize)
  (written : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.assert_written_bytes self tls_serialized_len written
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  -- the `format!` of two `usize` uses the proved `new_display` specs (MissingCoreModelsSpecs §1)
  mvcgen [tls_vec.TlsByteVecU8.assert_written_bytes]

theorem tls_vec.TlsByteVecU8.serialize_bytes_bytes.spec.panic_freedom   (self : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.serialize_bytes_bytes self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU8.serialize_bytes_bytes_char]

theorem tls_vec.TlsByteVecU8.tls_serialized_byte_length.spec.panic_freedom   (self : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.tls_serialized_byte_length self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU8.tls_serialized_byte_length, tls_vec.TlsByteVecU8.as_slice]

theorem tls_vec.TlsByteVecU8.deserialize_bytes_bytes.spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.deserialize_bytes_bytes bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_codec.tls_vec.TlsByteVecU8.deserialize_char]

theorem tls_vec.TlsByteVecU16.new.spec.panic_freedom (vec : alloc.vec.Vec Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.new vec
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU16.new]

theorem tls_vec.TlsByteVecU16.len.spec.panic_freedom (self : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.len self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU16.len]

theorem tls_vec.TlsByteVecU16.is_empty.spec.panic_freedom (self : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.is_empty self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU16.is_empty]

theorem tls_vec.TlsByteVecU16.into_vec.spec.panic_freedom (self : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.into_vec self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU16.into_vec]

theorem tls_vec.TlsByteVecU16.push.spec.panic_freedom   (self : tls_vec.TlsByteVecU16) (value : Std.U8) :
  (tls_vec.TlsByteVecU16.push.pre self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.push self value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU16.push, tls_vec.TlsByteVecU16.len]
  scalar_tac

theorem tls_vec.TlsByteVecU16.pop.spec.panic_freedom (self : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.pop self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU16.pop]

theorem tls_vec.TlsByteVecU16.remove.spec.panic_freedom   (self : tls_vec.TlsByteVecU16) (index : Std.Usize) :
  (tls_vec.TlsByteVecU16.remove.pre self index).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.remove self index
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU16.remove, tls_vec.TlsByteVecU16.len]
  scalar_tac

theorem tls_vec.TlsByteVecU16.get.spec.panic_freedom   (self : tls_vec.TlsByteVecU16) (index : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.get self index
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU16.get]

theorem tls_vec.TlsByteVecU16.len_len.spec.panic_freedom  :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.len_len
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU16.len_len]

theorem tls_vec.TlsByteVecU16.Insts.CoreOpsIndexIndexUsizeU8.index.spec.panic_freedom   (self : tls_vec.TlsByteVecU16) (i : Std.Usize) :
  (tls_vec.TlsByteVecU16.Insts.CoreOpsIndexIndexUsizeU8.index.pre self
    i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.Insts.CoreOpsIndexIndexUsizeU8.index self i
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU16.Insts.CoreOpsIndexIndexUsizeU8.index, tls_vec.TlsByteVecU16.len]
  scalar_tac

theorem tls_vec.TlsByteVecU16.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.spec.panic_freedom   (self : tls_vec.TlsByteVecU16) (i : Std.Usize) :
  (tls_vec.TlsByteVecU16.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.pre self
    i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut self i
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU16.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut, tls_vec.TlsByteVecU16.len]
  scalar_tac

theorem tls_vec.TlsByteVecU16.assert_written_bytes.spec.panic_freedom   (self : tls_vec.TlsByteVecU16) (tls_serialized_len : Std.Usize)
  (written : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.assert_written_bytes self tls_serialized_len written
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  -- the `format!` of two `usize` uses the proved `new_display` specs (MissingCoreModelsSpecs §1)
  mvcgen [tls_vec.TlsByteVecU16.assert_written_bytes]

theorem tls_vec.TlsByteVecU16.serialize_bytes_bytes.spec.panic_freedom   (self : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.serialize_bytes_bytes self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU16.serialize_bytes_bytes_char]

theorem tls_vec.TlsByteVecU16.tls_serialized_byte_length.spec.panic_freedom   (self : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.tls_serialized_byte_length self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU16.tls_serialized_byte_length, tls_vec.TlsByteVecU16.as_slice]

theorem tls_vec.TlsByteVecU16.deserialize_bytes_bytes.spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.deserialize_bytes_bytes bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_codec.tls_vec.TlsByteVecU16.deserialize_char]

theorem tls_vec.TlsByteVecU24.new.spec.panic_freedom (vec : alloc.vec.Vec Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.new vec
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU24.new]

theorem tls_vec.TlsByteVecU24.len.spec.panic_freedom (self : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.len self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU24.len]

theorem tls_vec.TlsByteVecU24.is_empty.spec.panic_freedom (self : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.is_empty self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU24.is_empty]

theorem tls_vec.TlsByteVecU24.into_vec.spec.panic_freedom (self : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.into_vec self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU24.into_vec]

theorem tls_vec.TlsByteVecU24.push.spec.panic_freedom   (self : tls_vec.TlsByteVecU24) (value : Std.U8) :
  (tls_vec.TlsByteVecU24.push.pre self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.push self value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU24.push, tls_vec.TlsByteVecU24.len]
  scalar_tac

theorem tls_vec.TlsByteVecU24.pop.spec.panic_freedom (self : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.pop self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU24.pop]

theorem tls_vec.TlsByteVecU24.remove.spec.panic_freedom   (self : tls_vec.TlsByteVecU24) (index : Std.Usize) :
  (tls_vec.TlsByteVecU24.remove.pre self index).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.remove self index
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU24.remove, tls_vec.TlsByteVecU24.len]
  scalar_tac

theorem tls_vec.TlsByteVecU24.get.spec.panic_freedom   (self : tls_vec.TlsByteVecU24) (index : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.get self index
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU24.get]

theorem tls_vec.TlsByteVecU24.len_len.spec.panic_freedom  :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.len_len
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU24.len_len]

theorem tls_vec.TlsByteVecU24.Insts.CoreOpsIndexIndexUsizeU8.index.spec.panic_freedom   (self : tls_vec.TlsByteVecU24) (i : Std.Usize) :
  (tls_vec.TlsByteVecU24.Insts.CoreOpsIndexIndexUsizeU8.index.pre self
    i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.Insts.CoreOpsIndexIndexUsizeU8.index self i
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU24.Insts.CoreOpsIndexIndexUsizeU8.index, tls_vec.TlsByteVecU24.len]
  scalar_tac

theorem tls_vec.TlsByteVecU24.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.spec.panic_freedom   (self : tls_vec.TlsByteVecU24) (i : Std.Usize) :
  (tls_vec.TlsByteVecU24.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.pre self
    i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut self i
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU24.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut, tls_vec.TlsByteVecU24.len]
  scalar_tac

theorem tls_vec.TlsByteVecU24.assert_written_bytes.spec.panic_freedom   (self : tls_vec.TlsByteVecU24) (tls_serialized_len : Std.Usize)
  (written : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.assert_written_bytes self tls_serialized_len written
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  -- the `format!` of two `usize` uses the proved `new_display` specs (MissingCoreModelsSpecs §1)
  mvcgen [tls_vec.TlsByteVecU24.assert_written_bytes]

theorem tls_vec.TlsByteVecU24.serialize_bytes_bytes.spec.panic_freedom   (self : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.serialize_bytes_bytes self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU24.serialize_bytes_bytes_char]

theorem tls_vec.TlsByteVecU24.tls_serialized_byte_length.spec.panic_freedom   (self : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.tls_serialized_byte_length self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU24.tls_serialized_byte_length, tls_vec.TlsByteVecU24.as_slice]

theorem tls_vec.TlsByteVecU24.deserialize_bytes_bytes.spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.deserialize_bytes_bytes bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_codec.tls_vec.TlsByteVecU24.deserialize_char]

theorem tls_vec.TlsByteVecU32.new.spec.panic_freedom (vec : alloc.vec.Vec Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.new vec
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU32.new]

theorem tls_vec.TlsByteVecU32.len.spec.panic_freedom (self : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.len self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU32.len]

theorem tls_vec.TlsByteVecU32.is_empty.spec.panic_freedom (self : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.is_empty self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU32.is_empty]

theorem tls_vec.TlsByteVecU32.into_vec.spec.panic_freedom (self : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.into_vec self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU32.into_vec]

theorem tls_vec.TlsByteVecU32.push.spec.panic_freedom   (self : tls_vec.TlsByteVecU32) (value : Std.U8) :
  (tls_vec.TlsByteVecU32.push.pre self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.push self value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU32.push, tls_vec.TlsByteVecU32.len]
  scalar_tac

theorem tls_vec.TlsByteVecU32.pop.spec.panic_freedom (self : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.pop self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU32.pop]

theorem tls_vec.TlsByteVecU32.remove.spec.panic_freedom   (self : tls_vec.TlsByteVecU32) (index : Std.Usize) :
  (tls_vec.TlsByteVecU32.remove.pre self index).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.remove self index
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU32.remove, tls_vec.TlsByteVecU32.len]
  scalar_tac

theorem tls_vec.TlsByteVecU32.get.spec.panic_freedom   (self : tls_vec.TlsByteVecU32) (index : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.get self index
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU32.get]

theorem tls_vec.TlsByteVecU32.len_len.spec.panic_freedom  :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.len_len
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU32.len_len]

theorem tls_vec.TlsByteVecU32.Insts.CoreOpsIndexIndexUsizeU8.index.spec.panic_freedom   (self : tls_vec.TlsByteVecU32) (i : Std.Usize) :
  (tls_vec.TlsByteVecU32.Insts.CoreOpsIndexIndexUsizeU8.index.pre self
    i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.Insts.CoreOpsIndexIndexUsizeU8.index self i
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU32.Insts.CoreOpsIndexIndexUsizeU8.index, tls_vec.TlsByteVecU32.len]
  scalar_tac

theorem tls_vec.TlsByteVecU32.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.spec.panic_freedom   (self : tls_vec.TlsByteVecU32) (i : Std.Usize) :
  (tls_vec.TlsByteVecU32.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.pre self
    i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut self i
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU32.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut, tls_vec.TlsByteVecU32.len]
  scalar_tac

theorem tls_vec.TlsByteVecU32.assert_written_bytes.spec.panic_freedom   (self : tls_vec.TlsByteVecU32) (tls_serialized_len : Std.Usize)
  (written : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.assert_written_bytes self tls_serialized_len written
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  -- the `format!` of two `usize` uses the proved `new_display` specs (MissingCoreModelsSpecs §1)
  mvcgen [tls_vec.TlsByteVecU32.assert_written_bytes]

theorem tls_vec.TlsByteVecU32.serialize_bytes_bytes.spec.panic_freedom   (self : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.serialize_bytes_bytes self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU32.serialize_bytes_bytes_char]

theorem tls_vec.TlsByteVecU32.tls_serialized_byte_length.spec.panic_freedom   (self : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.tls_serialized_byte_length self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU32.tls_serialized_byte_length, tls_vec.TlsByteVecU32.as_slice]

theorem tls_vec.TlsByteVecU32.deserialize_bytes_bytes.spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.deserialize_bytes_bytes bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_codec.tls_vec.TlsByteVecU32.deserialize_char]

/-! ### tls_vec: TlsByteSliceU* -/

theorem tls_vec.TlsByteSliceU8.as_slice.spec.panic_freedom (self : tls_vec.TlsByteSliceU8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteSliceU8.as_slice self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteSliceU8.as_slice]

theorem tls_vec.TlsByteSliceU8.assert_written_bytes.spec.panic_freedom   (self : tls_vec.TlsByteSliceU8) (tls_serialized_len : Std.Usize)
  (written : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteSliceU8.assert_written_bytes self tls_serialized_len written
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteSliceU8.assert_written_bytes]

theorem tls_vec.TlsByteSliceU8.tls_serialized_byte_length.spec.panic_freedom   (self : tls_vec.TlsByteSliceU8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteSliceU8.tls_serialized_byte_length self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteSliceU8.tls_serialized_byte_length, tls_vec.TlsByteSliceU8.as_slice]

theorem tls_vec.TlsByteSliceU16.as_slice.spec.panic_freedom (self : tls_vec.TlsByteSliceU16) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteSliceU16.as_slice self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteSliceU16.as_slice]

theorem tls_vec.TlsByteSliceU16.assert_written_bytes.spec.panic_freedom   (self : tls_vec.TlsByteSliceU16) (tls_serialized_len : Std.Usize)
  (written : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteSliceU16.assert_written_bytes self tls_serialized_len written
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteSliceU16.assert_written_bytes]

theorem tls_vec.TlsByteSliceU16.tls_serialized_byte_length.spec.panic_freedom   (self : tls_vec.TlsByteSliceU16) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteSliceU16.tls_serialized_byte_length self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteSliceU16.tls_serialized_byte_length, tls_vec.TlsByteSliceU16.as_slice]

theorem tls_vec.TlsByteSliceU24.as_slice.spec.panic_freedom (self : tls_vec.TlsByteSliceU24) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteSliceU24.as_slice self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteSliceU24.as_slice]

theorem tls_vec.TlsByteSliceU24.assert_written_bytes.spec.panic_freedom   (self : tls_vec.TlsByteSliceU24) (tls_serialized_len : Std.Usize)
  (written : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteSliceU24.assert_written_bytes self tls_serialized_len written
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteSliceU24.assert_written_bytes]

theorem tls_vec.TlsByteSliceU24.tls_serialized_byte_length.spec.panic_freedom   (self : tls_vec.TlsByteSliceU24) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteSliceU24.tls_serialized_byte_length self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteSliceU24.tls_serialized_byte_length, tls_vec.TlsByteSliceU24.as_slice]

theorem tls_vec.TlsByteSliceU32.as_slice.spec.panic_freedom (self : tls_vec.TlsByteSliceU32) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteSliceU32.as_slice self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteSliceU32.as_slice]

theorem tls_vec.TlsByteSliceU32.assert_written_bytes.spec.panic_freedom   (self : tls_vec.TlsByteSliceU32) (tls_serialized_len : Std.Usize)
  (written : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteSliceU32.assert_written_bytes self tls_serialized_len written
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteSliceU32.assert_written_bytes]

theorem tls_vec.TlsByteSliceU32.tls_serialized_byte_length.spec.panic_freedom   (self : tls_vec.TlsByteSliceU32) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteSliceU32.tls_serialized_byte_length self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteSliceU32.tls_serialized_byte_length, tls_vec.TlsByteSliceU32.as_slice]

/-! ### tls_vec: TlsSliceU* -/

theorem tls_vec.TlsSliceU8.as_slice.spec.panic_freedom   {T : Type _} (self : tls_vec.TlsSliceU8 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsSliceU8.as_slice self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsSliceU8.as_slice]

theorem tls_vec.TlsSliceU16.as_slice.spec.panic_freedom   {T : Type _} (self : tls_vec.TlsSliceU16 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsSliceU16.as_slice self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsSliceU16.as_slice]

theorem tls_vec.TlsSliceU24.as_slice.spec.panic_freedom   {T : Type _} (self : tls_vec.TlsSliceU24 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsSliceU24.as_slice self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsSliceU24.as_slice]

theorem tls_vec.TlsSliceU32.as_slice.spec.panic_freedom   {T : Type _} (self : tls_vec.TlsSliceU32 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsSliceU32.as_slice self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsSliceU32.as_slice]


/-! ## 1b. Function specs: generic

Function specs over trait instances. Since the trait-level specs, the instance arguments come with `…InstLawful` hypotheses (the trait contracts), usable through `TInstLawful.m_spec` (e.g. as an `mvcgen` spec). -/

/-! ### Option / tuples / PhantomData / Box (primitives.rs) -/

theorem core.option.Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec.panic_freedom   {T : Type _} (SerializeBytesInst : SerializeBytes T)
  (self : core.option.Option T)
  (SerializeBytesInstLawful : SerializeBytes.Lawful T SerializeBytesInst) :
  ⦃ ⌜ True ⌝ ⦄
  core.option.Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes
    SerializeBytesInst self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have h := Option_serialize_char SerializeBytesInst SerializeBytesInstLawful self
  mvcgen [h]

theorem core.option.Option.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.panic_freedom   {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (bytes : Slice Std.U8)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) :
  ⦃ ⌜ True ⌝ ⦄
  core.option.Option.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes
    DeserializeBytesInst bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have h := Option_deserialize_char DeserializeBytesInst DeserializeBytesInstLawful bytes
  mvcgen [h]

/-! ### tls_vec: TlsVecU* -/

theorem tls_vec.TlsVecU8.from_slice.spec.panic_freedom   {T : Type _} (corecloneCloneInst : core.clone.Clone T) (slice : Slice T)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU8.from_slice corecloneCloneInst slice
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have h := alloc.slice.Slice.to_vec_len corecloneCloneInst corecloneCloneInstLawful.clone_spec slice
  mvcgen [tls_vec.TlsVecU8.from_slice, h]

theorem tls_vec.TlsVecU8.assert_written_bytes.spec.panic_freedom   {T : Type _} (SerializeInst : Serialize T) (self : tls_vec.TlsVecU8 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU8.assert_written_bytes SerializeInst self tls_serialized_len
    written
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU8.assert_written_bytes]

theorem tls_vec.TlsVecU8.tls_serialized_length.spec.panic_freedom   {T : Type _} (SizeInst : Size T) (self : tls_vec.TlsVecU8 T)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU8.tls_serialized_length SizeInst self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.TlsVecU8.tls_serialized_length_pf SizeInst SizeInstLawful self

theorem tls_vec.TlsVecU8.deserialize_bytes.spec.panic_freedom   {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (bytes : Slice Std.U8)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU8.deserialize_bytes DeserializeBytesInst bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.TlsVecU8.deserialize_bytes_pf DeserializeBytesInst DeserializeBytesInstLawful bytes

theorem tls_vec.TlsVecU16.from_slice.spec.panic_freedom   {T : Type _} (corecloneCloneInst : core.clone.Clone T) (slice : Slice T)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU16.from_slice corecloneCloneInst slice
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have h := alloc.slice.Slice.to_vec_len corecloneCloneInst corecloneCloneInstLawful.clone_spec slice
  mvcgen [tls_vec.TlsVecU16.from_slice, h]

theorem tls_vec.TlsVecU16.assert_written_bytes.spec.panic_freedom   {T : Type _} (SerializeInst : Serialize T) (self : tls_vec.TlsVecU16 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU16.assert_written_bytes SerializeInst self tls_serialized_len
    written
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU16.assert_written_bytes]

theorem tls_vec.TlsVecU16.tls_serialized_length.spec.panic_freedom   {T : Type _} (SizeInst : Size T) (self : tls_vec.TlsVecU16 T)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU16.tls_serialized_length SizeInst self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.TlsVecU16.tls_serialized_length_pf SizeInst SizeInstLawful self

theorem tls_vec.TlsVecU16.deserialize_bytes.spec.panic_freedom   {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (bytes : Slice Std.U8)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU16.deserialize_bytes DeserializeBytesInst bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.TlsVecU16.deserialize_bytes_pf DeserializeBytesInst DeserializeBytesInstLawful bytes

theorem tls_vec.TlsVecU24.from_slice.spec.panic_freedom   {T : Type _} (corecloneCloneInst : core.clone.Clone T) (slice : Slice T)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU24.from_slice corecloneCloneInst slice
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have h := alloc.slice.Slice.to_vec_len corecloneCloneInst corecloneCloneInstLawful.clone_spec slice
  mvcgen [tls_vec.TlsVecU24.from_slice, h]

theorem tls_vec.TlsVecU24.assert_written_bytes.spec.panic_freedom   {T : Type _} (SerializeInst : Serialize T) (self : tls_vec.TlsVecU24 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU24.assert_written_bytes SerializeInst self tls_serialized_len
    written
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU24.assert_written_bytes]

theorem tls_vec.TlsVecU24.tls_serialized_length.spec.panic_freedom   {T : Type _} (SizeInst : Size T) (self : tls_vec.TlsVecU24 T)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU24.tls_serialized_length SizeInst self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.TlsVecU24.tls_serialized_length_pf SizeInst SizeInstLawful self

theorem tls_vec.TlsVecU24.deserialize_bytes.spec.panic_freedom   {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (bytes : Slice Std.U8)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU24.deserialize_bytes DeserializeBytesInst bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.TlsVecU24.deserialize_bytes_pf DeserializeBytesInst DeserializeBytesInstLawful bytes

theorem tls_vec.TlsVecU32.from_slice.spec.panic_freedom   {T : Type _} (corecloneCloneInst : core.clone.Clone T) (slice : Slice T)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU32.from_slice corecloneCloneInst slice
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have h := alloc.slice.Slice.to_vec_len corecloneCloneInst corecloneCloneInstLawful.clone_spec slice
  mvcgen [tls_vec.TlsVecU32.from_slice, h]

theorem tls_vec.TlsVecU32.assert_written_bytes.spec.panic_freedom   {T : Type _} (SerializeInst : Serialize T) (self : tls_vec.TlsVecU32 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU32.assert_written_bytes SerializeInst self tls_serialized_len
    written
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU32.assert_written_bytes]

theorem tls_vec.TlsVecU32.tls_serialized_length.spec.panic_freedom   {T : Type _} (SizeInst : Size T) (self : tls_vec.TlsVecU32 T)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU32.tls_serialized_length SizeInst self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.TlsVecU32.tls_serialized_length_pf SizeInst SizeInstLawful self

theorem tls_vec.TlsVecU32.deserialize_bytes.spec.panic_freedom   {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (bytes : Slice Std.U8)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU32.deserialize_bytes DeserializeBytesInst bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.TlsVecU32.deserialize_bytes_pf DeserializeBytesInst DeserializeBytesInstLawful bytes

/-! ### tls_vec: TlsByteVecU* -/

theorem tls_vec.TlsByteVecU8.from_slice.spec.panic_freedom   (corecloneCloneU8Inst : core.clone.Clone Std.U8) (slice : Slice Std.U8)
  (corecloneCloneU8InstLawful : core.clone.Clone.Lawful Std.U8
    corecloneCloneU8Inst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.from_slice corecloneCloneU8Inst slice
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have h := alloc.slice.Slice.to_vec_len corecloneCloneU8Inst corecloneCloneU8InstLawful.clone_spec slice
  mvcgen [tls_vec.TlsByteVecU8.from_slice, h]

theorem tls_vec.TlsByteVecU16.from_slice.spec.panic_freedom   (corecloneCloneU8Inst : core.clone.Clone Std.U8) (slice : Slice Std.U8)
  (corecloneCloneU8InstLawful : core.clone.Clone.Lawful Std.U8
    corecloneCloneU8Inst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.from_slice corecloneCloneU8Inst slice
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have h := alloc.slice.Slice.to_vec_len corecloneCloneU8Inst corecloneCloneU8InstLawful.clone_spec slice
  mvcgen [tls_vec.TlsByteVecU16.from_slice, h]

theorem tls_vec.TlsByteVecU24.from_slice.spec.panic_freedom   (corecloneCloneU8Inst : core.clone.Clone Std.U8) (slice : Slice Std.U8)
  (corecloneCloneU8InstLawful : core.clone.Clone.Lawful Std.U8
    corecloneCloneU8Inst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.from_slice corecloneCloneU8Inst slice
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have h := alloc.slice.Slice.to_vec_len corecloneCloneU8Inst corecloneCloneU8InstLawful.clone_spec slice
  mvcgen [tls_vec.TlsByteVecU24.from_slice, h]

theorem tls_vec.TlsByteVecU32.from_slice.spec.panic_freedom   (corecloneCloneU8Inst : core.clone.Clone Std.U8) (slice : Slice Std.U8)
  (corecloneCloneU8InstLawful : core.clone.Clone.Lawful Std.U8
    corecloneCloneU8Inst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.from_slice corecloneCloneU8Inst slice
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have h := alloc.slice.Slice.to_vec_len corecloneCloneU8Inst corecloneCloneU8InstLawful.clone_spec slice
  mvcgen [tls_vec.TlsByteVecU32.from_slice, h]

/-! ### tls_vec: SecretTlsVecU* -/

theorem tls_vec.SecretTlsVecU8.new.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (vec : alloc.vec.Vec T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU8.new zeroizeZeroizeInst vec
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU8.new]

theorem tls_vec.SecretTlsVecU8.from_slice.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecloneCloneInst :
  core.clone.Clone T) (slice : Slice T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU8.from_slice zeroizeZeroizeInst corecloneCloneInst slice
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have h := alloc.slice.Slice.to_vec_len corecloneCloneInst corecloneCloneInstLawful.clone_spec slice
  mvcgen [tls_vec.SecretTlsVecU8.from_slice, h]

theorem tls_vec.SecretTlsVecU8.len.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU8 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU8.len zeroizeZeroizeInst self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU8.len]

theorem tls_vec.SecretTlsVecU8.is_empty.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU8 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU8.is_empty zeroizeZeroizeInst self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU8.is_empty]

theorem tls_vec.SecretTlsVecU8.into_vec.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU8 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU8.into_vec zeroizeZeroizeInst self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU8.into_vec]

theorem tls_vec.SecretTlsVecU8.push.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU8 T) (value : T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU8.push.pre zeroizeZeroizeInst self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU8.push zeroizeZeroizeInst self value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU8.push, tls_vec.SecretTlsVecU8.len]
  scalar_tac

theorem tls_vec.SecretTlsVecU8.pop.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU8 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU8.pop zeroizeZeroizeInst self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU8.pop]

theorem tls_vec.SecretTlsVecU8.remove.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU8 T) (index : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU8.remove.pre zeroizeZeroizeInst self index).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU8.remove zeroizeZeroizeInst self index
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU8.remove, tls_vec.SecretTlsVecU8.len]
  scalar_tac

theorem tls_vec.SecretTlsVecU8.get.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU8 T) (index : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU8.get zeroizeZeroizeInst self index
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU8.get]

theorem tls_vec.SecretTlsVecU8.len_len.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU8.len_len zeroizeZeroizeInst
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU8.len_len]

theorem tls_vec.SecretTlsVecU8.Insts.CoreOpsIndexIndexUsizeT.index.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU8 T) (i : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU8.Insts.CoreOpsIndexIndexUsizeT.index.pre
    zeroizeZeroizeInst self i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU8.Insts.CoreOpsIndexIndexUsizeT.index zeroizeZeroizeInst
    self i
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU8.Insts.CoreOpsIndexIndexUsizeT.index, tls_vec.SecretTlsVecU8.len]
  scalar_tac

theorem tls_vec.SecretTlsVecU8.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU8 T) (i : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU8.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.pre
    zeroizeZeroizeInst self i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU8.Insts.CoreOpsIndexIndexMutUsizeT.index_mut
    zeroizeZeroizeInst self i
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU8.Insts.CoreOpsIndexIndexMutUsizeT.index_mut, tls_vec.SecretTlsVecU8.len]
  scalar_tac

theorem tls_vec.SecretTlsVecU8.assert_written_bytes.spec.panic_freedom   {T : Type _} (SerializeInst : Serialize T) (zeroizeZeroizeInst :
  zeroize.Zeroize T) (self : tls_vec.SecretTlsVecU8 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU8.assert_written_bytes SerializeInst zeroizeZeroizeInst
    self tls_serialized_len written
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU8.assert_written_bytes]

theorem tls_vec.SecretTlsVecU8.tls_serialized_length.spec.panic_freedom   {T : Type _} (SizeInst : Size T) (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU8 T) (SizeInstLawful : Size.Lawful T SizeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU8.tls_serialized_length SizeInst zeroizeZeroizeInst self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.SecretTlsVecU8.tls_serialized_length_pf SizeInst zeroizeZeroizeInst SizeInstLawful self

theorem tls_vec.SecretTlsVecU8.deserialize_bytes.spec.panic_freedom   {T : Type _} (DeserializeBytesInst : DeserializeBytes T) (zeroizeZeroizeInst
  : zeroize.Zeroize T) (bytes : Slice Std.U8)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU8.deserialize_bytes DeserializeBytesInst
    zeroizeZeroizeInst bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.SecretTlsVecU8.deserialize_bytes_pf DeserializeBytesInst zeroizeZeroizeInst DeserializeBytesInstLawful bytes

theorem tls_vec.SecretTlsVecU16.new.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (vec : alloc.vec.Vec T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU16.new zeroizeZeroizeInst vec
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU16.new]

theorem tls_vec.SecretTlsVecU16.from_slice.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecloneCloneInst :
  core.clone.Clone T) (slice : Slice T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU16.from_slice zeroizeZeroizeInst corecloneCloneInst
    slice
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have h := alloc.slice.Slice.to_vec_len corecloneCloneInst corecloneCloneInstLawful.clone_spec slice
  mvcgen [tls_vec.SecretTlsVecU16.from_slice, h]

theorem tls_vec.SecretTlsVecU16.len.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU16 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU16.len zeroizeZeroizeInst self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU16.len]

theorem tls_vec.SecretTlsVecU16.is_empty.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU16 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU16.is_empty zeroizeZeroizeInst self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU16.is_empty]

theorem tls_vec.SecretTlsVecU16.into_vec.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU16 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU16.into_vec zeroizeZeroizeInst self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU16.into_vec]

theorem tls_vec.SecretTlsVecU16.push.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU16 T) (value : T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU16.push.pre zeroizeZeroizeInst self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU16.push zeroizeZeroizeInst self value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU16.push, tls_vec.SecretTlsVecU16.len]
  scalar_tac

theorem tls_vec.SecretTlsVecU16.pop.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU16 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU16.pop zeroizeZeroizeInst self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU16.pop]

theorem tls_vec.SecretTlsVecU16.remove.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU16 T) (index : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU16.remove.pre zeroizeZeroizeInst self index).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU16.remove zeroizeZeroizeInst self index
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU16.remove, tls_vec.SecretTlsVecU16.len]
  scalar_tac

theorem tls_vec.SecretTlsVecU16.get.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU16 T) (index : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU16.get zeroizeZeroizeInst self index
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU16.get]

theorem tls_vec.SecretTlsVecU16.len_len.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU16.len_len zeroizeZeroizeInst
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU16.len_len]

theorem tls_vec.SecretTlsVecU16.Insts.CoreOpsIndexIndexUsizeT.index.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU16 T) (i : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU16.Insts.CoreOpsIndexIndexUsizeT.index.pre
    zeroizeZeroizeInst self i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU16.Insts.CoreOpsIndexIndexUsizeT.index
    zeroizeZeroizeInst self i
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU16.Insts.CoreOpsIndexIndexUsizeT.index, tls_vec.SecretTlsVecU16.len]
  scalar_tac

theorem tls_vec.SecretTlsVecU16.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU16 T) (i : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU16.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.pre
    zeroizeZeroizeInst self i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU16.Insts.CoreOpsIndexIndexMutUsizeT.index_mut
    zeroizeZeroizeInst self i
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU16.Insts.CoreOpsIndexIndexMutUsizeT.index_mut, tls_vec.SecretTlsVecU16.len]
  scalar_tac

theorem tls_vec.SecretTlsVecU16.assert_written_bytes.spec.panic_freedom   {T : Type _} (SerializeInst : Serialize T) (zeroizeZeroizeInst :
  zeroize.Zeroize T) (self : tls_vec.SecretTlsVecU16 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU16.assert_written_bytes SerializeInst zeroizeZeroizeInst
    self tls_serialized_len written
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU16.assert_written_bytes]

theorem tls_vec.SecretTlsVecU16.tls_serialized_length.spec.panic_freedom   {T : Type _} (SizeInst : Size T) (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU16 T) (SizeInstLawful : Size.Lawful T SizeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU16.tls_serialized_length SizeInst zeroizeZeroizeInst
    self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.SecretTlsVecU16.tls_serialized_length_pf SizeInst zeroizeZeroizeInst SizeInstLawful self

theorem tls_vec.SecretTlsVecU16.deserialize_bytes.spec.panic_freedom   {T : Type _} (DeserializeBytesInst : DeserializeBytes T) (zeroizeZeroizeInst
  : zeroize.Zeroize T) (bytes : Slice Std.U8)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU16.deserialize_bytes DeserializeBytesInst
    zeroizeZeroizeInst bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.SecretTlsVecU16.deserialize_bytes_pf DeserializeBytesInst zeroizeZeroizeInst DeserializeBytesInstLawful bytes

theorem tls_vec.SecretTlsVecU24.new.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (vec : alloc.vec.Vec T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU24.new zeroizeZeroizeInst vec
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU24.new]

theorem tls_vec.SecretTlsVecU24.from_slice.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecloneCloneInst :
  core.clone.Clone T) (slice : Slice T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU24.from_slice zeroizeZeroizeInst corecloneCloneInst
    slice
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have h := alloc.slice.Slice.to_vec_len corecloneCloneInst corecloneCloneInstLawful.clone_spec slice
  mvcgen [tls_vec.SecretTlsVecU24.from_slice, h]

theorem tls_vec.SecretTlsVecU24.len.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU24 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU24.len zeroizeZeroizeInst self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU24.len]

theorem tls_vec.SecretTlsVecU24.is_empty.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU24 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU24.is_empty zeroizeZeroizeInst self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU24.is_empty]

theorem tls_vec.SecretTlsVecU24.into_vec.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU24 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU24.into_vec zeroizeZeroizeInst self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU24.into_vec]

theorem tls_vec.SecretTlsVecU24.push.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU24 T) (value : T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU24.push.pre zeroizeZeroizeInst self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU24.push zeroizeZeroizeInst self value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU24.push, tls_vec.SecretTlsVecU24.len]
  scalar_tac

theorem tls_vec.SecretTlsVecU24.pop.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU24 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU24.pop zeroizeZeroizeInst self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU24.pop]

theorem tls_vec.SecretTlsVecU24.remove.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU24 T) (index : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU24.remove.pre zeroizeZeroizeInst self index).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU24.remove zeroizeZeroizeInst self index
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU24.remove, tls_vec.SecretTlsVecU24.len]
  scalar_tac

theorem tls_vec.SecretTlsVecU24.get.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU24 T) (index : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU24.get zeroizeZeroizeInst self index
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU24.get]

theorem tls_vec.SecretTlsVecU24.len_len.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU24.len_len zeroizeZeroizeInst
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU24.len_len]

theorem tls_vec.SecretTlsVecU24.Insts.CoreOpsIndexIndexUsizeT.index.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU24 T) (i : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU24.Insts.CoreOpsIndexIndexUsizeT.index.pre
    zeroizeZeroizeInst self i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU24.Insts.CoreOpsIndexIndexUsizeT.index
    zeroizeZeroizeInst self i
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU24.Insts.CoreOpsIndexIndexUsizeT.index, tls_vec.SecretTlsVecU24.len]
  scalar_tac

theorem tls_vec.SecretTlsVecU24.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU24 T) (i : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU24.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.pre
    zeroizeZeroizeInst self i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU24.Insts.CoreOpsIndexIndexMutUsizeT.index_mut
    zeroizeZeroizeInst self i
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU24.Insts.CoreOpsIndexIndexMutUsizeT.index_mut, tls_vec.SecretTlsVecU24.len]
  scalar_tac

theorem tls_vec.SecretTlsVecU24.assert_written_bytes.spec.panic_freedom   {T : Type _} (SerializeInst : Serialize T) (zeroizeZeroizeInst :
  zeroize.Zeroize T) (self : tls_vec.SecretTlsVecU24 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU24.assert_written_bytes SerializeInst zeroizeZeroizeInst
    self tls_serialized_len written
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU24.assert_written_bytes]

theorem tls_vec.SecretTlsVecU24.tls_serialized_length.spec.panic_freedom   {T : Type _} (SizeInst : Size T) (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU24 T) (SizeInstLawful : Size.Lawful T SizeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU24.tls_serialized_length SizeInst zeroizeZeroizeInst
    self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.SecretTlsVecU24.tls_serialized_length_pf SizeInst zeroizeZeroizeInst SizeInstLawful self

theorem tls_vec.SecretTlsVecU24.deserialize_bytes.spec.panic_freedom   {T : Type _} (DeserializeBytesInst : DeserializeBytes T) (zeroizeZeroizeInst
  : zeroize.Zeroize T) (bytes : Slice Std.U8)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU24.deserialize_bytes DeserializeBytesInst
    zeroizeZeroizeInst bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.SecretTlsVecU24.deserialize_bytes_pf DeserializeBytesInst zeroizeZeroizeInst DeserializeBytesInstLawful bytes

theorem tls_vec.SecretTlsVecU32.new.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (vec : alloc.vec.Vec T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU32.new zeroizeZeroizeInst vec
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU32.new]

theorem tls_vec.SecretTlsVecU32.from_slice.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecloneCloneInst :
  core.clone.Clone T) (slice : Slice T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU32.from_slice zeroizeZeroizeInst corecloneCloneInst
    slice
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have h := alloc.slice.Slice.to_vec_len corecloneCloneInst corecloneCloneInstLawful.clone_spec slice
  mvcgen [tls_vec.SecretTlsVecU32.from_slice, h]

theorem tls_vec.SecretTlsVecU32.len.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU32 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU32.len zeroizeZeroizeInst self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU32.len]

theorem tls_vec.SecretTlsVecU32.is_empty.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU32 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU32.is_empty zeroizeZeroizeInst self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU32.is_empty]

theorem tls_vec.SecretTlsVecU32.into_vec.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU32 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU32.into_vec zeroizeZeroizeInst self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU32.into_vec]

theorem tls_vec.SecretTlsVecU32.push.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU32 T) (value : T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU32.push.pre zeroizeZeroizeInst self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU32.push zeroizeZeroizeInst self value
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU32.push, tls_vec.SecretTlsVecU32.len]
  scalar_tac

theorem tls_vec.SecretTlsVecU32.pop.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU32 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU32.pop zeroizeZeroizeInst self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU32.pop]

theorem tls_vec.SecretTlsVecU32.remove.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU32 T) (index : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU32.remove.pre zeroizeZeroizeInst self index).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU32.remove zeroizeZeroizeInst self index
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU32.remove, tls_vec.SecretTlsVecU32.len]
  scalar_tac

theorem tls_vec.SecretTlsVecU32.get.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU32 T) (index : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU32.get zeroizeZeroizeInst self index
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU32.get]

theorem tls_vec.SecretTlsVecU32.len_len.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU32.len_len zeroizeZeroizeInst
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU32.len_len]

theorem tls_vec.SecretTlsVecU32.Insts.CoreOpsIndexIndexUsizeT.index.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU32 T) (i : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU32.Insts.CoreOpsIndexIndexUsizeT.index.pre
    zeroizeZeroizeInst self i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU32.Insts.CoreOpsIndexIndexUsizeT.index
    zeroizeZeroizeInst self i
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU32.Insts.CoreOpsIndexIndexUsizeT.index, tls_vec.SecretTlsVecU32.len]
  scalar_tac

theorem tls_vec.SecretTlsVecU32.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.panic_freedom   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU32 T) (i : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU32.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.pre
    zeroizeZeroizeInst self i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU32.Insts.CoreOpsIndexIndexMutUsizeT.index_mut
    zeroizeZeroizeInst self i
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU32.Insts.CoreOpsIndexIndexMutUsizeT.index_mut, tls_vec.SecretTlsVecU32.len]
  scalar_tac

theorem tls_vec.SecretTlsVecU32.assert_written_bytes.spec.panic_freedom   {T : Type _} (SerializeInst : Serialize T) (zeroizeZeroizeInst :
  zeroize.Zeroize T) (self : tls_vec.SecretTlsVecU32 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU32.assert_written_bytes SerializeInst zeroizeZeroizeInst
    self tls_serialized_len written
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU32.assert_written_bytes]

theorem tls_vec.SecretTlsVecU32.tls_serialized_length.spec.panic_freedom   {T : Type _} (SizeInst : Size T) (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU32 T) (SizeInstLawful : Size.Lawful T SizeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU32.tls_serialized_length SizeInst zeroizeZeroizeInst
    self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.SecretTlsVecU32.tls_serialized_length_pf SizeInst zeroizeZeroizeInst SizeInstLawful self

theorem tls_vec.SecretTlsVecU32.deserialize_bytes.spec.panic_freedom   {T : Type _} (DeserializeBytesInst : DeserializeBytes T) (zeroizeZeroizeInst
  : zeroize.Zeroize T) (bytes : Slice Std.U8)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU32.deserialize_bytes DeserializeBytesInst
    zeroizeZeroizeInst bytes
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.SecretTlsVecU32.deserialize_bytes_pf DeserializeBytesInst zeroizeZeroizeInst DeserializeBytesInstLawful bytes

/-! ### tls_vec: TlsSliceU* -/

theorem tls_vec.TlsSliceU8.tls_serialized_length.spec.panic_freedom   {T : Type _} (SizeInst : Size T) (self : tls_vec.TlsSliceU8 T)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsSliceU8.tls_serialized_length SizeInst self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.TlsSliceU8.tls_serialized_length_pf SizeInst SizeInstLawful self

theorem tls_vec.TlsSliceU8.assert_written_bytes.spec.panic_freedom   {T : Type _} (SerializeInst : Serialize T) (self : tls_vec.TlsSliceU8 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsSliceU8.assert_written_bytes SerializeInst self tls_serialized_len
    written
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsSliceU8.assert_written_bytes]

theorem tls_vec.TlsSliceU16.tls_serialized_length.spec.panic_freedom   {T : Type _} (SizeInst : Size T) (self : tls_vec.TlsSliceU16 T)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsSliceU16.tls_serialized_length SizeInst self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.TlsSliceU16.tls_serialized_length_pf SizeInst SizeInstLawful self

theorem tls_vec.TlsSliceU16.assert_written_bytes.spec.panic_freedom   {T : Type _} (SerializeInst : Serialize T) (self : tls_vec.TlsSliceU16 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsSliceU16.assert_written_bytes SerializeInst self
    tls_serialized_len written
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsSliceU16.assert_written_bytes]

theorem tls_vec.TlsSliceU24.tls_serialized_length.spec.panic_freedom   {T : Type _} (SizeInst : Size T) (self : tls_vec.TlsSliceU24 T)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsSliceU24.tls_serialized_length SizeInst self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.TlsSliceU24.tls_serialized_length_pf SizeInst SizeInstLawful self

theorem tls_vec.TlsSliceU24.assert_written_bytes.spec.panic_freedom   {T : Type _} (SerializeInst : Serialize T) (self : tls_vec.TlsSliceU24 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsSliceU24.assert_written_bytes SerializeInst self
    tls_serialized_len written
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsSliceU24.assert_written_bytes]

theorem tls_vec.TlsSliceU32.tls_serialized_length.spec.panic_freedom   {T : Type _} (SizeInst : Size T) (self : tls_vec.TlsSliceU32 T)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsSliceU32.tls_serialized_length SizeInst self
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.TlsSliceU32.tls_serialized_length_pf SizeInst SizeInstLawful self

theorem tls_vec.TlsSliceU32.assert_written_bytes.spec.panic_freedom   {T : Type _} (SerializeInst : Serialize T) (self : tls_vec.TlsSliceU32 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsSliceU32.assert_written_bytes SerializeInst self
    tls_serialized_len written
  ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsSliceU32.assert_written_bytes]


/-! ## 2a. Per-impl `Lawful`: `SerializeBytes` / `DeserializeBytes`

Method fields of the crate's codec traits, one PF and one FC theorem per field. -/

/-! ### Arrays (arrays.rs) -/

theorem ArrayU8LEN.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom (LEN : Std.Usize) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (ArrayU8LEN.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes LEN) bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact ArrayU8LEN.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.panic_freedom LEN bytes

theorem ArrayU8LEN.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom (LEN : Std.Usize) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (ArrayU8LEN.Insts.Tls_codecDeserializeBytes LEN).tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf (ArrayU8LEN.Insts.Tls_codecDeserializeBytes LEN) (fun b => ArrayU8LEN.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom LEN b) bytes

theorem ArrayU8LEN.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom (LEN : Std.Usize) (self_ : (Array Std.U8 LEN)) :
  ⦃ ⌜ True ⌝ ⦄
    ArrayU8LEN.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [ArrayU8LEN.Insts.Tls_codecSerializeBytes.tls_serialize_bytes]

/-! ### Option / tuples / PhantomData / Box (primitives.rs) -/

theorem core.option.Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom {T : Type _} (SerializeBytesInst : SerializeBytes T)
  (SerializeBytesInstLawful : SerializeBytes.Lawful T SerializeBytesInst) (self_ : (core.option.Option T)) :
  ⦃ ⌜ True ⌝ ⦄
    (core.option.Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes SerializeBytesInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have h := Option_serialize_char SerializeBytesInst SerializeBytesInstLawful self_
  mvcgen [h]

theorem Shared0Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom {T : Type _} (SerializeBytesInst : SerializeBytes T)
  (SerializeBytesInstLawful : SerializeBytes.Lawful T SerializeBytesInst) (self_ : (core.option.Option T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes SerializeBytesInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have h := Option_serialize_char SerializeBytesInst SerializeBytesInstLawful self_
  mvcgen [Shared0Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes, h]

theorem core.option.Option.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (core.option.Option.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes DeserializeBytesInst) bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have h := Option_deserialize_char DeserializeBytesInst DeserializeBytesInstLawful bytes
  mvcgen [h]

theorem core.option.Option.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (core.option.Option.Insts.Tls_codecDeserializeBytes DeserializeBytesInst).tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf (core.option.Option.Insts.Tls_codecDeserializeBytes DeserializeBytesInst) (fun b => core.option.Option.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom DeserializeBytesInst DeserializeBytesInstLawful b) bytes

theorem Pair.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom {T : Type _} {U : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInst1 : DeserializeBytes U)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  (DeserializeBytesInst1Lawful : DeserializeBytes.Lawful U
    DeserializeBytesInst1) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (Pair.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes DeserializeBytesInst DeserializeBytesInst1) bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have h := Pair_deserialize_char DeserializeBytesInst DeserializeBytesInst1 DeserializeBytesInstLawful
    DeserializeBytesInst1Lawful bytes
  mvcgen [h]

theorem Pair.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom {T : Type _} {U : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInst1 : DeserializeBytes U)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  (DeserializeBytesInst1Lawful : DeserializeBytes.Lawful U
    DeserializeBytesInst1) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (Pair.Insts.Tls_codecDeserializeBytes DeserializeBytesInst DeserializeBytesInst1).tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf (Pair.Insts.Tls_codecDeserializeBytes DeserializeBytesInst DeserializeBytesInst1) (fun b => Pair.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom DeserializeBytesInst DeserializeBytesInst1 DeserializeBytesInstLawful DeserializeBytesInst1Lawful b) bytes

theorem TupleTUV.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom {T : Type _} {U : Type _} {V : Type _} (DeserializeBytesInst :
  DeserializeBytes T) (DeserializeBytesInst1 : DeserializeBytes U)
  (DeserializeBytesInst2 : DeserializeBytes V)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  (DeserializeBytesInst1Lawful : DeserializeBytes.Lawful U
    DeserializeBytesInst1)
  (DeserializeBytesInst2Lawful : DeserializeBytes.Lawful V
    DeserializeBytesInst2) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (TupleTUV.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes DeserializeBytesInst DeserializeBytesInst1 DeserializeBytesInst2) bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have h := TupleTUV_deserialize_char DeserializeBytesInst DeserializeBytesInst1 DeserializeBytesInst2
    DeserializeBytesInstLawful DeserializeBytesInst1Lawful DeserializeBytesInst2Lawful bytes
  mvcgen [h]

theorem TupleTUV.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom {T : Type _} {U : Type _} {V : Type _} (DeserializeBytesInst :
  DeserializeBytes T) (DeserializeBytesInst1 : DeserializeBytes U)
  (DeserializeBytesInst2 : DeserializeBytes V)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  (DeserializeBytesInst1Lawful : DeserializeBytes.Lawful U
    DeserializeBytesInst1)
  (DeserializeBytesInst2Lawful : DeserializeBytes.Lawful V
    DeserializeBytesInst2) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (TupleTUV.Insts.Tls_codecDeserializeBytes DeserializeBytesInst DeserializeBytesInst1 DeserializeBytesInst2).tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf (TupleTUV.Insts.Tls_codecDeserializeBytes DeserializeBytesInst DeserializeBytesInst1 DeserializeBytesInst2) (fun b => TupleTUV.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom DeserializeBytesInst DeserializeBytesInst1 DeserializeBytesInst2 DeserializeBytesInstLawful DeserializeBytesInst1Lawful DeserializeBytesInst2Lawful b) bytes

theorem Tuple.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    Tuple.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Tuple.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes]

theorem Tuple.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    Tuple.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf Tuple.Insts.Tls_codecDeserializeBytes (fun b => Tuple.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom b) bytes

theorem core.marker.PhantomData.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom (T : Type _) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (core.marker.PhantomData.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes T) bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [core.marker.PhantomData.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes]

theorem core.marker.PhantomData.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom (T : Type _) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (core.marker.PhantomData.Insts.Tls_codecDeserializeBytes T).tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf (core.marker.PhantomData.Insts.Tls_codecDeserializeBytes T) (fun b => core.marker.PhantomData.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom T b) bytes

theorem core.marker.PhantomData.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom (T : Type _) (self_ : (core.marker.PhantomData T)) :
  ⦃ ⌜ True ⌝ ⦄
    core.marker.PhantomData.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [core.marker.PhantomData.Insts.Tls_codecSerializeBytes.tls_serialize_bytes]

theorem Box.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom {T : Type _} (SerializeBytesInst : SerializeBytes T)
  (SerializeBytesInstLawful : SerializeBytes.Lawful T SerializeBytesInst) (self_ : T) :
  ⦃ ⌜ True ⌝ ⦄
    (Box.Insts.Tls_codecSerializeBytes.tls_serialize_bytes SerializeBytesInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hs := fun x => SerializeBytesInstLawful.tls_serialize_bytes_spec x (pre_holds_of_ok_true rfl)
  rw [Box_serialize_eq]
  mvcgen [hs]

theorem Box.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (Box.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes DeserializeBytesInst) bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hd := fun b => DeserializeBytesInstLawful.tls_deserialize_bytes_spec b (pre_holds_of_ok_true rfl)
  rw [Box_deserialize_eq]
  mvcgen [hd]

theorem Box.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (Box.Insts.Tls_codecDeserializeBytes DeserializeBytesInst).tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf (Box.Insts.Tls_codecDeserializeBytes DeserializeBytesInst) (fun b => Box.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom DeserializeBytesInst DeserializeBytesInstLawful b) bytes

/-! ### Integer primitives (primitives.rs) -/

theorem U8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact U8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.panic_freedom bytes

theorem U8.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U8.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf U8.Insts.Tls_codecDeserializeBytes U8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom bytes

theorem Shared0U8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom (self_ : Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0U8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Shared0U8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes, CoreModels.core.num.U8.to_be_bytes_spec]

theorem U8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom (self_ : Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [U8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes, Shared0U8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom]

theorem U16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact U16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.panic_freedom bytes

theorem U16.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U16.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf U16.Insts.Tls_codecDeserializeBytes U16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom bytes

theorem Shared0U16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom (self_ : Std.U16) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0U16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Shared0U16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes, CoreModels.core.num.U16.to_be_bytes_spec]

theorem U16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom (self_ : Std.U16) :
  ⦃ ⌜ True ⌝ ⦄
    U16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [U16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes, Shared0U16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom]

theorem U24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact U24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.panic_freedom bytes

theorem U24.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U24.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf U24.Insts.Tls_codecDeserializeBytes U24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom bytes

theorem Shared0U24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom (self_ : U24) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0U24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Shared0U24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes, U24.to_be_bytes]

theorem U24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom (self_ : U24) :
  ⦃ ⌜ True ⌝ ⦄
    U24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [U24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes, Shared0U24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom]

theorem U32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact U32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.panic_freedom bytes

theorem U32.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U32.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf U32.Insts.Tls_codecDeserializeBytes U32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom bytes

theorem Shared0U32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom (self_ : Std.U32) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0U32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Shared0U32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes, CoreModels.core.num.U32.to_be_bytes_spec]

theorem U32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom (self_ : Std.U32) :
  ⦃ ⌜ True ⌝ ⦄
    U32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [U32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes, Shared0U32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom]

theorem U64.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U64.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact U64.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.panic_freedom bytes

theorem U64.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U64.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf U64.Insts.Tls_codecDeserializeBytes U64.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom bytes

theorem Shared0U64.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom (self_ : Std.U64) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0U64.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Shared0U64.Insts.Tls_codecSerializeBytes.tls_serialize_bytes, CoreModels.core.num.U64.to_be_bytes_spec]

theorem U64.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom (self_ : Std.U64) :
  ⦃ ⌜ True ⌝ ⦄
    U64.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [U64.Insts.Tls_codecSerializeBytes.tls_serialize_bytes, Shared0U64.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom]

/-! ### quic_vec (VLBytes, ContentLength, Vec/Slice/Str/String) -/

theorem quic_vec.ContentLength.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.ContentLength.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_codec.quic_vec.ContentLength.deserialize_char]

theorem quic_vec.ContentLength.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.ContentLength.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf quic_vec.ContentLength.Insts.Tls_codecDeserializeBytes (fun b => quic_vec.ContentLength.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom b) bytes

theorem alloc.vec.Vec.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (alloc.vec.Vec.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes DeserializeBytesInst) bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact alloc.vec.Vec.trait_pf DeserializeBytesInst DeserializeBytesInstLawful bytes

theorem alloc.vec.Vec.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (alloc.vec.Vec.Insts.Tls_codecDeserializeBytes DeserializeBytesInst).tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf (alloc.vec.Vec.Insts.Tls_codecDeserializeBytes DeserializeBytesInst) (fun b => alloc.vec.Vec.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom DeserializeBytesInst DeserializeBytesInstLawful b) bytes

theorem quic_vec.VLBytes.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom (self_ : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLBytes.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact quic_vec.VLBytes.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec.panic_freedom self_

theorem Shared0VLBytes.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom (self_ : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0VLBytes.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Shared0VLBytes.Insts.Tls_codecSerializeBytes.tls_serialize_bytes,
    quic_vec.VLBytes.serialize_char]

theorem Shared0Slice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom {T : Type _} (SerializeBytesInst : SerializeBytes T)
  (SerializeBytesInstLawful : SerializeBytes.Lawful T SerializeBytesInst) (self_ : (Slice T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0Slice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes SerializeBytesInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact Shared0Slice.serialize_pf SerializeBytesInst SerializeBytesInstLawful self_

theorem Shared0Vec.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom {T : Type _} (SerializeBytesInst : SerializeBytes T)
  (SerializeBytesInstLawful : SerializeBytes.Lawful T SerializeBytesInst) (self_ : (alloc.vec.Vec T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0Vec.Insts.Tls_codecSerializeBytes.tls_serialize_bytes SerializeBytesInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact Shared0Vec.serialize_pf SerializeBytesInst SerializeBytesInstLawful self_

theorem alloc.vec.Vec.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom {T : Type _} (SerializeBytesInst : SerializeBytes T)
  (SerializeBytesInstLawful : SerializeBytes.Lawful T SerializeBytesInst) (self_ : (alloc.vec.Vec T)) :
  ⦃ ⌜ True ⌝ ⦄
    (alloc.vec.Vec.Insts.Tls_codecSerializeBytes.tls_serialize_bytes SerializeBytesInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact alloc.vec.Vec.serialize_pf SerializeBytesInst SerializeBytesInstLawful self_

theorem quic_vec.VLBytes.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLBytes.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_codec.quic_vec.VLBytes.deserialize_char]

theorem quic_vec.VLBytes.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLBytes.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf quic_vec.VLBytes.Insts.Tls_codecDeserializeBytes (fun b => quic_vec.VLBytes.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom b) bytes

theorem quic_vec.VLByteVec.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLByteVec.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_codec.quic_vec.VLByteVec.deserialize_char]

theorem quic_vec.VLByteVec.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLByteVec.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf quic_vec.VLByteVec.Insts.Tls_codecDeserializeBytes (fun b => quic_vec.VLByteVec.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom b) bytes

theorem quic_vec.ContentLength.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom (self_ : quic_vec.ContentLength) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.ContentLength.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  obtain ⟨r, hr, _⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (varint.TlsVarInt.serialize_len_char self_)
  unfold quic_vec.ContentLength.Insts.Tls_codecSerializeBytes.tls_serialize_bytes
  rw [hr]
  apply RustM.ok_spec
  trivial

theorem quic_vec.VLByteSlice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom (self_ : quic_vec.VLByteSlice) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLByteSlice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact quic_vec.VLByteSlice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec.panic_freedom self_

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes, tls_codec.quic_vec.VLBytes.deserialize_char]
  try_vcs

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserializeBytes (fun b => quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom b) bytes

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes, tls_codec.quic_vec.VLByteVec.deserialize_char]
  try_vcs

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserializeBytes (fun b => quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom b) bytes

theorem alloc.string.String.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    alloc.string.String.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact alloc.string.String.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.panic_freedom bytes

theorem alloc.string.String.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    alloc.string.String.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf alloc.string.String.Insts.Tls_codecDeserializeBytes alloc.string.String.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom bytes

theorem alloc.string.String.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom (self_ : alloc.string.String) :
  ⦃ ⌜ True ⌝ ⦄
    alloc.string.String.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [alloc.string.String.Insts.Tls_codecSerializeBytes.tls_serialize_bytes,
    quic_vec.VLByteSlice.serialize_char]

theorem Str.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom (self_ : Str) :
  ⦃ ⌜ True ⌝ ⦄
    Str.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Str.Insts.Tls_codecSerializeBytes.tls_serialize_bytes,
    Shared0Slice.serialize_U8_char]

theorem Shared0Str.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom (self_ : Str) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0Str.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Shared0Str.Insts.Tls_codecSerializeBytes.tls_serialize_bytes,
    Shared0Slice.serialize_U8_char]

/-! ### varint -/

theorem varint.TlsVarInt.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom (self_ : varint.TlsVarInt) :
  ⦃ ⌜ True ⌝ ⦄
    varint.TlsVarInt.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact varint.TlsVarInt.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec.panic_freedom self_

theorem varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.panic_freedom bytes

theorem varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf varint.TlsVarInt.Insts.Tls_codecDeserializeBytes varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom bytes

/-! ### tls_vec: TlsByteVecU* -/

theorem tls_vec.TlsByteVecU8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom (self_ : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes,
    tls_vec.TlsByteVecU8.serialize_bytes_bytes.spec.panic_freedom]

theorem tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes,
    tls_codec.tls_vec.TlsByteVecU8.deserialize_char]

theorem tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes (fun b => tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom b) bytes

theorem tls_vec.TlsByteVecU16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom (self_ : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes,
    tls_vec.TlsByteVecU16.serialize_bytes_bytes.spec.panic_freedom]

theorem tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes,
    tls_codec.tls_vec.TlsByteVecU16.deserialize_char]

theorem tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes (fun b => tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom b) bytes

theorem tls_vec.TlsByteVecU24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom (self_ : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes,
    tls_vec.TlsByteVecU24.serialize_bytes_bytes.spec.panic_freedom]

theorem tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes,
    tls_codec.tls_vec.TlsByteVecU24.deserialize_char]

theorem tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes (fun b => tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom b) bytes

theorem tls_vec.TlsByteVecU32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom (self_ : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes,
    tls_vec.TlsByteVecU32.serialize_bytes_bytes.spec.panic_freedom]

theorem tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes,
    tls_codec.tls_vec.TlsByteVecU32.deserialize_char]

theorem tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes (fun b => tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom b) bytes

/-! ### tls_vec: TlsVecU* -/

theorem tls_vec.TlsVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes DeserializeBytesInst) bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.TlsVecU8.trait_pf DeserializeBytesInst DeserializeBytesInstLawful bytes

theorem tls_vec.TlsVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsVecU8.Insts.Tls_codecDeserializeBytes DeserializeBytesInst).tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf (tls_vec.TlsVecU8.Insts.Tls_codecDeserializeBytes DeserializeBytesInst) (fun b => tls_vec.TlsVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom DeserializeBytesInst DeserializeBytesInstLawful b) bytes

theorem tls_vec.TlsVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes DeserializeBytesInst) bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.TlsVecU16.trait_pf DeserializeBytesInst DeserializeBytesInstLawful bytes

theorem tls_vec.TlsVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsVecU16.Insts.Tls_codecDeserializeBytes DeserializeBytesInst).tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf (tls_vec.TlsVecU16.Insts.Tls_codecDeserializeBytes DeserializeBytesInst) (fun b => tls_vec.TlsVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom DeserializeBytesInst DeserializeBytesInstLawful b) bytes

theorem tls_vec.TlsVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes DeserializeBytesInst) bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.TlsVecU24.trait_pf DeserializeBytesInst DeserializeBytesInstLawful bytes

theorem tls_vec.TlsVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsVecU24.Insts.Tls_codecDeserializeBytes DeserializeBytesInst).tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf (tls_vec.TlsVecU24.Insts.Tls_codecDeserializeBytes DeserializeBytesInst) (fun b => tls_vec.TlsVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom DeserializeBytesInst DeserializeBytesInstLawful b) bytes

theorem tls_vec.TlsVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes DeserializeBytesInst) bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.TlsVecU32.trait_pf DeserializeBytesInst DeserializeBytesInstLawful bytes

theorem tls_vec.TlsVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsVecU32.Insts.Tls_codecDeserializeBytes DeserializeBytesInst).tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf (tls_vec.TlsVecU32.Insts.Tls_codecDeserializeBytes DeserializeBytesInst) (fun b => tls_vec.TlsVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom DeserializeBytesInst DeserializeBytesInstLawful b) bytes

/-! ### tls_vec: SecretTlsVecU* -/

theorem tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeBytesInst :
  DeserializeBytes T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes zeroizeZeroizeInst DeserializeBytesInst) bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.SecretTlsVecU8.trait_pf DeserializeBytesInst zeroizeZeroizeInst DeserializeBytesInstLawful bytes

theorem tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeBytesInst :
  DeserializeBytes T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst).tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf (tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst) (fun b => tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom zeroizeZeroizeInst DeserializeBytesInst zeroizeZeroizeInstLawful DeserializeBytesInstLawful b) bytes

theorem tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeBytesInst :
  DeserializeBytes T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes zeroizeZeroizeInst DeserializeBytesInst) bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.SecretTlsVecU16.trait_pf DeserializeBytesInst zeroizeZeroizeInst DeserializeBytesInstLawful bytes

theorem tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeBytesInst :
  DeserializeBytes T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst).tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf (tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst) (fun b => tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom zeroizeZeroizeInst DeserializeBytesInst zeroizeZeroizeInstLawful DeserializeBytesInstLawful b) bytes

theorem tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeBytesInst :
  DeserializeBytes T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes zeroizeZeroizeInst DeserializeBytesInst) bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.SecretTlsVecU24.trait_pf DeserializeBytesInst zeroizeZeroizeInst DeserializeBytesInstLawful bytes

theorem tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeBytesInst :
  DeserializeBytes T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst).tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf (tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst) (fun b => tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom zeroizeZeroizeInst DeserializeBytesInst zeroizeZeroizeInstLawful DeserializeBytesInstLawful b) bytes

theorem tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeBytesInst :
  DeserializeBytes T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes zeroizeZeroizeInst DeserializeBytesInst) bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.SecretTlsVecU32.trait_pf DeserializeBytesInst zeroizeZeroizeInst DeserializeBytesInstLawful bytes

theorem tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeBytesInst :
  DeserializeBytes T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst).tls_deserialize_exact_bytes bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_pf (tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst) (fun b => tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom zeroizeZeroizeInst DeserializeBytesInst zeroizeZeroizeInstLawful DeserializeBytesInstLawful b) bytes


/-! ## 2b. Per-impl `Lawful`: `Size`

`Size.tls_serialized_len_spec` (post `true`): panic freedom only. -/

/-! ### Arrays (arrays.rs) -/

theorem ArrayU8LEN.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (LEN : Std.Usize) (self_ : (Array Std.U8 LEN)) :
  ⦃ ⌜ True ⌝ ⦄
    ArrayU8LEN.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [ArrayU8LEN.Insts.Tls_codecSize.tls_serialized_len]

/-! ### Option / tuples / PhantomData / Box (primitives.rs) -/

theorem core.option.Option.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) (self_ : (core.option.Option T)) :
  ⦃ ⌜ True ⌝ ⦄
    (core.option.Option.Insts.Tls_codecSize.tls_serialized_len SizeInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hs := SizeInstLawful.tls_serialized_len_spec
  mvcgen [core.option.Option.Insts.Tls_codecSize.tls_serialized_len, hs]

theorem Shared0Option.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) (self_ : (core.option.Option T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0Option.Insts.Tls_codecSize.tls_serialized_len SizeInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hs := SizeInstLawful.tls_serialized_len_spec
  mvcgen [Shared0Option.Insts.Tls_codecSize.tls_serialized_len, core.option.Option.Insts.Tls_codecSize.tls_serialized_len, hs]

theorem Pair.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} {U : Type _} (SizeInst : Size T) (SizeInst1 : Size U)
  (SizeInstLawful : Size.Lawful T SizeInst)
  (SizeInst1Lawful : Size.Lawful U SizeInst1) (self_ : (T × U)) :
  ⦃ ⌜ True ⌝ ⦄
    (Pair.Insts.Tls_codecSize.tls_serialized_len SizeInst SizeInst1) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hs := SizeInstLawful.tls_serialized_len_spec
  have hs1 := SizeInst1Lawful.tls_serialized_len_spec
  mvcgen [Pair.Insts.Tls_codecSize.tls_serialized_len, hs, hs1]

theorem TupleTUV.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} {U : Type _} {V : Type _} (SizeInst : Size T) (SizeInst1 : Size
  U) (SizeInst2 : Size V) (SizeInstLawful : Size.Lawful T SizeInst)
  (SizeInst1Lawful : Size.Lawful U SizeInst1)
  (SizeInst2Lawful : Size.Lawful V SizeInst2) (self_ : (T × U × V)) :
  ⦃ ⌜ True ⌝ ⦄
    (TupleTUV.Insts.Tls_codecSize.tls_serialized_len SizeInst SizeInst1 SizeInst2) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hs := SizeInstLawful.tls_serialized_len_spec
  have hs1 := SizeInst1Lawful.tls_serialized_len_spec
  have hs2 := SizeInst2Lawful.tls_serialized_len_spec
  mvcgen [TupleTUV.Insts.Tls_codecSize.tls_serialized_len, hs, hs1, hs2]

theorem Tuple.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : Unit) :
  ⦃ ⌜ True ⌝ ⦄
    Tuple.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Tuple.Insts.Tls_codecSize.tls_serialized_len]

theorem core.marker.PhantomData.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (T : Type _) (self_ : (core.marker.PhantomData T)) :
  ⦃ ⌜ True ⌝ ⦄
    core.marker.PhantomData.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [core.marker.PhantomData.Insts.Tls_codecSize.tls_serialized_len]

theorem Box.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) (self_ : T) :
  ⦃ ⌜ True ⌝ ⦄
    (Box.Insts.Tls_codecSize.tls_serialized_len SizeInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hs := SizeInstLawful.tls_serialized_len_spec
  mvcgen [Box.Insts.Tls_codecSize.tls_serialized_len, alloc.Box.Insts.CoreConvertAsRef.as_ref, hs]

/-! ### Integer primitives (primitives.rs) -/

theorem U8.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U8.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [U8.Insts.Tls_codecSize.tls_serialized_len]

theorem Shared0U8.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0U8.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Shared0U8.Insts.Tls_codecSize.tls_serialized_len, U8.Insts.Tls_codecSize.tls_serialized_len]

theorem U16.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : Std.U16) :
  ⦃ ⌜ True ⌝ ⦄
    U16.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [U16.Insts.Tls_codecSize.tls_serialized_len]

theorem Shared0U16.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : Std.U16) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0U16.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Shared0U16.Insts.Tls_codecSize.tls_serialized_len, U16.Insts.Tls_codecSize.tls_serialized_len]

theorem U24.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : U24) :
  ⦃ ⌜ True ⌝ ⦄
    U24.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [U24.Insts.Tls_codecSize.tls_serialized_len]

theorem Shared0U24.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : U24) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0U24.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Shared0U24.Insts.Tls_codecSize.tls_serialized_len, U24.Insts.Tls_codecSize.tls_serialized_len]

theorem U32.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : Std.U32) :
  ⦃ ⌜ True ⌝ ⦄
    U32.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [U32.Insts.Tls_codecSize.tls_serialized_len]

theorem Shared0U32.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : Std.U32) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0U32.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Shared0U32.Insts.Tls_codecSize.tls_serialized_len, U32.Insts.Tls_codecSize.tls_serialized_len]

theorem U64.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : Std.U64) :
  ⦃ ⌜ True ⌝ ⦄
    U64.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [U64.Insts.Tls_codecSize.tls_serialized_len]

theorem Shared0U64.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : Std.U64) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0U64.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Shared0U64.Insts.Tls_codecSize.tls_serialized_len, U64.Insts.Tls_codecSize.tls_serialized_len]

/-! ### quic_vec (VLBytes, ContentLength, Vec/Slice/Str/String) -/

theorem quic_vec.ContentLength.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : quic_vec.ContentLength) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.ContentLength.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [quic_vec.ContentLength.Insts.Tls_codecSize.tls_serialized_len, varint.TlsVarInt.Insts.Tls_codecSize.tls_serialized_len]

theorem alloc.vec.Vec.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) (self_ : (alloc.vec.Vec T)) :
  ⦃ ⌜ True ⌝ ⦄
    (alloc.vec.Vec.Insts.Tls_codecSize.tls_serialized_len SizeInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact alloc.vec.Vec.size_pf SizeInst SizeInstLawful self_

theorem Shared0Vec.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) (self_ : (alloc.vec.Vec T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0Vec.Insts.Tls_codecSize.tls_serialized_len SizeInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hl := alloc.vec.Vec.size_pf SizeInst SizeInstLawful
  mvcgen [Shared0Vec.Insts.Tls_codecSize.tls_serialized_len, hl]

theorem quic_vec.VLBytes.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLBytes.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [quic_vec.VLBytes.Insts.Tls_codecSize.tls_serialized_len, quic_vec.VLBytes.as_slice, quic_vec.VLBytes.impl.vec, quic_vec.tls_serialize_bytes_len.spec.panic_freedom]

theorem Shared0VLBytes.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0VLBytes.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Shared0VLBytes.Insts.Tls_codecSize.tls_serialized_len, quic_vec.VLBytes.Insts.Tls_codecSize.tls_serialized_len, quic_vec.VLBytes.as_slice, quic_vec.VLBytes.impl.vec, quic_vec.tls_serialize_bytes_len.spec.panic_freedom]

theorem Shared0Slice.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) (self_ : (Slice T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0Slice.Insts.Tls_codecSize.tls_serialized_len SizeInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact Shared0Slice.size_pf SizeInst SizeInstLawful self_

theorem quic_vec.VLByteVec.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : quic_vec.VLByteVec) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLByteVec.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [quic_vec.VLByteVec.Insts.Tls_codecSize.tls_serialized_len, quic_vec.VLByteVec.as_slice, quic_vec.VLByteVec.impl.vec, quic_vec.tls_serialize_bytes_len.spec.panic_freedom]

theorem Shared0VLByteVec.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : quic_vec.VLByteVec) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0VLByteVec.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Shared0VLByteVec.Insts.Tls_codecSize.tls_serialized_len, quic_vec.VLByteVec.Insts.Tls_codecSize.tls_serialized_len, quic_vec.VLByteVec.as_slice, quic_vec.VLByteVec.impl.vec, quic_vec.tls_serialize_bytes_len.spec.panic_freedom]

theorem Shared0VLByteSlice.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : quic_vec.VLByteSlice) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0VLByteSlice.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Shared0VLByteSlice.Insts.Tls_codecSize.tls_serialized_len, quic_vec.VLByteSlice.Insts.Tls_codecSize.tls_serialized_len, quic_vec.VLByteSlice.as_slice, quic_vec.tls_serialize_bytes_len.spec.panic_freedom]

theorem quic_vec.VLByteSlice.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : quic_vec.VLByteSlice) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLByteSlice.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [quic_vec.VLByteSlice.Insts.Tls_codecSize.tls_serialized_len, quic_vec.VLByteSlice.as_slice, quic_vec.tls_serialize_bytes_len.spec.panic_freedom]

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : quic_vec.secret_bytes.SecretVLBytes) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact quic_vec.VLBytes.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom self_

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : quic_vec.secret_byte_vec.SecretVLByteVec) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact quic_vec.VLByteVec.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom self_

theorem alloc.string.String.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : alloc.string.String) :
  ⦃ ⌜ True ⌝ ⦄
    alloc.string.String.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [alloc.string.String.Insts.Tls_codecSize.tls_serialized_len, Shared0Slice.size_U8_char]

theorem Str.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : Str) :
  ⦃ ⌜ True ⌝ ⦄
    Str.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Str.Insts.Tls_codecSize.tls_serialized_len, Shared0Slice.size_U8_char]

theorem Shared0Str.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : Str) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0Str.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Shared0Str.Insts.Tls_codecSize.tls_serialized_len, Shared0Slice.size_U8_char]

/-! ### varint -/

theorem varint.TlsVarInt.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : varint.TlsVarInt) :
  ⦃ ⌜ True ⌝ ⦄
    varint.TlsVarInt.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [varint.TlsVarInt.Insts.Tls_codecSize.tls_serialized_len, varint.TlsVarInt.bytes_len.spec.panic_freedom]

/-! ### tls_vec: TlsByteVecU* -/

theorem tls_vec.TlsByteVecU8.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU8.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU8.Insts.Tls_codecSize.tls_serialized_len, tls_vec.TlsByteVecU8.tls_serialized_byte_length, tls_vec.TlsByteVecU8.as_slice]

theorem tls_vec.TlsByteVecU16.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU16.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU16.Insts.Tls_codecSize.tls_serialized_len, tls_vec.TlsByteVecU16.tls_serialized_byte_length, tls_vec.TlsByteVecU16.as_slice]

theorem tls_vec.TlsByteVecU24.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU24.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU24.Insts.Tls_codecSize.tls_serialized_len, tls_vec.TlsByteVecU24.tls_serialized_byte_length, tls_vec.TlsByteVecU24.as_slice]

theorem tls_vec.TlsByteVecU32.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU32.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU32.Insts.Tls_codecSize.tls_serialized_len, tls_vec.TlsByteVecU32.tls_serialized_byte_length, tls_vec.TlsByteVecU32.as_slice]

theorem Shared0TlsByteVecU8.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0TlsByteVecU8.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Shared0TlsByteVecU8.Insts.Tls_codecSize.tls_serialized_len, tls_vec.TlsByteVecU8.tls_serialized_byte_length, tls_vec.TlsByteVecU8.as_slice]

theorem Shared0TlsByteVecU16.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0TlsByteVecU16.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Shared0TlsByteVecU16.Insts.Tls_codecSize.tls_serialized_len, tls_vec.TlsByteVecU16.tls_serialized_byte_length, tls_vec.TlsByteVecU16.as_slice]

theorem Shared0TlsByteVecU24.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0TlsByteVecU24.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Shared0TlsByteVecU24.Insts.Tls_codecSize.tls_serialized_len, tls_vec.TlsByteVecU24.tls_serialized_byte_length, tls_vec.TlsByteVecU24.as_slice]

theorem Shared0TlsByteVecU32.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0TlsByteVecU32.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Shared0TlsByteVecU32.Insts.Tls_codecSize.tls_serialized_len, tls_vec.TlsByteVecU32.tls_serialized_byte_length, tls_vec.TlsByteVecU32.as_slice]

/-! ### tls_vec: TlsVecU* -/

theorem tls_vec.TlsVecU8.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) (self_ : (tls_vec.TlsVecU8 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsVecU8.Insts.Tls_codecSize.tls_serialized_len SizeInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hl := tls_vec.TlsVecU8.tls_serialized_length_pf SizeInst SizeInstLawful
  mvcgen [tls_vec.TlsVecU8.Insts.Tls_codecSize.tls_serialized_len, hl]

theorem Shared0TlsVecU8.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) (self_ : (tls_vec.TlsVecU8 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0TlsVecU8.Insts.Tls_codecSize.tls_serialized_len SizeInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hl := tls_vec.TlsVecU8.tls_serialized_length_pf SizeInst SizeInstLawful
  mvcgen [Shared0TlsVecU8.Insts.Tls_codecSize.tls_serialized_len, hl]

theorem tls_vec.TlsVecU16.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) (self_ : (tls_vec.TlsVecU16 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsVecU16.Insts.Tls_codecSize.tls_serialized_len SizeInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hl := tls_vec.TlsVecU16.tls_serialized_length_pf SizeInst SizeInstLawful
  mvcgen [tls_vec.TlsVecU16.Insts.Tls_codecSize.tls_serialized_len, hl]

theorem Shared0TlsVecU16.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) (self_ : (tls_vec.TlsVecU16 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0TlsVecU16.Insts.Tls_codecSize.tls_serialized_len SizeInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hl := tls_vec.TlsVecU16.tls_serialized_length_pf SizeInst SizeInstLawful
  mvcgen [Shared0TlsVecU16.Insts.Tls_codecSize.tls_serialized_len, hl]

theorem tls_vec.TlsVecU24.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) (self_ : (tls_vec.TlsVecU24 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsVecU24.Insts.Tls_codecSize.tls_serialized_len SizeInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hl := tls_vec.TlsVecU24.tls_serialized_length_pf SizeInst SizeInstLawful
  mvcgen [tls_vec.TlsVecU24.Insts.Tls_codecSize.tls_serialized_len, hl]

theorem Shared0TlsVecU24.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) (self_ : (tls_vec.TlsVecU24 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0TlsVecU24.Insts.Tls_codecSize.tls_serialized_len SizeInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hl := tls_vec.TlsVecU24.tls_serialized_length_pf SizeInst SizeInstLawful
  mvcgen [Shared0TlsVecU24.Insts.Tls_codecSize.tls_serialized_len, hl]

theorem tls_vec.TlsVecU32.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) (self_ : (tls_vec.TlsVecU32 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsVecU32.Insts.Tls_codecSize.tls_serialized_len SizeInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hl := tls_vec.TlsVecU32.tls_serialized_length_pf SizeInst SizeInstLawful
  mvcgen [tls_vec.TlsVecU32.Insts.Tls_codecSize.tls_serialized_len, hl]

theorem Shared0TlsVecU32.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) (self_ : (tls_vec.TlsVecU32 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0TlsVecU32.Insts.Tls_codecSize.tls_serialized_len SizeInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hl := tls_vec.TlsVecU32.tls_serialized_length_pf SizeInst SizeInstLawful
  mvcgen [Shared0TlsVecU32.Insts.Tls_codecSize.tls_serialized_len, hl]

/-! ### tls_vec: SecretTlsVecU* -/

theorem tls_vec.SecretTlsVecU8.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SizeInst : Size T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SizeInstLawful : Size.Lawful T SizeInst) (self_ : (tls_vec.SecretTlsVecU8 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.SecretTlsVecU8.Insts.Tls_codecSize.tls_serialized_len zeroizeZeroizeInst SizeInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hl := tls_vec.SecretTlsVecU8.tls_serialized_length_pf SizeInst zeroizeZeroizeInst SizeInstLawful
  mvcgen [tls_vec.SecretTlsVecU8.Insts.Tls_codecSize.tls_serialized_len, hl]

theorem Shared0SecretTlsVecU8.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SizeInst : Size T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SizeInstLawful : Size.Lawful T SizeInst) (self_ : (tls_vec.SecretTlsVecU8 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0SecretTlsVecU8.Insts.Tls_codecSize.tls_serialized_len zeroizeZeroizeInst SizeInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hl := tls_vec.SecretTlsVecU8.tls_serialized_length_pf SizeInst zeroizeZeroizeInst SizeInstLawful
  mvcgen [Shared0SecretTlsVecU8.Insts.Tls_codecSize.tls_serialized_len, hl]

theorem tls_vec.SecretTlsVecU16.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SizeInst : Size T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SizeInstLawful : Size.Lawful T SizeInst) (self_ : (tls_vec.SecretTlsVecU16 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.SecretTlsVecU16.Insts.Tls_codecSize.tls_serialized_len zeroizeZeroizeInst SizeInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hl := tls_vec.SecretTlsVecU16.tls_serialized_length_pf SizeInst zeroizeZeroizeInst SizeInstLawful
  mvcgen [tls_vec.SecretTlsVecU16.Insts.Tls_codecSize.tls_serialized_len, hl]

theorem Shared0SecretTlsVecU16.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SizeInst : Size T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SizeInstLawful : Size.Lawful T SizeInst) (self_ : (tls_vec.SecretTlsVecU16 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0SecretTlsVecU16.Insts.Tls_codecSize.tls_serialized_len zeroizeZeroizeInst SizeInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hl := tls_vec.SecretTlsVecU16.tls_serialized_length_pf SizeInst zeroizeZeroizeInst SizeInstLawful
  mvcgen [Shared0SecretTlsVecU16.Insts.Tls_codecSize.tls_serialized_len, hl]

theorem tls_vec.SecretTlsVecU24.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SizeInst : Size T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SizeInstLawful : Size.Lawful T SizeInst) (self_ : (tls_vec.SecretTlsVecU24 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.SecretTlsVecU24.Insts.Tls_codecSize.tls_serialized_len zeroizeZeroizeInst SizeInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hl := tls_vec.SecretTlsVecU24.tls_serialized_length_pf SizeInst zeroizeZeroizeInst SizeInstLawful
  mvcgen [tls_vec.SecretTlsVecU24.Insts.Tls_codecSize.tls_serialized_len, hl]

theorem Shared0SecretTlsVecU24.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SizeInst : Size T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SizeInstLawful : Size.Lawful T SizeInst) (self_ : (tls_vec.SecretTlsVecU24 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0SecretTlsVecU24.Insts.Tls_codecSize.tls_serialized_len zeroizeZeroizeInst SizeInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hl := tls_vec.SecretTlsVecU24.tls_serialized_length_pf SizeInst zeroizeZeroizeInst SizeInstLawful
  mvcgen [Shared0SecretTlsVecU24.Insts.Tls_codecSize.tls_serialized_len, hl]

theorem tls_vec.SecretTlsVecU32.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SizeInst : Size T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SizeInstLawful : Size.Lawful T SizeInst) (self_ : (tls_vec.SecretTlsVecU32 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.SecretTlsVecU32.Insts.Tls_codecSize.tls_serialized_len zeroizeZeroizeInst SizeInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hl := tls_vec.SecretTlsVecU32.tls_serialized_length_pf SizeInst zeroizeZeroizeInst SizeInstLawful
  mvcgen [tls_vec.SecretTlsVecU32.Insts.Tls_codecSize.tls_serialized_len, hl]

theorem Shared0SecretTlsVecU32.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SizeInst : Size T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SizeInstLawful : Size.Lawful T SizeInst) (self_ : (tls_vec.SecretTlsVecU32 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0SecretTlsVecU32.Insts.Tls_codecSize.tls_serialized_len zeroizeZeroizeInst SizeInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hl := tls_vec.SecretTlsVecU32.tls_serialized_length_pf SizeInst zeroizeZeroizeInst SizeInstLawful
  mvcgen [Shared0SecretTlsVecU32.Insts.Tls_codecSize.tls_serialized_len, hl]

/-! ### tls_vec: TlsByteSliceU* -/

theorem Shared0TlsByteSliceU8.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : tls_vec.TlsByteSliceU8) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0TlsByteSliceU8.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Shared0TlsByteSliceU8.Insts.Tls_codecSize.tls_serialized_len, tls_vec.TlsByteSliceU8.tls_serialized_byte_length, tls_vec.TlsByteSliceU8.as_slice]

theorem tls_vec.TlsByteSliceU8.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : tls_vec.TlsByteSliceU8) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteSliceU8.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteSliceU8.Insts.Tls_codecSize.tls_serialized_len, tls_vec.TlsByteSliceU8.tls_serialized_byte_length, tls_vec.TlsByteSliceU8.as_slice]

theorem Shared0TlsByteSliceU16.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : tls_vec.TlsByteSliceU16) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0TlsByteSliceU16.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Shared0TlsByteSliceU16.Insts.Tls_codecSize.tls_serialized_len, tls_vec.TlsByteSliceU16.tls_serialized_byte_length, tls_vec.TlsByteSliceU16.as_slice]

theorem tls_vec.TlsByteSliceU16.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : tls_vec.TlsByteSliceU16) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteSliceU16.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteSliceU16.Insts.Tls_codecSize.tls_serialized_len, tls_vec.TlsByteSliceU16.tls_serialized_byte_length, tls_vec.TlsByteSliceU16.as_slice]

theorem Shared0TlsByteSliceU24.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : tls_vec.TlsByteSliceU24) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0TlsByteSliceU24.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Shared0TlsByteSliceU24.Insts.Tls_codecSize.tls_serialized_len, tls_vec.TlsByteSliceU24.tls_serialized_byte_length, tls_vec.TlsByteSliceU24.as_slice]

theorem tls_vec.TlsByteSliceU24.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : tls_vec.TlsByteSliceU24) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteSliceU24.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteSliceU24.Insts.Tls_codecSize.tls_serialized_len, tls_vec.TlsByteSliceU24.tls_serialized_byte_length, tls_vec.TlsByteSliceU24.as_slice]

theorem Shared0TlsByteSliceU32.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : tls_vec.TlsByteSliceU32) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0TlsByteSliceU32.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Shared0TlsByteSliceU32.Insts.Tls_codecSize.tls_serialized_len, tls_vec.TlsByteSliceU32.tls_serialized_byte_length, tls_vec.TlsByteSliceU32.as_slice]

theorem tls_vec.TlsByteSliceU32.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom (self_ : tls_vec.TlsByteSliceU32) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteSliceU32.Insts.Tls_codecSize.tls_serialized_len self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteSliceU32.Insts.Tls_codecSize.tls_serialized_len, tls_vec.TlsByteSliceU32.tls_serialized_byte_length, tls_vec.TlsByteSliceU32.as_slice]

/-! ### tls_vec: TlsSliceU* -/

theorem Shared0TlsSliceU8.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) (self_ : (tls_vec.TlsSliceU8 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0TlsSliceU8.Insts.Tls_codecSize.tls_serialized_len SizeInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hl := tls_vec.TlsSliceU8.tls_serialized_length_pf SizeInst SizeInstLawful
  mvcgen [Shared0TlsSliceU8.Insts.Tls_codecSize.tls_serialized_len, hl]

theorem tls_vec.TlsSliceU8.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) (self_ : (tls_vec.TlsSliceU8 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsSliceU8.Insts.Tls_codecSize.tls_serialized_len SizeInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hl := tls_vec.TlsSliceU8.tls_serialized_length_pf SizeInst SizeInstLawful
  mvcgen [tls_vec.TlsSliceU8.Insts.Tls_codecSize.tls_serialized_len, hl]

theorem Shared0TlsSliceU16.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) (self_ : (tls_vec.TlsSliceU16 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0TlsSliceU16.Insts.Tls_codecSize.tls_serialized_len SizeInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hl := tls_vec.TlsSliceU16.tls_serialized_length_pf SizeInst SizeInstLawful
  mvcgen [Shared0TlsSliceU16.Insts.Tls_codecSize.tls_serialized_len, hl]

theorem tls_vec.TlsSliceU16.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) (self_ : (tls_vec.TlsSliceU16 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsSliceU16.Insts.Tls_codecSize.tls_serialized_len SizeInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hl := tls_vec.TlsSliceU16.tls_serialized_length_pf SizeInst SizeInstLawful
  mvcgen [tls_vec.TlsSliceU16.Insts.Tls_codecSize.tls_serialized_len, hl]

theorem Shared0TlsSliceU24.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) (self_ : (tls_vec.TlsSliceU24 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0TlsSliceU24.Insts.Tls_codecSize.tls_serialized_len SizeInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hl := tls_vec.TlsSliceU24.tls_serialized_length_pf SizeInst SizeInstLawful
  mvcgen [Shared0TlsSliceU24.Insts.Tls_codecSize.tls_serialized_len, hl]

theorem tls_vec.TlsSliceU24.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) (self_ : (tls_vec.TlsSliceU24 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsSliceU24.Insts.Tls_codecSize.tls_serialized_len SizeInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hl := tls_vec.TlsSliceU24.tls_serialized_length_pf SizeInst SizeInstLawful
  mvcgen [tls_vec.TlsSliceU24.Insts.Tls_codecSize.tls_serialized_len, hl]

theorem Shared0TlsSliceU32.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) (self_ : (tls_vec.TlsSliceU32 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0TlsSliceU32.Insts.Tls_codecSize.tls_serialized_len SizeInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hl := tls_vec.TlsSliceU32.tls_serialized_length_pf SizeInst SizeInstLawful
  mvcgen [Shared0TlsSliceU32.Insts.Tls_codecSize.tls_serialized_len, hl]

theorem tls_vec.TlsSliceU32.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) (self_ : (tls_vec.TlsSliceU32 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsSliceU32.Insts.Tls_codecSize.tls_serialized_len SizeInst) self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hl := tls_vec.TlsSliceU32.tls_serialized_length_pf SizeInst SizeInstLawful
  mvcgen [tls_vec.TlsSliceU32.Insts.Tls_codecSize.tls_serialized_len, hl]


/-! ## 2c. Per-impl `Lawful`: `Serialize` / `Deserialize` (`std` path)

Method fields of the `std` codec traits, one PF and one FC theorem per field; the `Size` parent from the `Size` impl's `Lawful` theorem (or a `…InstLawful` hypothesis). -/

/-! ### Arrays (arrays.rs) -/

theorem ArrayU8LEN.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom (LEN : Std.Usize) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (Array Std.U8 LEN)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (ArrayU8LEN.Insts.Tls_codecSerialize LEN).SizeInst
      (ArrayU8LEN.Insts.Tls_codecSerialize LEN) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => ArrayU8LEN.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono ((ArrayU8.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem ArrayU8LEN.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (LEN : Std.Usize) (self_ : (Array Std.U8 LEN)) :
  ⦃ ⌜ True ⌝ ⦄
    (ArrayU8LEN.Insts.Tls_codecSerialize LEN).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (SerSpec.detached (ArrayU8.serSpec self_) (⟨_, rfl⟩)) (fun _ _ => trivial)

theorem ArrayU8LEN.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom (LEN : Std.Usize) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => ArrayU8LEN.Insts.Tls_codecDeserialize.tls_deserialize LEN allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono ((ArrayU8.deSpec LEN) _ allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem ArrayU8LEN.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom (LEN : Std.Usize) {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default (ArrayU8LEN.Insts.Tls_codecDeserialize LEN) coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (DeSpec.exact (ArrayU8.deSpec LEN) coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes) (fun _ _ => trivial)

/-! ### Option / tuples / PhantomData / Box (primitives.rs) -/

theorem core.option.Option.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (core.option.Option T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (core.option.Option.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (core.option.Option.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => core.option.Option.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (Option.ser_spec SerializeInstLawful coreiowriteWriteInst coreiowriteWriteInstLawful self_ writer hpre) (fun _ _ => trivial)

theorem core.option.Option.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (core.option.Option T)) :
  ⦃ ⌜ True ⌝ ⦄
    (core.option.Option.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  obtain ⟨sz, hsz⟩ := Option.size_ok SerializeInstLawful.SizeInstLawful self_
  exact triple_post_mono (Serialize.tls_serialize_detached.default_spec _ self_ sz hsz (fun w hpre => Option.ser_spec SerializeInstLawful _ StdIo.vec_lawful self_ w hpre)) (fun _ _ => trivial)

theorem Shared0Option.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (core.option.Option T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Shared0Option.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (Shared0Option.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0Option.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono ((Shared0Option.serSpec SerializeInstLawful self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0Option.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (core.option.Option T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0Option.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (SerSpec.detached (Shared0Option.serSpec SerializeInstLawful self_) (Option.size_ok SerializeInstLawful.SizeInstLawful self_)) (fun _ _ => trivial)

theorem core.option.Option.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => core.option.Option.Insts.Tls_codecDeserialize.tls_deserialize DeserializeInst allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (Option.de_spec DeserializeInstLawful allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem core.option.Option.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default (core.option.Option.Insts.Tls_codecDeserialize DeserializeInst) coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (Deserialize.tls_deserialize_exact.default_spec _ coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes (fun s => Option.de_spec DeserializeInstLawful _ StdIo.slice_lawful s)) (fun _ _ => trivial)

theorem Pair.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom {T : Type _} {U : Type _} (DeserializeInst : Deserialize T) (DeserializeInst1
  : Deserialize U)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst)
  (DeserializeInst1Lawful : Deserialize.Lawful U DeserializeInst1) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => Pair.Insts.Tls_codecDeserialize.tls_deserialize DeserializeInst DeserializeInst1 allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono ((Pair.deSpec' DeserializeInstLawful DeserializeInst1Lawful) _ allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem Pair.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom {T : Type _} {U : Type _} (DeserializeInst : Deserialize T) (DeserializeInst1
  : Deserialize U)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst)
  (DeserializeInst1Lawful : Deserialize.Lawful U DeserializeInst1) {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default (Pair.Insts.Tls_codecDeserialize DeserializeInst DeserializeInst1) coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (DeSpec.exact (Pair.deSpec' DeserializeInstLawful DeserializeInst1Lawful) coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes) (fun _ _ => trivial)

theorem Pair.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} {U : Type _} (SerializeInst : Serialize T) (SerializeInst1 :
  Serialize U) (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (SerializeInst1Lawful : Serialize.Lawful U SerializeInst1) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (T × U)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Pair.Insts.Tls_codecSerialize SerializeInst SerializeInst1).SizeInst
      (Pair.Insts.Tls_codecSerialize SerializeInst SerializeInst1) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Pair.Insts.Tls_codecSerialize.tls_serialize SerializeInst SerializeInst1 coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono ((Pair.serSpec' SerializeInstLawful SerializeInst1Lawful self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Pair.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} {U : Type _} (SerializeInst : Serialize T) (SerializeInst1 :
  Serialize U) (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (SerializeInst1Lawful : Serialize.Lawful U SerializeInst1) (self_ : (T × U)) :
  ⦃ ⌜ True ⌝ ⦄
    (Pair.Insts.Tls_codecSerialize SerializeInst SerializeInst1).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (SerSpec.detached (Pair.serSpec' SerializeInstLawful SerializeInst1Lawful self_) (Pair.size_ex SerializeInstLawful SerializeInst1Lawful self_)) (fun _ _ => trivial)

theorem TupleTUV.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom {T : Type _} {U : Type _} {V : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInst1 : Deserialize U) (DeserializeInst2 : Deserialize V)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst)
  (DeserializeInst1Lawful : Deserialize.Lawful U DeserializeInst1)
  (DeserializeInst2Lawful : Deserialize.Lawful V DeserializeInst2) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => TupleTUV.Insts.Tls_codecDeserialize.tls_deserialize DeserializeInst DeserializeInst1 DeserializeInst2 allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono ((Triple.deSpec' DeserializeInstLawful DeserializeInst1Lawful DeserializeInst2Lawful) _ allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem TupleTUV.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom {T : Type _} {U : Type _} {V : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInst1 : Deserialize U) (DeserializeInst2 : Deserialize V)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst)
  (DeserializeInst1Lawful : Deserialize.Lawful U DeserializeInst1)
  (DeserializeInst2Lawful : Deserialize.Lawful V DeserializeInst2) {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default (TupleTUV.Insts.Tls_codecDeserialize DeserializeInst DeserializeInst1 DeserializeInst2) coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (DeSpec.exact (Triple.deSpec' DeserializeInstLawful DeserializeInst1Lawful DeserializeInst2Lawful) coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes) (fun _ _ => trivial)

theorem TupleTUV.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} {U : Type _} {V : Type _} (SerializeInst : Serialize T)
  (SerializeInst1 : Serialize U) (SerializeInst2 : Serialize V)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (SerializeInst1Lawful : Serialize.Lawful U SerializeInst1)
  (SerializeInst2Lawful : Serialize.Lawful V SerializeInst2) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (T × U × V)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (TupleTUV.Insts.Tls_codecSerialize SerializeInst SerializeInst1 SerializeInst2).SizeInst
      (TupleTUV.Insts.Tls_codecSerialize SerializeInst SerializeInst1 SerializeInst2) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => TupleTUV.Insts.Tls_codecSerialize.tls_serialize SerializeInst SerializeInst1 SerializeInst2 coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono ((Triple.serSpec' SerializeInstLawful SerializeInst1Lawful SerializeInst2Lawful self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem TupleTUV.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} {U : Type _} {V : Type _} (SerializeInst : Serialize T)
  (SerializeInst1 : Serialize U) (SerializeInst2 : Serialize V)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (SerializeInst1Lawful : Serialize.Lawful U SerializeInst1)
  (SerializeInst2Lawful : Serialize.Lawful V SerializeInst2) (self_ : (T × U × V)) :
  ⦃ ⌜ True ⌝ ⦄
    (TupleTUV.Insts.Tls_codecSerialize SerializeInst SerializeInst1 SerializeInst2).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (SerSpec.detached (Triple.serSpec' SerializeInstLawful SerializeInst1Lawful SerializeInst2Lawful self_) (Triple.size_ex SerializeInstLawful SerializeInst1Lawful SerializeInst2Lawful self_)) (fun _ _ => trivial)

theorem Tuple.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => Tuple.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono ((Unit.deSpec) _ allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem Tuple.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default Tuple.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (DeSpec.exact (Unit.deSpec) coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes) (fun _ _ => trivial)

theorem Tuple.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : Unit) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Tuple.Insts.Tls_codecSerialize.SizeInst
      Tuple.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Tuple.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono ((Unit.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Tuple.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : Unit) :
  ⦃ ⌜ True ⌝ ⦄
    Tuple.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (SerSpec.detached (Unit.serSpec self_) (⟨_, rfl⟩)) (fun _ _ => trivial)

theorem core.marker.PhantomData.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom (T : Type _) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => core.marker.PhantomData.Insts.Tls_codecDeserialize.tls_deserialize T allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono ((Phantom.deSpec T) _ allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem core.marker.PhantomData.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom (T : Type _) {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default (core.marker.PhantomData.Insts.Tls_codecDeserialize T) coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (DeSpec.exact (Phantom.deSpec T) coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes) (fun _ _ => trivial)

theorem core.marker.PhantomData.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom (T : Type _) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (core.marker.PhantomData T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (core.marker.PhantomData.Insts.Tls_codecSerialize T).SizeInst
      (core.marker.PhantomData.Insts.Tls_codecSerialize T) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => core.marker.PhantomData.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono ((Phantom.serSpec T self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem core.marker.PhantomData.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (T : Type _) (self_ : (core.marker.PhantomData T)) :
  ⦃ ⌜ True ⌝ ⦄
    (core.marker.PhantomData.Insts.Tls_codecSerialize T).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (SerSpec.detached (Phantom.serSpec T self_) (⟨_, rfl⟩)) (fun _ _ => trivial)

theorem Box.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : T) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Box.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (Box.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Box.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono ((Box.serSpec SerializeInstLawful self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Box.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : T) :
  ⦃ ⌜ True ⌝ ⦄
    (Box.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (SerSpec.detached (Box.serSpec SerializeInstLawful self_) (Box.size_ex SerializeInstLawful self_)) (fun _ _ => trivial)

theorem Box.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => Box.Insts.Tls_codecDeserialize.tls_deserialize DeserializeInst allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono ((Box.deSpec DeserializeInstLawful) _ allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem Box.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default (Box.Insts.Tls_codecDeserialize DeserializeInst) coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (DeSpec.exact (Box.deSpec DeserializeInstLawful) coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes) (fun _ _ => trivial)

/-! ### Integer primitives (primitives.rs) -/

theorem U8.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => U8.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (U8.de_spec allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem U8.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default U8.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (Deserialize.tls_deserialize_exact.default_spec U8.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes (fun s => U8.de_spec _ StdIo.slice_lawful s)) (fun _ _ => trivial)

theorem U8.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : Std.U8) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst U8.Insts.Tls_codecSerialize.SizeInst
      U8.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => U8.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (U8.ser_spec coreiowriteWriteInst coreiowriteWriteInstLawful self_ writer hpre) (fun _ _ => trivial)

theorem U8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U8.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (Serialize.tls_serialize_detached.default_spec U8.Insts.Tls_codecSerialize self_ 1#usize rfl (fun w hpre => U8.ser_spec _ StdIo.vec_lawful self_ w hpre)) (fun _ _ => trivial)

theorem Shared0U8.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : Std.U8) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0U8.Insts.Tls_codecSerialize.SizeInst
      Shared0U8.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0U8.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono ((Shared0U8.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0U8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0U8.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (SerSpec.detached (Shared0U8.serSpec self_) (⟨_, rfl⟩)) (fun _ _ => trivial)

theorem U16.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => U16.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (U16.de_spec allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem U16.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default U16.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (Deserialize.tls_deserialize_exact.default_spec U16.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes (fun s => U16.de_spec _ StdIo.slice_lawful s)) (fun _ _ => trivial)

theorem U16.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : Std.U16) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst U16.Insts.Tls_codecSerialize.SizeInst
      U16.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => U16.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (U16.ser_spec coreiowriteWriteInst coreiowriteWriteInstLawful self_ writer hpre) (fun _ _ => trivial)

theorem U16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : Std.U16) :
  ⦃ ⌜ True ⌝ ⦄
    U16.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (Serialize.tls_serialize_detached.default_spec U16.Insts.Tls_codecSerialize self_ 2#usize rfl (fun w hpre => U16.ser_spec _ StdIo.vec_lawful self_ w hpre)) (fun _ _ => trivial)

theorem Shared0U16.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : Std.U16) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0U16.Insts.Tls_codecSerialize.SizeInst
      Shared0U16.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0U16.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono ((Shared0U16.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0U16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : Std.U16) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0U16.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (SerSpec.detached (Shared0U16.serSpec self_) (⟨_, rfl⟩)) (fun _ _ => trivial)

theorem U24.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => U24.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono ((U24.deSpec) _ allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem U24.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default U24.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (DeSpec.exact (U24.deSpec) coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes) (fun _ _ => trivial)

theorem U24.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : U24) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst U24.Insts.Tls_codecSerialize.SizeInst
      U24.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => U24.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono ((U24.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem U24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : U24) :
  ⦃ ⌜ True ⌝ ⦄
    U24.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (SerSpec.detached (U24.serSpec self_) (⟨_, rfl⟩)) (fun _ _ => trivial)

theorem Shared0U24.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : U24) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0U24.Insts.Tls_codecSerialize.SizeInst
      Shared0U24.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0U24.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono ((Shared0U24.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0U24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : U24) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0U24.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (SerSpec.detached (Shared0U24.serSpec self_) (⟨_, rfl⟩)) (fun _ _ => trivial)

theorem U32.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => U32.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono ((U32.deSpec) _ allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem U32.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default U32.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (DeSpec.exact (U32.deSpec) coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes) (fun _ _ => trivial)

theorem U32.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : Std.U32) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst U32.Insts.Tls_codecSerialize.SizeInst
      U32.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => U32.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono ((U32.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem U32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : Std.U32) :
  ⦃ ⌜ True ⌝ ⦄
    U32.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (SerSpec.detached (U32.serSpec self_) (⟨_, rfl⟩)) (fun _ _ => trivial)

theorem Shared0U32.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : Std.U32) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0U32.Insts.Tls_codecSerialize.SizeInst
      Shared0U32.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0U32.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono ((Shared0U32.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0U32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : Std.U32) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0U32.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (SerSpec.detached (Shared0U32.serSpec self_) (⟨_, rfl⟩)) (fun _ _ => trivial)

theorem U64.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => U64.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono ((U64.deSpec) _ allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem U64.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default U64.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (DeSpec.exact (U64.deSpec) coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes) (fun _ _ => trivial)

theorem U64.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : Std.U64) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst U64.Insts.Tls_codecSerialize.SizeInst
      U64.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => U64.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono ((U64.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem U64.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : Std.U64) :
  ⦃ ⌜ True ⌝ ⦄
    U64.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (SerSpec.detached (U64.serSpec self_) (⟨_, rfl⟩)) (fun _ _ => trivial)

theorem Shared0U64.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : Std.U64) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0U64.Insts.Tls_codecSerialize.SizeInst
      Shared0U64.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0U64.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono ((Shared0U64.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0U64.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : Std.U64) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0U64.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (SerSpec.detached (Shared0U64.serSpec self_) (⟨_, rfl⟩)) (fun _ _ => trivial)

/-! ### quic_vec (VLBytes, ContentLength, Vec/Slice/Str/String) -/

theorem quic_vec.ContentLength.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => quic_vec.ContentLength.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono ((ContentLength.deSpec) _ allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem quic_vec.ContentLength.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default quic_vec.ContentLength.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (DeSpec.exact (ContentLength.deSpec) coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes) (fun _ _ => trivial)

theorem quic_vec.ContentLength.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : quic_vec.ContentLength) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst quic_vec.ContentLength.Insts.Tls_codecSerialize.SizeInst
      quic_vec.ContentLength.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => quic_vec.ContentLength.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono ((ContentLength.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem quic_vec.ContentLength.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : quic_vec.ContentLength) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.ContentLength.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (SerSpec.detached (ContentLength.serSpec self_) (ContentLength.size_ex self_)) (fun _ _ => trivial)

theorem alloc.vec.Vec.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => alloc.vec.Vec.Insts.Tls_codecDeserialize.tls_deserialize DeserializeInst allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (Vec.de_spec DeserializeInstLawful allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem alloc.vec.Vec.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default (alloc.vec.Vec.Insts.Tls_codecDeserialize DeserializeInst) coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (Deserialize.tls_deserialize_exact.default_spec _ coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes (fun s => Vec.de_spec DeserializeInstLawful _ StdIo.slice_lawful s)) (fun _ _ => trivial)

theorem alloc.vec.Vec.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T) (corefmtDebugInst : core.fmt.Debug
  T) (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (corefmtDebugInstLawful : core.fmt.Debug.Lawful T corefmtDebugInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (alloc.vec.Vec T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (alloc.vec.Vec.Insts.Tls_codecSerialize SerializeInst corefmtDebugInst).SizeInst
      (alloc.vec.Vec.Insts.Tls_codecSerialize SerializeInst corefmtDebugInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => alloc.vec.Vec.Insts.Tls_codecSerialize.tls_serialize SerializeInst corefmtDebugInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (Vec.ser_spec write_length_runs corefmtDebugInst SerializeInstLawful coreiowriteWriteInst coreiowriteWriteInstLawful self_ writer hpre) (fun _ _ => trivial)

theorem alloc.vec.Vec.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T) (corefmtDebugInst : core.fmt.Debug
  T) (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (corefmtDebugInstLawful : core.fmt.Debug.Lawful T corefmtDebugInst) (self_ : (alloc.vec.Vec T)) :
  ⦃ ⌜ True ⌝ ⦄
    (alloc.vec.Vec.Insts.Tls_codecSerialize SerializeInst corefmtDebugInst).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  obtain ⟨sz, hsz, -⟩ := Aeneas.Std.triple_iff_exists_ok.mp (alloc.vec.Vec.size_rel SerializeInst.SizeInst SerializeInstLawful.SizeInstLawful self_)
  exact triple_post_mono (Serialize.tls_serialize_detached.default_spec _ self_ sz hsz (fun w hpre => Vec.ser_spec write_length_runs corefmtDebugInst SerializeInstLawful _ StdIo.vec_lawful self_ w hpre)) (fun _ _ => trivial)

theorem Shared0Slice.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T) (corefmtDebugInst : core.fmt.Debug
  T) (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (corefmtDebugInstLawful : core.fmt.Debug.Lawful T corefmtDebugInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (Slice T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Shared0Slice.Insts.Tls_codecSerialize SerializeInst corefmtDebugInst).SizeInst
      (Shared0Slice.Insts.Tls_codecSerialize SerializeInst corefmtDebugInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0Slice.Insts.Tls_codecSerialize.tls_serialize SerializeInst corefmtDebugInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono ((Shared0Slice.serSpec corefmtDebugInst SerializeInstLawful self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0Slice.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T) (corefmtDebugInst : core.fmt.Debug
  T) (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (corefmtDebugInstLawful : core.fmt.Debug.Lawful T corefmtDebugInst) (self_ : (Slice T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0Slice.Insts.Tls_codecSerialize SerializeInst corefmtDebugInst).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (SerSpec.detached (Shared0Slice.serSpec corefmtDebugInst SerializeInstLawful self_) (Shared0Slice.size_ex SerializeInstLawful self_)) (fun _ _ => trivial)

theorem quic_vec.VLBytes.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : quic_vec.VLBytes) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst quic_vec.VLBytes.Insts.Tls_codecSerialize.SizeInst
      quic_vec.VLBytes.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => quic_vec.VLBytes.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (VLBytes.ser_spec coreiowriteWriteInst coreiowriteWriteInstLawful self_ writer hpre) (fun _ _ => trivial)

theorem quic_vec.VLBytes.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLBytes.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (VLBytes.detached_spec self_) (fun _ _ => trivial)

theorem Shared0VLBytes.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : quic_vec.VLBytes) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0VLBytes.Insts.Tls_codecSerialize.SizeInst
      Shared0VLBytes.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0VLBytes.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono ((Shared0VLBytes.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0VLBytes.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0VLBytes.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (SerSpec.detached (Shared0VLBytes.serSpec self_) (VLBytes.size_ex self_)) (fun _ _ => trivial)

theorem quic_vec.VLBytes.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => quic_vec.VLBytes.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (VLBytes.de_spec allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem quic_vec.VLBytes.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default quic_vec.VLBytes.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (VLBytes.exact_spec coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes) (fun _ _ => trivial)

theorem quic_vec.VLByteVec.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : quic_vec.VLByteVec) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst quic_vec.VLByteVec.Insts.Tls_codecSerialize.SizeInst
      quic_vec.VLByteVec.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => quic_vec.VLByteVec.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono ((VLByteVec.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem quic_vec.VLByteVec.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : quic_vec.VLByteVec) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLByteVec.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (SerSpec.detached (VLByteVec.serSpec self_) (VLByteVec.size_ex self_)) (fun _ _ => trivial)

theorem Shared0VLByteVec.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : quic_vec.VLByteVec) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0VLByteVec.Insts.Tls_codecSerialize.SizeInst
      Shared0VLByteVec.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0VLByteVec.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono ((Shared0VLByteVec.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0VLByteVec.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : quic_vec.VLByteVec) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0VLByteVec.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (SerSpec.detached (Shared0VLByteVec.serSpec self_) (VLByteVec.size_ex self_)) (fun _ _ => trivial)

theorem quic_vec.VLByteVec.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => quic_vec.VLByteVec.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono ((VLByteVec.deSpec) _ allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem quic_vec.VLByteVec.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default quic_vec.VLByteVec.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (DeSpec.exact (VLByteVec.deSpec) coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes) (fun _ _ => trivial)

theorem Shared0VLByteSlice.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : quic_vec.VLByteSlice) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0VLByteSlice.Insts.Tls_codecSerialize.SizeInst
      Shared0VLByteSlice.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0VLByteSlice.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono ((Shared0VLByteSlice.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0VLByteSlice.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : quic_vec.VLByteSlice) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0VLByteSlice.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (SerSpec.detached (Shared0VLByteSlice.serSpec self_) (VLByteSlice.size_ex self_)) (fun _ _ => trivial)

theorem quic_vec.VLByteSlice.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : quic_vec.VLByteSlice) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst quic_vec.VLByteSlice.Insts.Tls_codecSerialize.SizeInst
      quic_vec.VLByteSlice.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => quic_vec.VLByteSlice.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono ((VLByteSlice.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem quic_vec.VLByteSlice.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : quic_vec.VLByteSlice) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLByteSlice.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (SerSpec.detached (VLByteSlice.serSpec self_) (VLByteSlice.size_ex self_)) (fun _ _ => trivial)

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : quic_vec.secret_bytes.SecretVLBytes) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSerialize.SizeInst
      quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono ((SecretVLBytes.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : quic_vec.secret_bytes.SecretVLBytes) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (SerSpec.detached (SecretVLBytes.serSpec self_) (VLBytes.size_ex self_)) (fun _ _ => trivial)

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono ((SecretVLBytes.deSpec) _ allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (DeSpec.exact (SecretVLBytes.deSpec) coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes) (fun _ _ => trivial)

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : quic_vec.secret_byte_vec.SecretVLByteVec) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecSerialize.SizeInst
      quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono ((SecretVLByteVec.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : quic_vec.secret_byte_vec.SecretVLByteVec) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (SerSpec.detached (SecretVLByteVec.serSpec self_) (VLByteVec.size_ex self_)) (fun _ _ => trivial)

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono ((SecretVLByteVec.deSpec) _ allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (DeSpec.exact (SecretVLByteVec.deSpec) coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes) (fun _ _ => trivial)

theorem alloc.string.String.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : alloc.string.String) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst alloc.string.String.Insts.Tls_codecSerialize.SizeInst
      alloc.string.String.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => alloc.string.String.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono ((String.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem alloc.string.String.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : alloc.string.String) :
  ⦃ ⌜ True ⌝ ⦄
    alloc.string.String.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (SerSpec.detached (String.serSpec self_) (String.size_ex self_)) (fun _ _ => trivial)

theorem Str.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : Str) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Str.Insts.Tls_codecSerialize.SizeInst
      Str.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Str.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono ((Str.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Str.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : Str) :
  ⦃ ⌜ True ⌝ ⦄
    Str.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (SerSpec.detached (Str.serSpec self_) (Str.size_ex self_)) (fun _ _ => trivial)

theorem Shared0Str.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : Str) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0Str.Insts.Tls_codecSerialize.SizeInst
      Shared0Str.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0Str.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono ((Shared0Str.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0Str.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : Str) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0Str.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (SerSpec.detached (Shared0Str.serSpec self_) (Shared0Str.size_ex self_)) (fun _ _ => trivial)

theorem alloc.string.String.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => alloc.string.String.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono ((String.deSpec) _ allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem alloc.string.String.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default alloc.string.String.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (DeSpec.exact (String.deSpec) coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes) (fun _ _ => trivial)

/-! ### tls_vec: TlsVecU* -/

theorem tls_vec.TlsVecU8.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsVecU8 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (tls_vec.TlsVecU8.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (tls_vec.TlsVecU8.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsVecU8.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (tls_vec.TlsVecU8.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem tls_vec.TlsVecU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsVecU8 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsVecU8.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.TlsVecU8.serDetached SerializeInstLawful self_) (fun _ _ => trivial)

theorem Shared0TlsVecU8.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsVecU8 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Shared0TlsVecU8.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (Shared0TlsVecU8.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsVecU8.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (Shared0TlsVecU8.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0TlsVecU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsVecU8 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0TlsVecU8.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (Shared0TlsVecU8.serDetached SerializeInstLawful self_) (fun _ _ => trivial)

theorem tls_vec.TlsVecU8.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => tls_vec.TlsVecU8.Insts.Tls_codecDeserialize.tls_deserialize DeserializeInst allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.TlsVecU8.deSpec DeserializeInstLawful _ allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem tls_vec.TlsVecU8.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default (tls_vec.TlsVecU8.Insts.Tls_codecDeserialize DeserializeInst) coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono ((tls_vec.TlsVecU8.deSpec DeserializeInstLawful).exact coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes) (fun _ _ => trivial)

theorem tls_vec.TlsVecU16.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsVecU16 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (tls_vec.TlsVecU16.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (tls_vec.TlsVecU16.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsVecU16.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (tls_vec.TlsVecU16.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem tls_vec.TlsVecU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsVecU16 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsVecU16.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.TlsVecU16.serDetached SerializeInstLawful self_) (fun _ _ => trivial)

theorem Shared0TlsVecU16.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsVecU16 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Shared0TlsVecU16.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (Shared0TlsVecU16.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsVecU16.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (Shared0TlsVecU16.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0TlsVecU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsVecU16 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0TlsVecU16.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (Shared0TlsVecU16.serDetached SerializeInstLawful self_) (fun _ _ => trivial)

theorem tls_vec.TlsVecU16.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => tls_vec.TlsVecU16.Insts.Tls_codecDeserialize.tls_deserialize DeserializeInst allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.TlsVecU16.deSpec DeserializeInstLawful _ allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem tls_vec.TlsVecU16.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default (tls_vec.TlsVecU16.Insts.Tls_codecDeserialize DeserializeInst) coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono ((tls_vec.TlsVecU16.deSpec DeserializeInstLawful).exact coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes) (fun _ _ => trivial)

theorem tls_vec.TlsVecU24.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsVecU24 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (tls_vec.TlsVecU24.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (tls_vec.TlsVecU24.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsVecU24.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (tls_vec.TlsVecU24.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem tls_vec.TlsVecU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsVecU24 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsVecU24.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.TlsVecU24.serDetached SerializeInstLawful self_) (fun _ _ => trivial)

theorem Shared0TlsVecU24.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsVecU24 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Shared0TlsVecU24.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (Shared0TlsVecU24.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsVecU24.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (Shared0TlsVecU24.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0TlsVecU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsVecU24 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0TlsVecU24.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (Shared0TlsVecU24.serDetached SerializeInstLawful self_) (fun _ _ => trivial)

theorem tls_vec.TlsVecU24.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => tls_vec.TlsVecU24.Insts.Tls_codecDeserialize.tls_deserialize DeserializeInst allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.TlsVecU24.deSpec DeserializeInstLawful _ allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem tls_vec.TlsVecU24.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default (tls_vec.TlsVecU24.Insts.Tls_codecDeserialize DeserializeInst) coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono ((tls_vec.TlsVecU24.deSpec DeserializeInstLawful).exact coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes) (fun _ _ => trivial)

theorem tls_vec.TlsVecU32.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsVecU32 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (tls_vec.TlsVecU32.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (tls_vec.TlsVecU32.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsVecU32.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (tls_vec.TlsVecU32.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem tls_vec.TlsVecU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsVecU32 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsVecU32.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.TlsVecU32.serDetached SerializeInstLawful self_) (fun _ _ => trivial)

theorem Shared0TlsVecU32.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsVecU32 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Shared0TlsVecU32.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (Shared0TlsVecU32.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsVecU32.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (Shared0TlsVecU32.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0TlsVecU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsVecU32 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0TlsVecU32.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (Shared0TlsVecU32.serDetached SerializeInstLawful self_) (fun _ _ => trivial)

theorem tls_vec.TlsVecU32.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => tls_vec.TlsVecU32.Insts.Tls_codecDeserialize.tls_deserialize DeserializeInst allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.TlsVecU32.deSpec DeserializeInstLawful _ allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem tls_vec.TlsVecU32.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default (tls_vec.TlsVecU32.Insts.Tls_codecDeserialize DeserializeInst) coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono ((tls_vec.TlsVecU32.deSpec DeserializeInstLawful).exact coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes) (fun _ _ => trivial)

/-! ### tls_vec: TlsByteVecU* -/

theorem tls_vec.TlsByteVecU8.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteVecU8) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst tls_vec.TlsByteVecU8.Insts.Tls_codecSerialize.SizeInst
      tls_vec.TlsByteVecU8.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsByteVecU8.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (tls_vec.TlsByteVecU8.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem tls_vec.TlsByteVecU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU8.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.TlsByteVecU8.serDetached self_) (fun _ _ => trivial)

theorem Shared0TlsByteVecU8.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteVecU8) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0TlsByteVecU8.Insts.Tls_codecSerialize.SizeInst
      Shared0TlsByteVecU8.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsByteVecU8.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (Shared0TlsByteVecU8.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0TlsByteVecU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0TlsByteVecU8.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (Shared0TlsByteVecU8.serDetached self_) (fun _ _ => trivial)

theorem tls_vec.TlsByteVecU8.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => tls_vec.TlsByteVecU8.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.TlsByteVecU8.deSpec _ allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem tls_vec.TlsByteVecU8.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default tls_vec.TlsByteVecU8.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono ((tls_vec.TlsByteVecU8.deSpec).exact coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes) (fun _ _ => trivial)

theorem tls_vec.TlsByteVecU16.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteVecU16) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst tls_vec.TlsByteVecU16.Insts.Tls_codecSerialize.SizeInst
      tls_vec.TlsByteVecU16.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsByteVecU16.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (tls_vec.TlsByteVecU16.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem tls_vec.TlsByteVecU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU16.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.TlsByteVecU16.serDetached self_) (fun _ _ => trivial)

theorem Shared0TlsByteVecU16.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteVecU16) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0TlsByteVecU16.Insts.Tls_codecSerialize.SizeInst
      Shared0TlsByteVecU16.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsByteVecU16.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (Shared0TlsByteVecU16.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0TlsByteVecU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0TlsByteVecU16.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (Shared0TlsByteVecU16.serDetached self_) (fun _ _ => trivial)

theorem tls_vec.TlsByteVecU16.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => tls_vec.TlsByteVecU16.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.TlsByteVecU16.deSpec _ allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem tls_vec.TlsByteVecU16.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default tls_vec.TlsByteVecU16.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono ((tls_vec.TlsByteVecU16.deSpec).exact coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes) (fun _ _ => trivial)

theorem tls_vec.TlsByteVecU24.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteVecU24) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst tls_vec.TlsByteVecU24.Insts.Tls_codecSerialize.SizeInst
      tls_vec.TlsByteVecU24.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsByteVecU24.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (tls_vec.TlsByteVecU24.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem tls_vec.TlsByteVecU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU24.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.TlsByteVecU24.serDetached self_) (fun _ _ => trivial)

theorem Shared0TlsByteVecU24.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteVecU24) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0TlsByteVecU24.Insts.Tls_codecSerialize.SizeInst
      Shared0TlsByteVecU24.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsByteVecU24.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (Shared0TlsByteVecU24.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0TlsByteVecU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0TlsByteVecU24.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (Shared0TlsByteVecU24.serDetached self_) (fun _ _ => trivial)

theorem tls_vec.TlsByteVecU24.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => tls_vec.TlsByteVecU24.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.TlsByteVecU24.deSpec _ allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem tls_vec.TlsByteVecU24.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default tls_vec.TlsByteVecU24.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono ((tls_vec.TlsByteVecU24.deSpec).exact coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes) (fun _ _ => trivial)

theorem tls_vec.TlsByteVecU32.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteVecU32) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst tls_vec.TlsByteVecU32.Insts.Tls_codecSerialize.SizeInst
      tls_vec.TlsByteVecU32.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsByteVecU32.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (tls_vec.TlsByteVecU32.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem tls_vec.TlsByteVecU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU32.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.TlsByteVecU32.serDetached self_) (fun _ _ => trivial)

theorem Shared0TlsByteVecU32.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteVecU32) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0TlsByteVecU32.Insts.Tls_codecSerialize.SizeInst
      Shared0TlsByteVecU32.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsByteVecU32.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (Shared0TlsByteVecU32.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0TlsByteVecU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0TlsByteVecU32.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (Shared0TlsByteVecU32.serDetached self_) (fun _ _ => trivial)

theorem tls_vec.TlsByteVecU32.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => tls_vec.TlsByteVecU32.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.TlsByteVecU32.deSpec _ allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem tls_vec.TlsByteVecU32.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default tls_vec.TlsByteVecU32.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono ((tls_vec.TlsByteVecU32.deSpec).exact coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes) (fun _ _ => trivial)

/-! ### tls_vec: SecretTlsVecU* -/

theorem tls_vec.SecretTlsVecU8.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.SecretTlsVecU8 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (tls_vec.SecretTlsVecU8.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst
      (tls_vec.SecretTlsVecU8.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.SecretTlsVecU8.Insts.Tls_codecSerialize.tls_serialize zeroizeZeroizeInst SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (tls_vec.SecretTlsVecU8.serSpec zeroizeZeroizeInst SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem tls_vec.SecretTlsVecU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.SecretTlsVecU8 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.SecretTlsVecU8.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.SecretTlsVecU8.serDetached zeroizeZeroizeInst SerializeInstLawful self_) (fun _ _ => trivial)

theorem Shared0SecretTlsVecU8.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.SecretTlsVecU8 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Shared0SecretTlsVecU8.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst
      (Shared0SecretTlsVecU8.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0SecretTlsVecU8.Insts.Tls_codecSerialize.tls_serialize zeroizeZeroizeInst SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (Shared0SecretTlsVecU8.serSpec zeroizeZeroizeInst SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0SecretTlsVecU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.SecretTlsVecU8 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0SecretTlsVecU8.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (Shared0SecretTlsVecU8.serDetached zeroizeZeroizeInst SerializeInstLawful self_) (fun _ _ => trivial)

theorem tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeInst :
  Deserialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserialize.tls_deserialize zeroizeZeroizeInst DeserializeInst allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.SecretTlsVecU8.deSpec zeroizeZeroizeInst DeserializeInstLawful _ allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeInst :
  Deserialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default (tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserialize zeroizeZeroizeInst DeserializeInst) coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono ((tls_vec.SecretTlsVecU8.deSpec zeroizeZeroizeInst DeserializeInstLawful).exact coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes) (fun _ _ => trivial)

theorem tls_vec.SecretTlsVecU16.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.SecretTlsVecU16 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (tls_vec.SecretTlsVecU16.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst
      (tls_vec.SecretTlsVecU16.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.SecretTlsVecU16.Insts.Tls_codecSerialize.tls_serialize zeroizeZeroizeInst SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (tls_vec.SecretTlsVecU16.serSpec zeroizeZeroizeInst SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem tls_vec.SecretTlsVecU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.SecretTlsVecU16 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.SecretTlsVecU16.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.SecretTlsVecU16.serDetached zeroizeZeroizeInst SerializeInstLawful self_) (fun _ _ => trivial)

theorem Shared0SecretTlsVecU16.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.SecretTlsVecU16 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Shared0SecretTlsVecU16.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst
      (Shared0SecretTlsVecU16.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0SecretTlsVecU16.Insts.Tls_codecSerialize.tls_serialize zeroizeZeroizeInst SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (Shared0SecretTlsVecU16.serSpec zeroizeZeroizeInst SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0SecretTlsVecU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.SecretTlsVecU16 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0SecretTlsVecU16.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (Shared0SecretTlsVecU16.serDetached zeroizeZeroizeInst SerializeInstLawful self_) (fun _ _ => trivial)

theorem tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeInst :
  Deserialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserialize.tls_deserialize zeroizeZeroizeInst DeserializeInst allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.SecretTlsVecU16.deSpec zeroizeZeroizeInst DeserializeInstLawful _ allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeInst :
  Deserialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default (tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserialize zeroizeZeroizeInst DeserializeInst) coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono ((tls_vec.SecretTlsVecU16.deSpec zeroizeZeroizeInst DeserializeInstLawful).exact coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes) (fun _ _ => trivial)

theorem tls_vec.SecretTlsVecU24.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.SecretTlsVecU24 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (tls_vec.SecretTlsVecU24.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst
      (tls_vec.SecretTlsVecU24.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.SecretTlsVecU24.Insts.Tls_codecSerialize.tls_serialize zeroizeZeroizeInst SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (tls_vec.SecretTlsVecU24.serSpec zeroizeZeroizeInst SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem tls_vec.SecretTlsVecU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.SecretTlsVecU24 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.SecretTlsVecU24.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.SecretTlsVecU24.serDetached zeroizeZeroizeInst SerializeInstLawful self_) (fun _ _ => trivial)

theorem Shared0SecretTlsVecU24.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.SecretTlsVecU24 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Shared0SecretTlsVecU24.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst
      (Shared0SecretTlsVecU24.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0SecretTlsVecU24.Insts.Tls_codecSerialize.tls_serialize zeroizeZeroizeInst SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (Shared0SecretTlsVecU24.serSpec zeroizeZeroizeInst SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0SecretTlsVecU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.SecretTlsVecU24 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0SecretTlsVecU24.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (Shared0SecretTlsVecU24.serDetached zeroizeZeroizeInst SerializeInstLawful self_) (fun _ _ => trivial)

theorem tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeInst :
  Deserialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserialize.tls_deserialize zeroizeZeroizeInst DeserializeInst allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.SecretTlsVecU24.deSpec zeroizeZeroizeInst DeserializeInstLawful _ allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeInst :
  Deserialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default (tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserialize zeroizeZeroizeInst DeserializeInst) coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono ((tls_vec.SecretTlsVecU24.deSpec zeroizeZeroizeInst DeserializeInstLawful).exact coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes) (fun _ _ => trivial)

theorem tls_vec.SecretTlsVecU32.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.SecretTlsVecU32 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (tls_vec.SecretTlsVecU32.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst
      (tls_vec.SecretTlsVecU32.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.SecretTlsVecU32.Insts.Tls_codecSerialize.tls_serialize zeroizeZeroizeInst SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (tls_vec.SecretTlsVecU32.serSpec zeroizeZeroizeInst SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem tls_vec.SecretTlsVecU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.SecretTlsVecU32 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.SecretTlsVecU32.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.SecretTlsVecU32.serDetached zeroizeZeroizeInst SerializeInstLawful self_) (fun _ _ => trivial)

theorem Shared0SecretTlsVecU32.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.SecretTlsVecU32 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Shared0SecretTlsVecU32.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst
      (Shared0SecretTlsVecU32.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0SecretTlsVecU32.Insts.Tls_codecSerialize.tls_serialize zeroizeZeroizeInst SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (Shared0SecretTlsVecU32.serSpec zeroizeZeroizeInst SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0SecretTlsVecU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.SecretTlsVecU32 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0SecretTlsVecU32.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (Shared0SecretTlsVecU32.serDetached zeroizeZeroizeInst SerializeInstLawful self_) (fun _ _ => trivial)

theorem tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeInst :
  Deserialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserialize.tls_deserialize zeroizeZeroizeInst DeserializeInst allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.SecretTlsVecU32.deSpec zeroizeZeroizeInst DeserializeInstLawful _ allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeInst :
  Deserialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default (tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserialize zeroizeZeroizeInst DeserializeInst) coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono ((tls_vec.SecretTlsVecU32.deSpec zeroizeZeroizeInst DeserializeInstLawful).exact coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes) (fun _ _ => trivial)

/-! ### tls_vec: TlsByteSliceU* -/

theorem Shared0TlsByteSliceU8.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteSliceU8) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0TlsByteSliceU8.Insts.Tls_codecSerialize.SizeInst
      Shared0TlsByteSliceU8.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsByteSliceU8.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (Shared0TlsByteSliceU8.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0TlsByteSliceU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : tls_vec.TlsByteSliceU8) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0TlsByteSliceU8.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (Shared0TlsByteSliceU8.serDetached self_) (fun _ _ => trivial)

theorem tls_vec.TlsByteSliceU8.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteSliceU8) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst tls_vec.TlsByteSliceU8.Insts.Tls_codecSerialize.SizeInst
      tls_vec.TlsByteSliceU8.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsByteSliceU8.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (tls_vec.TlsByteSliceU8.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem tls_vec.TlsByteSliceU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : tls_vec.TlsByteSliceU8) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteSliceU8.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.TlsByteSliceU8.serDetached self_) (fun _ _ => trivial)

theorem Shared0TlsByteSliceU16.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteSliceU16) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0TlsByteSliceU16.Insts.Tls_codecSerialize.SizeInst
      Shared0TlsByteSliceU16.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsByteSliceU16.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (Shared0TlsByteSliceU16.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0TlsByteSliceU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : tls_vec.TlsByteSliceU16) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0TlsByteSliceU16.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (Shared0TlsByteSliceU16.serDetached self_) (fun _ _ => trivial)

theorem tls_vec.TlsByteSliceU16.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteSliceU16) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst tls_vec.TlsByteSliceU16.Insts.Tls_codecSerialize.SizeInst
      tls_vec.TlsByteSliceU16.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsByteSliceU16.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (tls_vec.TlsByteSliceU16.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem tls_vec.TlsByteSliceU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : tls_vec.TlsByteSliceU16) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteSliceU16.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.TlsByteSliceU16.serDetached self_) (fun _ _ => trivial)

theorem Shared0TlsByteSliceU24.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteSliceU24) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0TlsByteSliceU24.Insts.Tls_codecSerialize.SizeInst
      Shared0TlsByteSliceU24.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsByteSliceU24.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (Shared0TlsByteSliceU24.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0TlsByteSliceU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : tls_vec.TlsByteSliceU24) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0TlsByteSliceU24.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (Shared0TlsByteSliceU24.serDetached self_) (fun _ _ => trivial)

theorem tls_vec.TlsByteSliceU24.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteSliceU24) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst tls_vec.TlsByteSliceU24.Insts.Tls_codecSerialize.SizeInst
      tls_vec.TlsByteSliceU24.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsByteSliceU24.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (tls_vec.TlsByteSliceU24.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem tls_vec.TlsByteSliceU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : tls_vec.TlsByteSliceU24) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteSliceU24.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.TlsByteSliceU24.serDetached self_) (fun _ _ => trivial)

theorem Shared0TlsByteSliceU32.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteSliceU32) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0TlsByteSliceU32.Insts.Tls_codecSerialize.SizeInst
      Shared0TlsByteSliceU32.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsByteSliceU32.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (Shared0TlsByteSliceU32.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0TlsByteSliceU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : tls_vec.TlsByteSliceU32) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0TlsByteSliceU32.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (Shared0TlsByteSliceU32.serDetached self_) (fun _ _ => trivial)

theorem tls_vec.TlsByteSliceU32.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteSliceU32) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst tls_vec.TlsByteSliceU32.Insts.Tls_codecSerialize.SizeInst
      tls_vec.TlsByteSliceU32.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsByteSliceU32.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (tls_vec.TlsByteSliceU32.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem tls_vec.TlsByteSliceU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : tls_vec.TlsByteSliceU32) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteSliceU32.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.TlsByteSliceU32.serDetached self_) (fun _ _ => trivial)

/-! ### tls_vec: TlsSliceU* -/

theorem Shared0TlsSliceU8.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsSliceU8 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Shared0TlsSliceU8.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (Shared0TlsSliceU8.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsSliceU8.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (Shared0TlsSliceU8.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0TlsSliceU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsSliceU8 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0TlsSliceU8.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (Shared0TlsSliceU8.serDetached SerializeInstLawful self_) (fun _ _ => trivial)

theorem tls_vec.TlsSliceU8.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsSliceU8 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (tls_vec.TlsSliceU8.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (tls_vec.TlsSliceU8.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsSliceU8.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (tls_vec.TlsSliceU8.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem tls_vec.TlsSliceU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsSliceU8 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsSliceU8.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.TlsSliceU8.serDetached SerializeInstLawful self_) (fun _ _ => trivial)

theorem Shared0TlsSliceU16.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsSliceU16 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Shared0TlsSliceU16.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (Shared0TlsSliceU16.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsSliceU16.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (Shared0TlsSliceU16.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0TlsSliceU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsSliceU16 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0TlsSliceU16.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (Shared0TlsSliceU16.serDetached SerializeInstLawful self_) (fun _ _ => trivial)

theorem tls_vec.TlsSliceU16.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsSliceU16 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (tls_vec.TlsSliceU16.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (tls_vec.TlsSliceU16.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsSliceU16.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (tls_vec.TlsSliceU16.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem tls_vec.TlsSliceU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsSliceU16 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsSliceU16.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.TlsSliceU16.serDetached SerializeInstLawful self_) (fun _ _ => trivial)

theorem Shared0TlsSliceU24.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsSliceU24 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Shared0TlsSliceU24.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (Shared0TlsSliceU24.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsSliceU24.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (Shared0TlsSliceU24.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0TlsSliceU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsSliceU24 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0TlsSliceU24.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (Shared0TlsSliceU24.serDetached SerializeInstLawful self_) (fun _ _ => trivial)

theorem tls_vec.TlsSliceU24.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsSliceU24 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (tls_vec.TlsSliceU24.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (tls_vec.TlsSliceU24.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsSliceU24.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (tls_vec.TlsSliceU24.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem tls_vec.TlsSliceU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsSliceU24 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsSliceU24.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.TlsSliceU24.serDetached SerializeInstLawful self_) (fun _ _ => trivial)

theorem Shared0TlsSliceU32.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsSliceU32 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Shared0TlsSliceU32.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (Shared0TlsSliceU32.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsSliceU32.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (Shared0TlsSliceU32.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem Shared0TlsSliceU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsSliceU32 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0TlsSliceU32.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (Shared0TlsSliceU32.serDetached SerializeInstLawful self_) (fun _ _ => trivial)

theorem tls_vec.TlsSliceU32.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsSliceU32 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (tls_vec.TlsSliceU32.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (tls_vec.TlsSliceU32.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsSliceU32.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (tls_vec.TlsSliceU32.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem tls_vec.TlsSliceU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsSliceU32 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsSliceU32.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (tls_vec.TlsSliceU32.serDetached SerializeInstLawful self_) (fun _ _ => trivial)

/-! ### varint -/

theorem varint.TlsVarInt.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => varint.TlsVarInt.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono ((varint.deSpec) _ allocioreadReadInst allocioreadReadInstLawful bytes) (fun _ _ => trivial)

theorem varint.TlsVarInt.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default varint.TlsVarInt.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (DeSpec.exact (varint.deSpec) coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes) (fun _ _ => trivial)

theorem varint.TlsVarInt.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : varint.TlsVarInt) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst varint.TlsVarInt.Insts.Tls_codecSerialize.SizeInst
      varint.TlsVarInt.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => varint.TlsVarInt.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono ((varint.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre) (fun _ _ => trivial)

theorem varint.TlsVarInt.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom (self_ : varint.TlsVarInt) :
  ⦃ ⌜ True ⌝ ⦄
    varint.TlsVarInt.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (SerSpec.detached (varint.serSpec self_) (ContentLength.size_ex self_)) (fun _ _ => trivial)


/-! ## 2d. Per-impl `Lawful`: core / third-party traits

Structures of `Assumptions/MissingCoreModels.lean`: no-failure fields (`Clone`, `PartialEq`, `From`, `TryFrom`, `Default`, `Borrow`, `AsRef`) and `Eq.eq_spec` (`eq` decides `=`); the other core traits have no field. -/

/-! ### core.convert.From -/

theorem Error.Insts.CoreConvertFromError.from_spec.panic_freedom (x : core.io.error.Error) :
  ⦃ ⌜ True ⌝ ⦄ Error.Insts.CoreConvertFromError.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  unfold Error.Insts.CoreConvertFromError.from
  mvcgen [core.io.error.Error.kind]

theorem Usize.Insts.CoreConvertFromU24.from_spec.panic_freedom (x : U24) :
  ⦃ ⌜ True ⌝ ⦄ Usize.Insts.CoreConvertFromU24.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact Usize.Insts.CoreConvertFromU24.from.spec.panic_freedom x

theorem Error.Insts.CoreConvertFromTryFromSliceError.from_spec.panic_freedom (x : core.array.TryFromSliceError) :
  ⦃ ⌜ True ⌝ ⦄ Error.Insts.CoreConvertFromTryFromSliceError.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Error.Insts.CoreConvertFromTryFromSliceError.from]

theorem Error.Insts.CoreConvertFromTryFromIntError.from_spec.panic_freedom (x : core.num.error.TryFromIntError) :
  ⦃ ⌜ True ⌝ ⦄ Error.Insts.CoreConvertFromTryFromIntError.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Error.Insts.CoreConvertFromTryFromIntError.from]

theorem quic_vec.VLBytes.Insts.CoreConvertFromVecU8.from_spec.panic_freedom (x : (alloc.vec.Vec Std.U8)) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.VLBytes.Insts.CoreConvertFromVecU8.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [quic_vec.VLBytes.Insts.CoreConvertFromVecU8.from]

theorem quic_vec.VLBytes.Insts.CoreConvertFromShared0SliceU8.from_spec.panic_freedom (x : (Slice Std.U8)) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.VLBytes.Insts.CoreConvertFromShared0SliceU8.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [quic_vec.VLBytes.Insts.CoreConvertFromShared0SliceU8.from]

theorem quic_vec.VLBytes.Insts.CoreConvertFromShared0ArrayU8N.from_spec.panic_freedom (N : Std.Usize) (x : (Array Std.U8 N)) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.VLBytes.Insts.CoreConvertFromShared0ArrayU8N.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [quic_vec.VLBytes.Insts.CoreConvertFromShared0ArrayU8N.from]

theorem alloc.vec.VecU8.Insts.CoreConvertFromVLBytes.from_spec.panic_freedom (x : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄ alloc.vec.VecU8.Insts.CoreConvertFromVLBytes.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [alloc.vec.VecU8.Insts.CoreConvertFromVLBytes.from]

theorem quic_vec.VLByteVec.Insts.CoreConvertFromVecU8.from_spec.panic_freedom (x : (alloc.vec.Vec Std.U8)) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.VLByteVec.Insts.CoreConvertFromVecU8.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [quic_vec.VLByteVec.Insts.CoreConvertFromVecU8.from]

theorem quic_vec.VLByteVec.Insts.CoreConvertFromShared0SliceU8.from_spec.panic_freedom (x : (Slice Std.U8)) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.VLByteVec.Insts.CoreConvertFromShared0SliceU8.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [quic_vec.VLByteVec.Insts.CoreConvertFromShared0SliceU8.from]

theorem quic_vec.VLByteVec.Insts.CoreConvertFromShared0ArrayU8N.from_spec.panic_freedom (N : Std.Usize) (x : (Array Std.U8 N)) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.VLByteVec.Insts.CoreConvertFromShared0ArrayU8N.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [quic_vec.VLByteVec.Insts.CoreConvertFromShared0ArrayU8N.from]

theorem alloc.vec.VecU8.Insts.CoreConvertFromVLByteVec.from_spec.panic_freedom (x : quic_vec.VLByteVec) :
  ⦃ ⌜ True ⌝ ⦄ alloc.vec.VecU8.Insts.CoreConvertFromVLByteVec.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [alloc.vec.VecU8.Insts.CoreConvertFromVLByteVec.from]

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.CoreConvertFromVecU8.from_spec.panic_freedom (x : (alloc.vec.Vec Std.U8)) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.secret_bytes.SecretVLBytes.Insts.CoreConvertFromVecU8.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact quic_vec.VLBytes.Insts.CoreConvertFromVecU8.from_spec.panic_freedom x

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.CoreConvertFromShared0SliceU8.from_spec.panic_freedom (x : (Slice Std.U8)) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.secret_bytes.SecretVLBytes.Insts.CoreConvertFromShared0SliceU8.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact quic_vec.VLBytes.Insts.CoreConvertFromShared0SliceU8.from_spec.panic_freedom x

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.CoreConvertFromShared0ArrayU8N.from_spec.panic_freedom (N : Std.Usize) (x : (Array Std.U8 N)) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.secret_bytes.SecretVLBytes.Insts.CoreConvertFromShared0ArrayU8N.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact quic_vec.VLBytes.Insts.CoreConvertFromShared0ArrayU8N.from_spec.panic_freedom N x

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreConvertFromVecU8.from_spec.panic_freedom (x : (alloc.vec.Vec Std.U8)) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreConvertFromVecU8.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact quic_vec.VLByteVec.Insts.CoreConvertFromVecU8.from_spec.panic_freedom x

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreConvertFromShared0SliceU8.from_spec.panic_freedom (x : (Slice Std.U8)) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreConvertFromShared0SliceU8.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact quic_vec.VLByteVec.Insts.CoreConvertFromShared0SliceU8.from_spec.panic_freedom x

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreConvertFromShared0ArrayU8N.from_spec.panic_freedom (N : Std.Usize) (x : (Array Std.U8 N)) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreConvertFromShared0ArrayU8N.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact quic_vec.VLByteVec.Insts.CoreConvertFromShared0ArrayU8N.from_spec.panic_freedom N x

theorem tls_vec.TlsVecU8.Insts.CoreConvertFromVec.from_spec.panic_freedom (T : Type _) (x : (alloc.vec.Vec T)) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsVecU8.Insts.CoreConvertFromVec.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU8.Insts.CoreConvertFromVec.from]

theorem tls_vec.TlsVecU8.Insts.CoreConvertFromShared0Slice.from_spec.panic_freedom {T : Type _} (corecloneCloneInst : core.clone.Clone T)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) (x : (Slice T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU8.Insts.CoreConvertFromShared0Slice.from corecloneCloneInst) x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hc := alloc.slice.Slice.to_vec_len corecloneCloneInst corecloneCloneInstLawful.clone_spec x
  mvcgen [tls_vec.TlsVecU8.Insts.CoreConvertFromShared0Slice.from, tls_vec.TlsVecU8.from_slice, hc]

theorem alloc.vec.Vec.Insts.CoreConvertFromTlsVecU8.from_spec.panic_freedom (T : Type _) (x : (tls_vec.TlsVecU8 T)) :
  ⦃ ⌜ True ⌝ ⦄ alloc.vec.Vec.Insts.CoreConvertFromTlsVecU8.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [alloc.vec.Vec.Insts.CoreConvertFromTlsVecU8.from]

theorem tls_vec.TlsVecU16.Insts.CoreConvertFromVec.from_spec.panic_freedom (T : Type _) (x : (alloc.vec.Vec T)) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsVecU16.Insts.CoreConvertFromVec.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU16.Insts.CoreConvertFromVec.from]

theorem tls_vec.TlsVecU16.Insts.CoreConvertFromShared0Slice.from_spec.panic_freedom {T : Type _} (corecloneCloneInst : core.clone.Clone T)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) (x : (Slice T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU16.Insts.CoreConvertFromShared0Slice.from corecloneCloneInst) x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hc := alloc.slice.Slice.to_vec_len corecloneCloneInst corecloneCloneInstLawful.clone_spec x
  mvcgen [tls_vec.TlsVecU16.Insts.CoreConvertFromShared0Slice.from, tls_vec.TlsVecU16.from_slice, hc]

theorem alloc.vec.Vec.Insts.CoreConvertFromTlsVecU16.from_spec.panic_freedom (T : Type _) (x : (tls_vec.TlsVecU16 T)) :
  ⦃ ⌜ True ⌝ ⦄ alloc.vec.Vec.Insts.CoreConvertFromTlsVecU16.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [alloc.vec.Vec.Insts.CoreConvertFromTlsVecU16.from]

theorem tls_vec.TlsVecU24.Insts.CoreConvertFromVec.from_spec.panic_freedom (T : Type _) (x : (alloc.vec.Vec T)) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsVecU24.Insts.CoreConvertFromVec.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU24.Insts.CoreConvertFromVec.from]

theorem tls_vec.TlsVecU24.Insts.CoreConvertFromShared0Slice.from_spec.panic_freedom {T : Type _} (corecloneCloneInst : core.clone.Clone T)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) (x : (Slice T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU24.Insts.CoreConvertFromShared0Slice.from corecloneCloneInst) x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hc := alloc.slice.Slice.to_vec_len corecloneCloneInst corecloneCloneInstLawful.clone_spec x
  mvcgen [tls_vec.TlsVecU24.Insts.CoreConvertFromShared0Slice.from, tls_vec.TlsVecU24.from_slice, hc]

theorem alloc.vec.Vec.Insts.CoreConvertFromTlsVecU24.from_spec.panic_freedom (T : Type _) (x : (tls_vec.TlsVecU24 T)) :
  ⦃ ⌜ True ⌝ ⦄ alloc.vec.Vec.Insts.CoreConvertFromTlsVecU24.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [alloc.vec.Vec.Insts.CoreConvertFromTlsVecU24.from]

theorem tls_vec.TlsVecU32.Insts.CoreConvertFromVec.from_spec.panic_freedom (T : Type _) (x : (alloc.vec.Vec T)) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsVecU32.Insts.CoreConvertFromVec.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU32.Insts.CoreConvertFromVec.from]

theorem tls_vec.TlsVecU32.Insts.CoreConvertFromShared0Slice.from_spec.panic_freedom {T : Type _} (corecloneCloneInst : core.clone.Clone T)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) (x : (Slice T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU32.Insts.CoreConvertFromShared0Slice.from corecloneCloneInst) x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hc := alloc.slice.Slice.to_vec_len corecloneCloneInst corecloneCloneInstLawful.clone_spec x
  mvcgen [tls_vec.TlsVecU32.Insts.CoreConvertFromShared0Slice.from, tls_vec.TlsVecU32.from_slice, hc]

theorem alloc.vec.Vec.Insts.CoreConvertFromTlsVecU32.from_spec.panic_freedom (T : Type _) (x : (tls_vec.TlsVecU32 T)) :
  ⦃ ⌜ True ⌝ ⦄ alloc.vec.Vec.Insts.CoreConvertFromTlsVecU32.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [alloc.vec.Vec.Insts.CoreConvertFromTlsVecU32.from]

theorem tls_vec.TlsByteVecU8.Insts.CoreConvertFromVecU8.from_spec.panic_freedom (x : (alloc.vec.Vec Std.U8)) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU8.Insts.CoreConvertFromVecU8.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU8.Insts.CoreConvertFromVecU8.from]

theorem tls_vec.TlsByteVecU8.Insts.CoreConvertFromShared0SliceU8.from_spec.panic_freedom (x : (Slice Std.U8)) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU8.Insts.CoreConvertFromShared0SliceU8.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU8.Insts.CoreConvertFromShared0SliceU8.from, tls_vec.TlsByteVecU8.from_slice]

theorem alloc.vec.VecU8.Insts.CoreConvertFromTlsByteVecU8.from_spec.panic_freedom (x : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄ alloc.vec.VecU8.Insts.CoreConvertFromTlsByteVecU8.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [alloc.vec.VecU8.Insts.CoreConvertFromTlsByteVecU8.from]

theorem tls_vec.TlsByteVecU16.Insts.CoreConvertFromVecU8.from_spec.panic_freedom (x : (alloc.vec.Vec Std.U8)) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU16.Insts.CoreConvertFromVecU8.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU16.Insts.CoreConvertFromVecU8.from]

theorem tls_vec.TlsByteVecU16.Insts.CoreConvertFromShared0SliceU8.from_spec.panic_freedom (x : (Slice Std.U8)) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU16.Insts.CoreConvertFromShared0SliceU8.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU16.Insts.CoreConvertFromShared0SliceU8.from, tls_vec.TlsByteVecU16.from_slice]

theorem alloc.vec.VecU8.Insts.CoreConvertFromTlsByteVecU16.from_spec.panic_freedom (x : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄ alloc.vec.VecU8.Insts.CoreConvertFromTlsByteVecU16.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [alloc.vec.VecU8.Insts.CoreConvertFromTlsByteVecU16.from]

theorem tls_vec.TlsByteVecU24.Insts.CoreConvertFromVecU8.from_spec.panic_freedom (x : (alloc.vec.Vec Std.U8)) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU24.Insts.CoreConvertFromVecU8.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU24.Insts.CoreConvertFromVecU8.from]

theorem tls_vec.TlsByteVecU24.Insts.CoreConvertFromShared0SliceU8.from_spec.panic_freedom (x : (Slice Std.U8)) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU24.Insts.CoreConvertFromShared0SliceU8.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU24.Insts.CoreConvertFromShared0SliceU8.from, tls_vec.TlsByteVecU24.from_slice]

theorem alloc.vec.VecU8.Insts.CoreConvertFromTlsByteVecU24.from_spec.panic_freedom (x : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄ alloc.vec.VecU8.Insts.CoreConvertFromTlsByteVecU24.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [alloc.vec.VecU8.Insts.CoreConvertFromTlsByteVecU24.from]

theorem tls_vec.TlsByteVecU32.Insts.CoreConvertFromVecU8.from_spec.panic_freedom (x : (alloc.vec.Vec Std.U8)) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU32.Insts.CoreConvertFromVecU8.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU32.Insts.CoreConvertFromVecU8.from]

theorem tls_vec.TlsByteVecU32.Insts.CoreConvertFromShared0SliceU8.from_spec.panic_freedom (x : (Slice Std.U8)) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU32.Insts.CoreConvertFromShared0SliceU8.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU32.Insts.CoreConvertFromShared0SliceU8.from, tls_vec.TlsByteVecU32.from_slice]

theorem alloc.vec.VecU8.Insts.CoreConvertFromTlsByteVecU32.from_spec.panic_freedom (x : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄ alloc.vec.VecU8.Insts.CoreConvertFromTlsByteVecU32.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [alloc.vec.VecU8.Insts.CoreConvertFromTlsByteVecU32.from]

theorem tls_vec.SecretTlsVecU8.Insts.CoreConvertFromVec.from_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) (x : (alloc.vec.Vec T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU8.Insts.CoreConvertFromVec.from zeroizeZeroizeInst) x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU8.Insts.CoreConvertFromVec.from]

theorem tls_vec.SecretTlsVecU8.Insts.CoreConvertFromShared0Slice.from_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecloneCloneInst :
  core.clone.Clone T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) (x : (Slice T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU8.Insts.CoreConvertFromShared0Slice.from zeroizeZeroizeInst corecloneCloneInst) x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hc := alloc.slice.Slice.to_vec_len corecloneCloneInst corecloneCloneInstLawful.clone_spec x
  mvcgen [tls_vec.SecretTlsVecU8.Insts.CoreConvertFromShared0Slice.from, tls_vec.SecretTlsVecU8.from_slice, hc]

theorem alloc.vec.Vec.Insts.CoreConvertFromSecretTlsVecU8.from_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) (x : (tls_vec.SecretTlsVecU8 T)) :
  ⦃ ⌜ True ⌝ ⦄ (alloc.vec.Vec.Insts.CoreConvertFromSecretTlsVecU8.from zeroizeZeroizeInst) x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [alloc.vec.Vec.Insts.CoreConvertFromSecretTlsVecU8.from]

theorem tls_vec.SecretTlsVecU16.Insts.CoreConvertFromVec.from_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) (x : (alloc.vec.Vec T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU16.Insts.CoreConvertFromVec.from zeroizeZeroizeInst) x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU16.Insts.CoreConvertFromVec.from]

theorem tls_vec.SecretTlsVecU16.Insts.CoreConvertFromShared0Slice.from_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecloneCloneInst :
  core.clone.Clone T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) (x : (Slice T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU16.Insts.CoreConvertFromShared0Slice.from zeroizeZeroizeInst corecloneCloneInst) x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hc := alloc.slice.Slice.to_vec_len corecloneCloneInst corecloneCloneInstLawful.clone_spec x
  mvcgen [tls_vec.SecretTlsVecU16.Insts.CoreConvertFromShared0Slice.from, tls_vec.SecretTlsVecU16.from_slice, hc]

theorem alloc.vec.Vec.Insts.CoreConvertFromSecretTlsVecU16.from_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) (x : (tls_vec.SecretTlsVecU16 T)) :
  ⦃ ⌜ True ⌝ ⦄ (alloc.vec.Vec.Insts.CoreConvertFromSecretTlsVecU16.from zeroizeZeroizeInst) x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [alloc.vec.Vec.Insts.CoreConvertFromSecretTlsVecU16.from]

theorem tls_vec.SecretTlsVecU24.Insts.CoreConvertFromVec.from_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) (x : (alloc.vec.Vec T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU24.Insts.CoreConvertFromVec.from zeroizeZeroizeInst) x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU24.Insts.CoreConvertFromVec.from]

theorem tls_vec.SecretTlsVecU24.Insts.CoreConvertFromShared0Slice.from_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecloneCloneInst :
  core.clone.Clone T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) (x : (Slice T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU24.Insts.CoreConvertFromShared0Slice.from zeroizeZeroizeInst corecloneCloneInst) x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hc := alloc.slice.Slice.to_vec_len corecloneCloneInst corecloneCloneInstLawful.clone_spec x
  mvcgen [tls_vec.SecretTlsVecU24.Insts.CoreConvertFromShared0Slice.from, tls_vec.SecretTlsVecU24.from_slice, hc]

theorem alloc.vec.Vec.Insts.CoreConvertFromSecretTlsVecU24.from_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) (x : (tls_vec.SecretTlsVecU24 T)) :
  ⦃ ⌜ True ⌝ ⦄ (alloc.vec.Vec.Insts.CoreConvertFromSecretTlsVecU24.from zeroizeZeroizeInst) x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [alloc.vec.Vec.Insts.CoreConvertFromSecretTlsVecU24.from]

theorem tls_vec.SecretTlsVecU32.Insts.CoreConvertFromVec.from_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) (x : (alloc.vec.Vec T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU32.Insts.CoreConvertFromVec.from zeroizeZeroizeInst) x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU32.Insts.CoreConvertFromVec.from]

theorem tls_vec.SecretTlsVecU32.Insts.CoreConvertFromShared0Slice.from_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecloneCloneInst :
  core.clone.Clone T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) (x : (Slice T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU32.Insts.CoreConvertFromShared0Slice.from zeroizeZeroizeInst corecloneCloneInst) x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hc := alloc.slice.Slice.to_vec_len corecloneCloneInst corecloneCloneInstLawful.clone_spec x
  mvcgen [tls_vec.SecretTlsVecU32.Insts.CoreConvertFromShared0Slice.from, tls_vec.SecretTlsVecU32.from_slice, hc]

theorem alloc.vec.Vec.Insts.CoreConvertFromSecretTlsVecU32.from_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) (x : (tls_vec.SecretTlsVecU32 T)) :
  ⦃ ⌜ True ⌝ ⦄ (alloc.vec.Vec.Insts.CoreConvertFromSecretTlsVecU32.from zeroizeZeroizeInst) x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [alloc.vec.Vec.Insts.CoreConvertFromSecretTlsVecU32.from]

theorem Error.Insts.CoreConvertFromNever.from_spec.panic_freedom (x : Never) :
  ⦃ ⌜ True ⌝ ⦄ Error.Insts.CoreConvertFromNever.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Error.Insts.CoreConvertFromNever.from]

theorem U64.Insts.CoreConvertFromTlsVarInt.from_spec.panic_freedom (x : varint.TlsVarInt) :
  ⦃ ⌜ True ⌝ ⦄ U64.Insts.CoreConvertFromTlsVarInt.from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [U64.Insts.CoreConvertFromTlsVarInt.from]

/-! ### core.cmp.PartialEq -/

theorem Error.Insts.CoreCmpPartialEqError.eq_spec.panic_freedom (x : Error) (y : Error) :
  ⦃ ⌜ True ⌝ ⦄ Error.Insts.CoreCmpPartialEqError.eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Error.Insts.CoreCmpPartialEqError.eq]

theorem Error.Insts.CoreCmpPartialEqError.ne_spec.panic_freedom (x : Error) (y : Error) :
  ⦃ ⌜ True ⌝ ⦄ Error.Insts.CoreCmpPartialEqError.ne x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [Error.Insts.CoreCmpPartialEqError, core.cmp.PartialEq.ne.default, Error.Insts.CoreCmpPartialEqError.eq]

theorem U24.Insts.CoreCmpPartialEqU24.eq_spec.panic_freedom (x : U24) (y : U24) :
  ⦃ ⌜ True ⌝ ⦄ U24.Insts.CoreCmpPartialEqU24.eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [U24.Insts.CoreCmpPartialEqU24.eq]

theorem U24.Insts.CoreCmpPartialEqU24.ne_spec.panic_freedom (x : U24) (y : U24) :
  ⦃ ⌜ True ⌝ ⦄ U24.Insts.CoreCmpPartialEqU24.ne x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [U24.Insts.CoreCmpPartialEqU24, core.cmp.PartialEq.ne.default, U24.Insts.CoreCmpPartialEqU24.eq]

theorem U24OverflowError.Insts.CoreCmpPartialEqU24OverflowError.eq_spec.panic_freedom (x : U24OverflowError) (y : U24OverflowError) :
  ⦃ ⌜ True ⌝ ⦄ U24OverflowError.Insts.CoreCmpPartialEqU24OverflowError.eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [U24OverflowError.Insts.CoreCmpPartialEqU24OverflowError.eq]

theorem U24OverflowError.Insts.CoreCmpPartialEqU24OverflowError.ne_spec.panic_freedom (x : U24OverflowError) (y : U24OverflowError) :
  ⦃ ⌜ True ⌝ ⦄ U24OverflowError.Insts.CoreCmpPartialEqU24OverflowError.ne x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [U24OverflowError.Insts.CoreCmpPartialEqU24OverflowError, core.cmp.PartialEq.ne.default,
    U24OverflowError.Insts.CoreCmpPartialEqU24OverflowError.eq]

theorem quic_vec.VLBytes.Insts.CoreCmpPartialEqVLBytes.eq_spec.panic_freedom (x : quic_vec.VLBytes) (y : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.VLBytes.Insts.CoreCmpPartialEqVLBytes.eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [quic_vec.VLBytes.Insts.CoreCmpPartialEqVLBytes.eq]

theorem quic_vec.VLBytes.Insts.CoreCmpPartialEqVLBytes.ne_spec.panic_freedom (x : quic_vec.VLBytes) (y : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.VLBytes.Insts.CoreCmpPartialEqVLBytes.ne x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [quic_vec.VLBytes.Insts.CoreCmpPartialEqVLBytes, core.cmp.PartialEq.ne.default, quic_vec.VLBytes.Insts.CoreCmpPartialEqVLBytes.eq]

theorem quic_vec.VLByteVec.Insts.CoreCmpPartialEqVLByteVec.eq_spec.panic_freedom (x : quic_vec.VLByteVec) (y : quic_vec.VLByteVec) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.VLByteVec.Insts.CoreCmpPartialEqVLByteVec.eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [quic_vec.VLByteVec.Insts.CoreCmpPartialEqVLByteVec.eq]

theorem quic_vec.VLByteVec.Insts.CoreCmpPartialEqVLByteVec.ne_spec.panic_freedom (x : quic_vec.VLByteVec) (y : quic_vec.VLByteVec) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.VLByteVec.Insts.CoreCmpPartialEqVLByteVec.ne x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [quic_vec.VLByteVec.Insts.CoreCmpPartialEqVLByteVec, core.cmp.PartialEq.ne.default, quic_vec.VLByteVec.Insts.CoreCmpPartialEqVLByteVec.eq]

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.CoreCmpPartialEqSecretVLBytes.eq_spec.panic_freedom (x : quic_vec.secret_bytes.SecretVLBytes) (y : quic_vec.secret_bytes.SecretVLBytes) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.secret_bytes.SecretVLBytes.Insts.CoreCmpPartialEqSecretVLBytes.eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact quic_vec.VLBytes.Insts.CoreCmpPartialEqVLBytes.eq_spec.panic_freedom x y

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.CoreCmpPartialEqSecretVLBytes.ne_spec.panic_freedom (x : quic_vec.secret_bytes.SecretVLBytes) (y : quic_vec.secret_bytes.SecretVLBytes) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.secret_bytes.SecretVLBytes.Insts.CoreCmpPartialEqSecretVLBytes.ne x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact quic_vec.VLBytes.Insts.CoreCmpPartialEqVLBytes.ne_spec.panic_freedom x y

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreCmpPartialEqSecretVLByteVec.eq_spec.panic_freedom (x : quic_vec.secret_byte_vec.SecretVLByteVec) (y : quic_vec.secret_byte_vec.SecretVLByteVec) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreCmpPartialEqSecretVLByteVec.eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact quic_vec.VLByteVec.Insts.CoreCmpPartialEqVLByteVec.eq_spec.panic_freedom x y

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreCmpPartialEqSecretVLByteVec.ne_spec.panic_freedom (x : quic_vec.secret_byte_vec.SecretVLByteVec) (y : quic_vec.secret_byte_vec.SecretVLByteVec) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreCmpPartialEqSecretVLByteVec.ne x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact quic_vec.VLByteVec.Insts.CoreCmpPartialEqVLByteVec.ne_spec.panic_freedom x y

theorem varint.TlsVarInt.Insts.CoreCmpPartialEqTlsVarInt.eq_spec.panic_freedom (x : varint.TlsVarInt) (y : varint.TlsVarInt) :
  ⦃ ⌜ True ⌝ ⦄ varint.TlsVarInt.Insts.CoreCmpPartialEqTlsVarInt.eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [varint.TlsVarInt.Insts.CoreCmpPartialEqTlsVarInt.eq]

theorem varint.TlsVarInt.Insts.CoreCmpPartialEqTlsVarInt.ne_spec.panic_freedom (x : varint.TlsVarInt) (y : varint.TlsVarInt) :
  ⦃ ⌜ True ⌝ ⦄ varint.TlsVarInt.Insts.CoreCmpPartialEqTlsVarInt.ne x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [varint.TlsVarInt.Insts.CoreCmpPartialEqTlsVarInt, core.cmp.PartialEq.ne.default, varint.TlsVarInt.Insts.CoreCmpPartialEqTlsVarInt.eq]

theorem tls_vec.TlsByteVecU8.Insts.CoreCmpPartialEqTlsByteVecU8.eq_spec.panic_freedom (x : tls_vec.TlsByteVecU8) (y : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU8.Insts.CoreCmpPartialEqTlsByteVecU8.eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU8.Insts.CoreCmpPartialEqTlsByteVecU8.eq]

theorem tls_vec.TlsByteVecU8.Insts.CoreCmpPartialEqTlsByteVecU8.ne_spec.panic_freedom (x : tls_vec.TlsByteVecU8) (y : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU8.Insts.CoreCmpPartialEqTlsByteVecU8.ne x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU8.Insts.CoreCmpPartialEqTlsByteVecU8, core.cmp.PartialEq.ne.default, tls_vec.TlsByteVecU8.Insts.CoreCmpPartialEqTlsByteVecU8.eq]

theorem tls_vec.TlsByteVecU16.Insts.CoreCmpPartialEqTlsByteVecU16.eq_spec.panic_freedom (x : tls_vec.TlsByteVecU16) (y : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU16.Insts.CoreCmpPartialEqTlsByteVecU16.eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU16.Insts.CoreCmpPartialEqTlsByteVecU16.eq]

theorem tls_vec.TlsByteVecU16.Insts.CoreCmpPartialEqTlsByteVecU16.ne_spec.panic_freedom (x : tls_vec.TlsByteVecU16) (y : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU16.Insts.CoreCmpPartialEqTlsByteVecU16.ne x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU16.Insts.CoreCmpPartialEqTlsByteVecU16, core.cmp.PartialEq.ne.default, tls_vec.TlsByteVecU16.Insts.CoreCmpPartialEqTlsByteVecU16.eq]

theorem tls_vec.TlsByteVecU24.Insts.CoreCmpPartialEqTlsByteVecU24.eq_spec.panic_freedom (x : tls_vec.TlsByteVecU24) (y : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU24.Insts.CoreCmpPartialEqTlsByteVecU24.eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU24.Insts.CoreCmpPartialEqTlsByteVecU24.eq]

theorem tls_vec.TlsByteVecU24.Insts.CoreCmpPartialEqTlsByteVecU24.ne_spec.panic_freedom (x : tls_vec.TlsByteVecU24) (y : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU24.Insts.CoreCmpPartialEqTlsByteVecU24.ne x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU24.Insts.CoreCmpPartialEqTlsByteVecU24, core.cmp.PartialEq.ne.default, tls_vec.TlsByteVecU24.Insts.CoreCmpPartialEqTlsByteVecU24.eq]

theorem tls_vec.TlsByteVecU32.Insts.CoreCmpPartialEqTlsByteVecU32.eq_spec.panic_freedom (x : tls_vec.TlsByteVecU32) (y : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU32.Insts.CoreCmpPartialEqTlsByteVecU32.eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU32.Insts.CoreCmpPartialEqTlsByteVecU32.eq]

theorem tls_vec.TlsByteVecU32.Insts.CoreCmpPartialEqTlsByteVecU32.ne_spec.panic_freedom (x : tls_vec.TlsByteVecU32) (y : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU32.Insts.CoreCmpPartialEqTlsByteVecU32.ne x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU32.Insts.CoreCmpPartialEqTlsByteVecU32, core.cmp.PartialEq.ne.default, tls_vec.TlsByteVecU32.Insts.CoreCmpPartialEqTlsByteVecU32.eq]

theorem tls_vec.TlsVecU8.Insts.CoreCmpPartialEqTlsVecU8.eq_spec.panic_freedom {T : Type _} (corecmpPartialEqInst : core.cmp.PartialEq T T)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) (x : (tls_vec.TlsVecU8 T)) (y : (tls_vec.TlsVecU8 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU8.Insts.CoreCmpPartialEqTlsVecU8.eq corecmpPartialEqInst) x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  unfold tls_vec.TlsVecU8.Insts.CoreCmpPartialEqTlsVecU8.eq
  exact alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_pf _ _ _ corecmpPartialEqInstLawful.eq_pf

theorem tls_vec.TlsVecU8.Insts.CoreCmpPartialEqTlsVecU8.ne_spec.panic_freedom {T : Type _} (corecmpPartialEqInst : core.cmp.PartialEq T T)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) (x : (tls_vec.TlsVecU8 T)) (y : (tls_vec.TlsVecU8 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU8.Insts.CoreCmpPartialEqTlsVecU8 corecmpPartialEqInst).ne x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hv := fun a b => alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_pf corecmpPartialEqInst a b corecmpPartialEqInstLawful.eq_pf
  mvcgen [tls_vec.TlsVecU8.Insts.CoreCmpPartialEqTlsVecU8, core.cmp.PartialEq.ne.default, tls_vec.TlsVecU8.Insts.CoreCmpPartialEqTlsVecU8.eq, hv]

theorem tls_vec.TlsVecU16.Insts.CoreCmpPartialEqTlsVecU16.eq_spec.panic_freedom {T : Type _} (corecmpPartialEqInst : core.cmp.PartialEq T T)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) (x : (tls_vec.TlsVecU16 T)) (y : (tls_vec.TlsVecU16 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU16.Insts.CoreCmpPartialEqTlsVecU16.eq corecmpPartialEqInst) x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  unfold tls_vec.TlsVecU16.Insts.CoreCmpPartialEqTlsVecU16.eq
  exact alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_pf _ _ _ corecmpPartialEqInstLawful.eq_pf

theorem tls_vec.TlsVecU16.Insts.CoreCmpPartialEqTlsVecU16.ne_spec.panic_freedom {T : Type _} (corecmpPartialEqInst : core.cmp.PartialEq T T)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) (x : (tls_vec.TlsVecU16 T)) (y : (tls_vec.TlsVecU16 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU16.Insts.CoreCmpPartialEqTlsVecU16 corecmpPartialEqInst).ne x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hv := fun a b => alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_pf corecmpPartialEqInst a b corecmpPartialEqInstLawful.eq_pf
  mvcgen [tls_vec.TlsVecU16.Insts.CoreCmpPartialEqTlsVecU16, core.cmp.PartialEq.ne.default, tls_vec.TlsVecU16.Insts.CoreCmpPartialEqTlsVecU16.eq, hv]

theorem tls_vec.TlsVecU24.Insts.CoreCmpPartialEqTlsVecU24.eq_spec.panic_freedom {T : Type _} (corecmpPartialEqInst : core.cmp.PartialEq T T)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) (x : (tls_vec.TlsVecU24 T)) (y : (tls_vec.TlsVecU24 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU24.Insts.CoreCmpPartialEqTlsVecU24.eq corecmpPartialEqInst) x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  unfold tls_vec.TlsVecU24.Insts.CoreCmpPartialEqTlsVecU24.eq
  exact alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_pf _ _ _ corecmpPartialEqInstLawful.eq_pf

theorem tls_vec.TlsVecU24.Insts.CoreCmpPartialEqTlsVecU24.ne_spec.panic_freedom {T : Type _} (corecmpPartialEqInst : core.cmp.PartialEq T T)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) (x : (tls_vec.TlsVecU24 T)) (y : (tls_vec.TlsVecU24 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU24.Insts.CoreCmpPartialEqTlsVecU24 corecmpPartialEqInst).ne x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hv := fun a b => alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_pf corecmpPartialEqInst a b corecmpPartialEqInstLawful.eq_pf
  mvcgen [tls_vec.TlsVecU24.Insts.CoreCmpPartialEqTlsVecU24, core.cmp.PartialEq.ne.default, tls_vec.TlsVecU24.Insts.CoreCmpPartialEqTlsVecU24.eq, hv]

theorem tls_vec.TlsVecU32.Insts.CoreCmpPartialEqTlsVecU32.eq_spec.panic_freedom {T : Type _} (corecmpPartialEqInst : core.cmp.PartialEq T T)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) (x : (tls_vec.TlsVecU32 T)) (y : (tls_vec.TlsVecU32 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU32.Insts.CoreCmpPartialEqTlsVecU32.eq corecmpPartialEqInst) x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  unfold tls_vec.TlsVecU32.Insts.CoreCmpPartialEqTlsVecU32.eq
  exact alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_pf _ _ _ corecmpPartialEqInstLawful.eq_pf

theorem tls_vec.TlsVecU32.Insts.CoreCmpPartialEqTlsVecU32.ne_spec.panic_freedom {T : Type _} (corecmpPartialEqInst : core.cmp.PartialEq T T)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) (x : (tls_vec.TlsVecU32 T)) (y : (tls_vec.TlsVecU32 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU32.Insts.CoreCmpPartialEqTlsVecU32 corecmpPartialEqInst).ne x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hv := fun a b => alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_pf corecmpPartialEqInst a b corecmpPartialEqInstLawful.eq_pf
  mvcgen [tls_vec.TlsVecU32.Insts.CoreCmpPartialEqTlsVecU32, core.cmp.PartialEq.ne.default, tls_vec.TlsVecU32.Insts.CoreCmpPartialEqTlsVecU32.eq, hv]

theorem tls_vec.SecretTlsVecU8.Insts.CoreCmpPartialEqSecretTlsVecU8.eq_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecmpPartialEqInst :
  core.cmp.PartialEq T T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) (x : (tls_vec.SecretTlsVecU8 T)) (y : (tls_vec.SecretTlsVecU8 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU8.Insts.CoreCmpPartialEqSecretTlsVecU8.eq zeroizeZeroizeInst corecmpPartialEqInst) x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  unfold tls_vec.SecretTlsVecU8.Insts.CoreCmpPartialEqSecretTlsVecU8.eq
  exact alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_pf _ _ _ corecmpPartialEqInstLawful.eq_pf

theorem tls_vec.SecretTlsVecU8.Insts.CoreCmpPartialEqSecretTlsVecU8.ne_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecmpPartialEqInst :
  core.cmp.PartialEq T T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) (x : (tls_vec.SecretTlsVecU8 T)) (y : (tls_vec.SecretTlsVecU8 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU8.Insts.CoreCmpPartialEqSecretTlsVecU8 zeroizeZeroizeInst corecmpPartialEqInst).ne x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hv := fun a b => alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_pf corecmpPartialEqInst a b corecmpPartialEqInstLawful.eq_pf
  mvcgen [tls_vec.SecretTlsVecU8.Insts.CoreCmpPartialEqSecretTlsVecU8, core.cmp.PartialEq.ne.default, tls_vec.SecretTlsVecU8.Insts.CoreCmpPartialEqSecretTlsVecU8.eq, hv]

theorem tls_vec.SecretTlsVecU16.Insts.CoreCmpPartialEqSecretTlsVecU16.eq_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecmpPartialEqInst :
  core.cmp.PartialEq T T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) (x : (tls_vec.SecretTlsVecU16 T)) (y : (tls_vec.SecretTlsVecU16 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU16.Insts.CoreCmpPartialEqSecretTlsVecU16.eq zeroizeZeroizeInst corecmpPartialEqInst) x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  unfold tls_vec.SecretTlsVecU16.Insts.CoreCmpPartialEqSecretTlsVecU16.eq
  exact alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_pf _ _ _ corecmpPartialEqInstLawful.eq_pf

theorem tls_vec.SecretTlsVecU16.Insts.CoreCmpPartialEqSecretTlsVecU16.ne_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecmpPartialEqInst :
  core.cmp.PartialEq T T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) (x : (tls_vec.SecretTlsVecU16 T)) (y : (tls_vec.SecretTlsVecU16 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU16.Insts.CoreCmpPartialEqSecretTlsVecU16 zeroizeZeroizeInst corecmpPartialEqInst).ne x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hv := fun a b => alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_pf corecmpPartialEqInst a b corecmpPartialEqInstLawful.eq_pf
  mvcgen [tls_vec.SecretTlsVecU16.Insts.CoreCmpPartialEqSecretTlsVecU16, core.cmp.PartialEq.ne.default, tls_vec.SecretTlsVecU16.Insts.CoreCmpPartialEqSecretTlsVecU16.eq, hv]

theorem tls_vec.SecretTlsVecU24.Insts.CoreCmpPartialEqSecretTlsVecU24.eq_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecmpPartialEqInst :
  core.cmp.PartialEq T T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) (x : (tls_vec.SecretTlsVecU24 T)) (y : (tls_vec.SecretTlsVecU24 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU24.Insts.CoreCmpPartialEqSecretTlsVecU24.eq zeroizeZeroizeInst corecmpPartialEqInst) x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  unfold tls_vec.SecretTlsVecU24.Insts.CoreCmpPartialEqSecretTlsVecU24.eq
  exact alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_pf _ _ _ corecmpPartialEqInstLawful.eq_pf

theorem tls_vec.SecretTlsVecU24.Insts.CoreCmpPartialEqSecretTlsVecU24.ne_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecmpPartialEqInst :
  core.cmp.PartialEq T T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) (x : (tls_vec.SecretTlsVecU24 T)) (y : (tls_vec.SecretTlsVecU24 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU24.Insts.CoreCmpPartialEqSecretTlsVecU24 zeroizeZeroizeInst corecmpPartialEqInst).ne x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hv := fun a b => alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_pf corecmpPartialEqInst a b corecmpPartialEqInstLawful.eq_pf
  mvcgen [tls_vec.SecretTlsVecU24.Insts.CoreCmpPartialEqSecretTlsVecU24, core.cmp.PartialEq.ne.default, tls_vec.SecretTlsVecU24.Insts.CoreCmpPartialEqSecretTlsVecU24.eq, hv]

theorem tls_vec.SecretTlsVecU32.Insts.CoreCmpPartialEqSecretTlsVecU32.eq_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecmpPartialEqInst :
  core.cmp.PartialEq T T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) (x : (tls_vec.SecretTlsVecU32 T)) (y : (tls_vec.SecretTlsVecU32 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU32.Insts.CoreCmpPartialEqSecretTlsVecU32.eq zeroizeZeroizeInst corecmpPartialEqInst) x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  unfold tls_vec.SecretTlsVecU32.Insts.CoreCmpPartialEqSecretTlsVecU32.eq
  exact alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_pf _ _ _ corecmpPartialEqInstLawful.eq_pf

theorem tls_vec.SecretTlsVecU32.Insts.CoreCmpPartialEqSecretTlsVecU32.ne_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecmpPartialEqInst :
  core.cmp.PartialEq T T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) (x : (tls_vec.SecretTlsVecU32 T)) (y : (tls_vec.SecretTlsVecU32 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU32.Insts.CoreCmpPartialEqSecretTlsVecU32 zeroizeZeroizeInst corecmpPartialEqInst).ne x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hv := fun a b => alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_pf corecmpPartialEqInst a b corecmpPartialEqInstLawful.eq_pf
  mvcgen [tls_vec.SecretTlsVecU32.Insts.CoreCmpPartialEqSecretTlsVecU32, core.cmp.PartialEq.ne.default, tls_vec.SecretTlsVecU32.Insts.CoreCmpPartialEqSecretTlsVecU32.eq, hv]

/-! ### core.cmp.Eq -/

theorem Error.Insts.CoreCmpEq.eq_spec.panic_freedom (x y : Error) :
  ⦃ ⌜ True ⌝ ⦄ Error.Insts.CoreCmpPartialEqError.eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact Error.Insts.CoreCmpPartialEqError.eq_spec.panic_freedom x y

theorem U24.Insts.CoreCmpEq.eq_spec.panic_freedom (x y : U24) :
  ⦃ ⌜ True ⌝ ⦄ U24.Insts.CoreCmpPartialEqU24.eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact U24.Insts.CoreCmpPartialEqU24.eq_spec.panic_freedom x y

theorem U24OverflowError.Insts.CoreCmpEq.eq_spec.panic_freedom (x y : U24OverflowError) :
  ⦃ ⌜ True ⌝ ⦄ U24OverflowError.Insts.CoreCmpPartialEqU24OverflowError.eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact U24OverflowError.Insts.CoreCmpPartialEqU24OverflowError.eq_spec.panic_freedom x y

theorem quic_vec.VLBytes.Insts.CoreCmpEq.eq_spec.panic_freedom (x y : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.VLBytes.Insts.CoreCmpPartialEqVLBytes.eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact quic_vec.VLBytes.Insts.CoreCmpPartialEqVLBytes.eq_spec.panic_freedom x y

theorem quic_vec.VLByteVec.Insts.CoreCmpEq.eq_spec.panic_freedom (x y : quic_vec.VLByteVec) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.VLByteVec.Insts.CoreCmpPartialEqVLByteVec.eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact quic_vec.VLByteVec.Insts.CoreCmpPartialEqVLByteVec.eq_spec.panic_freedom x y

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.CoreCmpEq.eq_spec.panic_freedom (x y : quic_vec.secret_bytes.SecretVLBytes) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.secret_bytes.SecretVLBytes.Insts.CoreCmpPartialEqSecretVLBytes.eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact quic_vec.VLBytes.Insts.CoreCmpPartialEqVLBytes.eq_spec.panic_freedom x y

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreCmpEq.eq_spec.panic_freedom (x y : quic_vec.secret_byte_vec.SecretVLByteVec) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreCmpPartialEqSecretVLByteVec.eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact quic_vec.VLByteVec.Insts.CoreCmpPartialEqVLByteVec.eq_spec.panic_freedom x y

theorem tls_vec.TlsVecU8.Insts.CoreCmpEq.eq_spec.panic_freedom {T : Type _} (corecmpEqInst : core.cmp.Eq T)
  (corecmpEqInstLawful : core.cmp.Eq.Lawful T corecmpEqInst) (x y : (tls_vec.TlsVecU8 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU8.Insts.CoreCmpPartialEqTlsVecU8 corecmpEqInst.PartialEqInst).eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_pf _ _ _ corecmpEqInstLawful.eq_pf

theorem tls_vec.TlsVecU16.Insts.CoreCmpEq.eq_spec.panic_freedom {T : Type _} (corecmpEqInst : core.cmp.Eq T)
  (corecmpEqInstLawful : core.cmp.Eq.Lawful T corecmpEqInst) (x y : (tls_vec.TlsVecU16 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU16.Insts.CoreCmpPartialEqTlsVecU16 corecmpEqInst.PartialEqInst).eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_pf _ _ _ corecmpEqInstLawful.eq_pf

theorem tls_vec.TlsVecU24.Insts.CoreCmpEq.eq_spec.panic_freedom {T : Type _} (corecmpEqInst : core.cmp.Eq T)
  (corecmpEqInstLawful : core.cmp.Eq.Lawful T corecmpEqInst) (x y : (tls_vec.TlsVecU24 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU24.Insts.CoreCmpPartialEqTlsVecU24 corecmpEqInst.PartialEqInst).eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_pf _ _ _ corecmpEqInstLawful.eq_pf

theorem tls_vec.TlsVecU32.Insts.CoreCmpEq.eq_spec.panic_freedom {T : Type _} (corecmpEqInst : core.cmp.Eq T)
  (corecmpEqInstLawful : core.cmp.Eq.Lawful T corecmpEqInst) (x y : (tls_vec.TlsVecU32 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU32.Insts.CoreCmpPartialEqTlsVecU32 corecmpEqInst.PartialEqInst).eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_pf _ _ _ corecmpEqInstLawful.eq_pf

theorem tls_vec.TlsByteVecU8.Insts.CoreCmpEq.eq_spec.panic_freedom (x y : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU8.Insts.CoreCmpPartialEqTlsByteVecU8.eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.TlsByteVecU8.Insts.CoreCmpPartialEqTlsByteVecU8.eq_spec.panic_freedom x y

theorem tls_vec.TlsByteVecU16.Insts.CoreCmpEq.eq_spec.panic_freedom (x y : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU16.Insts.CoreCmpPartialEqTlsByteVecU16.eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.TlsByteVecU16.Insts.CoreCmpPartialEqTlsByteVecU16.eq_spec.panic_freedom x y

theorem tls_vec.TlsByteVecU24.Insts.CoreCmpEq.eq_spec.panic_freedom (x y : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU24.Insts.CoreCmpPartialEqTlsByteVecU24.eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.TlsByteVecU24.Insts.CoreCmpPartialEqTlsByteVecU24.eq_spec.panic_freedom x y

theorem tls_vec.TlsByteVecU32.Insts.CoreCmpEq.eq_spec.panic_freedom (x y : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU32.Insts.CoreCmpPartialEqTlsByteVecU32.eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact tls_vec.TlsByteVecU32.Insts.CoreCmpPartialEqTlsByteVecU32.eq_spec.panic_freedom x y

theorem tls_vec.SecretTlsVecU8.Insts.CoreCmpEq.eq_spec.panic_freedom {T : Type _} (corecmpEqInst : core.cmp.Eq T) (zeroizeZeroizeInst :
  zeroize.Zeroize T) (corecmpEqInstLawful : core.cmp.Eq.Lawful T corecmpEqInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) (x y : (tls_vec.SecretTlsVecU8 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU8.Insts.CoreCmpPartialEqSecretTlsVecU8 zeroizeZeroizeInst corecmpEqInst.PartialEqInst).eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_pf _ _ _ corecmpEqInstLawful.eq_pf

theorem tls_vec.SecretTlsVecU16.Insts.CoreCmpEq.eq_spec.panic_freedom {T : Type _} (corecmpEqInst : core.cmp.Eq T) (zeroizeZeroizeInst :
  zeroize.Zeroize T) (corecmpEqInstLawful : core.cmp.Eq.Lawful T corecmpEqInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) (x y : (tls_vec.SecretTlsVecU16 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU16.Insts.CoreCmpPartialEqSecretTlsVecU16 zeroizeZeroizeInst corecmpEqInst.PartialEqInst).eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_pf _ _ _ corecmpEqInstLawful.eq_pf

theorem tls_vec.SecretTlsVecU24.Insts.CoreCmpEq.eq_spec.panic_freedom {T : Type _} (corecmpEqInst : core.cmp.Eq T) (zeroizeZeroizeInst :
  zeroize.Zeroize T) (corecmpEqInstLawful : core.cmp.Eq.Lawful T corecmpEqInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) (x y : (tls_vec.SecretTlsVecU24 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU24.Insts.CoreCmpPartialEqSecretTlsVecU24 zeroizeZeroizeInst corecmpEqInst.PartialEqInst).eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_pf _ _ _ corecmpEqInstLawful.eq_pf

theorem tls_vec.SecretTlsVecU32.Insts.CoreCmpEq.eq_spec.panic_freedom {T : Type _} (corecmpEqInst : core.cmp.Eq T) (zeroizeZeroizeInst :
  zeroize.Zeroize T) (corecmpEqInstLawful : core.cmp.Eq.Lawful T corecmpEqInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) (x y : (tls_vec.SecretTlsVecU32 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU32.Insts.CoreCmpPartialEqSecretTlsVecU32 zeroizeZeroizeInst corecmpEqInst.PartialEqInst).eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_pf _ _ _ corecmpEqInstLawful.eq_pf

theorem varint.TlsVarInt.Insts.CoreCmpEq.eq_spec.panic_freedom (x y : varint.TlsVarInt) :
  ⦃ ⌜ True ⌝ ⦄ varint.TlsVarInt.Insts.CoreCmpPartialEqTlsVarInt.eq x y ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact varint.TlsVarInt.Insts.CoreCmpPartialEqTlsVarInt.eq_spec.panic_freedom x y

/-! ### core.clone.Clone -/

theorem Error.Insts.CoreCloneClone.clone_spec.panic_freedom (x : Error) :
  ⦃ ⌜ True ⌝ ⦄ Error.Insts.CoreCloneClone.clone x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  unfold Error.Insts.CoreCloneClone.clone; mvcgen

theorem U24.Insts.CoreCloneClone.clone_spec.panic_freedom (x : U24) :
  ⦃ ⌜ True ⌝ ⦄ U24.Insts.CoreCloneClone.clone x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  unfold U24.Insts.CoreCloneClone.clone; mvcgen

theorem U24OverflowError.Insts.CoreCloneClone.clone_spec.panic_freedom (x : U24OverflowError) :
  ⦃ ⌜ True ⌝ ⦄ U24OverflowError.Insts.CoreCloneClone.clone x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [U24OverflowError.Insts.CoreCloneClone.clone]

theorem quic_vec.VLBytes.Insts.CoreCloneClone.clone_spec.panic_freedom (x : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.VLBytes.Insts.CoreCloneClone.clone x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hu8 : ∀ x : Std.U8, ⦃ ⌜ True ⌝ ⦄ core.U8.Insts.CoreCloneClone.clone x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
    intro x; unfold core.U8.Insts.CoreCloneClone.clone; mvcgen
  unfold quic_vec.VLBytes.Insts.CoreCloneClone.clone
  have hv := vecClone_pf core.U8.Insts.CoreCloneClone hu8
  mvcgen [hv]

theorem quic_vec.VLByteVec.Insts.CoreCloneClone.clone_spec.panic_freedom (x : quic_vec.VLByteVec) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.VLByteVec.Insts.CoreCloneClone.clone x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hu8 : ∀ x : Std.U8, ⦃ ⌜ True ⌝ ⦄ core.U8.Insts.CoreCloneClone.clone x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
    intro x; unfold core.U8.Insts.CoreCloneClone.clone; mvcgen
  unfold quic_vec.VLByteVec.Insts.CoreCloneClone.clone
  have hv := vecClone_pf core.U8.Insts.CoreCloneClone hu8
  mvcgen [hv]

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.CoreCloneClone.clone_spec.panic_freedom (x : quic_vec.secret_bytes.SecretVLBytes) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.secret_bytes.SecretVLBytes.Insts.CoreCloneClone.clone x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  unfold quic_vec.secret_bytes.SecretVLBytes.Insts.CoreCloneClone.clone
  mvcgen [quic_vec.VLBytes.Insts.CoreCloneClone.clone_spec.panic_freedom]

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreCloneClone.clone_spec.panic_freedom (x : quic_vec.secret_byte_vec.SecretVLByteVec) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreCloneClone.clone x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  unfold quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreCloneClone.clone
  mvcgen [quic_vec.VLByteVec.Insts.CoreCloneClone.clone_spec.panic_freedom]

theorem tls_vec.TlsVecU8.Insts.CoreCloneClone.clone_spec.panic_freedom {T : Type _} (corecloneCloneInst : core.clone.Clone T)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) (x : (tls_vec.TlsVecU8 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU8.Insts.CoreCloneClone.clone corecloneCloneInst) x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  unfold tls_vec.TlsVecU8.Insts.CoreCloneClone.clone
  have hv := vecClone_pf corecloneCloneInst corecloneCloneInstLawful.clone_spec
  mvcgen [hv,
    tls_vec.TlsVecU8.new.spec.panic_freedom]

theorem tls_vec.TlsVecU16.Insts.CoreCloneClone.clone_spec.panic_freedom {T : Type _} (corecloneCloneInst : core.clone.Clone T)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) (x : (tls_vec.TlsVecU16 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU16.Insts.CoreCloneClone.clone corecloneCloneInst) x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  unfold tls_vec.TlsVecU16.Insts.CoreCloneClone.clone
  have hv := vecClone_pf corecloneCloneInst corecloneCloneInstLawful.clone_spec
  mvcgen [hv,
    tls_vec.TlsVecU16.new.spec.panic_freedom]

theorem tls_vec.TlsVecU24.Insts.CoreCloneClone.clone_spec.panic_freedom {T : Type _} (corecloneCloneInst : core.clone.Clone T)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) (x : (tls_vec.TlsVecU24 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU24.Insts.CoreCloneClone.clone corecloneCloneInst) x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  unfold tls_vec.TlsVecU24.Insts.CoreCloneClone.clone
  have hv := vecClone_pf corecloneCloneInst corecloneCloneInstLawful.clone_spec
  mvcgen [hv,
    tls_vec.TlsVecU24.new.spec.panic_freedom]

theorem tls_vec.TlsVecU32.Insts.CoreCloneClone.clone_spec.panic_freedom {T : Type _} (corecloneCloneInst : core.clone.Clone T)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) (x : (tls_vec.TlsVecU32 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU32.Insts.CoreCloneClone.clone corecloneCloneInst) x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  unfold tls_vec.TlsVecU32.Insts.CoreCloneClone.clone
  have hv := vecClone_pf corecloneCloneInst corecloneCloneInstLawful.clone_spec
  mvcgen [hv,
    tls_vec.TlsVecU32.new.spec.panic_freedom]

theorem tls_vec.TlsByteVecU8.Insts.CoreCloneClone.clone_spec.panic_freedom (x : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU8.Insts.CoreCloneClone.clone x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hu8 : ∀ x : Std.U8, ⦃ ⌜ True ⌝ ⦄ core.U8.Insts.CoreCloneClone.clone x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
    intro x; unfold core.U8.Insts.CoreCloneClone.clone; mvcgen
  unfold tls_vec.TlsByteVecU8.Insts.CoreCloneClone.clone
  have hv := vecClone_pf core.U8.Insts.CoreCloneClone hu8
  mvcgen [hv]

theorem tls_vec.TlsByteVecU16.Insts.CoreCloneClone.clone_spec.panic_freedom (x : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU16.Insts.CoreCloneClone.clone x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hu8 : ∀ x : Std.U8, ⦃ ⌜ True ⌝ ⦄ core.U8.Insts.CoreCloneClone.clone x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
    intro x; unfold core.U8.Insts.CoreCloneClone.clone; mvcgen
  unfold tls_vec.TlsByteVecU16.Insts.CoreCloneClone.clone
  have hv := vecClone_pf core.U8.Insts.CoreCloneClone hu8
  mvcgen [hv]

theorem tls_vec.TlsByteVecU24.Insts.CoreCloneClone.clone_spec.panic_freedom (x : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU24.Insts.CoreCloneClone.clone x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hu8 : ∀ x : Std.U8, ⦃ ⌜ True ⌝ ⦄ core.U8.Insts.CoreCloneClone.clone x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
    intro x; unfold core.U8.Insts.CoreCloneClone.clone; mvcgen
  unfold tls_vec.TlsByteVecU24.Insts.CoreCloneClone.clone
  have hv := vecClone_pf core.U8.Insts.CoreCloneClone hu8
  mvcgen [hv]

theorem tls_vec.TlsByteVecU32.Insts.CoreCloneClone.clone_spec.panic_freedom (x : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU32.Insts.CoreCloneClone.clone x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hu8 : ∀ x : Std.U8, ⦃ ⌜ True ⌝ ⦄ core.U8.Insts.CoreCloneClone.clone x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
    intro x; unfold core.U8.Insts.CoreCloneClone.clone; mvcgen
  unfold tls_vec.TlsByteVecU32.Insts.CoreCloneClone.clone
  have hv := vecClone_pf core.U8.Insts.CoreCloneClone hu8
  mvcgen [hv]

theorem tls_vec.SecretTlsVecU8.Insts.CoreCloneClone.clone_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecloneCloneInst :
  core.clone.Clone T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) (x : (tls_vec.SecretTlsVecU8 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU8.Insts.CoreCloneClone.clone zeroizeZeroizeInst corecloneCloneInst) x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  unfold tls_vec.SecretTlsVecU8.Insts.CoreCloneClone.clone
  have hv := vecClone_pf corecloneCloneInst corecloneCloneInstLawful.clone_spec
  mvcgen [hv,
    tls_vec.SecretTlsVecU8.new.spec.panic_freedom]

theorem tls_vec.SecretTlsVecU16.Insts.CoreCloneClone.clone_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecloneCloneInst :
  core.clone.Clone T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) (x : (tls_vec.SecretTlsVecU16 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU16.Insts.CoreCloneClone.clone zeroizeZeroizeInst corecloneCloneInst) x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  unfold tls_vec.SecretTlsVecU16.Insts.CoreCloneClone.clone
  have hv := vecClone_pf corecloneCloneInst corecloneCloneInstLawful.clone_spec
  mvcgen [hv,
    tls_vec.SecretTlsVecU16.new.spec.panic_freedom]

theorem tls_vec.SecretTlsVecU24.Insts.CoreCloneClone.clone_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecloneCloneInst :
  core.clone.Clone T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) (x : (tls_vec.SecretTlsVecU24 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU24.Insts.CoreCloneClone.clone zeroizeZeroizeInst corecloneCloneInst) x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  unfold tls_vec.SecretTlsVecU24.Insts.CoreCloneClone.clone
  have hv := vecClone_pf corecloneCloneInst corecloneCloneInstLawful.clone_spec
  mvcgen [hv,
    tls_vec.SecretTlsVecU24.new.spec.panic_freedom]

theorem tls_vec.SecretTlsVecU32.Insts.CoreCloneClone.clone_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecloneCloneInst :
  core.clone.Clone T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) (x : (tls_vec.SecretTlsVecU32 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU32.Insts.CoreCloneClone.clone zeroizeZeroizeInst corecloneCloneInst) x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  unfold tls_vec.SecretTlsVecU32.Insts.CoreCloneClone.clone
  have hv := vecClone_pf corecloneCloneInst corecloneCloneInstLawful.clone_spec
  mvcgen [hv,
    tls_vec.SecretTlsVecU32.new.spec.panic_freedom]

theorem varint.TlsVarInt.Insts.CoreCloneClone.clone_spec.panic_freedom (x : varint.TlsVarInt) :
  ⦃ ⌜ True ⌝ ⦄ varint.TlsVarInt.Insts.CoreCloneClone.clone x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  unfold varint.TlsVarInt.Insts.CoreCloneClone.clone; mvcgen

/-! ### core.default.Default -/

theorem U24.Insts.CoreDefaultDefault.default_spec.panic_freedom  :
  ⦃ ⌜ True ⌝ ⦄ U24.Insts.CoreDefaultDefault.default ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [U24.Insts.CoreDefaultDefault.default]

theorem tls_vec.TlsVecU8.Insts.CoreDefaultDefault.default_spec.panic_freedom (T : Type _) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU8.Insts.CoreDefaultDefault T).default ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU8.Insts.CoreDefaultDefault, tls_vec.TlsVecU8.Insts.CoreDefaultDefault.default]

theorem tls_vec.TlsVecU16.Insts.CoreDefaultDefault.default_spec.panic_freedom (T : Type _) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU16.Insts.CoreDefaultDefault T).default ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU16.Insts.CoreDefaultDefault, tls_vec.TlsVecU16.Insts.CoreDefaultDefault.default]

theorem tls_vec.TlsVecU24.Insts.CoreDefaultDefault.default_spec.panic_freedom (T : Type _) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU24.Insts.CoreDefaultDefault T).default ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU24.Insts.CoreDefaultDefault, tls_vec.TlsVecU24.Insts.CoreDefaultDefault.default]

theorem tls_vec.TlsVecU32.Insts.CoreDefaultDefault.default_spec.panic_freedom (T : Type _) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU32.Insts.CoreDefaultDefault T).default ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU32.Insts.CoreDefaultDefault, tls_vec.TlsVecU32.Insts.CoreDefaultDefault.default]

theorem tls_vec.TlsByteVecU8.Insts.CoreDefaultDefault.default_spec.panic_freedom  :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU8.Insts.CoreDefaultDefault.default ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU8.Insts.CoreDefaultDefault.default]

theorem tls_vec.TlsByteVecU16.Insts.CoreDefaultDefault.default_spec.panic_freedom  :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU16.Insts.CoreDefaultDefault.default ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU16.Insts.CoreDefaultDefault.default]

theorem tls_vec.TlsByteVecU24.Insts.CoreDefaultDefault.default_spec.panic_freedom  :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU24.Insts.CoreDefaultDefault.default ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU24.Insts.CoreDefaultDefault.default]

theorem tls_vec.TlsByteVecU32.Insts.CoreDefaultDefault.default_spec.panic_freedom  :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU32.Insts.CoreDefaultDefault.default ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU32.Insts.CoreDefaultDefault.default]

theorem tls_vec.SecretTlsVecU8.Insts.CoreDefaultDefault.default_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU8.Insts.CoreDefaultDefault zeroizeZeroizeInst).default ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU8.Insts.CoreDefaultDefault, tls_vec.SecretTlsVecU8.Insts.CoreDefaultDefault.default]

theorem tls_vec.SecretTlsVecU16.Insts.CoreDefaultDefault.default_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU16.Insts.CoreDefaultDefault zeroizeZeroizeInst).default ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU16.Insts.CoreDefaultDefault, tls_vec.SecretTlsVecU16.Insts.CoreDefaultDefault.default]

theorem tls_vec.SecretTlsVecU24.Insts.CoreDefaultDefault.default_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU24.Insts.CoreDefaultDefault zeroizeZeroizeInst).default ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU24.Insts.CoreDefaultDefault, tls_vec.SecretTlsVecU24.Insts.CoreDefaultDefault.default]

theorem tls_vec.SecretTlsVecU32.Insts.CoreDefaultDefault.default_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU32.Insts.CoreDefaultDefault zeroizeZeroizeInst).default ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU32.Insts.CoreDefaultDefault, tls_vec.SecretTlsVecU32.Insts.CoreDefaultDefault.default]

/-! ### core.convert.TryFrom -/

theorem U24.Insts.CoreConvertTryFromUsizeU24OverflowError.try_from_spec.panic_freedom (x : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄ U24.Insts.CoreConvertTryFromUsizeU24OverflowError.try_from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact U24.Insts.CoreConvertTryFromUsizeU24OverflowError.try_from.spec.panic_freedom x

theorem varint.TlsVarInt.Insts.CoreConvertTryFromU64Error.try_from_spec.panic_freedom (x : Std.U64) :
  ⦃ ⌜ True ⌝ ⦄ varint.TlsVarInt.Insts.CoreConvertTryFromU64Error.try_from x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [varint.TlsVarInt.Insts.CoreConvertTryFromU64Error.try_from]

/-! ### core.convert.AsRef -/

theorem quic_vec.VLBytes.Insts.CoreConvertAsRefSliceU8.as_ref_spec.panic_freedom (x : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.VLBytes.Insts.CoreConvertAsRefSliceU8.as_ref x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [quic_vec.VLBytes.Insts.CoreConvertAsRefSliceU8.as_ref]

theorem quic_vec.VLByteVec.Insts.CoreConvertAsRefSliceU8.as_ref_spec.panic_freedom (x : quic_vec.VLByteVec) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.VLByteVec.Insts.CoreConvertAsRefSliceU8.as_ref x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [quic_vec.VLByteVec.Insts.CoreConvertAsRefSliceU8.as_ref]

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.CoreConvertAsRefSliceU8.as_ref_spec.panic_freedom (x : quic_vec.secret_bytes.SecretVLBytes) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.secret_bytes.SecretVLBytes.Insts.CoreConvertAsRefSliceU8.as_ref x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact quic_vec.VLBytes.Insts.CoreConvertAsRefSliceU8.as_ref_spec.panic_freedom x

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreConvertAsRefSliceU8.as_ref_spec.panic_freedom (x : quic_vec.secret_byte_vec.SecretVLByteVec) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreConvertAsRefSliceU8.as_ref x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact quic_vec.VLByteVec.Insts.CoreConvertAsRefSliceU8.as_ref_spec.panic_freedom x

/-! ### spec.RoundTrip -/

theorem U8.Insts.Tls_codecSpecRoundTrip.round_trip_spec.panic_freedom (self_ : Std.U8) (rest : Slice Std.U8) :
  (spec.RoundTrip.round_trip.pre U8.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
      U8.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst U8.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
      U8.Insts.Tls_codecSpecRoundTrip self_ rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    U8.Insts.Tls_codecSpecRoundTrip.round_trip self_ rest
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro _
  exact spec.RoundTrip.round_trip.default_pf self_ rest

theorem U16.Insts.Tls_codecSpecRoundTrip.round_trip_spec.panic_freedom (self_ : Std.U16) (rest : Slice Std.U8) :
  (spec.RoundTrip.round_trip.pre U16.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
      U16.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst U16.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
      U16.Insts.Tls_codecSpecRoundTrip self_ rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    U16.Insts.Tls_codecSpecRoundTrip.round_trip self_ rest
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro _
  exact spec.RoundTrip.round_trip.default_pf self_ rest

theorem U32.Insts.Tls_codecSpecRoundTrip.round_trip_spec.panic_freedom (self_ : Std.U32) (rest : Slice Std.U8) :
  (spec.RoundTrip.round_trip.pre U32.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
      U32.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst U32.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
      U32.Insts.Tls_codecSpecRoundTrip self_ rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    U32.Insts.Tls_codecSpecRoundTrip.round_trip self_ rest
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro _
  exact spec.RoundTrip.round_trip.default_pf self_ rest

theorem U64.Insts.Tls_codecSpecRoundTrip.round_trip_spec.panic_freedom (self_ : Std.U64) (rest : Slice Std.U8) :
  (spec.RoundTrip.round_trip.pre U64.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
      U64.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst U64.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
      U64.Insts.Tls_codecSpecRoundTrip self_ rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    U64.Insts.Tls_codecSpecRoundTrip.round_trip self_ rest
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro _
  exact spec.RoundTrip.round_trip.default_pf self_ rest

theorem U24.Insts.Tls_codecSpecRoundTrip.round_trip_spec.panic_freedom (self_ : U24) (rest : Slice Std.U8) :
  (spec.RoundTrip.round_trip.pre U24.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
      U24.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst U24.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
      U24.Insts.Tls_codecSpecRoundTrip self_ rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    U24.Insts.Tls_codecSpecRoundTrip.round_trip self_ rest
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro _
  exact spec.RoundTrip.round_trip.default_pf self_ rest

theorem ArrayU84.Insts.Tls_codecSpecRoundTrip.round_trip_spec.panic_freedom (self_ : (Array Std.U8 4#usize)) (rest : Slice Std.U8) :
  (spec.RoundTrip.round_trip.pre ArrayU84.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
      ArrayU84.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst ArrayU84.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
      ArrayU84.Insts.Tls_codecSpecRoundTrip self_ rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    ArrayU84.Insts.Tls_codecSpecRoundTrip.round_trip self_ rest
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro _
  exact spec.RoundTrip.round_trip.default_pf self_ rest

theorem core.option.Option.Insts.Tls_codecSpecRoundTrip.round_trip_spec.panic_freedom {T : Type _} (RoundTripInst : spec.RoundTrip T)
  (RoundTripInstLawful : spec.RoundTrip.Lawful T RoundTripInst) (self_ : (core.option.Option T)) (rest : Slice Std.U8) :
  (spec.RoundTrip.round_trip.pre (core.option.Option.Insts.Tls_codecSpecRoundTrip RoundTripInst).SerializeBytesInst
      (core.option.Option.Insts.Tls_codecSpecRoundTrip RoundTripInst).DeserializeBytesInst (core.option.Option.Insts.Tls_codecSpecRoundTrip RoundTripInst).corecmpPartialEqInst
      (core.option.Option.Insts.Tls_codecSpecRoundTrip RoundTripInst) self_ rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    (core.option.Option.Insts.Tls_codecSpecRoundTrip RoundTripInst).round_trip self_ rest
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro _
  exact spec.RoundTrip.round_trip.default_pf self_ rest

theorem varint.TlsVarInt.Insts.Tls_codecSpecRoundTrip.round_trip_spec.panic_freedom (self_ : varint.TlsVarInt) (rest : Slice Std.U8) :
  (spec.RoundTrip.round_trip.pre varint.TlsVarInt.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
      varint.TlsVarInt.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst varint.TlsVarInt.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
      varint.TlsVarInt.Insts.Tls_codecSpecRoundTrip self_ rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    varint.TlsVarInt.Insts.Tls_codecSpecRoundTrip.round_trip self_ rest
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro _
  exact spec.RoundTrip.round_trip.default_pf self_ rest

theorem quic_vec.VLBytes.Insts.Tls_codecSpecRoundTrip.round_trip_spec.panic_freedom (self_ : quic_vec.VLBytes) (rest : Slice Std.U8) :
  (spec.RoundTrip.round_trip.pre quic_vec.VLBytes.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
      quic_vec.VLBytes.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst quic_vec.VLBytes.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
      quic_vec.VLBytes.Insts.Tls_codecSpecRoundTrip self_ rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLBytes.Insts.Tls_codecSpecRoundTrip.round_trip self_ rest
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro _
  exact spec.RoundTrip.round_trip.default_pf self_ rest

theorem tls_vec.TlsByteVecU8.Insts.Tls_codecSpecRoundTrip.round_trip_spec.panic_freedom (self_ : tls_vec.TlsByteVecU8) (rest : Slice Std.U8) :
  (spec.RoundTrip.round_trip.pre tls_vec.TlsByteVecU8.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
      tls_vec.TlsByteVecU8.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst tls_vec.TlsByteVecU8.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
      tls_vec.TlsByteVecU8.Insts.Tls_codecSpecRoundTrip self_ rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU8.Insts.Tls_codecSpecRoundTrip.round_trip self_ rest
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro _
  exact spec.RoundTrip.round_trip.default_pf self_ rest

theorem tls_vec.TlsByteVecU16.Insts.Tls_codecSpecRoundTrip.round_trip_spec.panic_freedom (self_ : tls_vec.TlsByteVecU16) (rest : Slice Std.U8) :
  (spec.RoundTrip.round_trip.pre tls_vec.TlsByteVecU16.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
      tls_vec.TlsByteVecU16.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst tls_vec.TlsByteVecU16.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
      tls_vec.TlsByteVecU16.Insts.Tls_codecSpecRoundTrip self_ rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU16.Insts.Tls_codecSpecRoundTrip.round_trip self_ rest
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro _
  exact spec.RoundTrip.round_trip.default_pf self_ rest

theorem tls_vec.TlsByteVecU24.Insts.Tls_codecSpecRoundTrip.round_trip_spec.panic_freedom (self_ : tls_vec.TlsByteVecU24) (rest : Slice Std.U8) :
  (spec.RoundTrip.round_trip.pre tls_vec.TlsByteVecU24.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
      tls_vec.TlsByteVecU24.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst tls_vec.TlsByteVecU24.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
      tls_vec.TlsByteVecU24.Insts.Tls_codecSpecRoundTrip self_ rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU24.Insts.Tls_codecSpecRoundTrip.round_trip self_ rest
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro _
  exact spec.RoundTrip.round_trip.default_pf self_ rest

theorem tls_vec.TlsByteVecU32.Insts.Tls_codecSpecRoundTrip.round_trip_spec.panic_freedom (self_ : tls_vec.TlsByteVecU32) (rest : Slice Std.U8) :
  (spec.RoundTrip.round_trip.pre tls_vec.TlsByteVecU32.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
      tls_vec.TlsByteVecU32.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst tls_vec.TlsByteVecU32.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
      tls_vec.TlsByteVecU32.Insts.Tls_codecSpecRoundTrip self_ rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU32.Insts.Tls_codecSpecRoundTrip.round_trip self_ rest
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro _
  exact spec.RoundTrip.round_trip.default_pf self_ rest

theorem alloc.string.String.Insts.Tls_codecSpecRoundTrip.round_trip_spec.panic_freedom (self_ : alloc.string.String) (rest : Slice Std.U8) :
  (spec.RoundTrip.round_trip.pre alloc.string.String.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
      alloc.string.String.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst alloc.string.String.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
      alloc.string.String.Insts.Tls_codecSpecRoundTrip self_ rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    alloc.string.String.Insts.Tls_codecSpecRoundTrip.round_trip self_ rest
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro _
  exact spec.RoundTrip.round_trip.default_pf self_ rest

theorem alloc.vec.Vec.Insts.Tls_codecSpecRoundTrip.round_trip_spec.panic_freedom {T : Type _} (NonEmptyInst : spec.NonEmpty T)
  (NonEmptyInstLawful : spec.NonEmpty.Lawful T NonEmptyInst) (self_ : (alloc.vec.Vec T)) (rest : Slice Std.U8) :
  (spec.RoundTrip.round_trip.pre (alloc.vec.Vec.Insts.Tls_codecSpecRoundTrip NonEmptyInst).SerializeBytesInst
      (alloc.vec.Vec.Insts.Tls_codecSpecRoundTrip NonEmptyInst).DeserializeBytesInst (alloc.vec.Vec.Insts.Tls_codecSpecRoundTrip NonEmptyInst).corecmpPartialEqInst
      (alloc.vec.Vec.Insts.Tls_codecSpecRoundTrip NonEmptyInst) self_ rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    (alloc.vec.Vec.Insts.Tls_codecSpecRoundTrip NonEmptyInst).round_trip self_ rest
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro _
  exact spec.RoundTrip.round_trip.default_pf self_ rest

/-! ### spec.NonEmpty -/

theorem U8.Insts.Tls_codecSpecNonEmpty.nonempty_spec.panic_freedom (self_ : Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U8.Insts.Tls_codecSpecNonEmpty.nonempty self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact spec.NonEmpty.nonempty.default_pf self_

theorem U16.Insts.Tls_codecSpecNonEmpty.nonempty_spec.panic_freedom (self_ : Std.U16) :
  ⦃ ⌜ True ⌝ ⦄
    U16.Insts.Tls_codecSpecNonEmpty.nonempty self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact spec.NonEmpty.nonempty.default_pf self_

theorem U32.Insts.Tls_codecSpecNonEmpty.nonempty_spec.panic_freedom (self_ : Std.U32) :
  ⦃ ⌜ True ⌝ ⦄
    U32.Insts.Tls_codecSpecNonEmpty.nonempty self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact spec.NonEmpty.nonempty.default_pf self_

theorem U64.Insts.Tls_codecSpecNonEmpty.nonempty_spec.panic_freedom (self_ : Std.U64) :
  ⦃ ⌜ True ⌝ ⦄
    U64.Insts.Tls_codecSpecNonEmpty.nonempty self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact spec.NonEmpty.nonempty.default_pf self_

theorem U24.Insts.Tls_codecSpecNonEmpty.nonempty_spec.panic_freedom (self_ : U24) :
  ⦃ ⌜ True ⌝ ⦄
    U24.Insts.Tls_codecSpecNonEmpty.nonempty self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact spec.NonEmpty.nonempty.default_pf self_

theorem ArrayU84.Insts.Tls_codecSpecNonEmpty.nonempty_spec.panic_freedom (self_ : (Array Std.U8 4#usize)) :
  ⦃ ⌜ True ⌝ ⦄
    ArrayU84.Insts.Tls_codecSpecNonEmpty.nonempty self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact spec.NonEmpty.nonempty.default_pf self_

theorem core.option.Option.Insts.Tls_codecSpecNonEmpty.nonempty_spec.panic_freedom {T : Type _} (RoundTripInst1 : spec.RoundTrip T)
  (RoundTripInst1Lawful : spec.RoundTrip.Lawful T RoundTripInst1) (self_ : (core.option.Option T)) :
  ⦃ ⌜ True ⌝ ⦄
    (core.option.Option.Insts.Tls_codecSpecNonEmpty RoundTripInst1).nonempty self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact spec.NonEmpty.nonempty.default_pf self_

theorem varint.TlsVarInt.Insts.Tls_codecSpecNonEmpty.nonempty_spec.panic_freedom (self_ : varint.TlsVarInt) :
  ⦃ ⌜ True ⌝ ⦄
    varint.TlsVarInt.Insts.Tls_codecSpecNonEmpty.nonempty self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact spec.NonEmpty.nonempty.default_pf self_

theorem quic_vec.VLBytes.Insts.Tls_codecSpecNonEmpty.nonempty_spec.panic_freedom (self_ : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLBytes.Insts.Tls_codecSpecNonEmpty.nonempty self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact spec.NonEmpty.nonempty.default_pf self_

theorem tls_vec.TlsByteVecU8.Insts.Tls_codecSpecNonEmpty.nonempty_spec.panic_freedom (self_ : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU8.Insts.Tls_codecSpecNonEmpty.nonempty self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact spec.NonEmpty.nonempty.default_pf self_

theorem tls_vec.TlsByteVecU16.Insts.Tls_codecSpecNonEmpty.nonempty_spec.panic_freedom (self_ : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU16.Insts.Tls_codecSpecNonEmpty.nonempty self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact spec.NonEmpty.nonempty.default_pf self_

theorem tls_vec.TlsByteVecU24.Insts.Tls_codecSpecNonEmpty.nonempty_spec.panic_freedom (self_ : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU24.Insts.Tls_codecSpecNonEmpty.nonempty self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact spec.NonEmpty.nonempty.default_pf self_

theorem tls_vec.TlsByteVecU32.Insts.Tls_codecSpecNonEmpty.nonempty_spec.panic_freedom (self_ : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU32.Insts.Tls_codecSpecNonEmpty.nonempty self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact spec.NonEmpty.nonempty.default_pf self_

theorem alloc.string.String.Insts.Tls_codecSpecNonEmpty.nonempty_spec.panic_freedom (self_ : alloc.string.String) :
  ⦃ ⌜ True ⌝ ⦄
    alloc.string.String.Insts.Tls_codecSpecNonEmpty.nonempty self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact spec.NonEmpty.nonempty.default_pf self_

theorem alloc.vec.Vec.Insts.Tls_codecSpecNonEmpty.nonempty_spec.panic_freedom {T : Type _} (NonEmptyInst : spec.NonEmpty T)
  (NonEmptyInstLawful : spec.NonEmpty.Lawful T NonEmptyInst) (self_ : (alloc.vec.Vec T)) :
  ⦃ ⌜ True ⌝ ⦄
    (alloc.vec.Vec.Insts.Tls_codecSpecNonEmpty NonEmptyInst).nonempty self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact spec.NonEmpty.nonempty.default_pf self_

/-! ### spec.io.RoundTripStd -/

theorem U8.Insts.Tls_codecSpecIoRoundTripStd.round_trip_std_spec.panic_freedom {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (self_ : Std.U8) (reader : R) (rest : Slice Std.U8) :
  (spec.io.RoundTripStd.round_trip_std.pre allocioreadReadInst
      U8.Insts.Tls_codecSpecIoRoundTripStd.SerializeInst U8.Insts.Tls_codecSpecIoRoundTripStd.DeserializeInst
      U8.Insts.Tls_codecSpecIoRoundTripStd.corecmpPartialEqInst U8.Insts.Tls_codecSpecIoRoundTripStd self_ reader
      rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => spec.io.RoundTripStd.round_trip_std.default allocioreadReadInst) allocioreadReadInst self_ reader rest
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (U8.round_trip_std allocioreadReadInst allocioreadReadInstLawful self_ reader rest hpre) (fun _ _ => trivial)

theorem U8.Insts.Tls_codecSpecIoRoundTripStd.round_trip_exact_spec.panic_freedom (self_ : Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U8.Insts.Tls_codecSpecIoRoundTripStd.round_trip_exact self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (U8.round_trip_exact self_) (fun _ _ => trivial)

theorem quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripStd.round_trip_std_spec.panic_freedom {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (self_ : quic_vec.VLBytes) (reader : R) (rest : Slice Std.U8) :
  (spec.io.RoundTripStd.round_trip_std.pre allocioreadReadInst
      quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripStd.SerializeInst quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripStd.DeserializeInst
      quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripStd.corecmpPartialEqInst quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripStd self_ reader
      rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => spec.io.RoundTripStd.round_trip_std.default allocioreadReadInst) allocioreadReadInst self_ reader rest
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (VLBytes.round_trip_std allocioreadReadInst allocioreadReadInstLawful self_ reader rest hpre) (fun _ _ => trivial)

theorem quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripStd.round_trip_exact_spec.panic_freedom (self_ : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripStd.round_trip_exact self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (VLBytes.round_trip_exact self_) (fun _ _ => trivial)

theorem alloc.vec.Vec.Insts.Tls_codecSpecIoRoundTripStd.round_trip_std_spec.panic_freedom {T : Type _} (NonEmptyStdInst : spec.io.NonEmptyStd T) (corefmtDebugInst :
  core.fmt.Debug T)
  (NonEmptyStdInstLawful : spec.io.NonEmptyStd.Lawful T NonEmptyStdInst)
  (corefmtDebugInstLawful : core.fmt.Debug.Lawful T corefmtDebugInst) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (self_ : (alloc.vec.Vec T)) (reader : R) (rest : Slice Std.U8) :
  (spec.io.RoundTripStd.round_trip_std.pre allocioreadReadInst
      (alloc.vec.Vec.Insts.Tls_codecSpecIoRoundTripStd NonEmptyStdInst corefmtDebugInst).SerializeInst (alloc.vec.Vec.Insts.Tls_codecSpecIoRoundTripStd NonEmptyStdInst corefmtDebugInst).DeserializeInst
      (alloc.vec.Vec.Insts.Tls_codecSpecIoRoundTripStd NonEmptyStdInst corefmtDebugInst).corecmpPartialEqInst (alloc.vec.Vec.Insts.Tls_codecSpecIoRoundTripStd NonEmptyStdInst corefmtDebugInst) self_ reader
      rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => spec.io.RoundTripStd.round_trip_std.default allocioreadReadInst) allocioreadReadInst self_ reader rest
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro hpre
  exact triple_post_mono (Vec.round_trip_std NonEmptyStdInst corefmtDebugInst NonEmptyStdInstLawful allocioreadReadInst allocioreadReadInstLawful self_ reader rest hpre) (fun _ _ => trivial)

theorem alloc.vec.Vec.Insts.Tls_codecSpecIoRoundTripStd.round_trip_exact_spec.panic_freedom {T : Type _} (NonEmptyStdInst : spec.io.NonEmptyStd T) (corefmtDebugInst :
  core.fmt.Debug T)
  (NonEmptyStdInstLawful : spec.io.NonEmptyStd.Lawful T NonEmptyStdInst)
  (corefmtDebugInstLawful : core.fmt.Debug.Lawful T corefmtDebugInst) (self_ : (alloc.vec.Vec T)) :
  ⦃ ⌜ True ⌝ ⦄
    (alloc.vec.Vec.Insts.Tls_codecSpecIoRoundTripStd NonEmptyStdInst corefmtDebugInst).round_trip_exact self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (Vec.round_trip_exact NonEmptyStdInst corefmtDebugInst NonEmptyStdInstLawful self_) (fun _ _ => trivial)

/-! ### spec.io.NonEmptyStd -/

theorem U8.Insts.Tls_codecSpecIoNonEmptyStd.nonempty_std_spec.panic_freedom (self_ : Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U8.Insts.Tls_codecSpecIoNonEmptyStd.nonempty_std self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (U8.nonempty_std self_) (fun _ _ => trivial)

theorem quic_vec.VLBytes.Insts.Tls_codecSpecIoNonEmptyStd.nonempty_std_spec.panic_freedom (self_ : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLBytes.Insts.Tls_codecSpecIoNonEmptyStd.nonempty_std self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (VLBytes.nonempty_std self_) (fun _ _ => trivial)

theorem alloc.vec.Vec.Insts.Tls_codecSpecIoNonEmptyStd.nonempty_std_spec.panic_freedom {T : Type _} (NonEmptyStdInst : spec.io.NonEmptyStd T) (corefmtDebugInst :
  core.fmt.Debug T)
  (NonEmptyStdInstLawful : spec.io.NonEmptyStd.Lawful T NonEmptyStdInst)
  (corefmtDebugInstLawful : core.fmt.Debug.Lawful T corefmtDebugInst) (self_ : (alloc.vec.Vec T)) :
  ⦃ ⌜ True ⌝ ⦄
    (alloc.vec.Vec.Insts.Tls_codecSpecIoNonEmptyStd NonEmptyStdInst corefmtDebugInst).nonempty_std self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (Vec.nonempty_std NonEmptyStdInst corefmtDebugInst NonEmptyStdInstLawful self_) (fun _ _ => trivial)

/-! ### spec.io.SameBytes -/

theorem U8.Insts.Tls_codecSpecIoSameBytes.same_bytes_spec.panic_freedom (self_ : Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U8.Insts.Tls_codecSpecIoSameBytes.same_bytes self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (U8.same_bytes self_) (fun _ _ => trivial)

theorem quic_vec.VLBytes.Insts.Tls_codecSpecIoSameBytes.same_bytes_spec.panic_freedom (self_ : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLBytes.Insts.Tls_codecSpecIoSameBytes.same_bytes self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact triple_post_mono (VLBytes.same_bytes self_) (fun _ _ => trivial)

/-! ### spec.io.DecodersAgree -/

theorem U8.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.panic_freedom {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (reader : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => spec.io.DecodersAgree.decoders_agree.default Std.U8 allocioreadReadInst) allocioreadReadInst reader
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact ok_triple_of trivial

theorem U8.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.panic_freedom («prefix» : Slice Std.U8) (rest : Slice Std.U8)
    (bytes : Slice Std.U8) (other_rest : Slice Std.U8) (other : Slice Std.U8) :
  (spec.io.DecodersAgree.bytes_prefix_only.pre
      U8.Insts.Tls_codecSpecIoDecodersAgree.DeserializeInst U8.Insts.Tls_codecSpecIoDecodersAgree.DeserializeBytesInst
      U8.Insts.Tls_codecSpecIoDecodersAgree.corecmpPartialEqInst U8.Insts.Tls_codecSpecIoDecodersAgree «prefix» rest
      bytes other_rest other).holds →
    ⦃ ⌜ True ⌝ ⦄
    U8.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only «prefix» rest bytes other_rest other
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro _
  exact ok_triple_of trivial

theorem U16.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.panic_freedom {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (reader : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => spec.io.DecodersAgree.decoders_agree.default Std.U16 allocioreadReadInst) allocioreadReadInst reader
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact ok_triple_of trivial

theorem U16.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.panic_freedom («prefix» : Slice Std.U8) (rest : Slice Std.U8)
    (bytes : Slice Std.U8) (other_rest : Slice Std.U8) (other : Slice Std.U8) :
  (spec.io.DecodersAgree.bytes_prefix_only.pre
      U16.Insts.Tls_codecSpecIoDecodersAgree.DeserializeInst U16.Insts.Tls_codecSpecIoDecodersAgree.DeserializeBytesInst
      U16.Insts.Tls_codecSpecIoDecodersAgree.corecmpPartialEqInst U16.Insts.Tls_codecSpecIoDecodersAgree «prefix» rest
      bytes other_rest other).holds →
    ⦃ ⌜ True ⌝ ⦄
    U16.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only «prefix» rest bytes other_rest other
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro _
  exact ok_triple_of trivial

theorem U32.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.panic_freedom {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (reader : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => spec.io.DecodersAgree.decoders_agree.default Std.U32 allocioreadReadInst) allocioreadReadInst reader
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact ok_triple_of trivial

theorem U32.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.panic_freedom («prefix» : Slice Std.U8) (rest : Slice Std.U8)
    (bytes : Slice Std.U8) (other_rest : Slice Std.U8) (other : Slice Std.U8) :
  (spec.io.DecodersAgree.bytes_prefix_only.pre
      U32.Insts.Tls_codecSpecIoDecodersAgree.DeserializeInst U32.Insts.Tls_codecSpecIoDecodersAgree.DeserializeBytesInst
      U32.Insts.Tls_codecSpecIoDecodersAgree.corecmpPartialEqInst U32.Insts.Tls_codecSpecIoDecodersAgree «prefix» rest
      bytes other_rest other).holds →
    ⦃ ⌜ True ⌝ ⦄
    U32.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only «prefix» rest bytes other_rest other
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro _
  exact ok_triple_of trivial

theorem U64.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.panic_freedom {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (reader : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => spec.io.DecodersAgree.decoders_agree.default Std.U64 allocioreadReadInst) allocioreadReadInst reader
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact ok_triple_of trivial

theorem U64.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.panic_freedom («prefix» : Slice Std.U8) (rest : Slice Std.U8)
    (bytes : Slice Std.U8) (other_rest : Slice Std.U8) (other : Slice Std.U8) :
  (spec.io.DecodersAgree.bytes_prefix_only.pre
      U64.Insts.Tls_codecSpecIoDecodersAgree.DeserializeInst U64.Insts.Tls_codecSpecIoDecodersAgree.DeserializeBytesInst
      U64.Insts.Tls_codecSpecIoDecodersAgree.corecmpPartialEqInst U64.Insts.Tls_codecSpecIoDecodersAgree «prefix» rest
      bytes other_rest other).holds →
    ⦃ ⌜ True ⌝ ⦄
    U64.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only «prefix» rest bytes other_rest other
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro _
  exact ok_triple_of trivial

theorem ArrayU8LEN.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.panic_freedom (LEN : Std.Usize) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (reader : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => spec.io.DecodersAgree.decoders_agree.default (Array Std.U8 LEN) allocioreadReadInst) allocioreadReadInst reader
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact ok_triple_of trivial

theorem ArrayU8LEN.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.panic_freedom (LEN : Std.Usize) («prefix» : Slice Std.U8) (rest : Slice Std.U8)
    (bytes : Slice Std.U8) (other_rest : Slice Std.U8) (other : Slice Std.U8) :
  (spec.io.DecodersAgree.bytes_prefix_only.pre
      (ArrayU8LEN.Insts.Tls_codecSpecIoDecodersAgree LEN).DeserializeInst (ArrayU8LEN.Insts.Tls_codecSpecIoDecodersAgree LEN).DeserializeBytesInst
      (ArrayU8LEN.Insts.Tls_codecSpecIoDecodersAgree LEN).corecmpPartialEqInst (ArrayU8LEN.Insts.Tls_codecSpecIoDecodersAgree LEN) «prefix» rest
      bytes other_rest other).holds →
    ⦃ ⌜ True ⌝ ⦄
    (ArrayU8LEN.Insts.Tls_codecSpecIoDecodersAgree LEN).bytes_prefix_only «prefix» rest bytes other_rest other
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro _
  exact ok_triple_of trivial

theorem quic_vec.VLBytes.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.panic_freedom {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (reader : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => spec.io.DecodersAgree.decoders_agree.default quic_vec.VLBytes allocioreadReadInst) allocioreadReadInst reader
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact ok_triple_of trivial

theorem quic_vec.VLBytes.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.panic_freedom («prefix» : Slice Std.U8) (rest : Slice Std.U8)
    (bytes : Slice Std.U8) (other_rest : Slice Std.U8) (other : Slice Std.U8) :
  (spec.io.DecodersAgree.bytes_prefix_only.pre
      quic_vec.VLBytes.Insts.Tls_codecSpecIoDecodersAgree.DeserializeInst quic_vec.VLBytes.Insts.Tls_codecSpecIoDecodersAgree.DeserializeBytesInst
      quic_vec.VLBytes.Insts.Tls_codecSpecIoDecodersAgree.corecmpPartialEqInst quic_vec.VLBytes.Insts.Tls_codecSpecIoDecodersAgree «prefix» rest
      bytes other_rest other).holds →
    ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLBytes.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only «prefix» rest bytes other_rest other
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro _
  exact ok_triple_of trivial

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.panic_freedom {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (reader : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => spec.io.DecodersAgree.decoders_agree.default quic_vec.secret_bytes.SecretVLBytes allocioreadReadInst) allocioreadReadInst reader
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact ok_triple_of trivial

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.panic_freedom («prefix» : Slice Std.U8) (rest : Slice Std.U8)
    (bytes : Slice Std.U8) (other_rest : Slice Std.U8) (other : Slice Std.U8) :
  (spec.io.DecodersAgree.bytes_prefix_only.pre
      quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSpecIoDecodersAgree.DeserializeInst quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSpecIoDecodersAgree.DeserializeBytesInst
      quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSpecIoDecodersAgree.corecmpPartialEqInst quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSpecIoDecodersAgree «prefix» rest
      bytes other_rest other).holds →
    ⦃ ⌜ True ⌝ ⦄
    quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only «prefix» rest bytes other_rest other
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro _
  exact ok_triple_of trivial

theorem alloc.vec.Vec.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.panic_freedom {T : Type _} (DecodersAgreeInst : spec.io.DecodersAgree T)
  (DecodersAgreeInstLawful : spec.io.DecodersAgree.Lawful T DecodersAgreeInst) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (reader : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => spec.io.DecodersAgree.decoders_agree.default (alloc.vec.Vec T) allocioreadReadInst) allocioreadReadInst reader
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  exact ok_triple_of trivial

theorem alloc.vec.Vec.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.panic_freedom {T : Type _} (DecodersAgreeInst : spec.io.DecodersAgree T)
  (DecodersAgreeInstLawful : spec.io.DecodersAgree.Lawful T DecodersAgreeInst) («prefix» : Slice Std.U8) (rest : Slice Std.U8)
    (bytes : Slice Std.U8) (other_rest : Slice Std.U8) (other : Slice Std.U8) :
  (spec.io.DecodersAgree.bytes_prefix_only.pre
      (alloc.vec.Vec.Insts.Tls_codecSpecIoDecodersAgree DecodersAgreeInst).DeserializeInst (alloc.vec.Vec.Insts.Tls_codecSpecIoDecodersAgree DecodersAgreeInst).DeserializeBytesInst
      (alloc.vec.Vec.Insts.Tls_codecSpecIoDecodersAgree DecodersAgreeInst).corecmpPartialEqInst (alloc.vec.Vec.Insts.Tls_codecSpecIoDecodersAgree DecodersAgreeInst) «prefix» rest
      bytes other_rest other).holds →
    ⦃ ⌜ True ⌝ ⦄
    (alloc.vec.Vec.Insts.Tls_codecSpecIoDecodersAgree DecodersAgreeInst).bytes_prefix_only «prefix» rest bytes other_rest other
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro _
  exact ok_triple_of trivial

/-! ### spec.io.RoundTripMixed -/

theorem U8.Insts.Tls_codecSpecIoRoundTripMixed.round_trip_mixed_spec.panic_freedom (self_ : Std.U8) (rest : Slice Std.U8)
    (whole : Slice Std.U8) :
  (spec.io.RoundTripMixed.round_trip_mixed.pre
      U8.Insts.Tls_codecSpecIoRoundTripMixed.RoundTripStdInst U8.Insts.Tls_codecSpecIoRoundTripMixed.DecodersAgreeInst
      U8.Insts.Tls_codecSpecIoRoundTripMixed self_ rest whole).holds →
    ⦃ ⌜ True ⌝ ⦄
    U8.Insts.Tls_codecSpecIoRoundTripMixed.round_trip_mixed self_ rest whole
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro _
  exact ok_triple_of trivial

theorem quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripMixed.round_trip_mixed_spec.panic_freedom (self_ : quic_vec.VLBytes) (rest : Slice Std.U8)
    (whole : Slice Std.U8) :
  (spec.io.RoundTripMixed.round_trip_mixed.pre
      quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripMixed.RoundTripStdInst quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripMixed.DecodersAgreeInst
      quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripMixed self_ rest whole).holds →
    ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripMixed.round_trip_mixed self_ rest whole
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  intro _
  exact ok_triple_of trivial

/-! ### core.borrow.Borrow -/

theorem tls_vec.TlsVecU8.Insts.CoreBorrowBorrowSlice.borrow_spec.panic_freedom (T : Type _) (x : (tls_vec.TlsVecU8 T)) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsVecU8.Insts.CoreBorrowBorrowSlice.borrow x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU8.Insts.CoreBorrowBorrowSlice.borrow]

theorem tls_vec.TlsVecU16.Insts.CoreBorrowBorrowSlice.borrow_spec.panic_freedom (T : Type _) (x : (tls_vec.TlsVecU16 T)) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsVecU16.Insts.CoreBorrowBorrowSlice.borrow x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU16.Insts.CoreBorrowBorrowSlice.borrow]

theorem tls_vec.TlsVecU24.Insts.CoreBorrowBorrowSlice.borrow_spec.panic_freedom (T : Type _) (x : (tls_vec.TlsVecU24 T)) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsVecU24.Insts.CoreBorrowBorrowSlice.borrow x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU24.Insts.CoreBorrowBorrowSlice.borrow]

theorem tls_vec.TlsVecU32.Insts.CoreBorrowBorrowSlice.borrow_spec.panic_freedom (T : Type _) (x : (tls_vec.TlsVecU32 T)) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsVecU32.Insts.CoreBorrowBorrowSlice.borrow x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU32.Insts.CoreBorrowBorrowSlice.borrow]

theorem tls_vec.TlsByteVecU8.Insts.CoreBorrowBorrowSliceU8.borrow_spec.panic_freedom (x : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU8.Insts.CoreBorrowBorrowSliceU8.borrow x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU8.Insts.CoreBorrowBorrowSliceU8.borrow]

theorem tls_vec.TlsByteVecU16.Insts.CoreBorrowBorrowSliceU8.borrow_spec.panic_freedom (x : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU16.Insts.CoreBorrowBorrowSliceU8.borrow x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU16.Insts.CoreBorrowBorrowSliceU8.borrow]

theorem tls_vec.TlsByteVecU24.Insts.CoreBorrowBorrowSliceU8.borrow_spec.panic_freedom (x : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU24.Insts.CoreBorrowBorrowSliceU8.borrow x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU24.Insts.CoreBorrowBorrowSliceU8.borrow]

theorem tls_vec.TlsByteVecU32.Insts.CoreBorrowBorrowSliceU8.borrow_spec.panic_freedom (x : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU32.Insts.CoreBorrowBorrowSliceU8.borrow x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU32.Insts.CoreBorrowBorrowSliceU8.borrow]

theorem tls_vec.SecretTlsVecU8.Insts.CoreBorrowBorrowSlice.borrow_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) (x : (tls_vec.SecretTlsVecU8 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU8.Insts.CoreBorrowBorrowSlice.borrow zeroizeZeroizeInst) x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU8.Insts.CoreBorrowBorrowSlice.borrow]

theorem tls_vec.SecretTlsVecU16.Insts.CoreBorrowBorrowSlice.borrow_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) (x : (tls_vec.SecretTlsVecU16 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU16.Insts.CoreBorrowBorrowSlice.borrow zeroizeZeroizeInst) x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU16.Insts.CoreBorrowBorrowSlice.borrow]

theorem tls_vec.SecretTlsVecU24.Insts.CoreBorrowBorrowSlice.borrow_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) (x : (tls_vec.SecretTlsVecU24 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU24.Insts.CoreBorrowBorrowSlice.borrow zeroizeZeroizeInst) x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU24.Insts.CoreBorrowBorrowSlice.borrow]

theorem tls_vec.SecretTlsVecU32.Insts.CoreBorrowBorrowSlice.borrow_spec.panic_freedom {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) (x : (tls_vec.SecretTlsVecU32 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU32.Insts.CoreBorrowBorrowSlice.borrow zeroizeZeroizeInst) x ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU32.Insts.CoreBorrowBorrowSlice.borrow]

end tls_codec

end
