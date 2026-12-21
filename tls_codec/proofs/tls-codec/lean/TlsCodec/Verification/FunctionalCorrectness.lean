/- Functional correctness: for every function spec `X.spec.proof` and every method field
`m_spec` of a per-impl `I.Lawful` obligation (except those whose post is `true`), a
partial-correctness triple with the generated post, under the same `pre` hypotheses.

`⦃ ⌜ True ⌝ ⦄ f args ⦃ ⇓? res => ⌜ post ⌝ ⦄` is `PostCond.mayThrow`: *if* `f args`
returns `ok res`, then `post` holds. For `RustM` nothing is claimed on `fail` or `div`.
Note that `(X.post … res).holds` is itself a total triple: `post` must not panic.
Panic freedom is in `PanicFreedom.lean`; both are combined in `ProofObligations.lean`.
Hand-written proofs.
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
import TlsCodec.Verification.PanicFreedom
import TlsCodec.Verification.Helpers.RoundTrip
import TlsCodec.Verification.Helpers.DeserializeSuffix
import TlsCodec.Verification.Std.Agree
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

theorem checked_capacity.spec.functional_correctness (len : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  checked_capacity len
  ⦃ ⇓? res => ⌜ (checked_capacity.post len res).holds ⌝ ⦄ := by
  mvcgen [checked_capacity]
  all_goals (try simp only [checked_capacity.post])
  all_goals (try (intros; mvcgen))

theorem checked_alloc_len.spec.functional_correctness (a : Std.Usize) (b : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  checked_alloc_len a b
  ⦃ ⇓? res => ⌜ (checked_alloc_len.post a b res).holds ⌝ ⦄ := by
  have := Usize.hcast_Isize_MAX_val
  mvcgen [checked_alloc_len, checked_capacity, CoreModels.core.num.Usize.saturating_add_spec]
  all_goals (try simp only [checked_alloc_len.post])
  all_goals (try (intros; mvcgen))
  · exfalso; scalar_tac
  · exfalso; scalar_tac
  · intros
    mvcgen [core.result.Result.Insts.CoreCmpPartialEqResult.eq, Error.Insts.CoreCmpPartialEqError.eq]
  · mvcgen [core.result.Result.Insts.CoreCmpPartialEqResult.eq,
      core.Usize.Insts.CoreCmpPartialEqUsize]
    simp only [beq_iff_eq]
    scalar_tac
  · exfalso; scalar_tac
  · intros; exfalso; scalar_tac

/-! ### quic_vec (VLBytes, ContentLength, Vec/Slice/Str/String) -/

theorem quic_vec.tls_serialize_bytes_len.spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.tls_serialize_bytes_len bytes
  ⦃ ⇓? res => ⌜ (quic_vec.tls_serialize_bytes_len.post bytes res).holds ⌝ ⦄ := by
  mvcgen [quic_vec.tls_serialize_bytes_len, CoreModels.core.slice.Slice.len_spec]
  simp only [quic_vec.tls_serialize_bytes_len.post]
  mvcgen

theorem quic_vec.ContentLength.new.spec.functional_correctness (value : varint.TlsVarInt) :
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.ContentLength.new value
  ⦃ ⇓? res => ⌜ (quic_vec.ContentLength.new.post value res).holds ⌝ ⦄ := by
  mvcgen [quic_vec.ContentLength.new, quic_vec.ContentLength.MAX, quic_vec.MAX_MLS_LEN_spec, varint.TlsVarInt.value, varint.TlsVarInt.MAX_spec]
  all_goals (try simp only [quic_vec.ContentLength.new.post])
  all_goals (try (intros; mvcgen))

theorem quic_vec.ContentLength.from_usize.spec.functional_correctness (value : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.ContentLength.from_usize value
  ⦃ ⇓? res => ⌜ (quic_vec.ContentLength.from_usize.post value res).holds ⌝ ⦄ := by
  mvcgen
  simp only [quic_vec.ContentLength.from_usize.post]
  intros
  mvcgen [core.result.Result.is_ok_and_spec,
    quic_vec.ContentLength.from_usize._.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleContentLengthBool.call_once,
    varint.TlsVarInt.value, quic_vec.MAX_MLS_LEN_spec]
  · rename_i _ hpost t ho _ hc r hr
    subst ho hc
    obtain ⟨h1, _⟩ := hpost
    have ht : t = UScalar.cast .U64 value := UScalar.eq_of_val_eq (by rw [h1]; simp)
    subst ht
    have hle : UScalar.cast .U64 value ≤ r := by scalar_tac
    simp [hle]
  · rename_i _ hpost _ _ _ hc r hr
    subst hc
    have hn : ¬ UScalar.cast .U64 value ≤ r := by scalar_tac
    simp [hn]

theorem quic_vec.VLBytes.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec.functional_correctness   (self : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.VLBytes.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self
  ⦃ ⇓? res =>
    ⌜ (quic_vec.VLBytes.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.post
        self res).holds ⌝ ⦄ := by
  mvcgen [quic_vec.VLBytes.serialize_char]
  simp only [quic_vec.VLBytes.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.post]
  intro h1 h2
  by_cases hl : self.vec.val.length ≤ 2 ^ 30 - 1
  · obtain ⟨out, rfl, hout⟩ := h1 hl
    mvcgen [quic_vec.VLBytes.as_slice, quic_vec.VLBytes.impl.vec, core.result.Result.is_ok_and_spec,
      quic_vec.SerializeBytesVLBytes.tls_serialize_bytes._.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleContentLengthBool.call_once,
      quic_vec.SerializeBytesVLBytes.tls_serialize_bytes._.ensures.closure_1.Insts.CoreOpsFunctionFnOnceTupleVecU8Bool.call_once,
      checked_alloc_len_small, quic_vec.VLBytes.serialized_len_char, core.result.Result.is_ok]
    all_goals subst_vars
    all_goals (try simp only [Slice.len_val, Slice.length, core.result.Result.Ok.injEq,
      reduceCtorEq, false_and, exists_false] at *)
    · omega
    · subst_vars
      simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      simp only [Slice.len_val, Slice.length]
      omega
    · omega
  · obtain ⟨e, rfl⟩ := h2 (by omega)
    mvcgen [quic_vec.VLBytes.as_slice, quic_vec.VLBytes.impl.vec, core.result.Result.is_ok_and_spec,
      quic_vec.SerializeBytesVLBytes.tls_serialize_bytes._.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleContentLengthBool.call_once,
      core.result.Result.is_ok]
    subst_vars
    exfalso
    simp only [Slice.len_val, Slice.length] at *
    omega

theorem quic_vec.VLBytes.as_slice.spec.functional_correctness (self : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.VLBytes.as_slice self
  ⦃ ⇓? res => ⌜ (quic_vec.VLBytes.as_slice.post self res).holds ⌝ ⦄ := by
  mvcgen [quic_vec.VLBytes.as_slice, quic_vec.VLBytes.impl.vec]
  all_goals (try simp only [quic_vec.VLBytes.as_slice.post])
  all_goals (try (intros; mvcgen))

theorem quic_vec.VLBytes.push.spec.functional_correctness (self : quic_vec.VLBytes) (value : Std.U8) :
  (quic_vec.VLBytes.push.pre self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.VLBytes.push self value
  ⦃ ⇓? res => ⌜ (quic_vec.VLBytes.push.post self value res).holds ⌝ ⦄ := by
  hax_mvcgen [quic_vec.VLBytes.push, quic_vec.VLBytes.as_slice, quic_vec.VLBytes.impl.vec, quic_vec.VLBytes.vec_mut]
  fc_arith

theorem quic_vec.VLBytes.pop.spec.functional_correctness (self : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.VLBytes.pop self
  ⦃ ⇓? res => ⌜ (quic_vec.VLBytes.pop.post self res).holds ⌝ ⦄ := by
  mvcgen [quic_vec.VLBytes.pop, quic_vec.VLBytes.vec_mut]
  simp only [quic_vec.VLBytes.pop.post]
  mvcgen [quic_vec.VLBytes.as_slice, quic_vec.VLBytes.impl.vec, core.slice.Slice.is_empty_spec]
  · subst_vars
    rename_i res hres r hb a1 a2
    obtain ⟨hres1, hres2⟩ := hres
    exact decide_eq_true (pop_len_eq _ _ _ _ _ _ hres1 hres2 (by simp)
      (by show (Slice.len _).val = _; simp; rfl) a1)
  · subst_vars
    rename_i res hres hb ha
    obtain ⟨hres1, _⟩ := hres
    exact absurd ha (not_lt.mpr (pop_sub_le _ _ _ hres1 (by simp)))
  · subst_vars
    rename_i res hres hne
    obtain ⟨hres1, _⟩ := hres
    exact absurd (by rw [hres1]; exact pop_isSome_eq _ _ (by simp)) hne

theorem quic_vec.VLByteVec.as_slice.spec.functional_correctness (self : quic_vec.VLByteVec) :
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.VLByteVec.as_slice self
  ⦃ ⇓? res => ⌜ (quic_vec.VLByteVec.as_slice.post self res).holds ⌝ ⦄ := by
  mvcgen [quic_vec.VLByteVec.as_slice, quic_vec.VLByteVec.impl.vec]
  all_goals (try simp only [quic_vec.VLByteVec.as_slice.post])
  all_goals (try (intros; mvcgen))

theorem quic_vec.VLByteVec.push.spec.functional_correctness (self : quic_vec.VLByteVec) (value : Std.U8) :
  (quic_vec.VLByteVec.push.pre self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.VLByteVec.push self value
  ⦃ ⇓? res => ⌜ (quic_vec.VLByteVec.push.post self value res).holds ⌝ ⦄ := by
  hax_mvcgen [quic_vec.VLByteVec.push, quic_vec.VLByteVec.as_slice, quic_vec.VLByteVec.impl.vec, quic_vec.VLByteVec.vec_mut]
  fc_arith

theorem quic_vec.VLByteVec.pop.spec.functional_correctness (self : quic_vec.VLByteVec) :
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.VLByteVec.pop self
  ⦃ ⇓? res => ⌜ (quic_vec.VLByteVec.pop.post self res).holds ⌝ ⦄ := by
  mvcgen [quic_vec.VLByteVec.pop, quic_vec.VLByteVec.vec_mut]
  simp only [quic_vec.VLByteVec.pop.post]
  mvcgen [quic_vec.VLByteVec.as_slice, quic_vec.VLByteVec.impl.vec, core.slice.Slice.is_empty_spec]
  · subst_vars
    rename_i res hres r hb a1 a2
    obtain ⟨hres1, hres2⟩ := hres
    exact decide_eq_true (pop_len_eq _ _ _ _ _ _ hres1 hres2 (by simp)
      (by show (Slice.len _).val = _; simp; rfl) a1)
  · subst_vars
    rename_i res hres hb ha
    obtain ⟨hres1, _⟩ := hres
    exact absurd ha (not_lt.mpr (pop_sub_le _ _ _ hres1 (by simp)))
  · subst_vars
    rename_i res hres hne
    obtain ⟨hres1, _⟩ := hres
    exact absurd (by rw [hres1]; exact pop_isSome_eq _ _ (by simp)) hne

theorem quic_vec.VLByteSlice.as_slice.spec.functional_correctness (self : quic_vec.VLByteSlice) :
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.VLByteSlice.as_slice self
  ⦃ ⇓? res => ⌜ (quic_vec.VLByteSlice.as_slice.post self res).holds ⌝ ⦄ := by
  mvcgen [quic_vec.VLByteSlice.as_slice]
  all_goals (try simp only [quic_vec.VLByteSlice.as_slice.post])
  all_goals (try (intros; mvcgen))

theorem quic_vec.VLByteSlice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec.functional_correctness   (self : quic_vec.VLByteSlice) :
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.VLByteSlice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self
  ⦃ ⇓? res =>
    ⌜ (quic_vec.VLByteSlice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.post
        self res).holds ⌝ ⦄ := by
  mvcgen [quic_vec.VLByteSlice.serialize_char]
  simp only [quic_vec.VLByteSlice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.post]
  intro h1 h2
  by_cases hl : self.val.length ≤ 2 ^ 30 - 1
  · obtain ⟨out, rfl, hout⟩ := h1 hl
    mvcgen [core.result.Result.is_ok_and_spec,
      quic_vec.SerializeBytesVLByteSlice.tls_serialize_bytes._.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleContentLengthBool.call_once,
      quic_vec.SerializeBytesVLByteSlice.tls_serialize_bytes._.ensures.closure_1.Insts.CoreOpsFunctionFnOnceTupleVecU8Bool.call_once,
      checked_alloc_len_small, quic_vec.VLByteSlice.Insts.Tls_codecSize.tls_serialized_len,
      quic_vec.tls_serialize_bytes_len_char, core.result.Result.is_ok]
    all_goals subst_vars
    all_goals (try simp only [Slice.len_val, Slice.length, core.result.Result.Ok.injEq,
      reduceCtorEq, false_and, exists_false] at *)
    · omega
    · subst_vars
      simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      simp only [Slice.len_val, Slice.length]
      omega
    · omega
  · obtain ⟨e, rfl⟩ := h2 (by omega)
    mvcgen [core.result.Result.is_ok_and_spec,
      quic_vec.SerializeBytesVLByteSlice.tls_serialize_bytes._.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleContentLengthBool.call_once,
      core.result.Result.is_ok]
    subst_vars
    exfalso
    simp only [Slice.len_val, Slice.length] at *
    omega

theorem alloc.string.String.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.functional_correctness   (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  alloc.string.String.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes
    bytes
  ⦃ ⇓? res =>
    ⌜ (alloc.string.String.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post
        bytes res).holds ⌝ ⦄ := by
  mvcgen [alloc.string.String.deserialize_char]
  rename_i r
  intro h
  simp only [alloc.string.String.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post]
  rcases r with ⟨t, rem⟩ | e
  · obtain ⟨raw, hraw, hu⟩ := h t rem rfl
    obtain ⟨r0, hr0, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (quic_vec.VLByteVec.deserialize_char bytes)
    rw [hraw] at hr0
    obtain rfl := RustM.ok_injective hr0
    obtain ⟨hlen, hsum⟩ := hP raw rem rfl
    have hs := core.Slice.Insts.CoreCmpPartialEqSlice.eq_spec core.U8.Insts.CoreCmpPartialEqU8
      (heq := core.U8.Insts.CoreCmpPartialEqU8.eq_decide_spec)
    have htake : List.take Usize.max t.utf8U8 = raw.vec.val := by
      rw [hu]; exact List.take_of_length_le (by scalar_tac)
    mvcgen [core.result.Result.is_ok_and, hraw, hs, quic_vec.VLByteVec.as_slice,
      quic_vec.VLByteVec.impl.vec,
      string.DeserializeBytesString.tls_deserialize_bytes._.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairStringShared0SliceU8Bool.call_once,
      string.DeserializeBytesString.tls_deserialize_bytes._.ensures.closure.closure.Insts.CoreOpsFunctionFnOnceTuplePairVLByteVecShared0SliceU8Bool.call_once,
      alloc.string.String.Insts.Tls_codecSize.tls_serialized_len, Shared0Slice.size_U8_char]
    all_goals (simp only [core.result.Result.Ok.injEq] at *; subst_vars)
    all_goals (simp only [htake, Slice.len_val, Slice.length] at *)
    all_goals (clear h hP htake hs hraw hu)
    · -- `remainder.len() + value.tls_serialized_len() == bytes.len()`
      rename_i r3 r2 len hlen2 sum _ _ _ _ hr2 _ hsumv
      rw [hr2, if_pos hlen] at hlen2
      simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      simp only [Slice.len_val, Slice.length]
      omega
    · -- no overflow
      rename_i r1 r2 len hlen2 _ _ _ _ hr2 _ hov
      rw [hr2, if_pos hlen] at hlen2
      exfalso
      have := bytes.property
      scalar_tac
    · exfalso; scalar_tac
    · simp_all
    · simp_all
  · mvcgen
    intro h'
    contradiction

theorem quic_vec.secret_bytes.SecretVLBytes.as_slice.spec.functional_correctness   (self : quic_vec.secret_bytes.SecretVLBytes) :
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.secret_bytes.SecretVLBytes.as_slice self
  ⦃ ⇓? res =>
    ⌜ (quic_vec.secret_bytes.SecretVLBytes.as_slice.post self res).holds ⌝ ⦄ := by
  exact quic_vec.VLBytes.as_slice.spec.functional_correctness self

theorem quic_vec.secret_bytes.SecretVLBytes.push.spec.functional_correctness   (self : quic_vec.secret_bytes.SecretVLBytes) (value : Std.U8) :
  (quic_vec.secret_bytes.SecretVLBytes.push.pre self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.secret_bytes.SecretVLBytes.push self value
  ⦃ ⇓? res =>
    ⌜ (quic_vec.secret_bytes.SecretVLBytes.push.post self value res).holds ⌝ ⦄ := by
  exact quic_vec.VLBytes.push.spec.functional_correctness self value

theorem quic_vec.secret_bytes.SecretVLBytes.pop.spec.functional_correctness   (self : quic_vec.secret_bytes.SecretVLBytes) :
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.secret_bytes.SecretVLBytes.pop self
  ⦃ ⇓? res =>
    ⌜ (quic_vec.secret_bytes.SecretVLBytes.pop.post self res).holds ⌝ ⦄ := by
  exact quic_vec.VLBytes.pop.spec.functional_correctness self

theorem quic_vec.secret_byte_vec.SecretVLByteVec.as_slice.spec.functional_correctness   (self : quic_vec.secret_byte_vec.SecretVLByteVec) :
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.secret_byte_vec.SecretVLByteVec.as_slice self
  ⦃ ⇓? res =>
    ⌜ (quic_vec.secret_byte_vec.SecretVLByteVec.as_slice.post self
        res).holds ⌝ ⦄ := by
  exact quic_vec.VLByteVec.as_slice.spec.functional_correctness self

theorem quic_vec.secret_byte_vec.SecretVLByteVec.push.spec.functional_correctness   (self : quic_vec.secret_byte_vec.SecretVLByteVec) (value : Std.U8) :
  (quic_vec.secret_byte_vec.SecretVLByteVec.push.pre self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.secret_byte_vec.SecretVLByteVec.push self value
  ⦃ ⇓? res =>
    ⌜ (quic_vec.secret_byte_vec.SecretVLByteVec.push.post self value
        res).holds ⌝ ⦄ := by
  exact quic_vec.VLByteVec.push.spec.functional_correctness self value

theorem quic_vec.secret_byte_vec.SecretVLByteVec.pop.spec.functional_correctness   (self : quic_vec.secret_byte_vec.SecretVLByteVec) :
  ⦃ ⌜ True ⌝ ⦄
  quic_vec.secret_byte_vec.SecretVLByteVec.pop self
  ⦃ ⇓? res =>
    ⌜ (quic_vec.secret_byte_vec.SecretVLByteVec.pop.post self res).holds ⌝ ⦄ := by
  exact quic_vec.VLByteVec.pop.spec.functional_correctness self

/-! ### Round-trip lemmas (spec.rs) -/

theorem spec.u8_encode_decode.spec.functional_correctness (value : Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.u8_encode_decode value
  ⦃ ⇓? res => ⌜ (spec.u8_encode_decode.post value res).holds ⌝ ⦄ := by
  mvcgen [spec.u8_encode_decode, tls_codec.U8_deserialize_char]
  · rename_i r0 h0 cf0 v hx hcf0 s hs r1 h1 cf1 p hx1 hcf1 n hn
    obtain ⟨v0, rfl, hv0⟩ := h0
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf0
    rw [tls_codec.continue_eq_tryCF] at hcf1
    subst hcf0 hs hn
    have hlen : s.val.length = 1 := by
      rw [hv0]; simpa using (Aeneas.Std.core.num.U8.to_be_bytes value).property
    obtain ⟨a, t, ha, ht, rfl⟩ := h1.1 (by omega)
    rw [core.result.Result.Ok.injEq] at hcf1
    subst hcf1
    have hlt : t.val.length = 0 := by rw [ht]; simp [hlen]
    have haa : a = Aeneas.Std.core.num.U8.to_be_bytes value := by
      apply Std.Array.ext _ _
      rw [ha, hv0]
      simpa using (Aeneas.Std.core.num.U8.to_be_bytes value).property
    rw [haa, tls_codec.U8_from_be_bytes_to_be_bytes]
    simp only [spec.u8_encode_decode.post]
    mvcgen [core.result.Result.is_ok_and_spec,
      spec.__3.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairU8UsizeBool.call_once]
    · rename_i heq _
      rw [core.result.Result.Ok.injEq] at heq
      subst heq
      simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      simp [Slice.len, hlt]
    · rename_i heq hne
      rw [core.result.Result.Ok.injEq] at heq
      subst heq
      exact absurd rfl hne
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

theorem spec.u8_decode_encode.spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.u8_decode_encode bytes
  ⦃ ⇓? res => ⌜ (spec.u8_decode_encode.post bytes res).holds ⌝ ⦄ := by
  mvcgen [spec.u8_decode_encode, tls_codec.U8_deserialize_char]
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 n3 hs1 hs2 r4 h4 cf4 v hx4 hcf4
    have hl : 1 ≤ bytes.val.length := by
      by_contra hn
      rw [h0.2 (by omega)] at hcf0
      simp only [tls_codec.tryCF, reduceCtorEq] at hcf0
    obtain ⟨a, t, ha, ht, rfl⟩ := h0.1 hl
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf0
    subst hcf0
    obtain ⟨v0, rfl, hv0⟩ := h4
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf4
    subst hcf4
    simp only [spec.u8_decode_encode.post]
    mvcgen [core.result.Result.is_ok_and_spec]
    rename_i heq
    rw [core.result.Result.Ok.injEq] at heq
    subst heq
    obtain ⟨b, hb, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (tls_codec.prefixCheck_spec bytes v0 n3)
    have e : spec.__4.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairVecU8UsizeBool.call_once
        bytes (v0, n3) = tls_codec.prefixCheck bytes (v0, n3) := rfl
    rw [e, hb]
    mvcgen
    rw [hP]
    rw [tls_codec.U8_to_be_bytes_from_be_bytes] at hv0
    have h1 : n1.val = bytes.val.length := by rw [hn1]; simp [Slice.len]
    have h2 : n2.val = t.val.length := by rw [hn2]; simp [Slice.len]
    have h3 : t.val.length = bytes.val.length - 1 := by rw [ht]; simp
    have h4 : n3.val = 1 := by scalar_tac
    refine ⟨by omega, ?_⟩
    rw [h4]
    exact (hv0.trans ha).symm
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 n3 hs1 hs2 r4 h4 cf4 resid hx4
    obtain ⟨v0, rfl, hv0⟩ := h4
    intro hb
    exfalso
    simp only [tls_codec.tryCF, reduceCtorEq] at hb
  · apply tls_codec.try_break_vc
    intros
    mvcgen
    intro _
    show (do let a ← spec.u8_decode_encode.post bytes (core.result.Result.Err _); pure (a = true)).holds
    simp only [spec.u8_decode_encode.post]
    mvcgen
    rename_i hne
    intro h
    exact absurd h hne

theorem spec.u16_encode_decode.spec.functional_correctness (value : Std.U16) :
  ⦃ ⌜ True ⌝ ⦄
  spec.u16_encode_decode value
  ⦃ ⇓? res => ⌜ (spec.u16_encode_decode.post value res).holds ⌝ ⦄ := by
  mvcgen [spec.u16_encode_decode, tls_codec.U16_deserialize_char]
  · rename_i r0 h0 cf0 v hx hcf0 s hs r1 h1 cf1 p hx1 hcf1 n hn
    obtain ⟨v0, rfl, hv0⟩ := h0
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf0
    rw [tls_codec.continue_eq_tryCF] at hcf1
    subst hcf0 hs hn
    have hlen : s.val.length = 2 := by
      rw [hv0]; simpa using (Aeneas.Std.core.num.U16.to_be_bytes value).property
    obtain ⟨a, t, ha, ht, rfl⟩ := h1.1 (by omega)
    rw [core.result.Result.Ok.injEq] at hcf1
    subst hcf1
    have hlt : t.val.length = 0 := by rw [ht]; simp [hlen]
    have haa : a = Aeneas.Std.core.num.U16.to_be_bytes value := by
      apply Std.Array.ext _ _
      rw [ha, hv0]
      simpa using (Aeneas.Std.core.num.U16.to_be_bytes value).property
    rw [haa, tls_codec.U16_from_be_bytes_to_be_bytes]
    simp only [spec.u16_encode_decode.post]
    mvcgen [core.result.Result.is_ok_and_spec,
      spec.__5.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairU16UsizeBool.call_once]
    · rename_i heq _
      rw [core.result.Result.Ok.injEq] at heq
      subst heq
      simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      simp [Slice.len, hlt]
    · rename_i heq hne
      rw [core.result.Result.Ok.injEq] at heq
      subst heq
      exact absurd rfl hne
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

theorem spec.u16_decode_encode.spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.u16_decode_encode bytes
  ⦃ ⇓? res => ⌜ (spec.u16_decode_encode.post bytes res).holds ⌝ ⦄ := by
  mvcgen [spec.u16_decode_encode, tls_codec.U16_deserialize_char]
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 n3 hs1 hs2 r4 h4 cf4 v hx4 hcf4
    have hl : 2 ≤ bytes.val.length := by
      by_contra hn
      rw [h0.2 (by omega)] at hcf0
      simp only [tls_codec.tryCF, reduceCtorEq] at hcf0
    obtain ⟨a, t, ha, ht, rfl⟩ := h0.1 hl
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf0
    subst hcf0
    obtain ⟨v0, rfl, hv0⟩ := h4
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf4
    subst hcf4
    simp only [spec.u16_decode_encode.post]
    mvcgen [core.result.Result.is_ok_and_spec]
    rename_i heq
    rw [core.result.Result.Ok.injEq] at heq
    subst heq
    obtain ⟨b, hb, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (tls_codec.prefixCheck_spec bytes v0 n3)
    have e : spec.__6.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairVecU8UsizeBool.call_once
        bytes (v0, n3) = tls_codec.prefixCheck bytes (v0, n3) := rfl
    rw [e, hb]
    mvcgen
    rw [hP]
    rw [tls_codec.U16_to_be_bytes_from_be_bytes] at hv0
    have h1 : n1.val = bytes.val.length := by rw [hn1]; simp [Slice.len]
    have h2 : n2.val = t.val.length := by rw [hn2]; simp [Slice.len]
    have h3 : t.val.length = bytes.val.length - 2 := by rw [ht]; simp
    have h4 : n3.val = 2 := by scalar_tac
    refine ⟨by omega, ?_⟩
    rw [h4]
    exact (hv0.trans ha).symm
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 n3 hs1 hs2 r4 h4 cf4 resid hx4
    obtain ⟨v0, rfl, hv0⟩ := h4
    intro hb
    exfalso
    simp only [tls_codec.tryCF, reduceCtorEq] at hb
  · apply tls_codec.try_break_vc
    intros
    mvcgen
    intro _
    show (do let a ← spec.u16_decode_encode.post bytes (core.result.Result.Err _); pure (a = true)).holds
    simp only [spec.u16_decode_encode.post]
    mvcgen
    rename_i hne
    intro h
    exact absurd h hne

theorem spec.u32_encode_decode.spec.functional_correctness (value : Std.U32) :
  ⦃ ⌜ True ⌝ ⦄
  spec.u32_encode_decode value
  ⦃ ⇓? res => ⌜ (spec.u32_encode_decode.post value res).holds ⌝ ⦄ := by
  mvcgen [spec.u32_encode_decode, tls_codec.U32_deserialize_char]
  · rename_i r0 h0 cf0 v hx hcf0 s hs r1 h1 cf1 p hx1 hcf1 n hn
    obtain ⟨v0, rfl, hv0⟩ := h0
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf0
    rw [tls_codec.continue_eq_tryCF] at hcf1
    subst hcf0 hs hn
    have hlen : s.val.length = 4 := by
      rw [hv0]; simpa using (Aeneas.Std.core.num.U32.to_be_bytes value).property
    obtain ⟨a, t, ha, ht, rfl⟩ := h1.1 (by omega)
    rw [core.result.Result.Ok.injEq] at hcf1
    subst hcf1
    have hlt : t.val.length = 0 := by rw [ht]; simp [hlen]
    have haa : a = Aeneas.Std.core.num.U32.to_be_bytes value := by
      apply Std.Array.ext _ _
      rw [ha, hv0]
      simpa using (Aeneas.Std.core.num.U32.to_be_bytes value).property
    rw [haa, tls_codec.U32_from_be_bytes_to_be_bytes]
    simp only [spec.u32_encode_decode.post]
    mvcgen [core.result.Result.is_ok_and_spec,
      spec.__7.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairU32UsizeBool.call_once]
    · rename_i heq _
      rw [core.result.Result.Ok.injEq] at heq
      subst heq
      simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      simp [Slice.len, hlt]
    · rename_i heq hne
      rw [core.result.Result.Ok.injEq] at heq
      subst heq
      exact absurd rfl hne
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

theorem spec.u32_decode_encode.spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.u32_decode_encode bytes
  ⦃ ⇓? res => ⌜ (spec.u32_decode_encode.post bytes res).holds ⌝ ⦄ := by
  mvcgen [spec.u32_decode_encode, tls_codec.U32_deserialize_char]
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 n3 hs1 hs2 r4 h4 cf4 v hx4 hcf4
    have hl : 4 ≤ bytes.val.length := by
      by_contra hn
      rw [h0.2 (by omega)] at hcf0
      simp only [tls_codec.tryCF, reduceCtorEq] at hcf0
    obtain ⟨a, t, ha, ht, rfl⟩ := h0.1 hl
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf0
    subst hcf0
    obtain ⟨v0, rfl, hv0⟩ := h4
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf4
    subst hcf4
    simp only [spec.u32_decode_encode.post]
    mvcgen [core.result.Result.is_ok_and_spec]
    rename_i heq
    rw [core.result.Result.Ok.injEq] at heq
    subst heq
    obtain ⟨b, hb, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (tls_codec.prefixCheck_spec bytes v0 n3)
    have e : spec.__8.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairVecU8UsizeBool.call_once
        bytes (v0, n3) = tls_codec.prefixCheck bytes (v0, n3) := rfl
    rw [e, hb]
    mvcgen
    rw [hP]
    rw [tls_codec.U32_to_be_bytes_from_be_bytes] at hv0
    have h1 : n1.val = bytes.val.length := by rw [hn1]; simp [Slice.len]
    have h2 : n2.val = t.val.length := by rw [hn2]; simp [Slice.len]
    have h3 : t.val.length = bytes.val.length - 4 := by rw [ht]; simp
    have h4 : n3.val = 4 := by scalar_tac
    refine ⟨by omega, ?_⟩
    rw [h4]
    exact (hv0.trans ha).symm
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 n3 hs1 hs2 r4 h4 cf4 resid hx4
    obtain ⟨v0, rfl, hv0⟩ := h4
    intro hb
    exfalso
    simp only [tls_codec.tryCF, reduceCtorEq] at hb
  · apply tls_codec.try_break_vc
    intros
    mvcgen
    intro _
    show (do let a ← spec.u32_decode_encode.post bytes (core.result.Result.Err _); pure (a = true)).holds
    simp only [spec.u32_decode_encode.post]
    mvcgen
    rename_i hne
    intro h
    exact absurd h hne

theorem spec.u64_encode_decode.spec.functional_correctness (value : Std.U64) :
  ⦃ ⌜ True ⌝ ⦄
  spec.u64_encode_decode value
  ⦃ ⇓? res => ⌜ (spec.u64_encode_decode.post value res).holds ⌝ ⦄ := by
  mvcgen [spec.u64_encode_decode, tls_codec.U64_deserialize_char]
  · rename_i r0 h0 cf0 v hx hcf0 s hs r1 h1 cf1 p hx1 hcf1 n hn
    obtain ⟨v0, rfl, hv0⟩ := h0
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf0
    rw [tls_codec.continue_eq_tryCF] at hcf1
    subst hcf0 hs hn
    have hlen : s.val.length = 8 := by
      rw [hv0]; simpa using (Aeneas.Std.core.num.U64.to_be_bytes value).property
    obtain ⟨a, t, ha, ht, rfl⟩ := h1.1 (by omega)
    rw [core.result.Result.Ok.injEq] at hcf1
    subst hcf1
    have hlt : t.val.length = 0 := by rw [ht]; simp [hlen]
    have haa : a = Aeneas.Std.core.num.U64.to_be_bytes value := by
      apply Std.Array.ext _ _
      rw [ha, hv0]
      simpa using (Aeneas.Std.core.num.U64.to_be_bytes value).property
    rw [haa, tls_codec.U64_from_be_bytes_to_be_bytes]
    simp only [spec.u64_encode_decode.post]
    mvcgen [core.result.Result.is_ok_and_spec,
      spec.__9.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairU64UsizeBool.call_once]
    · rename_i heq _
      rw [core.result.Result.Ok.injEq] at heq
      subst heq
      simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      simp [Slice.len, hlt]
    · rename_i heq hne
      rw [core.result.Result.Ok.injEq] at heq
      subst heq
      exact absurd rfl hne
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

theorem spec.u64_decode_encode.spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.u64_decode_encode bytes
  ⦃ ⇓? res => ⌜ (spec.u64_decode_encode.post bytes res).holds ⌝ ⦄ := by
  mvcgen [spec.u64_decode_encode, tls_codec.U64_deserialize_char]
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 n3 hs1 hs2 r4 h4 cf4 v hx4 hcf4
    have hl : 8 ≤ bytes.val.length := by
      by_contra hn
      rw [h0.2 (by omega)] at hcf0
      simp only [tls_codec.tryCF, reduceCtorEq] at hcf0
    obtain ⟨a, t, ha, ht, rfl⟩ := h0.1 hl
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf0
    subst hcf0
    obtain ⟨v0, rfl, hv0⟩ := h4
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf4
    subst hcf4
    simp only [spec.u64_decode_encode.post]
    mvcgen [core.result.Result.is_ok_and_spec]
    rename_i heq
    rw [core.result.Result.Ok.injEq] at heq
    subst heq
    obtain ⟨b, hb, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (tls_codec.prefixCheck_spec bytes v0 n3)
    have e : spec.__10.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairVecU8UsizeBool.call_once
        bytes (v0, n3) = tls_codec.prefixCheck bytes (v0, n3) := rfl
    rw [e, hb]
    mvcgen
    rw [hP]
    rw [tls_codec.U64_to_be_bytes_from_be_bytes] at hv0
    have h1 : n1.val = bytes.val.length := by rw [hn1]; simp [Slice.len]
    have h2 : n2.val = t.val.length := by rw [hn2]; simp [Slice.len]
    have h3 : t.val.length = bytes.val.length - 8 := by rw [ht]; simp
    have h4 : n3.val = 8 := by scalar_tac
    refine ⟨by omega, ?_⟩
    rw [h4]
    exact (hv0.trans ha).symm
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 n3 hs1 hs2 r4 h4 cf4 resid hx4
    obtain ⟨v0, rfl, hv0⟩ := h4
    intro hb
    exfalso
    simp only [tls_codec.tryCF, reduceCtorEq] at hb
  · apply tls_codec.try_break_vc
    intros
    mvcgen
    intro _
    show (do let a ← spec.u64_decode_encode.post bytes (core.result.Result.Err _); pure (a = true)).holds
    simp only [spec.u64_decode_encode.post]
    mvcgen
    rename_i hne
    intro h
    exact absurd h hne

theorem spec.u24_encode_decode.spec.functional_correctness (value : U24) :
  ⦃ ⌜ True ⌝ ⦄
  spec.u24_encode_decode value
  ⦃ ⇓? res => ⌜ (spec.u24_encode_decode.post value res).holds ⌝ ⦄ := by
  mvcgen [spec.u24_encode_decode, tls_codec.U24_deserialize_char]
  · rename_i r0 h0 cf0 v hx hcf0 s hs r1 h1 cf1 p hx1 hcf1 n hn
    obtain ⟨v0, rfl, hv0⟩ := h0
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf0
    rw [tls_codec.continue_eq_tryCF] at hcf1
    subst hcf0 hs hn
    have hlen : s.val.length = 3 := by
      rw [hv0]; exact value.property
    obtain ⟨a, t, ha, ht, rfl⟩ := h1.1 (by omega)
    rw [core.result.Result.Ok.injEq] at hcf1
    subst hcf1
    have hlt : t.val.length = 0 := by rw [ht]; simp [hlen]
    have haa : a = value := by
      apply Std.Array.ext _ _
      rw [ha, hv0]
      simpa using value.property
    subst haa
    simp only [spec.u24_encode_decode.post]
    mvcgen [core.result.Result.is_ok_and_spec,
      spec.__11.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairU24UsizeBool.call_once,
      tls_codec.U24_eq_spec]
    · rename_i hok _ _ _
      rw [core.result.Result.Ok.injEq] at hok
      subst hok
      simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      simp [Slice.len, hlt]
    · rename_i hok r2 hne hd
      rw [core.result.Result.Ok.injEq] at hok
      subst hok
      exact absurd (by rw [hd]; simp) hne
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

theorem spec.u24_decode_encode.spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.u24_decode_encode bytes
  ⦃ ⇓? res => ⌜ (spec.u24_decode_encode.post bytes res).holds ⌝ ⦄ := by
  mvcgen [spec.u24_decode_encode, tls_codec.U24_deserialize_char]
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 n3 hs1 hs2 r4 h4 cf4 v hx4 hcf4
    have hl : 3 ≤ bytes.val.length := by
      by_contra hn
      rw [h0.2 (by omega)] at hcf0
      simp only [tls_codec.tryCF, reduceCtorEq] at hcf0
    obtain ⟨a, t, ha, ht, rfl⟩ := h0.1 hl
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf0
    subst hcf0
    obtain ⟨v0, rfl, hv0⟩ := h4
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf4
    subst hcf4
    simp only [spec.u24_decode_encode.post]
    mvcgen [core.result.Result.is_ok_and_spec]
    rename_i heq
    rw [core.result.Result.Ok.injEq] at heq
    subst heq
    obtain ⟨b, hb, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (tls_codec.prefixCheck_spec bytes v0 n3)
    have e : spec.__12.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairVecU8UsizeBool.call_once
        bytes (v0, n3) = tls_codec.prefixCheck bytes (v0, n3) := rfl
    rw [e, hb]
    mvcgen
    rw [hP]
    have h1 : n1.val = bytes.val.length := by rw [hn1]; simp [Slice.len]
    have h2 : n2.val = t.val.length := by rw [hn2]; simp [Slice.len]
    have h3 : t.val.length = bytes.val.length - 3 := by rw [ht]; simp
    have h4 : n3.val = 3 := by scalar_tac
    refine ⟨by omega, ?_⟩
    rw [h4]
    exact (hv0.trans ha).symm
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 n3 hs1 hs2 r4 h4 cf4 resid hx4
    obtain ⟨v0, rfl, hv0⟩ := h4
    intro hb
    exfalso
    simp only [tls_codec.tryCF, reduceCtorEq] at hb
  · apply tls_codec.try_break_vc
    intros
    mvcgen
    intro _
    show (do let a ← spec.u24_decode_encode.post bytes (core.result.Result.Err _); pure (a = true)).holds
    simp only [spec.u24_decode_encode.post]
    mvcgen
    rename_i hne
    intro h
    exact absurd h hne

attribute [local spec high] tls_codec.ArrayU8LEN_deserialize_char in
theorem spec.array4_encode_decode.spec.functional_correctness (value : Array Std.U8 4#usize) :
  ⦃ ⌜ True ⌝ ⦄
  spec.array4_encode_decode value
  ⦃ ⇓? res => ⌜ (spec.array4_encode_decode.post value res).holds ⌝ ⦄ := by
  have c4 : (4#usize).val = 4 := by scalar_tac
  mvcgen [spec.array4_encode_decode, tls_codec.ArrayU8LEN_deserialize_char]
  · rename_i r0 h0 cf0 v hx hcf0 s hs r1 h1 cf1 p hx1 hcf1 n hn
    obtain ⟨v0, rfl, hv0⟩ := h0
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf0
    rw [tls_codec.continue_eq_tryCF] at hcf1
    subst hcf0 hs hn
    have hlen : s.val.length = 4 := by
      rw [hv0]; exact value.property
    obtain ⟨a, t, ha, ht, rfl⟩ := h1.1 (by omega)
    rw [core.result.Result.Ok.injEq] at hcf1
    subst hcf1
    have hlt : t.val.length = 0 := by rw [ht]; simp [hlen]
    have haa : a = value := by
      apply Std.Array.ext _ _
      rw [ha, hv0]
      simpa using value.property
    subst haa
    simp only [spec.array4_encode_decode.post]
    mvcgen [core.result.Result.is_ok_and_spec,
      spec.__13.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairArrayU84UsizeBool.call_once,
      tls_codec.Array_U8_eq_spec]
    · rename_i hok _ _ _
      rw [core.result.Result.Ok.injEq] at hok
      subst hok
      simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      simp [Slice.len, hlt]
    · rename_i hok r2 hne hd
      rw [core.result.Result.Ok.injEq] at hok
      subst hok
      exact absurd (by rw [hd]; simp) hne
  · rename_i r0 h0 cf0 v hx hcf0 s hs r1 h1 cf1 resid hx1
    obtain ⟨v0, rfl, hv0⟩ := h0
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf0
    subst hcf0 hs
    have hlen : s.val.length = 4 := by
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

attribute [local spec high] tls_codec.ArrayU8LEN_deserialize_char in
theorem spec.array4_decode_encode.spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.array4_decode_encode bytes
  ⦃ ⇓? res => ⌜ (spec.array4_decode_encode.post bytes res).holds ⌝ ⦄ := by
  have c4 : (4#usize).val = 4 := by scalar_tac
  mvcgen [spec.array4_decode_encode, tls_codec.ArrayU8LEN_deserialize_char]
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 n3 hs1 hs2 r4 h4 cf4 v hx4 hcf4
    have hl : 4 ≤ bytes.val.length := by
      by_contra hn
      rw [h0.2 (by omega)] at hcf0
      simp only [tls_codec.tryCF, reduceCtorEq] at hcf0
    obtain ⟨a, t, ha, ht, rfl⟩ := h0.1 hl
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf0
    subst hcf0
    obtain ⟨v0, rfl, hv0⟩ := h4
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf4
    subst hcf4
    simp only [spec.array4_decode_encode.post]
    mvcgen [core.result.Result.is_ok_and_spec]
    rename_i heq
    rw [core.result.Result.Ok.injEq] at heq
    subst heq
    obtain ⟨b, hb, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (tls_codec.prefixCheck_spec bytes v0 n3)
    have e : spec.__14.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairVecU8UsizeBool.call_once
        bytes (v0, n3) = tls_codec.prefixCheck bytes (v0, n3) := rfl
    rw [e, hb]
    mvcgen
    rw [hP]
    have h1 : n1.val = bytes.val.length := by rw [hn1]; simp [Slice.len]
    have h2 : n2.val = t.val.length := by rw [hn2]; simp [Slice.len]
    have h3 : t.val.length = bytes.val.length - 4 := by rw [ht]; simp
    have h4 : n3.val = 4 := by scalar_tac
    refine ⟨by omega, ?_⟩
    rw [h4]
    exact (hv0.trans ha).symm
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 n3 hs1 hs2 r4 h4 cf4 resid hx4
    obtain ⟨v0, rfl, hv0⟩ := h4
    intro hb
    exfalso
    simp only [tls_codec.tryCF, reduceCtorEq] at hb
  · apply tls_codec.try_break_vc
    intros
    mvcgen
    intro _
    show (do let a ← spec.array4_decode_encode.post bytes (core.result.Result.Err _); pure (a = true)).holds
    simp only [spec.array4_decode_encode.post]
    mvcgen
    rename_i hne
    intro h
    exact absurd h hne

theorem spec.option_u16_encode_decode.spec.functional_correctness (value : core.option.Option Std.U16) :
  ⦃ ⌜ True ⌝ ⦄
  spec.option_u16_encode_decode value
  ⦃ ⇓? res => ⌜ (spec.option_u16_encode_decode.post value res).holds ⌝ ⦄ := by
  mvcgen [spec.option_u16_encode_decode, tls_codec.Option_U16_serialize_char,
    tls_codec.Option_U16_deserialize_char]
  · rename_i r0 h0 cf0 val hx hcf0 s hs r1 h1 cf1 p hx1 hcf1 n hn
    obtain ⟨v0, rfl, hv0⟩ := h0
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf0
    rw [tls_codec.continue_eq_tryCF] at hcf1
    subst hcf0 hs hn
    cases value with
    | none =>
      have hb : s.val = [0#u8] := hv0
      obtain ⟨t, ht, hr⟩ := h1.1 [] hb
      rw [hr, core.result.Result.Ok.injEq] at hcf1
      subst hcf1
      simp only [spec.option_u16_encode_decode.post]
      mvcgen [core.result.Result.is_ok_and_spec,
        spec.__15.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairOptionU16UsizeBool.call_once,
        core.option.Option.Insts.CoreCmpPartialEqOption.eq]
      · rename_i q hq x hx2 hh
        rw [core.result.Result.Ok.injEq] at hq
        subst hq
        exact absurd hx2 (by simp)
      · rename_i q hq hx2 hh
        rw [core.result.Result.Ok.injEq] at hq
        subst hq
        simp only [decide_eq_true_eq]
        apply UScalar.eq_of_val_eq
        simp [Slice.len, ht]
    | some x =>
      have hb : s.val = 1#u8 :: (Aeneas.Std.core.num.U16.to_be_bytes x).val := hv0
      have hlen : (Aeneas.Std.core.num.U16.to_be_bytes x).val.length = 2 := by
        simp
      obtain ⟨a, t, ha, ht, hr⟩ := h1.2.1 _ hb (by omega)
      rw [hr, core.result.Result.Ok.injEq] at hcf1
      subst hcf1
      have haa : a = Aeneas.Std.core.num.U16.to_be_bytes x := by
        apply Std.Array.ext _ _
        rw [ha, List.take_of_length_le (by omega)]
      have hlt : t.val.length = 0 := by rw [ht]; simp [hlen]
      rw [haa, tls_codec.U16_from_be_bytes_to_be_bytes]
      simp only [spec.option_u16_encode_decode.post]
      mvcgen [core.result.Result.is_ok_and_spec,
        spec.__15.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairOptionU16UsizeBool.call_once,
        core.option.Option.Insts.CoreCmpPartialEqOption.eq]
      · rename_i pr hq y hy
        rw [core.result.Result.Ok.injEq] at hq
        subst hq
        simp only [Option.some.injEq] at hy
        subst hy
        mvcgen [core.U16.Insts.CoreCmpPartialEqU16]
        · simp only [decide_eq_true_eq]
          apply UScalar.eq_of_val_eq
          simp [Slice.len, hlt]
        · rename_i hne
          exact absurd (by simp) hne
      · rename_i q hq hy hh
        rw [core.result.Result.Ok.injEq] at hq
        subst hq
        exact absurd hy (by simp)
  · rename_i r0 h0 cf0 v hx hcf0 s hs r1 h1 cf1 resid hx1
    apply tls_codec.try_break_vc
    intro e he
    exfalso
    obtain ⟨v0, rfl, hv0⟩ := h0
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf0
    subst hcf0 hs
    cases value with
    | none => obtain ⟨t, -, hr⟩ := h1.1 [] hv0; simp [hr] at he
    | some x => obtain ⟨a, t, -, -, hr⟩ := h1.2.1 _ hv0 (by simp); simp [hr] at he
  close_err_absurd

theorem spec.option_u16_decode_encode.spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.option_u16_decode_encode bytes
  ⦃ ⇓? res => ⌜ (spec.option_u16_decode_encode.post bytes res).holds ⌝ ⦄ := by
  mvcgen [spec.option_u16_decode_encode, tls_codec.Option_U16_serialize_char,
    tls_codec.Option_U16_deserialize_char]
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 n3 hs1 hs2 r4 h4 cf4 v hx4 hcf4
    obtain ⟨v0, rfl, hv0⟩ := h4
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf4
    subst hcf4
    rw [tls_codec.continue_eq_tryCF] at hcf0
    have hchar := h0.2.2 p.1 p.2 (by rw [hcf0])
    simp only [spec.option_u16_decode_encode.post]
    mvcgen [core.result.Result.is_ok_and_spec]
    rename_i heq
    rw [core.result.Result.Ok.injEq] at heq
    subst heq
    obtain ⟨b, hb, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (tls_codec.prefixCheck_spec bytes v0 n3)
    have e : spec.__16.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairVecU8UsizeBool.call_once
        bytes (v0, n3) = tls_codec.prefixCheck bytes (v0, n3) := rfl
    rw [e, hb]
    mvcgen
    rw [hP]
    have h1 : n1.val = bytes.val.length := by rw [hn1]; simp [Slice.len]
    have h2 : n2.val = p.2.val.length := by rw [hn2]; simp [Slice.len]
    rcases hchar with ⟨l, hbl, hp1, hp2⟩ | ⟨a, l, hbl, hp1, hp2⟩
    · rw [hp1] at hv0
      have h4 : n3.val = 1 := by
        rw [hbl] at h1; rw [hp2] at h2; simp at h1; scalar_tac
      refine ⟨by omega, ?_⟩
      rw [h4, hbl]
      simp only [hv0, List.take_succ_cons, List.take_zero]
    · rw [hp1] at hv0
      have hal : a.val.length = 2 := by simp
      have h4 : n3.val = 3 := by
        rw [hbl] at h1; rw [hp2] at h2; simp [hal] at h1; scalar_tac
      refine ⟨by omega, ?_⟩
      rw [h4, hbl]
      simp only [hv0, tls_codec.U16_to_be_bytes_from_be_bytes, List.take_succ_cons]
      rw [List.take_left' hal]
  · apply tls_codec.try_break_vc
    intros
    mvcgen
    intro _
    show (do let a ← spec.option_u16_decode_encode.post bytes (core.result.Result.Err _); pure (a = true)).holds
    simp only [spec.option_u16_decode_encode.post]
    mvcgen
    rename_i hne
    intro h
    exact absurd h hne
  · apply tls_codec.try_break_vc
    intros
    mvcgen
    intro _
    show (do let a ← spec.option_u16_decode_encode.post bytes (core.result.Result.Err _); pure (a = true)).holds
    simp only [spec.option_u16_decode_encode.post]
    mvcgen
    rename_i hne
    intro h
    exact absurd h hne

theorem spec.varint_encode_decode.spec.functional_correctness (value : varint.TlsVarInt) :
  (spec.varint_encode_decode.pre value).holds →
  ⦃ ⌜ True ⌝ ⦄
  spec.varint_encode_decode value
  ⦃ ⇓? res => ⌜ (spec.varint_encode_decode.post value res).holds ⌝ ⦄ := by
  intro hpre
  have hv : value.val ≤ 2 ^ 62 - 1 := by
    obtain ⟨m, hm, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp varint.TlsVarInt.MAX_spec
    simp only [spec.varint_encode_decode.pre, varint.TlsVarInt.value] at hpre
    rw [hm] at hpre
    obtain ⟨r, hr, hp⟩ := Aeneas.Std.triple_iff_exists_ok.mp hpre
    have hr' : r = (decide (value.val ≤ m.val) = true) := by
      simp only [Aeneas.Std.bind_ok, Aeneas.Std.bind_tc_ok, RustM.pure_eq_ok] at hr
      exact (RustM.ok_injective hr).symm
    simp [hr'] at hp
    omega
  mvcgen [spec.varint_encode_decode, varint.TlsVarInt.serialize_content,
    varint.TlsVarInt.deserialize_content_ok]
  · rename_i r0 h0 cf0 val1 hx hcf0 s hs r1 h1 cf1 p hx1 hcf1 n hn
    rw [tls_codec.continue_eq_tryCF] at hcf0 hcf1
    subst hs
    obtain ⟨v, rfl, hv0⟩ := h0
    rw [core.result.Result.Ok.injEq] at hcf0
    subst hcf0
    obtain ⟨b0, l, L, hbl, hL, -, hpfx, -, ht, hval, -⟩ := h1.1 p.1 p.2 (by rw [hcf1])
    have hc : b0.val :: l.map (·.val) = tls_codec.varint.encList value.val := by
      simp only [tls_codec.varint.encList, ← hv0, ← List.map_cons, ← hbl]
    obtain ⟨-, hl', hv'⟩ := tls_codec.varint.dec_of_enc b0.val (l.map (·.val)) L value.val p.1.val
      hv hc hL hpfx (by rw [hval, ← List.map_take, List.foldl_map])
    simp only [spec.varint_encode_decode.post]
    mvcgen [core.result.Result.is_ok_and_spec,
      spec.__18.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairTlsVarIntUsizeBool.call_once,
      varint.TlsVarInt.Insts.CoreCmpPartialEqTlsVarInt.eq]
    · rename_i t heq hdec
      rw [core.result.Result.Ok.injEq] at heq
      subst heq
      simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      simp_all [Slice.len]
    · rename_i t heq hdec
      rw [core.result.Result.Ok.injEq] at heq
      subst heq
      exact absurd (by simpa using UScalar.eq_of_val_eq hv') hdec
  · rename_i r0 h0 cf0 val1 hx hcf0 s hs r1 h1 cf1 resid hx1
    apply tls_codec.try_break_vc
    intro e he
    exfalso
    obtain ⟨v, rfl, hv0⟩ := h0
    rw [tls_codec.continue_eq_tryCF, core.result.Result.Ok.injEq] at hcf0
    subst hcf0 hs
    obtain ⟨p, hp⟩ := h1.2 ⟨value.val, [], hv, by
      simp only [List.append_nil, tls_codec.varint.encList, ← hv0]⟩
    simp [hp] at he
  close_err_absurd

theorem spec.varint_decode_encode.spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.varint_decode_encode bytes
  ⦃ ⇓? res => ⌜ (spec.varint_decode_encode.post bytes res).holds ⌝ ⦄ := by
  mvcgen [spec.varint_decode_encode, varint.TlsVarInt.serialize_content,
    varint.TlsVarInt.deserialize_content]
  · -- the decoded value is at most `MAX`
    rename_i r0 h0 cf0 p hx hcf0 _ _ _ _ _ _ _
    rw [tls_codec.continue_eq_tryCF] at hcf0
    obtain ⟨_, _, _, _, _, _, _, _, _, _, hmax⟩ := h0 p.1 p.2 (by rw [hcf0])
    exact hmax
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 n3 hs1 hs2 r1 h1 cf1 val x hcf1
    rw [tls_codec.continue_eq_tryCF] at hcf0 hcf1
    obtain ⟨b0, l, L, hbl, hL, hLv, hpfx, hle, ht, hval, hmax⟩ := h0 p.1 p.2 (by rw [hcf0])
    have hb0 : b0.val < 256 := by have := b0.hBounds; simpa using this
    have hl : ∀ x ∈ l.map (·.val), x < 256 := by
      simp only [List.mem_map]; rintro _ ⟨a, -, rfl⟩; have := a.hBounds; simpa using this
    have hE := tls_codec.varint.enc_of_dec b0.val (l.map (·.val)) L p.1.val hmax hb0 hl hLv hpfx
      (by simpa using hle) (by rw [hval, ← List.map_take, List.foldl_map])
    have hlen : bytes.val.length = l.length + 1 := by rw [hbl]; rfl
    have h3 : n3.val = L := by
      have h1 : n1.val = bytes.val.length := by rw [hn1]; simp [Slice.len]
      have h2 : n2.val = p.2.val.length := by rw [hn2]; simp [Slice.len]
      rw [ht] at h2; simp only [List.length_drop] at h2; omega
    obtain ⟨v', hr1, hv'⟩ := h1
    rw [hr1, core.result.Result.Ok.injEq] at hcf1
    subst hcf1
    simp only [spec.varint_decode_encode.post]
    mvcgen [core.result.Result.is_ok_and_spec]
    rename_i heq
    rw [core.result.Result.Ok.injEq] at heq
    subst heq
    obtain ⟨b, hb, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (tls_codec.prefixCheck_spec bytes v' n3)
    have e : spec.__19.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairVecU8UsizeBool.call_once
        bytes (v', n3) = tls_codec.prefixCheck bytes (v', n3) := rfl
    rw [e, hb]
    mvcgen
    rw [hP]
    refine ⟨by omega, ?_⟩
    apply List.map_injective_iff.mpr (fun a b h => UScalar.eq_of_val_eq h)
    have hv'' : (v'.val.map (·.val)) = tls_codec.varint.encList p.1.val := hv'
    rw [hv'', ← hE, h3, hbl, show L = (L - 1) + 1 by omega, List.take_succ_cons, List.map_cons,
      List.map_take]
    rfl
  close_err_branches spec.varint_decode_encode.post bytes

theorem spec.vlbytes_encode_decode.spec.functional_correctness (value : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄
  spec.vlbytes_encode_decode value
  ⦃ ⇓? res => ⌜ (spec.vlbytes_encode_decode.post value res).holds ⌝ ⦄ := by
  mvcgen [spec.vlbytes_encode_decode, quic_vec.VLBytes.serialize_content,
    quic_vec.VLBytes.deserialize_content]
  · rename_i r0 h0 cf0 val1 x hcf0 s hs r1 h1 cf1 p x1 hcf1 n hn
    rw [tls_codec.continue_eq_tryCF] at hcf0 hcf1
    subst hs
    obtain ⟨hb, hm⟩ := h0 _ hcf0
    obtain ⟨hb', hm'⟩ := h1 p.1 p.2 (by rw [hcf1])
    have h := hm.symm.trans hm'
    rw [List.append_assoc] at h
    obtain ⟨hlen, happ⟩ := tls_codec.varint.encList_append_inj _ _ _ _ (by omega) (by omega) h
    have h2 : p.2.val.length = 0 := by
      have := congrArg List.length happ
      simp only [List.length_append, List.length_map] at this
      omega
    have hp2 : p.2.val = [] := List.length_eq_zero_iff.mp h2
    have hp1 : p.1.vec.val = value.vec.val := by
      apply List.map_injective_iff.mpr (fun a b h => UScalar.eq_of_val_eq h)
      rw [happ, List.map_eq_nil_iff.mpr hp2, List.append_nil]
    simp only [spec.vlbytes_encode_decode.post]
    mvcgen [core.result.Result.is_ok_and_spec,
      spec.__20.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairVLBytesUsizeBool.call_once]
    · rename_i b hb1 hb2 t heq b2 hb2' hdec
      rw [core.result.Result.Ok.injEq] at heq
      subst heq
      simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      simp [hn, Slice.len, hp2]
    · rename_i b hb1 hb2 t heq b2 hb2' hdec
      rw [core.result.Result.Ok.injEq] at heq
      subst heq
      exact absurd (by rw [hdec]; simpa using hp1) hb2'
  close_err_branches spec.vlbytes_encode_decode.post value

theorem spec.vlbytes_decode_encode.spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.vlbytes_decode_encode bytes
  ⦃ ⇓? res => ⌜ (spec.vlbytes_decode_encode.post bytes res).holds ⌝ ⦄ := by
  mvcgen [spec.vlbytes_decode_encode, quic_vec.VLBytes.serialize_content,
    quic_vec.VLBytes.deserialize_content]
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 n3 hs1 hs2 r1 h1 cf1 val x hcf1
    rw [tls_codec.continue_eq_tryCF] at hcf0 hcf1
    obtain ⟨hb, hm⟩ := h0 p.1 p.2 (by rw [hcf0])
    obtain ⟨hb', hm'⟩ := h1 _ hcf1
    simp only [spec.vlbytes_decode_encode.post]
    mvcgen [core.result.Result.is_ok_and_spec]
    rename_i heq
    rw [core.result.Result.Ok.injEq] at heq
    subst heq
    obtain ⟨b, hb, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (tls_codec.prefixCheck_spec bytes val n3)
    have e : spec.__21.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairVecU8UsizeBool.call_once
        bytes (val, n3) = tls_codec.prefixCheck bytes (val, n3) := rfl
    rw [e, hb]
    mvcgen
    rw [hP]
    have h1 : n1.val = bytes.val.length := by rw [hn1]; simp [Slice.len]
    have h2 : n2.val = p.2.val.length := by rw [hn2]; simp [Slice.len]
    have hlen := congrArg List.length hm
    simp only [List.length_map, List.length_append] at hlen
    have h3 : n3.val = (tls_codec.varint.encList p.1.vec.val.length ++ p.1.vec.val.map (·.val)).length := by
      simp only [List.length_append, List.length_map]; omega
    refine ⟨by simp only [List.length_append, List.length_map] at h3; omega, ?_⟩
    exact tls_codec.list_take_of_map _ _ _ (p.2.val.map (·.val)) _ (by rw [hm, List.append_assoc]) hm' h3
  close_err_branches spec.vlbytes_decode_encode.post bytes

theorem spec.byte_vec_u8_encode_decode.spec.functional_correctness (value : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.byte_vec_u8_encode_decode value
  ⦃ ⇓? res => ⌜ (spec.byte_vec_u8_encode_decode.post value res).holds ⌝ ⦄ := by
  mvcgen [spec.byte_vec_u8_encode_decode,
    tls_vec.TlsByteVecU8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes,
    tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes,
    tls_codec.tls_vec.TlsByteVecU8.serialize_bytes_bytes_content,
    tls_codec.tls_vec.TlsByteVecU8.deserialize_content]
  · rename_i r0 h0 cf0 val1 x hcf0 s hs r1 h1 cf1 p x1 hcf1 n hn
    rw [tls_codec.continue_eq_tryCF] at hcf0 hcf1
    subst hs
    obtain ⟨m, hm, hm2⟩ := h0 _ hcf0
    obtain ⟨m', hm', hm2'⟩ := h1 p.1 p.2 (by rw [hcf1])
    obtain rfl := (List.cons.inj (hm2.symm.trans hm2')).1
    have happ := (List.cons.inj (hm2.symm.trans hm2')).2
    have hl1 : p.1.vec.val = value.vec.val ∧ p.2.val = [] := by
      have := congrArg List.length happ
      have h2 : p.2.val.length = 0 := by simp at this; omega
      refine ⟨?_, List.length_eq_zero_iff.mp h2⟩
      rw [happ, List.length_eq_zero_iff.mp h2, List.append_nil]
    simp only [spec.byte_vec_u8_encode_decode.post]
    mvcgen [core.result.Result.is_ok_and_spec,
      spec.__22.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairTlsByteVecU8UsizeBool.call_once]
    · rename_i b hb1 hb2 t heq b2 hb2' hdec
      rw [core.result.Result.Ok.injEq] at heq
      subst heq
      simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      simp [hn, Slice.len, hl1.2]
    · rename_i b hb1 hb2 t heq b2 hb2' hdec
      rw [core.result.Result.Ok.injEq] at heq
      subst heq
      exact absurd (by rw [hdec]; simpa using hl1.1) hb2'
  close_err_branches spec.byte_vec_u8_encode_decode.post value

theorem spec.byte_vec_u8_decode_encode.spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.byte_vec_u8_decode_encode bytes
  ⦃ ⇓? res => ⌜ (spec.byte_vec_u8_decode_encode.post bytes res).holds ⌝ ⦄ := by
  mvcgen [spec.byte_vec_u8_decode_encode,
    tls_vec.TlsByteVecU8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes,
    tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes,
    tls_codec.tls_vec.TlsByteVecU8.serialize_bytes_bytes_content,
    tls_codec.tls_vec.TlsByteVecU8.deserialize_content]
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 n3 hs1 hs2 r1 h1 cf1 val x hcf1
    rw [tls_codec.continue_eq_tryCF] at hcf0 hcf1
    obtain ⟨m, hm, hm2⟩ := h0 p.1 p.2 (by rw [hcf0])
    obtain ⟨m', hm', hm2'⟩ := h1 _ hcf1
    simp only [spec.byte_vec_u8_decode_encode.post]
    mvcgen [core.result.Result.is_ok_and_spec]
    rename_i heq
    rw [core.result.Result.Ok.injEq] at heq
    subst heq
    obtain ⟨b, hb, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (tls_codec.prefixCheck_spec bytes val n3)
    have e : spec.__23.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairVecU8UsizeBool.call_once
        bytes (val, n3) = tls_codec.prefixCheck bytes (val, n3) := rfl
    rw [e, hb]
    mvcgen
    rw [hP]
    have h1 : n1.val = bytes.val.length := by rw [hn1]; simp [Slice.len]
    have h2 : n2.val = p.2.val.length := by rw [hn2]; simp [Slice.len]
    have h3 : n3.val = bytes.val.length - p.2.val.length := by omega
    have hmm : m' = m := UScalar.eq_of_val_eq (hm'.trans hm.symm)
    subst hmm
    have hlen : bytes.val.length = p.1.vec.val.length + 1 + p.2.val.length := by
      rw [hm2]; simp; omega
    have h4 : n3.val = p.1.vec.val.length + 1 := by omega
    refine ⟨by omega, ?_⟩
    rw [h4, hm2, hm2', List.take_succ_cons, List.take_left]
  close_err_branches spec.byte_vec_u8_decode_encode.post bytes

theorem spec.byte_vec_u16_encode_decode.spec.functional_correctness (value : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄
  spec.byte_vec_u16_encode_decode value
  ⦃ ⇓? res => ⌜ (spec.byte_vec_u16_encode_decode.post value res).holds ⌝ ⦄ := by
  mvcgen [spec.byte_vec_u16_encode_decode,
    tls_vec.TlsByteVecU16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes,
    tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes,
    tls_codec.tls_vec.TlsByteVecU16.serialize_bytes_bytes_content,
    tls_codec.tls_vec.TlsByteVecU16.deserialize_content]
  · rename_i r0 h0 cf0 val1 x hcf0 s hs r1 h1 cf1 p x1 hcf1 n hn
    rw [tls_codec.continue_eq_tryCF] at hcf0 hcf1
    subst hs
    obtain ⟨m, hm, hm2⟩ := h0 _ hcf0
    obtain ⟨m', hm', hm2'⟩ := h1 p.1 p.2 (by rw [hcf1])
    have hbl : ∀ x : Std.U16, (Aeneas.Std.core.num.U16.to_be_bytes x).val.length = 2 := fun x => by
      simpa using (Aeneas.Std.core.num.U16.to_be_bytes x).property
    obtain ⟨hpre, happ⟩ := List.append_inj (hm2.symm.trans hm2') (by rw [hbl, hbl])
    have hmm : m = m' := by
      rw [← tls_codec.U16_from_be_bytes_to_be_bytes m, ← tls_codec.U16_from_be_bytes_to_be_bytes m']
      exact congrArg _ (Std.Array.ext _ _ hpre)
    subst hmm
    have hl1 : p.1.vec.val = value.vec.val ∧ p.2.val = [] := by
      have := congrArg List.length happ
      have h2 : p.2.val.length = 0 := by simp at this; omega
      refine ⟨?_, List.length_eq_zero_iff.mp h2⟩
      rw [happ, List.length_eq_zero_iff.mp h2, List.append_nil]
    simp only [spec.byte_vec_u16_encode_decode.post]
    mvcgen [core.result.Result.is_ok_and_spec,
      spec.__24.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairTlsByteVecU16UsizeBool.call_once]
    · rename_i b hb1 hb2 t heq b2 hb2' hdec
      rw [core.result.Result.Ok.injEq] at heq
      subst heq
      simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      simp [hn, Slice.len, hl1.2]
    · rename_i b hb1 hb2 t heq b2 hb2' hdec
      rw [core.result.Result.Ok.injEq] at heq
      subst heq
      exact absurd (by rw [hdec]; simpa using hl1.1) hb2'
  close_err_branches spec.byte_vec_u16_encode_decode.post value

theorem spec.byte_vec_u16_decode_encode.spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.byte_vec_u16_decode_encode bytes
  ⦃ ⇓? res => ⌜ (spec.byte_vec_u16_decode_encode.post bytes res).holds ⌝ ⦄ := by
  mvcgen [spec.byte_vec_u16_decode_encode,
    tls_vec.TlsByteVecU16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes,
    tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes,
    tls_codec.tls_vec.TlsByteVecU16.serialize_bytes_bytes_content,
    tls_codec.tls_vec.TlsByteVecU16.deserialize_content]
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 n3 hs1 hs2 r1 h1 cf1 val x hcf1
    rw [tls_codec.continue_eq_tryCF] at hcf0 hcf1
    obtain ⟨m, hm, hm2⟩ := h0 p.1 p.2 (by rw [hcf0])
    obtain ⟨m', hm', hm2'⟩ := h1 _ hcf1
    have hbl : ∀ x : Std.U16, (Aeneas.Std.core.num.U16.to_be_bytes x).val.length = 2 := fun x => by
      simpa using (Aeneas.Std.core.num.U16.to_be_bytes x).property
    simp only [spec.byte_vec_u16_decode_encode.post]
    mvcgen [core.result.Result.is_ok_and_spec]
    rename_i heq
    rw [core.result.Result.Ok.injEq] at heq
    subst heq
    obtain ⟨b, hb, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (tls_codec.prefixCheck_spec bytes val n3)
    have e : spec.__25.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairVecU8UsizeBool.call_once
        bytes (val, n3) = tls_codec.prefixCheck bytes (val, n3) := rfl
    rw [e, hb]
    mvcgen
    rw [hP]
    have h1 : n1.val = bytes.val.length := by rw [hn1]; simp [Slice.len]
    have h2 : n2.val = p.2.val.length := by rw [hn2]; simp [Slice.len]
    have h3 : n3.val = bytes.val.length - p.2.val.length := by omega
    have hmm : m' = m := UScalar.eq_of_val_eq (hm'.trans hm.symm)
    subst hmm
    have hB := hbl m'
    have hlen : bytes.val.length = p.1.vec.val.length + 2 + p.2.val.length := by
      rw [hm2]; simp [hB]; omega
    have h4 : n3.val = p.1.vec.val.length + 2 := by omega
    refine ⟨by omega, ?_⟩
    rw [h4, hm2, hm2', ← List.append_assoc]
    have : p.1.vec.val.length + 2 = ((Aeneas.Std.core.num.U16.to_be_bytes m').val ++ p.1.vec.val).length := by
      simp [hB]; omega
    rw [this, List.take_left]
  close_err_branches spec.byte_vec_u16_decode_encode.post bytes

theorem spec.byte_vec_u24_encode_decode.spec.functional_correctness (value : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄
  spec.byte_vec_u24_encode_decode value
  ⦃ ⇓? res => ⌜ (spec.byte_vec_u24_encode_decode.post value res).holds ⌝ ⦄ := by
  mvcgen [spec.byte_vec_u24_encode_decode,
    tls_vec.TlsByteVecU24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes,
    tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes,
    tls_codec.tls_vec.TlsByteVecU24.serialize_bytes_bytes_content,
    tls_codec.tls_vec.TlsByteVecU24.deserialize_content]
  · rename_i r0 h0 cf0 val1 x hcf0 s hs r1 h1 cf1 p x1 hcf1 n hn
    rw [tls_codec.continue_eq_tryCF] at hcf0 hcf1
    subst hs
    obtain ⟨c0, c1, c2, hc, hm2⟩ := h0 _ hcf0
    obtain ⟨d0, d1, d2, hd, hm2'⟩ := h1 p.1 p.2 (by rw [hcf1])
    have heq := hm2.symm.trans hm2'
    simp only [List.cons.injEq] at heq
    obtain ⟨rfl, rfl, rfl, happ⟩ := heq
    have hl1 : p.1.vec.val = value.vec.val ∧ p.2.val = [] := by
      have := congrArg List.length happ
      have h2 : p.2.val.length = 0 := by simp at this; omega
      refine ⟨?_, List.length_eq_zero_iff.mp h2⟩
      rw [happ, List.length_eq_zero_iff.mp h2, List.append_nil]
    simp only [spec.byte_vec_u24_encode_decode.post]
    mvcgen [core.result.Result.is_ok_and_spec,
      spec.__26.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairTlsByteVecU24UsizeBool.call_once]
    · rename_i b hb1 hb2 t heq b2 hb2' hdec
      rw [core.result.Result.Ok.injEq] at heq
      subst heq
      simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      simp [hn, Slice.len, hl1.2]
    · rename_i b hb1 hb2 t heq b2 hb2' hdec
      rw [core.result.Result.Ok.injEq] at heq
      subst heq
      exact absurd (by rw [hdec]; simpa using hl1.1) hb2'
  close_err_branches spec.byte_vec_u24_encode_decode.post value

theorem spec.byte_vec_u24_decode_encode.spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.byte_vec_u24_decode_encode bytes
  ⦃ ⇓? res => ⌜ (spec.byte_vec_u24_decode_encode.post bytes res).holds ⌝ ⦄ := by
  mvcgen [spec.byte_vec_u24_decode_encode,
    tls_vec.TlsByteVecU24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes,
    tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes,
    tls_codec.tls_vec.TlsByteVecU24.serialize_bytes_bytes_content,
    tls_codec.tls_vec.TlsByteVecU24.deserialize_content]
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 n3 hs1 hs2 r1 h1 cf1 val x hcf1
    rw [tls_codec.continue_eq_tryCF] at hcf0 hcf1
    obtain ⟨c0, c1, c2, hc, hm2⟩ := h0 p.1 p.2 (by rw [hcf0])
    obtain ⟨d0, d1, d2, hd, hm2'⟩ := h1 _ hcf1
    simp only [spec.byte_vec_u24_decode_encode.post]
    mvcgen [core.result.Result.is_ok_and_spec]
    rename_i heq
    rw [core.result.Result.Ok.injEq] at heq
    subst heq
    obtain ⟨b, hb, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (tls_codec.prefixCheck_spec bytes val n3)
    have e : spec.__27.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairVecU8UsizeBool.call_once
        bytes (val, n3) = tls_codec.prefixCheck bytes (val, n3) := rfl
    rw [e, hb]
    mvcgen
    rw [hP]
    have h1 : n1.val = bytes.val.length := by rw [hn1]; simp [Slice.len]
    have h2 : n2.val = p.2.val.length := by rw [hn2]; simp [Slice.len]
    have h3 : n3.val = bytes.val.length - p.2.val.length := by omega
    have hc0 : c0.val < 256 := by scalar_tac
    have hc1 : c1.val < 256 := by scalar_tac
    have hc2 : c2.val < 256 := by scalar_tac
    have hd0 : d0.val < 256 := by scalar_tac
    have hd1 : d1.val < 256 := by scalar_tac
    have hd2 : d2.val < 256 := by scalar_tac
    have e0 : d0 = c0 := UScalar.eq_of_val_eq (by omega)
    have e1 : d1 = c1 := UScalar.eq_of_val_eq (by omega)
    have e2 : d2 = c2 := UScalar.eq_of_val_eq (by omega)
    subst e0 e1 e2
    have hlen : bytes.val.length = p.1.vec.val.length + 3 + p.2.val.length := by
      rw [hm2]; simp; omega
    have h4 : n3.val = p.1.vec.val.length + 3 := by omega
    refine ⟨by omega, ?_⟩
    rw [h4, hm2, hm2']
    have hh : ∀ (x y z : Std.U8) (l m : List Std.U8), x :: y :: z :: (l ++ m) = (x :: y :: z :: l) ++ m := by
      intros; rfl
    rw [hh]
    have : p.1.vec.val.length + 3 = (d0 :: d1 :: d2 :: p.1.vec.val).length := by simp
    rw [this, List.take_left]
  close_err_branches spec.byte_vec_u24_decode_encode.post bytes

theorem spec.byte_vec_u32_encode_decode.spec.functional_correctness (value : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄
  spec.byte_vec_u32_encode_decode value
  ⦃ ⇓? res => ⌜ (spec.byte_vec_u32_encode_decode.post value res).holds ⌝ ⦄ := by
  mvcgen [spec.byte_vec_u32_encode_decode,
    tls_vec.TlsByteVecU32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes,
    tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes,
    tls_codec.tls_vec.TlsByteVecU32.serialize_bytes_bytes_content,
    tls_codec.tls_vec.TlsByteVecU32.deserialize_content]
  · rename_i r0 h0 cf0 val1 x hcf0 s hs r1 h1 cf1 p x1 hcf1 n hn
    rw [tls_codec.continue_eq_tryCF] at hcf0 hcf1
    subst hs
    obtain ⟨m, hm, hm2⟩ := h0 _ hcf0
    obtain ⟨m', hm', hm2'⟩ := h1 p.1 p.2 (by rw [hcf1])
    have hbl : ∀ x : Std.U32, (Aeneas.Std.core.num.U32.to_be_bytes x).val.length = 4 := fun x => by
      simpa using (Aeneas.Std.core.num.U32.to_be_bytes x).property
    obtain ⟨hpre, happ⟩ := List.append_inj (hm2.symm.trans hm2') (by rw [hbl, hbl])
    have hmm : m = m' := by
      rw [← tls_codec.U32_from_be_bytes_to_be_bytes m, ← tls_codec.U32_from_be_bytes_to_be_bytes m']
      exact congrArg _ (Std.Array.ext _ _ hpre)
    subst hmm
    have hl1 : p.1.vec.val = value.vec.val ∧ p.2.val = [] := by
      have := congrArg List.length happ
      have h2 : p.2.val.length = 0 := by simp at this; omega
      refine ⟨?_, List.length_eq_zero_iff.mp h2⟩
      rw [happ, List.length_eq_zero_iff.mp h2, List.append_nil]
    simp only [spec.byte_vec_u32_encode_decode.post]
    mvcgen [core.result.Result.is_ok_and_spec,
      spec.__28.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairTlsByteVecU32UsizeBool.call_once]
    · rename_i b hb1 hb2 t heq b2 hb2' hdec
      rw [core.result.Result.Ok.injEq] at heq
      subst heq
      simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      simp [hn, Slice.len, hl1.2]
    · rename_i b hb1 hb2 t heq b2 hb2' hdec
      rw [core.result.Result.Ok.injEq] at heq
      subst heq
      exact absurd (by rw [hdec]; simpa using hl1.1) hb2'
  close_err_branches spec.byte_vec_u32_encode_decode.post value

theorem spec.byte_vec_u32_decode_encode.spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.byte_vec_u32_decode_encode bytes
  ⦃ ⇓? res => ⌜ (spec.byte_vec_u32_decode_encode.post bytes res).holds ⌝ ⦄ := by
  mvcgen [spec.byte_vec_u32_decode_encode,
    tls_vec.TlsByteVecU32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes,
    tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes,
    tls_codec.tls_vec.TlsByteVecU32.serialize_bytes_bytes_content,
    tls_codec.tls_vec.TlsByteVecU32.deserialize_content]
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 n3 hs1 hs2 r1 h1 cf1 val x hcf1
    rw [tls_codec.continue_eq_tryCF] at hcf0 hcf1
    obtain ⟨m, hm, hm2⟩ := h0 p.1 p.2 (by rw [hcf0])
    obtain ⟨m', hm', hm2'⟩ := h1 _ hcf1
    have hbl : ∀ x : Std.U32, (Aeneas.Std.core.num.U32.to_be_bytes x).val.length = 4 := fun x => by
      simpa using (Aeneas.Std.core.num.U32.to_be_bytes x).property
    simp only [spec.byte_vec_u32_decode_encode.post]
    mvcgen [core.result.Result.is_ok_and_spec]
    rename_i heq
    rw [core.result.Result.Ok.injEq] at heq
    subst heq
    obtain ⟨b, hb, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (tls_codec.prefixCheck_spec bytes val n3)
    have e : spec.__29.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairVecU8UsizeBool.call_once
        bytes (val, n3) = tls_codec.prefixCheck bytes (val, n3) := rfl
    rw [e, hb]
    mvcgen
    rw [hP]
    have h1 : n1.val = bytes.val.length := by rw [hn1]; simp [Slice.len]
    have h2 : n2.val = p.2.val.length := by rw [hn2]; simp [Slice.len]
    have h3 : n3.val = bytes.val.length - p.2.val.length := by omega
    have hmm : m' = m := UScalar.eq_of_val_eq (hm'.trans hm.symm)
    subst hmm
    have hB := hbl m'
    have hlen : bytes.val.length = p.1.vec.val.length + 4 + p.2.val.length := by
      rw [hm2]; simp [hB]; omega
    have h4 : n3.val = p.1.vec.val.length + 4 := by omega
    refine ⟨by omega, ?_⟩
    rw [h4, hm2, hm2', ← List.append_assoc]
    have : p.1.vec.val.length + 4 = ((Aeneas.Std.core.num.U32.to_be_bytes m').val ++ p.1.vec.val).length := by
      simp [hB]; omega
    rw [this, List.take_left]
  close_err_branches spec.byte_vec_u32_decode_encode.post bytes

theorem spec.vec_u16_encode_decode.spec.functional_correctness (value : alloc.vec.Vec Std.U16) :
  ⦃ ⌜ True ⌝ ⦄
  spec.vec_u16_encode_decode value
  ⦃ ⇓? res => ⌜ (spec.vec_u16_encode_decode.post value res).holds ⌝ ⦄ := by
  have hser := alloc.vec.Vec.serialize_content U16.Insts.Tls_codecSerializeBytes tls_codec.u16Enc
    tls_codec.U16.serialize_content_partial
  have hdes := alloc.vec.Vec.deserialize_bytes_content U16.Insts.Tls_codecDeserializeBytes
    tls_codec.u16Enc tls_codec.U16.deserialize_content_partial
  mvcgen [spec.vec_u16_encode_decode, hser, hdes]
  · rename_i r0 h0 cf0 val1 x hcf0 s hs r1 h1 cf1 p x1 hcf1 n hn
    rw [tls_codec.continue_eq_tryCF] at hcf0 hcf1
    subst hs
    obtain ⟨hb, hm⟩ := h0 _ hcf0
    obtain ⟨hb', hm'⟩ := h1 p.1 p.2 (by rw [hcf1])
    obtain ⟨hA, hR⟩ := tls_codec.varint.enc_roundtrip _ _ _ hb hb' (hm.symm.trans hm')
    have hp1 : p.1.val = value.val := (tls_codec.u16Enc_flatMap_inj _ _ hA).symm
    simp only [spec.vec_u16_encode_decode.post]
    mvcgen [core.result.Result.is_ok_and_spec,
      spec.__30.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairVecU16UsizeBool.call_once]
    · rename_i b hb1 hb2 t heq b2 hb2' hdec
      rw [core.result.Result.Ok.injEq] at heq
      subst heq
      simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      simp [hn, Slice.len, hR]
    · rename_i b hb1 hb2 t heq b2 hb2' hdec
      rw [core.result.Result.Ok.injEq] at heq
      subst heq
      exact absurd (by rw [hdec]; simpa using hp1) hb2'
  close_err_branches spec.vec_u16_encode_decode.post value

theorem spec.vec_u16_decode_encode.spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.vec_u16_decode_encode bytes
  ⦃ ⇓? res => ⌜ (spec.vec_u16_decode_encode.post bytes res).holds ⌝ ⦄ := by
  have hser := alloc.vec.Vec.serialize_content U16.Insts.Tls_codecSerializeBytes tls_codec.u16Enc
    tls_codec.U16.serialize_content_partial
  have hdes := alloc.vec.Vec.deserialize_bytes_content U16.Insts.Tls_codecDeserializeBytes
    tls_codec.u16Enc tls_codec.U16.deserialize_content_partial
  mvcgen [spec.vec_u16_decode_encode, hser, hdes]
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 n3 hs1 hs2 r1 h1 cf1 val x hcf1
    rw [tls_codec.continue_eq_tryCF] at hcf0 hcf1
    obtain ⟨hb, hm⟩ := h0 p.1 p.2 (by rw [hcf0])
    obtain ⟨hb', hm'⟩ := h1 _ hcf1
    simp only [spec.vec_u16_decode_encode.post]
    mvcgen [core.result.Result.is_ok_and_spec]
    rename_i heq
    rw [core.result.Result.Ok.injEq] at heq
    subst heq
    obtain ⟨b, hb, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (tls_codec.prefixCheck_spec bytes val n3)
    have e : spec.__31.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairVecU8UsizeBool.call_once
        bytes (val, n3) = tls_codec.prefixCheck bytes (val, n3) := rfl
    rw [e, hb]
    mvcgen
    rw [hP]
    have h1 : n1.val = bytes.val.length := by rw [hn1]; simp [Slice.len]
    have h2 : n2.val = p.2.val.length := by rw [hn2]; simp [Slice.len]
    have hlen := congrArg List.length hm
    simp only [List.length_map, List.length_append] at hlen
    have h3 : n3.val = (tls_codec.varint.encList ((p.1.val.flatMap tls_codec.u16Enc).length) ++
        (p.1.val.flatMap tls_codec.u16Enc).map (·.val)).length := by
      simp only [List.length_append, List.length_map]; omega
    refine ⟨by simp only [List.length_append, List.length_map] at h3; omega, ?_⟩
    exact tls_codec.list_take_of_map _ _ _ (p.2.val.map (·.val)) _ (by rw [hm, List.append_assoc]) hm' h3
  close_err_branches spec.vec_u16_decode_encode.post bytes

theorem spec.string_encode_decode.spec.functional_correctness (value : alloc.string.String) :
  ⦃ ⌜ True ⌝ ⦄
  spec.string_encode_decode value
  ⦃ ⇓? res => ⌜ (spec.string_encode_decode.post value res).holds ⌝ ⦄ := by
  mvcgen [spec.string_encode_decode, tls_codec.alloc.string.String.serialize_content,
    tls_codec.alloc.string.String.deserialize_content]
  · rename_i r0 h0 cf0 val1 x hcf0 s hs r1 h1 cf1 p x1 hcf1 n hn
    rw [tls_codec.continue_eq_tryCF] at hcf0 hcf1
    subst hs
    obtain ⟨hb, hm⟩ := h0 _ hcf0
    obtain ⟨hb', hm'⟩ := h1 p.1 p.2 (by rw [hcf1])
    obtain ⟨hA, hR⟩ := tls_codec.varint.enc_roundtrip _ _ _ hb hb' (hm.symm.trans hm')
    have hp1 : p.1 = value := alloc.string.String.utf8U8_inj hA.symm
    simp only [spec.string_encode_decode.post]
    mvcgen [core.result.Result.is_ok_and_spec,
      spec.__32.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairStringUsizeBool.call_once,
      alloc.string.String.Insts.CoreCmpPartialEqString.eq_spec]
    · rename_i b hb1 hb2 t heq b2 hb2' hdec
      rw [core.result.Result.Ok.injEq] at heq
      subst heq
      simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      simp [hn, Slice.len, hR]
    · rename_i b hb1 hb2 t heq b2 hb2' hdec
      rw [core.result.Result.Ok.injEq] at heq
      subst heq
      exact absurd (hdec.mpr hp1) hb2'
  close_err_branches spec.string_encode_decode.post value

theorem spec.string_decode_encode.spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  spec.string_decode_encode bytes
  ⦃ ⇓? res => ⌜ (spec.string_decode_encode.post bytes res).holds ⌝ ⦄ := by
  mvcgen [spec.string_decode_encode, tls_codec.alloc.string.String.serialize_content,
    tls_codec.alloc.string.String.deserialize_content]
  · rename_i r0 h0 cf0 p hx hcf0 n1 hn1 n2 hn2 n3 hs1 hs2 r1 h1 cf1 val x hcf1
    rw [tls_codec.continue_eq_tryCF] at hcf0 hcf1
    obtain ⟨hb, hm⟩ := h0 p.1 p.2 (by rw [hcf0])
    obtain ⟨hb', hm'⟩ := h1 _ hcf1
    simp only [spec.string_decode_encode.post]
    mvcgen [core.result.Result.is_ok_and_spec]
    rename_i heq
    rw [core.result.Result.Ok.injEq] at heq
    subst heq
    obtain ⟨b, hb, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (tls_codec.prefixCheck_spec bytes val n3)
    have e : spec.__33.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairVecU8UsizeBool.call_once
        bytes (val, n3) = tls_codec.prefixCheck bytes (val, n3) := rfl
    rw [e, hb]
    mvcgen
    rw [hP]
    have h1 : n1.val = bytes.val.length := by rw [hn1]; simp [Slice.len]
    have h2 : n2.val = p.2.val.length := by rw [hn2]; simp [Slice.len]
    have hlen := congrArg List.length hm
    simp only [List.length_map, List.length_append] at hlen
    have h3 : n3.val = (tls_codec.varint.encList (alloc.string.String.utf8U8 p.1).length ++
        (alloc.string.String.utf8U8 p.1).map (·.val)).length := by
      simp only [List.length_append, List.length_map]; omega
    refine ⟨by simp only [List.length_append, List.length_map] at h3; omega, ?_⟩
    exact tls_codec.list_take_of_map _ _ _ (p.2.val.map (·.val)) _ (by rw [hm, List.append_assoc]) hm' h3
  close_err_branches spec.string_decode_encode.post bytes

/-! ### varint -/

theorem varint.check_min_len.spec.functional_correctness (_value : Std.U64) (_len : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  varint.check_min_len _value _len
  ⦃ ⇓? res => ⌜ (varint.check_min_len.post _value _len res).holds ⌝ ⦄ := by
  mvcgen [varint.check_min_len]
  try_vcs
  all_goals (try simp only [varint.check_min_len.post])
  all_goals (try (intros; mvcgen [core.result.Result.Insts.CoreCmpPartialEqResult.eq, core.Tuple.Insts.CoreCmpPartialEqTuple,
    core.Tuple.Insts.CoreCmpPartialEqTuple.eq, Error.Insts.CoreCmpPartialEqError.eq]))
  · exfalso
    simp only [continue_eq_tryCF] at *
    subst_vars
    simp only [bne_iff_ne, ne_eq] at *
    scalar_tac
  · exfalso
    simp only [continue_eq_tryCF] at *
    subst_vars
    simp only [bne_iff_ne, ne_eq] at *
    scalar_tac
  · exfalso
    simp only [continue_eq_tryCF] at *
    subst_vars
    simp only [bne_iff_ne, ne_eq] at *
    scalar_tac
  · subst_vars
    dsimp only at *
    casesm* _ ∧ _
    subst_vars
    mvcgen [core.result.Result.Insts.CoreCmpPartialEqResult.eq, core.Tuple.Insts.CoreCmpPartialEqTuple,
      core.Tuple.Insts.CoreCmpPartialEqTuple.eq, Error.Insts.CoreCmpPartialEqError.eq]
    exfalso
    scalar_tac

theorem varint.calculate_value.spec.functional_correctness (byte : Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  varint.calculate_value byte
  ⦃ ⇓? res => ⌜ (varint.calculate_value.post byte res).holds ⌝ ⦄ := by
  have := System.Platform.numBits_eq
  mvcgen [varint.calculate_value, varint.TlsVarInt.MAX_LOG]
  all_goals (try simp only [varint.calculate_value.post])
  all_goals (try (mvcgen [core.result.Result.Insts.CoreCmpPartialEqResult.eq,
    core.Pair.Insts.CoreCmpPartialEqPair.eq, core.Pair.Insts.CoreCmpPartialEqPair,
    core.Usize.Insts.CoreCmpPartialEqUsize]))
  all_goals (try (exfalso; scalar_tac))
  all_goals (generalize byte.val >>> (6#i32).toNat = g at *
             simp_all <;> scalar_tac)

theorem varint.TlsVarInt.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec.functional_correctness   (self : varint.TlsVarInt) :
  ⦃ ⌜ True ⌝ ⦄
  varint.TlsVarInt.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self
  ⦃ ⇓? res =>
    ⌜ (varint.TlsVarInt.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.post
        self res).holds ⌝ ⦄ := by
  obtain ⟨r, hr, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (varint.TlsVarInt.serialize_len_char self)
  rw [hr]
  apply RustM.ok_spec
  by_cases hle : self.val ≤ 2 ^ 62 - 1
  · obtain ⟨v, rfl, hv⟩ := hP.1 hle
    exact varint.TlsVarInt.serialize_post_le self v hle hv
  · obtain ⟨e, rfl⟩ := hP.2 (by omega)
    exact varint.TlsVarInt.serialize_post_gt self e (by omega)

theorem varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.functional_correctness   (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
  ⦃ ⇓? res =>
    ⌜ (varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post
        bytes res).holds ⌝ ⦄ := by
  apply partial_triple_of_ok
  intro r hr
  obtain ⟨r', hr', hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (varint.TlsVarInt.deserialize_char bytes)
  rw [hr] at hr'
  have : r = r' := ok.inj hr'
  subst this
  cases r with
  | Err e =>
    show (do let a ← varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post bytes (core.result.Result.Err e); pure (a = true)).holds
    simp only [varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post, core.result.Result.is_err]
    simp [RustM.holds]
    mvcgen
  | Ok p =>
    obtain ⟨hv, hl⟩ := hP p.1 p.2 rfl
    show (do let a ← varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post bytes (core.result.Result.Ok p); pure (a = true)).holds
    simp only [varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post]
    mvcgen [core.result.Result.is_ok_and_spec,
      varint.DeserializeBytesTlsVarInt.tls_deserialize_bytes._.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairTlsVarIntShared0SliceU8Bool.call_once,
      varint.TlsVarInt.Insts.Tls_codecSize.tls_serialized_len, varint.TlsVarInt.bytes_len_spec,
      varint.TlsVarInt.value]
    · rename_i b h1 h2 t ht rM hle hM i hi i1 hle2 hi1 r hr r5 hsum
      have htp := core.result.Result.Ok.inj ht
      subst htp
      have hc := varint.lenOf_char _ _ hr
      simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      subst hi; subst hi1
      simp only [Slice.len] at hsum ⊢
      scalar_tac
    · rename_i b h1 h2 t ht rM hle hM i hi i1 hle2 hi1 r hr hov
      have htp := core.result.Result.Ok.inj ht
      subst htp
      have hc := varint.lenOf_char _ _ hr
      exfalso
      subst hi; subst hi1
      simp only [Slice.len] at hov
      scalar_tac
    · rename_i b h1 h2 t ht rM hle hM i hi i1 hle2 hi1
      have htp := core.result.Result.Ok.inj ht
      subst htp
      exfalso
      subst hi; subst hi1
      simp only [Slice.len] at hle2
      scalar_tac
    · rename_i b h1 h2 t ht rM hle hM
      have htp := core.result.Result.Ok.inj ht
      subst htp
      exfalso
      scalar_tac

theorem varint.TlsVarInt.try_new.spec.functional_correctness (value : Std.U64) :
  ⦃ ⌜ True ⌝ ⦄
  varint.TlsVarInt.try_new value
  ⦃ ⇓? res => ⌜ (varint.TlsVarInt.try_new.post value res).holds ⌝ ⦄ := by
  mvcgen [varint.TlsVarInt.try_new, varint.TlsVarInt.MAX_spec]
  simp only [varint.TlsVarInt.try_new.post]
  intros
  mvcgen [varint.TlsVarInt.MAX_spec, core.result.Result.Insts.CoreCmpPartialEqResult.eq,
    varint.TlsVarInt.Insts.CoreCmpPartialEqTlsVarInt.eq, Error.Insts.CoreCmpPartialEqError.eq]
  · rename_i _ hpost _ _ _ _ hx
    subst hx
    obtain ⟨h1, _⟩ := hpost
    simp [h1]
  · rename_i _ hpost _ hr hle _ hx
    subst hx
    obtain ⟨_, h2⟩ := hpost
    exfalso; scalar_tac
  · rename_i _ hpost _ hr hle _ hx
    subst hx
    obtain ⟨_, h2⟩ := hpost
    exfalso; scalar_tac
  · rename_i _ hpost _ _ _ _ hx _ _ hne
    subst hx
    obtain ⟨h1, _⟩ := hpost
    subst h1
    exact absurd rfl hne

theorem varint.TlsVarInt.value.spec.functional_correctness (self : varint.TlsVarInt) :
  ⦃ ⌜ True ⌝ ⦄
  varint.TlsVarInt.value self
  ⦃ ⇓? res => ⌜ (varint.TlsVarInt.value.post self res).holds ⌝ ⦄ := by
  mvcgen [varint.TlsVarInt.value]
  all_goals (try simp only [varint.TlsVarInt.value.post])
  all_goals (try (intros; mvcgen))

theorem varint.TlsVarInt.bytes_len.spec.functional_correctness (self : varint.TlsVarInt) :
  ⦃ ⌜ True ⌝ ⦄
  varint.TlsVarInt.bytes_len self
  ⦃ ⇓? res => ⌜ (varint.TlsVarInt.bytes_len.post self res).holds ⌝ ⦄ := by
  mvcgen [varint.TlsVarInt.bytes_len_spec]
  all_goals (try simp only [varint.TlsVarInt.bytes_len.post])
  all_goals (try (intros; mvcgen))

theorem varint.TlsVarInt.write_bytes.spec.functional_correctness   (self : varint.TlsVarInt) (buf : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  varint.TlsVarInt.write_bytes self buf
  ⦃ ⇓? res => ⌜ (varint.TlsVarInt.write_bytes.post self buf res).holds ⌝ ⦄ := by
  obtain ⟨v, hv, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (varint.TlsVarInt.write_bytes_spec self buf)
  rw [hv]
  apply RustM.ok_spec
  obtain ⟨v1, v2⟩ := v
  show (do let a ← varint.TlsVarInt.write_bytes.post self buf (v1, v2); pure (a = true)).holds
  unfold varint.TlsVarInt.write_bytes.post
  obtain ⟨m, hm, hmv⟩ := Aeneas.Std.triple_iff_exists_ok.mp varint.TlsVarInt.MAX_spec
  by_cases hle' : self.val ≤ 2 ^ 62 - 1
  · have hngt : ¬ self > m := by scalar_tac
    simp only [hm, Aeneas.Std.bind_ok, Aeneas.Std.bind_tc_ok, if_neg hngt]
    mvcgen [varint.TlsVarInt.bytes_len_spec, core.result.Result.Insts.CoreCmpPartialEqResult.eq,
      core.Usize.Insts.CoreCmpPartialEqUsize, Error.Insts.CoreCmpPartialEqError.eq]
    · rename_i len hlc blen hbl hlt t hx
      have hc := varint.lenOf_char _ _ hlc
      have hlt' : buf.val.length < varint.lenOf self.val := by scalar_tac
      have this : v1 = core.result.Result.Err Error.InvalidVectorLength := congrArg Prod.fst (hP.1 (Or.inr hlt'))
      rw [this] at hx
      exact absurd hx (by simp)
    · rename_i len hlc blen hbl hlt e hx s1 o1 hne
      have hc := varint.lenOf_char _ _ hlc
      have hlt' : buf.val.length < varint.lenOf self.val := by scalar_tac
      have this : v1 = core.result.Result.Err Error.InvalidVectorLength := congrArg Prod.fst (hP.1 (Or.inr hlt'))
      rw [this] at hx
      cases hx
      exact absurd rfl hne
    · rename_i len hlc blen hbl hlt t hx
      have hc := varint.lenOf_char _ _ hlc
      have hle : varint.lenOf self.val ≤ buf.val.length := by scalar_tac
      obtain ⟨⟨l, hl, hlv⟩, _⟩ := hP.2 hle' hle
      rw [hl] at hx
      cases hx
      simp only [beq_iff_eq]
      apply UScalar.eq_of_val_eq
      scalar_tac
    · rename_i len hlc blen hbl hlt e hx
      have hc := varint.lenOf_char _ _ hlc
      have hle : varint.lenOf self.val ≤ buf.val.length := by scalar_tac
      obtain ⟨⟨l, hl, hlv⟩, _⟩ := hP.2 hle' hle
      rw [hl] at hx
      cases hx
  · have hgt : self > m := by scalar_tac
    simp only [hm, Aeneas.Std.bind_ok, Aeneas.Std.bind_tc_ok, if_pos hgt]
    have hr : v1 = core.result.Result.Err Error.InvalidVectorLength :=
      congrArg Prod.fst (hP.1 (Or.inl (by omega)))
    subst hr
    mvcgen [varint.TlsVarInt.bytes_len_spec, core.result.Result.Insts.CoreCmpPartialEqResult.eq,
      core.Usize.Insts.CoreCmpPartialEqUsize, Error.Insts.CoreCmpPartialEqError.eq]

theorem varint.TlsVarInt.Insts.CoreConvertTryFromU64Error.try_from.spec.functional_correctness   (value : Std.U64) :
  ⦃ ⌜ True ⌝ ⦄
  varint.TlsVarInt.Insts.CoreConvertTryFromU64Error.try_from value
  ⦃ ⇓? res =>
    ⌜ (varint.TlsVarInt.Insts.CoreConvertTryFromU64Error.try_from.post value
        res).holds ⌝ ⦄ := by
  mvcgen [varint.TlsVarInt.Insts.CoreConvertTryFromU64Error.try_from, varint.TlsVarInt.try_new_spec]
  simp only [varint.TlsVarInt.Insts.CoreConvertTryFromU64Error.try_from.post]
  intros
  mvcgen

theorem U64.Insts.CoreConvertFromTlsVarInt.from.spec.functional_correctness (value : varint.TlsVarInt) :
  ⦃ ⌜ True ⌝ ⦄
  U64.Insts.CoreConvertFromTlsVarInt.from value
  ⦃ ⇓? res =>
    ⌜ (U64.Insts.CoreConvertFromTlsVarInt.from.post value res).holds ⌝ ⦄ := by
  mvcgen [U64.Insts.CoreConvertFromTlsVarInt.from]
  simp only [U64.Insts.CoreConvertFromTlsVarInt.from.post]
  intros
  mvcgen

/-! ### U24 (lib.rs) -/

theorem U24.from_be_bytes.spec.functional_correctness (bytes : Array Std.U8 3#usize) :
  ⦃ ⌜ True ⌝ ⦄
  U24.from_be_bytes bytes
  ⦃ ⇓? res => ⌜ (U24.from_be_bytes.post bytes res).holds ⌝ ⦄ := by
  -- uses `core.Array.Insts.CoreCmpPartialEqArray.eq_spec` (MissingCoreModelsSpecs)
  mvcgen [U24.from_be_bytes, U24.from_be_bytes, U24.to_be_bytes,
    CoreModels.core.Array.Insts.CoreCmpPartialEqArray.eq_spec]
  all_goals (try simp only [U24.from_be_bytes.post])
  all_goals (try (intros; mvcgen [U24.from_be_bytes, U24.to_be_bytes, U24.Insts.CoreCmpPartialEqU24.eq,
    CoreModels.core.Array.Insts.CoreCmpPartialEqArray.eq_spec]))
  rename_i r hr
  simpa using hr

theorem U24.to_be_bytes.spec.functional_correctness (self : U24) :
  ⦃ ⌜ True ⌝ ⦄
  U24.to_be_bytes self
  ⦃ ⇓? res => ⌜ (U24.to_be_bytes.post self res).holds ⌝ ⦄ := by
  -- uses `core.Array.Insts.CoreCmpPartialEqArray.eq_spec` (MissingCoreModelsSpecs)
  mvcgen [U24.to_be_bytes, U24.from_be_bytes, U24.to_be_bytes,
    CoreModels.core.Array.Insts.CoreCmpPartialEqArray.eq_spec]
  all_goals (try simp only [U24.to_be_bytes.post])
  all_goals (try (intros; mvcgen [U24.from_be_bytes, U24.to_be_bytes, U24.Insts.CoreCmpPartialEqU24.eq,
    CoreModels.core.Array.Insts.CoreCmpPartialEqArray.eq_spec]))
  rename_i r hr
  simpa using hr

theorem Usize.Insts.CoreConvertFromU24.from.spec.functional_correctness (value : U24) :
  ⦃ ⌜ True ⌝ ⦄
  Usize.Insts.CoreConvertFromU24.from value
  ⦃ ⇓? res => ⌜ (Usize.Insts.CoreConvertFromU24.from.post value res).holds ⌝ ⦄ := by
  mvcgen [Usize.Insts.CoreConvertFromU24.from, FromUsizeU24.from.LEN,
    tls_codec.core.mem.size_of_Usize_spec, core.Array.Insts.CoreOpsIndexIndexMut.index_mut,
    core.array.Array.as_mut_slice, rust_primitives.slice.array_as_mut_slice,
    tls_codec.core.slice.Slice.copy_from_slice_U8_spec, core.num.Usize.from_be_bytes,
    rust_primitives.arithmetic.from_be_bytes_usize]
  · rename_i n hn i1 hi1 hle
    have hnb := System.Platform.numBits_eq
    have : (Std.Array.to_slice_mut (Std.Array.repeat 8#usize 0#u8)).1.length = 8 := by
      simp [Std.Array.to_slice_mut, Std.Array.to_slice, Std.Array.repeat_val]
    scalar_tac
  · rename_i n hn i1 hi1 hle p back hp s2 bytes1 hc
    have hnb := System.Platform.numBits_eq
    obtain ⟨hp1, hp2⟩ := hp
    obtain ⟨hlen, hs2⟩ := hc
    obtain ⟨b0, b1, b2, hvl⟩ := List.length_eq_three.mp (show value.val.length = 3 from value.property)
    have hb0 : (Std.Array.repeat 8#usize 0#u8).val = List.replicate 8 0#u8 := by
      simp [Std.Array.repeat_val]
    have hl1 : p.1.val.length = 8 - i1.val := by
      rw [hp1]; simp [Std.Array.to_slice_mut, Std.Array.to_slice, hb0]
    have hl2 : (Std.Array.to_slice value).val.length = 3 := by
      simp [Std.Array.to_slice]
    have hi5 : i1.val = 5 := by
      rw [hl1, hl2] at hlen
      omega
    have hn8 : n.val = 8 := by scalar_tac
    have hnb64 : System.Platform.numBits = 64 := by omega
    have hbytes1 : bytes1.val = [0#u8, 0#u8, 0#u8, 0#u8, 0#u8, b0, b1, b2] := by
      have e2 : (Std.Array.to_slice_mut (Std.Array.repeat 8#usize 0#u8)).1.val = (Std.Array.repeat 8#usize 0#u8).val := rfl
      have e3 : (p.2 s2).val.length = 8 := by
        rw [hp2 s2, List.length_setSlice!, e2, hb0]; simp
      have e1 : bytes1.val = (p.2 s2).val :=
        Std.Array.from_slice_val (Std.Array.repeat 8#usize 0#u8) (p.2 s2) (by rw [e3]; rfl)
      rw [e1, hp2 s2, hs2, hi5, e2, hb0]
      simp [Std.Array.to_slice, hvl]
      rfl
    rw [hbytes1]
    simp only [Usize.Insts.CoreConvertFromU24.from.post]
    mvcgen [U24.to_be_bytes]
    · rename_i r9 e0 r8 e1 r7 e2 r6 hc6 r5 a6 r4 hc4 r3 a5 r2 a4 r1 hc1 r a3 heq
      have hv := tls_codec.usize_from_zero5_val b0 b1 b2 hnb64
      obtain ⟨_, he0⟩ := e0
      obtain ⟨_, he1⟩ := e1
      obtain ⟨_, he2⟩ := e2
      have he0' : r9 = b0 := by simpa [hvl] using he0
      have he1' : r8 = b1 := by simpa [hvl] using he1
      have he2' : r7 = b2 := by simpa [hvl] using he2
      subst he0' he1' he2'
      simp only [decide_eq_true_eq]
      scalar_tac
    · rename_i r9 e0 r8 e1 r7 e2 r6 hc6 r5 a6 r4 hc4 r3 a5 r2 a4 r1 hc1 r a3 heq
      have hv := tls_codec.usize_from_zero5_val b0 b1 b2 hnb64
      obtain ⟨_, he0⟩ := e0
      obtain ⟨_, he1⟩ := e1
      obtain ⟨_, he2⟩ := e2
      have he0' : r9 = b0 := by simpa [hvl] using he0
      have he1' : r8 = b1 := by simpa [hvl] using he1
      have he2' : r7 = b2 := by simpa [hvl] using he2
      subst he0' he1' he2'
      exfalso
      apply heq
      apply UScalar.eq_of_val_eq
      scalar_tac
    all_goals (exfalso; have := numBits_eq_64; scalar_tac)

theorem U24.Insts.CoreConvertTryFromUsizeU24OverflowError.try_from.spec.functional_correctness   (value : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  U24.Insts.CoreConvertTryFromUsizeU24OverflowError.try_from value
  ⦃ ⇓? res =>
    ⌜ (U24.Insts.CoreConvertTryFromUsizeU24OverflowError.try_from.post value
        res).holds ⌝ ⦄ := by
  refine partial_of_total (triple_post_mono
    (U24.Insts.CoreConvertTryFromUsizeU24OverflowError.try_from_char value) ?_)
  rintro r ⟨hok, herr⟩
  simp only [U24.Insts.CoreConvertTryFromUsizeU24OverflowError.try_from.post]
  by_cases hv : value.val ≤ 16777215
  · obtain ⟨a, b0, b1, b2, rfl, ha, hval⟩ := hok hv
    mvcgen [core.result.Result.Insts.CoreCmpPartialEqResult.eq, Error.Insts.CoreCmpPartialEqError.eq,
      U24.from_be_bytes, U24.Insts.CoreCmpPartialEqU24.eq,
      CoreModels.core.Array.Insts.CoreCmpPartialEqArray.eq_spec]
    · have := numBits_eq_64
      subst_vars
      simp only [decide_eq_true_eq, ha, Array.make, Array.from_val, List.cons.injEq, and_true]
      clear hok herr
      have : b0.val < 256 := by scalar_tac
      have : b1.val < 256 := by scalar_tac
      have : b2.val < 256 := by scalar_tac
      have e16 : (16#i32).toNat = 16 := rfl
      have e8 : (8#i32).toNat = 8 := rfl
      have eU8 : UScalarTy.U8.numBits = 8 := rfl
      refine ⟨?_, ?_, ?_⟩ <;> apply UScalar.eq_of_val_eq <;>
        simp [UScalar.cast_val_eq, Nat.shiftRight_eq_div_pow, eU8, e16, e8, *] <;> omega
    all_goals (have := numBits_eq_64; exfalso; scalar_tac)
  · obtain rfl := herr (by omega)
    mvcgen [core.result.Result.Insts.CoreCmpPartialEqResult.eq, Error.Insts.CoreCmpPartialEqError.eq]

/-! ### Arrays (arrays.rs) -/

theorem ArrayU8LEN.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.functional_correctness   (LEN : Std.Usize) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  ArrayU8LEN.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes LEN bytes
  ⦃ ⇓? res =>
    ⌜ (ArrayU8LEN.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post
        bytes res).holds ⌝ ⦄ := by
  obtain ⟨v, hv, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (ArrayU8LEN_deserialize_char LEN bytes)
  rw [hv]
  apply RustM.ok_spec
  show (do let a ← ArrayU8LEN.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post bytes v; pure (a = true)).holds
  by_cases hl : LEN.val ≤ bytes.val.length
  · obtain ⟨a, t, ha, ht, rfl⟩ := hP.1 hl
    unfold ArrayU8LEN.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post
    mvcgen [core.result.Result.is_ok_and_spec,
      arrays.DeserializeBytesArrayU8LEN.tls_deserialize_bytes._.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairArrayU8LENShared0SliceU8Bool.call_once]
    · intro hr; exfalso; subst hr; simp only [Slice.len] at *; scalar_tac
    · have hs := core.Slice.Insts.CoreCmpPartialEqSlice.eq_spec core.U8.Insts.CoreCmpPartialEqU8
        (heq := core.U8.Insts.CoreCmpPartialEqU8.eq_decide_spec)
      rename_i pr hp opt
      rw [core.result.Result.Ok.injEq] at hp
      subst hp
      intro hget
      refine ⟨_, hget, ?_⟩
      simp only [PostCond.ok]
      mvcgen [hs, core.ops.range.RangeToUsize.Insts.CoreSliceIndexSliceIndexSliceSlice.get_spec]
      intro h1 _
      obtain ⟨t1, ho, ht1⟩ := h1 (by scalar_tac)
      refine ⟨t1, ho, ?_⟩
      simp only [PostCond.ok]
      have hs2 := hs a.to_slice t1
      have hdt : t.len.val = bytes.len.val - LEN.val := by simp [Slice.len, ht]
      have hrt : a.to_slice.val = t1.val := by
        simp [Std.Array.to_slice, ha, ht1]
      mvcgen [hs, ArrayU8LEN.Insts.Tls_codecSize.tls_serialized_len]
      · simp only [decide_eq_true_eq]; scalar_tac
      · exfalso; scalar_tac
      · exfalso; scalar_tac
      · exfalso; scalar_tac
      · rename_i hb1 hb2
        exfalso
        apply hb1
        rw [hb2]
        exact decide_eq_true hrt
  · have hl' : bytes.val.length < LEN.val := by omega
    rw [hP.2 hl']
    unfold ArrayU8LEN.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post
    mvcgen [core.result.Result.Insts.CoreCmpPartialEqResult.eq, Error.Insts.CoreCmpPartialEqError.eq]
    intro hr; exfalso; subst hr; simp only [Slice.len] at *; scalar_tac

/-! ### Integer primitives (primitives.rs) -/

theorem U8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.functional_correctness   (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  U8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
  ⦃ ⇓? res =>
    ⌜ (U8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post bytes
        res).holds ⌝ ⦄ := by
  obtain ⟨v, hv, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (U8_deserialize_char bytes)
  rw [hv]
  apply RustM.ok_spec
  show (do let a ← U8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post bytes v; pure (a = true)).holds
  by_cases hl : 1 ≤ bytes.val.length
  · obtain ⟨a, t, ha, ht, rfl⟩ := hP.1 hl
    unfold U8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post
    mvcgen [core.result.Result.is_ok_and_spec,
      primitives.DeserializeBytesU8.tls_deserialize_bytes._.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairU8Shared0SliceU8Bool.call_once]
    · intro hr; exfalso; subst hr; simp only [Slice.len] at *; scalar_tac
    · intro hget
      refine ⟨_, hget, ?_⟩
      simp only [PostCond.ok]
      mvcgen [core.Slice.Insts.CoreCmpPartialEqSlice.eq_spec,
        core.ops.range.RangeToUsize.Insts.CoreSliceIndexSliceIndexSliceSlice.get_spec]
      intro h1 _
      obtain ⟨t1, ho, ht1⟩ := h1 (by scalar_tac)
      refine ⟨t1, ho, ?_⟩
      simp only [PostCond.ok]
      rename_i aeq _ _ _ _
      have hs := core.Slice.Insts.CoreCmpPartialEqSlice.eq_spec core.U8.Insts.CoreCmpPartialEqU8
        aeq.to_slice t1 core.U8.Insts.CoreCmpPartialEqU8.eq_decide_spec
      have hdt : t.len.val = bytes.len.val - 1 := by simp [Slice.len, ht]
      have hrt : (Std.core.num.U8.to_be_bytes (Std.core.num.U8.from_be_bytes a)).to_slice.val = t1.val := by
        rw [tls_codec.U8_to_be_bytes_from_be_bytes]
        simp [Std.Array.to_slice, ha, ht1]
      mvcgen [hs, U8.Insts.Tls_codecSize.tls_serialized_len, core.mem.size_of_U8]
      all_goals (try simp only [core.result.Result.Ok.injEq] at *)
      all_goals (try subst_vars)
      · simp only [decide_eq_true_eq]; scalar_tac
      · scalar_tac
      · exfalso; scalar_tac
      · exfalso; scalar_tac
      · rename_i hne
        exfalso
        apply hne
        simp only [decide_eq_true_eq]
        exact hrt
  · have hl' : bytes.val.length < 1 := by omega
    rw [hP.2 hl']
    unfold U8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post
    mvcgen [core.result.Result.Insts.CoreCmpPartialEqResult.eq, Error.Insts.CoreCmpPartialEqError.eq]
    intro hr; exfalso; subst hr; simp only [Slice.len] at *; scalar_tac

theorem U16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.functional_correctness   (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  U16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
  ⦃ ⇓? res =>
    ⌜ (U16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post bytes
        res).holds ⌝ ⦄ := by
  obtain ⟨v, hv, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (U16_deserialize_char bytes)
  rw [hv]
  apply RustM.ok_spec
  show (do let a ← U16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post bytes v; pure (a = true)).holds
  by_cases hl : 2 ≤ bytes.val.length
  · obtain ⟨a, t, ha, ht, rfl⟩ := hP.1 hl
    unfold U16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post
    mvcgen [core.result.Result.is_ok_and_spec,
      primitives.DeserializeBytesU16.tls_deserialize_bytes._.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairU16Shared0SliceU8Bool.call_once]
    · intro hr; exfalso; subst hr; simp only [Slice.len] at *; scalar_tac
    · intro hget
      refine ⟨_, hget, ?_⟩
      simp only [PostCond.ok]
      mvcgen [core.Slice.Insts.CoreCmpPartialEqSlice.eq_spec,
        core.ops.range.RangeToUsize.Insts.CoreSliceIndexSliceIndexSliceSlice.get_spec]
      intro h1 _
      obtain ⟨t1, ho, ht1⟩ := h1 (by scalar_tac)
      refine ⟨t1, ho, ?_⟩
      simp only [PostCond.ok]
      rename_i aeq _ _ _ _
      have hs := core.Slice.Insts.CoreCmpPartialEqSlice.eq_spec core.U8.Insts.CoreCmpPartialEqU8
        aeq.to_slice t1 core.U8.Insts.CoreCmpPartialEqU8.eq_decide_spec
      have hdt : t.len.val = bytes.len.val - 2 := by simp [Slice.len, ht]
      have hrt : (Std.core.num.U16.to_be_bytes (Std.core.num.U16.from_be_bytes a)).to_slice.val = t1.val := by
        rw [tls_codec.U16_to_be_bytes_from_be_bytes]
        simp [Std.Array.to_slice, ha, ht1]
      mvcgen [hs, U16.Insts.Tls_codecSize.tls_serialized_len, core.mem.size_of_U16]
      all_goals (try simp only [core.result.Result.Ok.injEq] at *)
      all_goals (try subst_vars)
      · simp only [decide_eq_true_eq]; scalar_tac
      · scalar_tac
      · exfalso; scalar_tac
      · exfalso; scalar_tac
      · rename_i hne
        exfalso
        apply hne
        simp only [decide_eq_true_eq]
        exact hrt
  · have hl' : bytes.val.length < 2 := by omega
    rw [hP.2 hl']
    unfold U16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post
    mvcgen [core.result.Result.Insts.CoreCmpPartialEqResult.eq, Error.Insts.CoreCmpPartialEqError.eq]
    intro hr; exfalso; subst hr; simp only [Slice.len] at *; scalar_tac

theorem U24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.functional_correctness   (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  U24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
  ⦃ ⇓? res =>
    ⌜ (U24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post bytes
        res).holds ⌝ ⦄ := by
  obtain ⟨v, hv, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (U24_deserialize_char bytes)
  rw [hv]
  apply RustM.ok_spec
  show (do let a ← U24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post bytes v; pure (a = true)).holds
  by_cases hl : 3 ≤ bytes.val.length
  · obtain ⟨a, t, ha, ht, rfl⟩ := hP.1 hl
    unfold U24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post
    mvcgen [core.result.Result.is_ok_and_spec,
      primitives.DeserializeBytesU24.tls_deserialize_bytes._.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairU24Shared0SliceU8Bool.call_once]
    · intro hr; exfalso; subst hr; simp only [Slice.len] at *; scalar_tac
    · have hs := core.Slice.Insts.CoreCmpPartialEqSlice.eq_spec core.U8.Insts.CoreCmpPartialEqU8
        (heq := core.U8.Insts.CoreCmpPartialEqU8.eq_decide_spec)
      rename_i r hge hr p hpair
      rw [core.result.Result.Ok.injEq] at hpair
      subst hpair
      mvcgen [U24.to_be_bytes, U24.Insts.Tls_codecSize.tls_serialized_len, core.mem.size_of_U24]
      intro hget
      refine ⟨_, hget, ?_⟩
      simp only [PostCond.ok]
      mvcgen [hs, core.ops.range.RangeToUsize.Insts.CoreSliceIndexSliceIndexSliceSlice.get_spec]
      intro h1 _
      obtain ⟨t1, ho, ht1⟩ := h1 (by scalar_tac)
      refine ⟨t1, ho, ?_⟩
      simp only [PostCond.ok]
      have hs2 := hs a.to_slice t1
      have hdt : t.len.val = bytes.len.val - 3 := by simp [Slice.len, ht]
      have hrt : a.to_slice.val = t1.val := by
        simp [Std.Array.to_slice, ha, ht1]
      mvcgen [hs, U24.Insts.Tls_codecSize.tls_serialized_len, core.mem.size_of_U24]
      · simp only [decide_eq_true_eq]; scalar_tac
      · exfalso; scalar_tac
      · exfalso; scalar_tac
      · exfalso; scalar_tac
      · rename_i hb1 hb2
        exfalso
        apply hb1
        rw [hb2]
        exact decide_eq_true hrt
  · have hl' : bytes.val.length < 3 := by omega
    rw [hP.2 hl']
    unfold U24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post
    mvcgen [core.result.Result.Insts.CoreCmpPartialEqResult.eq, Error.Insts.CoreCmpPartialEqError.eq]
    intro hr; exfalso; subst hr; simp only [Slice.len] at *; scalar_tac

theorem U32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.functional_correctness   (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  U32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
  ⦃ ⇓? res =>
    ⌜ (U32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post bytes
        res).holds ⌝ ⦄ := by
  obtain ⟨v, hv, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (U32_deserialize_char bytes)
  rw [hv]
  apply RustM.ok_spec
  show (do let a ← U32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post bytes v; pure (a = true)).holds
  by_cases hl : 4 ≤ bytes.val.length
  · obtain ⟨a, t, ha, ht, rfl⟩ := hP.1 hl
    unfold U32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post
    mvcgen [core.result.Result.is_ok_and_spec,
      primitives.DeserializeBytesU32.tls_deserialize_bytes._.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairU32Shared0SliceU8Bool.call_once]
    · intro hr; exfalso; subst hr; simp only [Slice.len] at *; scalar_tac
    · intro hget
      refine ⟨_, hget, ?_⟩
      simp only [PostCond.ok]
      mvcgen [core.Slice.Insts.CoreCmpPartialEqSlice.eq_spec,
        core.ops.range.RangeToUsize.Insts.CoreSliceIndexSliceIndexSliceSlice.get_spec]
      intro h1 _
      obtain ⟨t1, ho, ht1⟩ := h1 (by scalar_tac)
      refine ⟨t1, ho, ?_⟩
      simp only [PostCond.ok]
      rename_i aeq _ _ _ _
      have hs := core.Slice.Insts.CoreCmpPartialEqSlice.eq_spec core.U8.Insts.CoreCmpPartialEqU8
        aeq.to_slice t1 core.U8.Insts.CoreCmpPartialEqU8.eq_decide_spec
      have hdt : t.len.val = bytes.len.val - 4 := by simp [Slice.len, ht]
      have hrt : (Std.core.num.U32.to_be_bytes (Std.core.num.U32.from_be_bytes a)).to_slice.val = t1.val := by
        rw [tls_codec.U32_to_be_bytes_from_be_bytes]
        simp [Std.Array.to_slice, ha, ht1]
      mvcgen [hs, U32.Insts.Tls_codecSize.tls_serialized_len, core.mem.size_of_U32]
      all_goals (try simp only [core.result.Result.Ok.injEq] at *)
      all_goals (try subst_vars)
      · simp only [decide_eq_true_eq]; scalar_tac
      · scalar_tac
      · exfalso; scalar_tac
      · exfalso; scalar_tac
      · rename_i hne
        exfalso
        apply hne
        simp only [decide_eq_true_eq]
        exact hrt
  · have hl' : bytes.val.length < 4 := by omega
    rw [hP.2 hl']
    unfold U32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post
    mvcgen [core.result.Result.Insts.CoreCmpPartialEqResult.eq, Error.Insts.CoreCmpPartialEqError.eq]
    intro hr; exfalso; subst hr; simp only [Slice.len] at *; scalar_tac

theorem U64.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.functional_correctness   (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  U64.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
  ⦃ ⇓? res =>
    ⌜ (U64.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post bytes
        res).holds ⌝ ⦄ := by
  obtain ⟨v, hv, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (U64_deserialize_char bytes)
  rw [hv]
  apply RustM.ok_spec
  show (do let a ← U64.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post bytes v; pure (a = true)).holds
  by_cases hl : 8 ≤ bytes.val.length
  · obtain ⟨a, t, ha, ht, rfl⟩ := hP.1 hl
    unfold U64.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post
    mvcgen [core.result.Result.is_ok_and_spec,
      primitives.DeserializeBytesU64.tls_deserialize_bytes._.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairU64Shared0SliceU8Bool.call_once]
    · intro hr; exfalso; subst hr; simp only [Slice.len] at *; scalar_tac
    · intro hget
      refine ⟨_, hget, ?_⟩
      simp only [PostCond.ok]
      mvcgen [core.Slice.Insts.CoreCmpPartialEqSlice.eq_spec,
        core.ops.range.RangeToUsize.Insts.CoreSliceIndexSliceIndexSliceSlice.get_spec]
      intro h1 _
      obtain ⟨t1, ho, ht1⟩ := h1 (by scalar_tac)
      refine ⟨t1, ho, ?_⟩
      simp only [PostCond.ok]
      rename_i aeq _ _ _ _
      have hs := core.Slice.Insts.CoreCmpPartialEqSlice.eq_spec core.U8.Insts.CoreCmpPartialEqU8
        aeq.to_slice t1 core.U8.Insts.CoreCmpPartialEqU8.eq_decide_spec
      have hdt : t.len.val = bytes.len.val - 8 := by simp [Slice.len, ht]
      have hrt : (Std.core.num.U64.to_be_bytes (Std.core.num.U64.from_be_bytes a)).to_slice.val = t1.val := by
        rw [tls_codec.U64_to_be_bytes_from_be_bytes]
        simp [Std.Array.to_slice, ha, ht1]
      mvcgen [hs, U64.Insts.Tls_codecSize.tls_serialized_len, core.mem.size_of_U64]
      all_goals (try simp only [core.result.Result.Ok.injEq] at *)
      all_goals (try subst_vars)
      · simp only [decide_eq_true_eq]; scalar_tac
      · scalar_tac
      · exfalso; scalar_tac
      · exfalso; scalar_tac
      · rename_i hne
        exfalso
        apply hne
        simp only [decide_eq_true_eq]
        exact hrt
  · have hl' : bytes.val.length < 8 := by omega
    rw [hP.2 hl']
    unfold U64.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post
    mvcgen [core.result.Result.Insts.CoreCmpPartialEqResult.eq, Error.Insts.CoreCmpPartialEqError.eq]
    intro hr; exfalso; subst hr; simp only [Slice.len] at *; scalar_tac

/-! ### tls_vec: TlsVecU* -/

theorem tls_vec.TlsVecU8.new.spec.functional_correctness {T : Type _} (vec : alloc.vec.Vec T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU8.new vec
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU8.new.post vec res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU8.new]
  all_goals (try simp only [tls_vec.TlsVecU8.new.post])
  all_goals (try (intros; mvcgen))
  simp only [decide_eq_true_eq]
  simp_all [Slice.len]
  scalar_tac

theorem tls_vec.TlsVecU8.len.spec.functional_correctness {T : Type _} (self : tls_vec.TlsVecU8 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU8.len self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU8.len.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU8.len]
  all_goals (try simp only [tls_vec.TlsVecU8.len.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsVecU8.is_empty.spec.functional_correctness {T : Type _} (self : tls_vec.TlsVecU8 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU8.is_empty self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU8.is_empty.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU8.is_empty]
  all_goals (try simp only [tls_vec.TlsVecU8.is_empty.post])
  all_goals (try (intros; mvcgen))
  simp_all [Slice.len]
  constructor <;> intro h <;> scalar_tac

theorem tls_vec.TlsVecU8.into_vec.spec.functional_correctness {T : Type _} (self : tls_vec.TlsVecU8 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU8.into_vec self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU8.into_vec.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU8.into_vec]
  all_goals (try simp only [tls_vec.TlsVecU8.into_vec.post])
  all_goals (try (intros; mvcgen))
  all_goals (try (intros; mvcgen))
  fc_arith

theorem tls_vec.TlsVecU8.push.spec.functional_correctness   {T : Type _} (self : tls_vec.TlsVecU8 T) (value : T) :
  (tls_vec.TlsVecU8.push.pre self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU8.push self value
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU8.push.post self value res).holds ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU8.push, tls_vec.TlsVecU8.len]
  all_goals (try simp only [tls_vec.TlsVecU8.push.post])
  all_goals (try (intros; mvcgen))
  fc_arith

theorem tls_vec.TlsVecU8.pop.spec.functional_correctness {T : Type _} (self : tls_vec.TlsVecU8 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU8.pop self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU8.pop.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU8.pop]
  all_goals (try simp only [tls_vec.TlsVecU8.pop.post])
  all_goals (try (intros; mvcgen))
  all_goals (try simp only [decide_eq_true_eq, Slice.len, List.length_dropLast] at *)
  all_goals simp_all [List.getLast?_isSome, List.ne_nil_iff_length_pos]
  all_goals (try split_ifs at *)
  all_goals scalar_tac

theorem tls_vec.TlsVecU8.remove.spec.functional_correctness   {T : Type _} (self : tls_vec.TlsVecU8 T) (index : Std.Usize) :
  (tls_vec.TlsVecU8.remove.pre self index).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU8.remove self index
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU8.remove.post self index res).holds ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU8.remove, tls_vec.TlsVecU8.len]
  all_goals (try simp only [tls_vec.TlsVecU8.remove.post])
  all_goals (try (intros; mvcgen))
  all_goals (try simp only [decide_eq_true_eq, Slice.len] at *)
  all_goals (have hl := @List.length_eraseIdx _ self.vec.val index.val
             split at hl <;> scalar_tac)

theorem tls_vec.TlsVecU8.get.spec.functional_correctness   {T : Type _} (self : tls_vec.TlsVecU8 T) (index : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU8.get self index
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU8.get.post self index res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU8.get]
  all_goals (try simp only [tls_vec.TlsVecU8.get.post])
  all_goals (try (intros; mvcgen))
  subst_vars
  simp [*]

theorem tls_vec.TlsVecU8.len_len.spec.functional_correctness (T : Type _) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU8.len_len T
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU8.len_len.post T res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU8.len_len]
  all_goals (try simp only [tls_vec.TlsVecU8.len_len.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsVecU8.Insts.CoreOpsIndexIndexUsizeT.index.spec.functional_correctness   {T : Type _} (self : tls_vec.TlsVecU8 T) (i : Std.Usize) :
  (tls_vec.TlsVecU8.Insts.CoreOpsIndexIndexUsizeT.index.pre self i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU8.Insts.CoreOpsIndexIndexUsizeT.index self i
  ⦃ ⇓? res => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU8.Insts.CoreOpsIndexIndexUsizeT.index, tls_vec.TlsVecU8.len]
  fc_arith

theorem tls_vec.TlsVecU8.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.functional_correctness   {T : Type _} (self : tls_vec.TlsVecU8 T) (i : Std.Usize) :
  (tls_vec.TlsVecU8.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.pre self
    i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU8.Insts.CoreOpsIndexIndexMutUsizeT.index_mut self i
  ⦃ ⇓? res => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU8.Insts.CoreOpsIndexIndexMutUsizeT.index_mut, tls_vec.TlsVecU8.len]
  fc_arith

theorem tls_vec.TlsVecU16.new.spec.functional_correctness {T : Type _} (vec : alloc.vec.Vec T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU16.new vec
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU16.new.post vec res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU16.new]
  all_goals (try simp only [tls_vec.TlsVecU16.new.post])
  all_goals (try (intros; mvcgen))
  simp only [decide_eq_true_eq]
  simp_all [Slice.len]
  scalar_tac

theorem tls_vec.TlsVecU16.len.spec.functional_correctness {T : Type _} (self : tls_vec.TlsVecU16 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU16.len self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU16.len.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU16.len]
  all_goals (try simp only [tls_vec.TlsVecU16.len.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsVecU16.is_empty.spec.functional_correctness {T : Type _} (self : tls_vec.TlsVecU16 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU16.is_empty self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU16.is_empty.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU16.is_empty]
  all_goals (try simp only [tls_vec.TlsVecU16.is_empty.post])
  all_goals (try (intros; mvcgen))
  simp_all [Slice.len]
  constructor <;> intro h <;> scalar_tac

theorem tls_vec.TlsVecU16.into_vec.spec.functional_correctness {T : Type _} (self : tls_vec.TlsVecU16 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU16.into_vec self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU16.into_vec.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU16.into_vec]
  all_goals (try simp only [tls_vec.TlsVecU16.into_vec.post])
  all_goals (try (intros; mvcgen))
  all_goals (try (intros; mvcgen))
  fc_arith

theorem tls_vec.TlsVecU16.push.spec.functional_correctness   {T : Type _} (self : tls_vec.TlsVecU16 T) (value : T) :
  (tls_vec.TlsVecU16.push.pre self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU16.push self value
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU16.push.post self value res).holds ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU16.push, tls_vec.TlsVecU16.len]
  all_goals (try simp only [tls_vec.TlsVecU16.push.post])
  all_goals (try (intros; mvcgen))
  fc_arith

theorem tls_vec.TlsVecU16.pop.spec.functional_correctness {T : Type _} (self : tls_vec.TlsVecU16 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU16.pop self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU16.pop.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU16.pop]
  all_goals (try simp only [tls_vec.TlsVecU16.pop.post])
  all_goals (try (intros; mvcgen))
  all_goals (try simp only [decide_eq_true_eq, Slice.len, List.length_dropLast] at *)
  all_goals simp_all [List.getLast?_isSome, List.ne_nil_iff_length_pos]
  all_goals (try split_ifs at *)
  all_goals scalar_tac

theorem tls_vec.TlsVecU16.remove.spec.functional_correctness   {T : Type _} (self : tls_vec.TlsVecU16 T) (index : Std.Usize) :
  (tls_vec.TlsVecU16.remove.pre self index).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU16.remove self index
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU16.remove.post self index res).holds ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU16.remove, tls_vec.TlsVecU16.len]
  all_goals (try simp only [tls_vec.TlsVecU16.remove.post])
  all_goals (try (intros; mvcgen))
  all_goals (try simp only [decide_eq_true_eq, Slice.len] at *)
  all_goals (have hl := @List.length_eraseIdx _ self.vec.val index.val
             split at hl <;> scalar_tac)

theorem tls_vec.TlsVecU16.get.spec.functional_correctness   {T : Type _} (self : tls_vec.TlsVecU16 T) (index : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU16.get self index
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU16.get.post self index res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU16.get]
  all_goals (try simp only [tls_vec.TlsVecU16.get.post])
  all_goals (try (intros; mvcgen))
  subst_vars
  simp [*]

theorem tls_vec.TlsVecU16.len_len.spec.functional_correctness (T : Type _) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU16.len_len T
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU16.len_len.post T res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU16.len_len]
  all_goals (try simp only [tls_vec.TlsVecU16.len_len.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsVecU16.Insts.CoreOpsIndexIndexUsizeT.index.spec.functional_correctness   {T : Type _} (self : tls_vec.TlsVecU16 T) (i : Std.Usize) :
  (tls_vec.TlsVecU16.Insts.CoreOpsIndexIndexUsizeT.index.pre self i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU16.Insts.CoreOpsIndexIndexUsizeT.index self i
  ⦃ ⇓? res => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU16.Insts.CoreOpsIndexIndexUsizeT.index, tls_vec.TlsVecU16.len]
  fc_arith

theorem tls_vec.TlsVecU16.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.functional_correctness   {T : Type _} (self : tls_vec.TlsVecU16 T) (i : Std.Usize) :
  (tls_vec.TlsVecU16.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.pre self
    i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU16.Insts.CoreOpsIndexIndexMutUsizeT.index_mut self i
  ⦃ ⇓? res => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU16.Insts.CoreOpsIndexIndexMutUsizeT.index_mut, tls_vec.TlsVecU16.len]
  fc_arith

theorem tls_vec.TlsVecU24.new.spec.functional_correctness {T : Type _} (vec : alloc.vec.Vec T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU24.new vec
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU24.new.post vec res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU24.new]
  all_goals (try simp only [tls_vec.TlsVecU24.new.post])
  all_goals (try (intros; mvcgen))
  simp only [decide_eq_true_eq]
  simp_all [Slice.len]
  scalar_tac

theorem tls_vec.TlsVecU24.len.spec.functional_correctness {T : Type _} (self : tls_vec.TlsVecU24 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU24.len self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU24.len.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU24.len]
  all_goals (try simp only [tls_vec.TlsVecU24.len.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsVecU24.is_empty.spec.functional_correctness {T : Type _} (self : tls_vec.TlsVecU24 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU24.is_empty self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU24.is_empty.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU24.is_empty]
  all_goals (try simp only [tls_vec.TlsVecU24.is_empty.post])
  all_goals (try (intros; mvcgen))
  simp_all [Slice.len]
  constructor <;> intro h <;> scalar_tac

theorem tls_vec.TlsVecU24.into_vec.spec.functional_correctness {T : Type _} (self : tls_vec.TlsVecU24 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU24.into_vec self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU24.into_vec.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU24.into_vec]
  all_goals (try simp only [tls_vec.TlsVecU24.into_vec.post])
  all_goals (try (intros; mvcgen))
  all_goals (try (intros; mvcgen))
  fc_arith

theorem tls_vec.TlsVecU24.push.spec.functional_correctness   {T : Type _} (self : tls_vec.TlsVecU24 T) (value : T) :
  (tls_vec.TlsVecU24.push.pre self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU24.push self value
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU24.push.post self value res).holds ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU24.push, tls_vec.TlsVecU24.len]
  all_goals (try simp only [tls_vec.TlsVecU24.push.post])
  all_goals (try (intros; mvcgen))
  fc_arith

theorem tls_vec.TlsVecU24.pop.spec.functional_correctness {T : Type _} (self : tls_vec.TlsVecU24 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU24.pop self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU24.pop.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU24.pop]
  all_goals (try simp only [tls_vec.TlsVecU24.pop.post])
  all_goals (try (intros; mvcgen))
  all_goals (try simp only [decide_eq_true_eq, Slice.len, List.length_dropLast] at *)
  all_goals simp_all [List.getLast?_isSome, List.ne_nil_iff_length_pos]
  all_goals (try split_ifs at *)
  all_goals scalar_tac

theorem tls_vec.TlsVecU24.remove.spec.functional_correctness   {T : Type _} (self : tls_vec.TlsVecU24 T) (index : Std.Usize) :
  (tls_vec.TlsVecU24.remove.pre self index).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU24.remove self index
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU24.remove.post self index res).holds ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU24.remove, tls_vec.TlsVecU24.len]
  all_goals (try simp only [tls_vec.TlsVecU24.remove.post])
  all_goals (try (intros; mvcgen))
  all_goals (try simp only [decide_eq_true_eq, Slice.len] at *)
  all_goals (have hl := @List.length_eraseIdx _ self.vec.val index.val
             split at hl <;> scalar_tac)

theorem tls_vec.TlsVecU24.get.spec.functional_correctness   {T : Type _} (self : tls_vec.TlsVecU24 T) (index : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU24.get self index
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU24.get.post self index res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU24.get]
  all_goals (try simp only [tls_vec.TlsVecU24.get.post])
  all_goals (try (intros; mvcgen))
  subst_vars
  simp [*]

theorem tls_vec.TlsVecU24.len_len.spec.functional_correctness (T : Type _) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU24.len_len T
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU24.len_len.post T res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU24.len_len]
  all_goals (try simp only [tls_vec.TlsVecU24.len_len.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsVecU24.Insts.CoreOpsIndexIndexUsizeT.index.spec.functional_correctness   {T : Type _} (self : tls_vec.TlsVecU24 T) (i : Std.Usize) :
  (tls_vec.TlsVecU24.Insts.CoreOpsIndexIndexUsizeT.index.pre self i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU24.Insts.CoreOpsIndexIndexUsizeT.index self i
  ⦃ ⇓? res => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU24.Insts.CoreOpsIndexIndexUsizeT.index, tls_vec.TlsVecU24.len]
  fc_arith

theorem tls_vec.TlsVecU24.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.functional_correctness   {T : Type _} (self : tls_vec.TlsVecU24 T) (i : Std.Usize) :
  (tls_vec.TlsVecU24.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.pre self
    i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU24.Insts.CoreOpsIndexIndexMutUsizeT.index_mut self i
  ⦃ ⇓? res => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU24.Insts.CoreOpsIndexIndexMutUsizeT.index_mut, tls_vec.TlsVecU24.len]
  fc_arith

theorem tls_vec.TlsVecU32.new.spec.functional_correctness {T : Type _} (vec : alloc.vec.Vec T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU32.new vec
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU32.new.post vec res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU32.new]
  all_goals (try simp only [tls_vec.TlsVecU32.new.post])
  all_goals (try (intros; mvcgen))
  simp only [decide_eq_true_eq]
  simp_all [Slice.len]
  scalar_tac

theorem tls_vec.TlsVecU32.len.spec.functional_correctness {T : Type _} (self : tls_vec.TlsVecU32 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU32.len self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU32.len.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU32.len]
  all_goals (try simp only [tls_vec.TlsVecU32.len.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsVecU32.is_empty.spec.functional_correctness {T : Type _} (self : tls_vec.TlsVecU32 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU32.is_empty self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU32.is_empty.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU32.is_empty]
  all_goals (try simp only [tls_vec.TlsVecU32.is_empty.post])
  all_goals (try (intros; mvcgen))
  simp_all [Slice.len]
  constructor <;> intro h <;> scalar_tac

theorem tls_vec.TlsVecU32.into_vec.spec.functional_correctness {T : Type _} (self : tls_vec.TlsVecU32 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU32.into_vec self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU32.into_vec.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU32.into_vec]
  all_goals (try simp only [tls_vec.TlsVecU32.into_vec.post])
  all_goals (try (intros; mvcgen))
  all_goals (try (intros; mvcgen))
  fc_arith

theorem tls_vec.TlsVecU32.push.spec.functional_correctness   {T : Type _} (self : tls_vec.TlsVecU32 T) (value : T) :
  (tls_vec.TlsVecU32.push.pre self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU32.push self value
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU32.push.post self value res).holds ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU32.push, tls_vec.TlsVecU32.len]
  all_goals (try simp only [tls_vec.TlsVecU32.push.post])
  all_goals (try (intros; mvcgen))
  fc_arith

theorem tls_vec.TlsVecU32.pop.spec.functional_correctness {T : Type _} (self : tls_vec.TlsVecU32 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU32.pop self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU32.pop.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU32.pop]
  all_goals (try simp only [tls_vec.TlsVecU32.pop.post])
  all_goals (try (intros; mvcgen))
  all_goals (try simp only [decide_eq_true_eq, Slice.len, List.length_dropLast] at *)
  all_goals simp_all [List.getLast?_isSome, List.ne_nil_iff_length_pos]
  all_goals (try split_ifs at *)
  all_goals scalar_tac

theorem tls_vec.TlsVecU32.remove.spec.functional_correctness   {T : Type _} (self : tls_vec.TlsVecU32 T) (index : Std.Usize) :
  (tls_vec.TlsVecU32.remove.pre self index).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU32.remove self index
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU32.remove.post self index res).holds ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU32.remove, tls_vec.TlsVecU32.len]
  all_goals (try simp only [tls_vec.TlsVecU32.remove.post])
  all_goals (try (intros; mvcgen))
  all_goals (try simp only [decide_eq_true_eq, Slice.len] at *)
  all_goals (have hl := @List.length_eraseIdx _ self.vec.val index.val
             split at hl <;> scalar_tac)

theorem tls_vec.TlsVecU32.get.spec.functional_correctness   {T : Type _} (self : tls_vec.TlsVecU32 T) (index : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU32.get self index
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU32.get.post self index res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU32.get]
  all_goals (try simp only [tls_vec.TlsVecU32.get.post])
  all_goals (try (intros; mvcgen))
  subst_vars
  simp [*]

theorem tls_vec.TlsVecU32.len_len.spec.functional_correctness (T : Type _) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU32.len_len T
  ⦃ ⇓? res => ⌜ (tls_vec.TlsVecU32.len_len.post T res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU32.len_len]
  all_goals (try simp only [tls_vec.TlsVecU32.len_len.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsVecU32.Insts.CoreOpsIndexIndexUsizeT.index.spec.functional_correctness   {T : Type _} (self : tls_vec.TlsVecU32 T) (i : Std.Usize) :
  (tls_vec.TlsVecU32.Insts.CoreOpsIndexIndexUsizeT.index.pre self i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU32.Insts.CoreOpsIndexIndexUsizeT.index self i
  ⦃ ⇓? res => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU32.Insts.CoreOpsIndexIndexUsizeT.index, tls_vec.TlsVecU32.len]
  fc_arith

theorem tls_vec.TlsVecU32.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.functional_correctness   {T : Type _} (self : tls_vec.TlsVecU32 T) (i : Std.Usize) :
  (tls_vec.TlsVecU32.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.pre self
    i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU32.Insts.CoreOpsIndexIndexMutUsizeT.index_mut self i
  ⦃ ⇓? res => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsVecU32.Insts.CoreOpsIndexIndexMutUsizeT.index_mut, tls_vec.TlsVecU32.len]
  fc_arith

/-! ### tls_vec: TlsByteVecU* -/

theorem tls_vec.TlsByteVecU8.new.spec.functional_correctness (vec : alloc.vec.Vec Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.new vec
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU8.new.post vec res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU8.new]
  all_goals (try simp only [tls_vec.TlsByteVecU8.new.post])
  all_goals (try (intros; mvcgen))
  simp only [decide_eq_true_eq]
  simp_all [Slice.len]
  scalar_tac

theorem tls_vec.TlsByteVecU8.len.spec.functional_correctness (self : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.len self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU8.len.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU8.len]
  all_goals (try simp only [tls_vec.TlsByteVecU8.len.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsByteVecU8.is_empty.spec.functional_correctness (self : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.is_empty self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU8.is_empty.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU8.is_empty]
  all_goals (try simp only [tls_vec.TlsByteVecU8.is_empty.post])
  all_goals (try (intros; mvcgen))
  simp_all [Slice.len]
  constructor <;> intro h <;> scalar_tac

theorem tls_vec.TlsByteVecU8.into_vec.spec.functional_correctness (self : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.into_vec self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU8.into_vec.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU8.into_vec]
  all_goals (try simp only [tls_vec.TlsByteVecU8.into_vec.post])
  all_goals (try (intros; mvcgen))
  all_goals (try (intros; mvcgen))
  fc_arith

theorem tls_vec.TlsByteVecU8.push.spec.functional_correctness   (self : tls_vec.TlsByteVecU8) (value : Std.U8) :
  (tls_vec.TlsByteVecU8.push.pre self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.push self value
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU8.push.post self value res).holds ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU8.push, tls_vec.TlsByteVecU8.len]
  all_goals (try simp only [tls_vec.TlsByteVecU8.push.post])
  all_goals (try (intros; mvcgen))
  fc_arith

theorem tls_vec.TlsByteVecU8.pop.spec.functional_correctness (self : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.pop self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU8.pop.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU8.pop]
  all_goals (try simp only [tls_vec.TlsByteVecU8.pop.post])
  all_goals (try (intros; mvcgen))
  all_goals (try simp only [decide_eq_true_eq, Slice.len, List.length_dropLast] at *)
  all_goals simp_all [List.getLast?_isSome, List.ne_nil_iff_length_pos]
  all_goals (try split_ifs at *)
  all_goals scalar_tac

theorem tls_vec.TlsByteVecU8.remove.spec.functional_correctness   (self : tls_vec.TlsByteVecU8) (index : Std.Usize) :
  (tls_vec.TlsByteVecU8.remove.pre self index).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.remove self index
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU8.remove.post self index res).holds ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU8.remove, tls_vec.TlsByteVecU8.len]
  all_goals (try simp only [tls_vec.TlsByteVecU8.remove.post])
  all_goals (try (intros; mvcgen))
  all_goals (try simp only [decide_eq_true_eq, Slice.len] at *)
  all_goals (have hl := @List.length_eraseIdx _ self.vec.val index.val
             split at hl <;> scalar_tac)

theorem tls_vec.TlsByteVecU8.get.spec.functional_correctness   (self : tls_vec.TlsByteVecU8) (index : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.get self index
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU8.get.post self index res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU8.get]
  all_goals (try simp only [tls_vec.TlsByteVecU8.get.post])
  all_goals (try (intros; mvcgen))
  subst_vars
  simp [*]

theorem tls_vec.TlsByteVecU8.len_len.spec.functional_correctness  :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.len_len
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU8.len_len.post res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU8.len_len]
  all_goals (try simp only [tls_vec.TlsByteVecU8.len_len.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsByteVecU8.Insts.CoreOpsIndexIndexUsizeU8.index.spec.functional_correctness   (self : tls_vec.TlsByteVecU8) (i : Std.Usize) :
  (tls_vec.TlsByteVecU8.Insts.CoreOpsIndexIndexUsizeU8.index.pre self
    i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.Insts.CoreOpsIndexIndexUsizeU8.index self i
  ⦃ ⇓? res => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU8.Insts.CoreOpsIndexIndexUsizeU8.index, tls_vec.TlsByteVecU8.len]
  fc_arith

theorem tls_vec.TlsByteVecU8.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.spec.functional_correctness   (self : tls_vec.TlsByteVecU8) (i : Std.Usize) :
  (tls_vec.TlsByteVecU8.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.pre self
    i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut self i
  ⦃ ⇓? res => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU8.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut, tls_vec.TlsByteVecU8.len]
  fc_arith

theorem tls_vec.TlsByteVecU8.assert_written_bytes.spec.functional_correctness   (self : tls_vec.TlsByteVecU8) (tls_serialized_len : Std.Usize)
  (written : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.assert_written_bytes self tls_serialized_len written
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsByteVecU8.assert_written_bytes.post self tls_serialized_len
        written res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU8.assert_written_bytes]
  all_goals (try simp only [tls_vec.TlsByteVecU8.assert_written_bytes.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsByteVecU8.serialize_bytes_bytes.spec.functional_correctness   (self : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.serialize_bytes_bytes self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsByteVecU8.serialize_bytes_bytes.post self res).holds ⌝ ⦄ := by
  apply partial_triple_of_ok
  intro r hr
  have hP := ok_of_partial_triple (tls_vec.TlsByteVecU8.serialize_bytes_bytes_partial self) hr
  cases r with
  | Err e =>
    show (do let a ← tls_vec.TlsByteVecU8.serialize_bytes_bytes.post self (core.result.Result.Err e); pure (a = true)).holds
    simp only [tls_vec.TlsByteVecU8.serialize_bytes_bytes.post, core.result.Result.is_err]
    simp [RustM.holds]
    mvcgen
  | Ok out =>
    obtain ⟨hl, hb⟩ := hP out rfl
    show (do let a ← tls_vec.TlsByteVecU8.serialize_bytes_bytes.post self (core.result.Result.Ok out); pure (a = true)).holds
    simp only [tls_vec.TlsByteVecU8.serialize_bytes_bytes.post]
    mvcgen [core.result.Result.is_ok_and_spec, tls_vec.TlsByteVecU8.serialize_bytes_bytes._.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleVecU8Bool.call_once,
      alloc.vec.Vec.len_spec, tls_vec.TlsByteVecU8.serialized_len_char]
    all_goals (simp only [core.result.Result.Ok.injEq] at *; subst_vars)
    · scalar_tac
    · simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      simp only [Slice.len_val, Slice.length]
      omega

theorem tls_vec.TlsByteVecU8.tls_serialized_byte_length.spec.functional_correctness   (self : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.tls_serialized_byte_length self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsByteVecU8.tls_serialized_byte_length.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU8.tls_serialized_byte_length, tls_vec.TlsByteVecU8.as_slice]
  simp only [tls_vec.TlsByteVecU8.tls_serialized_byte_length.post]
  all_goals (intros; mvcgen)

theorem tls_vec.TlsByteVecU8.deserialize_bytes_bytes.spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.deserialize_bytes_bytes bytes
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsByteVecU8.deserialize_bytes_bytes.post bytes res).holds ⌝ ⦄ := by
  apply partial_triple_of_ok
  intro r hr
  obtain ⟨r', hr', hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (tls_vec.TlsByteVecU8.deserialize_char bytes)
  rw [hr] at hr'
  have : r = r' := ok.inj hr'
  subst this
  cases r with
  | Err e =>
    show (do let a ← tls_vec.TlsByteVecU8.deserialize_bytes_bytes.post bytes (core.result.Result.Err e); pure (a = true)).holds
    simp only [tls_vec.TlsByteVecU8.deserialize_bytes_bytes.post, core.result.Result.is_err]
    simp [RustM.holds]
    mvcgen
  | Ok p =>
    have hl := hP p.1 p.2 rfl
    show (do let a ← tls_vec.TlsByteVecU8.deserialize_bytes_bytes.post bytes (core.result.Result.Ok p); pure (a = true)).holds
    simp only [tls_vec.TlsByteVecU8.deserialize_bytes_bytes.post]
    mvcgen [core.result.Result.is_ok_and_spec,
      tls_vec.TlsByteVecU8.deserialize_bytes_bytes._.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairTlsByteVecU8Shared0SliceU8Bool.call_once]
    · rename_i b h1 h2 t ht rM hM r2 hle rl hrl r3 hsum rb hb
      have htp := core.result.Result.Ok.inj ht
      subst htp
      simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      subst hM; subst hb
      simp only [Slice.len] at hsum ⊢
      scalar_tac
    · rename_i b h1 h2 t ht rM hM r2 hle rl hrl hov
      have htp := core.result.Result.Ok.inj ht
      subst htp
      exfalso
      simp only [Slice.len] at hov hM
      scalar_tac
    · rename_i b h1 h2 t ht rM hM hov
      have htp := core.result.Result.Ok.inj ht
      subst htp
      exfalso
      simp only [Slice.len] at hov hM
      scalar_tac

theorem tls_vec.TlsByteVecU16.new.spec.functional_correctness (vec : alloc.vec.Vec Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.new vec
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU16.new.post vec res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU16.new]
  all_goals (try simp only [tls_vec.TlsByteVecU16.new.post])
  all_goals (try (intros; mvcgen))
  simp only [decide_eq_true_eq]
  simp_all [Slice.len]
  scalar_tac

theorem tls_vec.TlsByteVecU16.len.spec.functional_correctness (self : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.len self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU16.len.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU16.len]
  all_goals (try simp only [tls_vec.TlsByteVecU16.len.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsByteVecU16.is_empty.spec.functional_correctness (self : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.is_empty self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU16.is_empty.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU16.is_empty]
  all_goals (try simp only [tls_vec.TlsByteVecU16.is_empty.post])
  all_goals (try (intros; mvcgen))
  simp_all [Slice.len]
  constructor <;> intro h <;> scalar_tac

theorem tls_vec.TlsByteVecU16.into_vec.spec.functional_correctness (self : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.into_vec self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU16.into_vec.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU16.into_vec]
  all_goals (try simp only [tls_vec.TlsByteVecU16.into_vec.post])
  all_goals (try (intros; mvcgen))
  all_goals (try (intros; mvcgen))
  fc_arith

theorem tls_vec.TlsByteVecU16.push.spec.functional_correctness   (self : tls_vec.TlsByteVecU16) (value : Std.U8) :
  (tls_vec.TlsByteVecU16.push.pre self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.push self value
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU16.push.post self value res).holds ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU16.push, tls_vec.TlsByteVecU16.len]
  all_goals (try simp only [tls_vec.TlsByteVecU16.push.post])
  all_goals (try (intros; mvcgen))
  fc_arith

theorem tls_vec.TlsByteVecU16.pop.spec.functional_correctness (self : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.pop self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU16.pop.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU16.pop]
  all_goals (try simp only [tls_vec.TlsByteVecU16.pop.post])
  all_goals (try (intros; mvcgen))
  all_goals (try simp only [decide_eq_true_eq, Slice.len, List.length_dropLast] at *)
  all_goals simp_all [List.getLast?_isSome, List.ne_nil_iff_length_pos]
  all_goals (try split_ifs at *)
  all_goals scalar_tac

theorem tls_vec.TlsByteVecU16.remove.spec.functional_correctness   (self : tls_vec.TlsByteVecU16) (index : Std.Usize) :
  (tls_vec.TlsByteVecU16.remove.pre self index).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.remove self index
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU16.remove.post self index res).holds ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU16.remove, tls_vec.TlsByteVecU16.len]
  all_goals (try simp only [tls_vec.TlsByteVecU16.remove.post])
  all_goals (try (intros; mvcgen))
  all_goals (try simp only [decide_eq_true_eq, Slice.len] at *)
  all_goals (have hl := @List.length_eraseIdx _ self.vec.val index.val
             split at hl <;> scalar_tac)

theorem tls_vec.TlsByteVecU16.get.spec.functional_correctness   (self : tls_vec.TlsByteVecU16) (index : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.get self index
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU16.get.post self index res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU16.get]
  all_goals (try simp only [tls_vec.TlsByteVecU16.get.post])
  all_goals (try (intros; mvcgen))
  subst_vars
  simp [*]

theorem tls_vec.TlsByteVecU16.len_len.spec.functional_correctness  :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.len_len
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU16.len_len.post res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU16.len_len]
  all_goals (try simp only [tls_vec.TlsByteVecU16.len_len.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsByteVecU16.Insts.CoreOpsIndexIndexUsizeU8.index.spec.functional_correctness   (self : tls_vec.TlsByteVecU16) (i : Std.Usize) :
  (tls_vec.TlsByteVecU16.Insts.CoreOpsIndexIndexUsizeU8.index.pre self
    i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.Insts.CoreOpsIndexIndexUsizeU8.index self i
  ⦃ ⇓? res => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU16.Insts.CoreOpsIndexIndexUsizeU8.index, tls_vec.TlsByteVecU16.len]
  fc_arith

theorem tls_vec.TlsByteVecU16.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.spec.functional_correctness   (self : tls_vec.TlsByteVecU16) (i : Std.Usize) :
  (tls_vec.TlsByteVecU16.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.pre self
    i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut self i
  ⦃ ⇓? res => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU16.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut, tls_vec.TlsByteVecU16.len]
  fc_arith

theorem tls_vec.TlsByteVecU16.assert_written_bytes.spec.functional_correctness   (self : tls_vec.TlsByteVecU16) (tls_serialized_len : Std.Usize)
  (written : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.assert_written_bytes self tls_serialized_len written
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsByteVecU16.assert_written_bytes.post self tls_serialized_len
        written res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU16.assert_written_bytes]
  all_goals (try simp only [tls_vec.TlsByteVecU16.assert_written_bytes.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsByteVecU16.serialize_bytes_bytes.spec.functional_correctness   (self : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.serialize_bytes_bytes self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsByteVecU16.serialize_bytes_bytes.post self res).holds ⌝ ⦄ := by
  apply partial_triple_of_ok
  intro r hr
  have hP := ok_of_partial_triple (tls_vec.TlsByteVecU16.serialize_bytes_bytes_partial self) hr
  cases r with
  | Err e =>
    show (do let a ← tls_vec.TlsByteVecU16.serialize_bytes_bytes.post self (core.result.Result.Err e); pure (a = true)).holds
    simp only [tls_vec.TlsByteVecU16.serialize_bytes_bytes.post, core.result.Result.is_err]
    simp [RustM.holds]
    mvcgen
  | Ok out =>
    obtain ⟨hl, hb⟩ := hP out rfl
    show (do let a ← tls_vec.TlsByteVecU16.serialize_bytes_bytes.post self (core.result.Result.Ok out); pure (a = true)).holds
    simp only [tls_vec.TlsByteVecU16.serialize_bytes_bytes.post]
    mvcgen [core.result.Result.is_ok_and_spec, tls_vec.TlsByteVecU16.serialize_bytes_bytes._.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleVecU8Bool.call_once,
      alloc.vec.Vec.len_spec, tls_vec.TlsByteVecU16.serialized_len_char]
    all_goals (simp only [core.result.Result.Ok.injEq] at *; subst_vars)
    · scalar_tac
    · simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      simp only [Slice.len_val, Slice.length]
      omega

theorem tls_vec.TlsByteVecU16.tls_serialized_byte_length.spec.functional_correctness   (self : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.tls_serialized_byte_length self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsByteVecU16.tls_serialized_byte_length.post self
        res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU16.tls_serialized_byte_length, tls_vec.TlsByteVecU16.as_slice]
  simp only [tls_vec.TlsByteVecU16.tls_serialized_byte_length.post]
  all_goals (intros; mvcgen)

theorem tls_vec.TlsByteVecU16.deserialize_bytes_bytes.spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.deserialize_bytes_bytes bytes
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsByteVecU16.deserialize_bytes_bytes.post bytes res).holds ⌝ ⦄ := by
  apply partial_triple_of_ok
  intro r hr
  obtain ⟨r', hr', hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (tls_vec.TlsByteVecU16.deserialize_char bytes)
  rw [hr] at hr'
  have : r = r' := ok.inj hr'
  subst this
  cases r with
  | Err e =>
    show (do let a ← tls_vec.TlsByteVecU16.deserialize_bytes_bytes.post bytes (core.result.Result.Err e); pure (a = true)).holds
    simp only [tls_vec.TlsByteVecU16.deserialize_bytes_bytes.post, core.result.Result.is_err]
    simp [RustM.holds]
    mvcgen
  | Ok p =>
    have hl := hP p.1 p.2 rfl
    show (do let a ← tls_vec.TlsByteVecU16.deserialize_bytes_bytes.post bytes (core.result.Result.Ok p); pure (a = true)).holds
    simp only [tls_vec.TlsByteVecU16.deserialize_bytes_bytes.post]
    mvcgen [core.result.Result.is_ok_and_spec,
      tls_vec.TlsByteVecU16.deserialize_bytes_bytes._.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairTlsByteVecU16Shared0SliceU8Bool.call_once]
    · rename_i b h1 h2 t ht rM hM r2 hle rl hrl r3 hsum rb hb
      have htp := core.result.Result.Ok.inj ht
      subst htp
      simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      subst hM; subst hb
      simp only [Slice.len] at hsum ⊢
      scalar_tac
    · rename_i b h1 h2 t ht rM hM r2 hle rl hrl hov
      have htp := core.result.Result.Ok.inj ht
      subst htp
      exfalso
      simp only [Slice.len] at hov hM
      scalar_tac
    · rename_i b h1 h2 t ht rM hM hov
      have htp := core.result.Result.Ok.inj ht
      subst htp
      exfalso
      simp only [Slice.len] at hov hM
      scalar_tac

theorem tls_vec.TlsByteVecU24.new.spec.functional_correctness (vec : alloc.vec.Vec Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.new vec
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU24.new.post vec res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU24.new]
  all_goals (try simp only [tls_vec.TlsByteVecU24.new.post])
  all_goals (try (intros; mvcgen))
  simp only [decide_eq_true_eq]
  simp_all [Slice.len]
  scalar_tac

theorem tls_vec.TlsByteVecU24.len.spec.functional_correctness (self : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.len self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU24.len.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU24.len]
  all_goals (try simp only [tls_vec.TlsByteVecU24.len.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsByteVecU24.is_empty.spec.functional_correctness (self : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.is_empty self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU24.is_empty.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU24.is_empty]
  all_goals (try simp only [tls_vec.TlsByteVecU24.is_empty.post])
  all_goals (try (intros; mvcgen))
  simp_all [Slice.len]
  constructor <;> intro h <;> scalar_tac

theorem tls_vec.TlsByteVecU24.into_vec.spec.functional_correctness (self : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.into_vec self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU24.into_vec.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU24.into_vec]
  all_goals (try simp only [tls_vec.TlsByteVecU24.into_vec.post])
  all_goals (try (intros; mvcgen))
  all_goals (try (intros; mvcgen))
  fc_arith

theorem tls_vec.TlsByteVecU24.push.spec.functional_correctness   (self : tls_vec.TlsByteVecU24) (value : Std.U8) :
  (tls_vec.TlsByteVecU24.push.pre self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.push self value
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU24.push.post self value res).holds ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU24.push, tls_vec.TlsByteVecU24.len]
  all_goals (try simp only [tls_vec.TlsByteVecU24.push.post])
  all_goals (try (intros; mvcgen))
  fc_arith

theorem tls_vec.TlsByteVecU24.pop.spec.functional_correctness (self : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.pop self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU24.pop.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU24.pop]
  all_goals (try simp only [tls_vec.TlsByteVecU24.pop.post])
  all_goals (try (intros; mvcgen))
  all_goals (try simp only [decide_eq_true_eq, Slice.len, List.length_dropLast] at *)
  all_goals simp_all [List.getLast?_isSome, List.ne_nil_iff_length_pos]
  all_goals (try split_ifs at *)
  all_goals scalar_tac

theorem tls_vec.TlsByteVecU24.remove.spec.functional_correctness   (self : tls_vec.TlsByteVecU24) (index : Std.Usize) :
  (tls_vec.TlsByteVecU24.remove.pre self index).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.remove self index
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU24.remove.post self index res).holds ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU24.remove, tls_vec.TlsByteVecU24.len]
  all_goals (try simp only [tls_vec.TlsByteVecU24.remove.post])
  all_goals (try (intros; mvcgen))
  all_goals (try simp only [decide_eq_true_eq, Slice.len] at *)
  all_goals (have hl := @List.length_eraseIdx _ self.vec.val index.val
             split at hl <;> scalar_tac)

theorem tls_vec.TlsByteVecU24.get.spec.functional_correctness   (self : tls_vec.TlsByteVecU24) (index : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.get self index
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU24.get.post self index res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU24.get]
  all_goals (try simp only [tls_vec.TlsByteVecU24.get.post])
  all_goals (try (intros; mvcgen))
  subst_vars
  simp [*]

theorem tls_vec.TlsByteVecU24.len_len.spec.functional_correctness  :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.len_len
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU24.len_len.post res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU24.len_len]
  all_goals (try simp only [tls_vec.TlsByteVecU24.len_len.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsByteVecU24.Insts.CoreOpsIndexIndexUsizeU8.index.spec.functional_correctness   (self : tls_vec.TlsByteVecU24) (i : Std.Usize) :
  (tls_vec.TlsByteVecU24.Insts.CoreOpsIndexIndexUsizeU8.index.pre self
    i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.Insts.CoreOpsIndexIndexUsizeU8.index self i
  ⦃ ⇓? res => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU24.Insts.CoreOpsIndexIndexUsizeU8.index, tls_vec.TlsByteVecU24.len]
  fc_arith

theorem tls_vec.TlsByteVecU24.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.spec.functional_correctness   (self : tls_vec.TlsByteVecU24) (i : Std.Usize) :
  (tls_vec.TlsByteVecU24.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.pre self
    i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut self i
  ⦃ ⇓? res => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU24.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut, tls_vec.TlsByteVecU24.len]
  fc_arith

theorem tls_vec.TlsByteVecU24.assert_written_bytes.spec.functional_correctness   (self : tls_vec.TlsByteVecU24) (tls_serialized_len : Std.Usize)
  (written : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.assert_written_bytes self tls_serialized_len written
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsByteVecU24.assert_written_bytes.post self tls_serialized_len
        written res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU24.assert_written_bytes]
  all_goals (try simp only [tls_vec.TlsByteVecU24.assert_written_bytes.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsByteVecU24.serialize_bytes_bytes.spec.functional_correctness   (self : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.serialize_bytes_bytes self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsByteVecU24.serialize_bytes_bytes.post self res).holds ⌝ ⦄ := by
  apply partial_triple_of_ok
  intro r hr
  have hP := ok_of_partial_triple (tls_vec.TlsByteVecU24.serialize_bytes_bytes_partial self) hr
  cases r with
  | Err e =>
    show (do let a ← tls_vec.TlsByteVecU24.serialize_bytes_bytes.post self (core.result.Result.Err e); pure (a = true)).holds
    simp only [tls_vec.TlsByteVecU24.serialize_bytes_bytes.post, core.result.Result.is_err]
    simp [RustM.holds]
    mvcgen
  | Ok out =>
    have hl := hP out rfl
    show (do let a ← tls_vec.TlsByteVecU24.serialize_bytes_bytes.post self (core.result.Result.Ok out); pure (a = true)).holds
    simp only [tls_vec.TlsByteVecU24.serialize_bytes_bytes.post]
    mvcgen [core.result.Result.is_ok_and_spec, tls_vec.TlsByteVecU24.serialize_bytes_bytes._.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleVecU8Bool.call_once,
      alloc.vec.Vec.len_spec, tls_vec.TlsByteVecU24.serialized_len_char]
    all_goals (simp only [core.result.Result.Ok.injEq] at *; subst_vars)
    · scalar_tac
    · simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      simp only [Slice.len_val, Slice.length]
      omega

theorem tls_vec.TlsByteVecU24.tls_serialized_byte_length.spec.functional_correctness   (self : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.tls_serialized_byte_length self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsByteVecU24.tls_serialized_byte_length.post self
        res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU24.tls_serialized_byte_length, tls_vec.TlsByteVecU24.as_slice]
  simp only [tls_vec.TlsByteVecU24.tls_serialized_byte_length.post]
  all_goals (intros; mvcgen)

theorem tls_vec.TlsByteVecU24.deserialize_bytes_bytes.spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.deserialize_bytes_bytes bytes
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsByteVecU24.deserialize_bytes_bytes.post bytes res).holds ⌝ ⦄ := by
  apply partial_triple_of_ok
  intro r hr
  have hP := ok_of_partial_triple (tls_vec.TlsByteVecU24.deserialize_char_partial bytes) hr
  cases r with
  | Err e =>
    show (do let a ← tls_vec.TlsByteVecU24.deserialize_bytes_bytes.post bytes (core.result.Result.Err e); pure (a = true)).holds
    simp only [tls_vec.TlsByteVecU24.deserialize_bytes_bytes.post, core.result.Result.is_err]
    simp [RustM.holds]
    mvcgen
  | Ok p =>
    have hl := hP p.1 p.2 rfl
    show (do let a ← tls_vec.TlsByteVecU24.deserialize_bytes_bytes.post bytes (core.result.Result.Ok p); pure (a = true)).holds
    simp only [tls_vec.TlsByteVecU24.deserialize_bytes_bytes.post]
    mvcgen [core.result.Result.is_ok_and_spec,
      tls_vec.TlsByteVecU24.deserialize_bytes_bytes._.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairTlsByteVecU24Shared0SliceU8Bool.call_once]
    · rename_i b h1 h2 t ht rM hM r2 hle rl hrl r3 hsum rb hb
      have htp := core.result.Result.Ok.inj ht
      subst htp
      simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      subst hM; subst hb
      simp only [Slice.len] at hsum ⊢
      scalar_tac
    · rename_i b h1 h2 t ht rM hM r2 hle rl hrl hov
      have htp := core.result.Result.Ok.inj ht
      subst htp
      exfalso
      simp only [Slice.len] at hov hM
      scalar_tac
    · rename_i b h1 h2 t ht rM hM hov
      have htp := core.result.Result.Ok.inj ht
      subst htp
      exfalso
      simp only [Slice.len] at hov hM
      scalar_tac

theorem tls_vec.TlsByteVecU32.new.spec.functional_correctness (vec : alloc.vec.Vec Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.new vec
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU32.new.post vec res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU32.new]
  all_goals (try simp only [tls_vec.TlsByteVecU32.new.post])
  all_goals (try (intros; mvcgen))
  simp only [decide_eq_true_eq]
  simp_all [Slice.len]
  scalar_tac

theorem tls_vec.TlsByteVecU32.len.spec.functional_correctness (self : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.len self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU32.len.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU32.len]
  all_goals (try simp only [tls_vec.TlsByteVecU32.len.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsByteVecU32.is_empty.spec.functional_correctness (self : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.is_empty self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU32.is_empty.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU32.is_empty]
  all_goals (try simp only [tls_vec.TlsByteVecU32.is_empty.post])
  all_goals (try (intros; mvcgen))
  simp_all [Slice.len]
  constructor <;> intro h <;> scalar_tac

theorem tls_vec.TlsByteVecU32.into_vec.spec.functional_correctness (self : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.into_vec self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU32.into_vec.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU32.into_vec]
  all_goals (try simp only [tls_vec.TlsByteVecU32.into_vec.post])
  all_goals (try (intros; mvcgen))
  all_goals (try (intros; mvcgen))
  fc_arith

theorem tls_vec.TlsByteVecU32.push.spec.functional_correctness   (self : tls_vec.TlsByteVecU32) (value : Std.U8) :
  (tls_vec.TlsByteVecU32.push.pre self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.push self value
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU32.push.post self value res).holds ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU32.push, tls_vec.TlsByteVecU32.len]
  all_goals (try simp only [tls_vec.TlsByteVecU32.push.post])
  all_goals (try (intros; mvcgen))
  fc_arith

theorem tls_vec.TlsByteVecU32.pop.spec.functional_correctness (self : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.pop self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU32.pop.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU32.pop]
  all_goals (try simp only [tls_vec.TlsByteVecU32.pop.post])
  all_goals (try (intros; mvcgen))
  all_goals (try simp only [decide_eq_true_eq, Slice.len, List.length_dropLast] at *)
  all_goals simp_all [List.getLast?_isSome, List.ne_nil_iff_length_pos]
  all_goals (try split_ifs at *)
  all_goals scalar_tac

theorem tls_vec.TlsByteVecU32.remove.spec.functional_correctness   (self : tls_vec.TlsByteVecU32) (index : Std.Usize) :
  (tls_vec.TlsByteVecU32.remove.pre self index).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.remove self index
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU32.remove.post self index res).holds ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU32.remove, tls_vec.TlsByteVecU32.len]
  all_goals (try simp only [tls_vec.TlsByteVecU32.remove.post])
  all_goals (try (intros; mvcgen))
  all_goals (try simp only [decide_eq_true_eq, Slice.len] at *)
  all_goals (have hl := @List.length_eraseIdx _ self.vec.val index.val
             split at hl <;> scalar_tac)

theorem tls_vec.TlsByteVecU32.get.spec.functional_correctness   (self : tls_vec.TlsByteVecU32) (index : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.get self index
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU32.get.post self index res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU32.get]
  all_goals (try simp only [tls_vec.TlsByteVecU32.get.post])
  all_goals (try (intros; mvcgen))
  subst_vars
  simp [*]

theorem tls_vec.TlsByteVecU32.len_len.spec.functional_correctness  :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.len_len
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteVecU32.len_len.post res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU32.len_len]
  all_goals (try simp only [tls_vec.TlsByteVecU32.len_len.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsByteVecU32.Insts.CoreOpsIndexIndexUsizeU8.index.spec.functional_correctness   (self : tls_vec.TlsByteVecU32) (i : Std.Usize) :
  (tls_vec.TlsByteVecU32.Insts.CoreOpsIndexIndexUsizeU8.index.pre self
    i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.Insts.CoreOpsIndexIndexUsizeU8.index self i
  ⦃ ⇓? res => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU32.Insts.CoreOpsIndexIndexUsizeU8.index, tls_vec.TlsByteVecU32.len]
  fc_arith

theorem tls_vec.TlsByteVecU32.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.spec.functional_correctness   (self : tls_vec.TlsByteVecU32) (i : Std.Usize) :
  (tls_vec.TlsByteVecU32.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.pre self
    i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut self i
  ⦃ ⇓? res => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.TlsByteVecU32.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut, tls_vec.TlsByteVecU32.len]
  fc_arith

theorem tls_vec.TlsByteVecU32.assert_written_bytes.spec.functional_correctness   (self : tls_vec.TlsByteVecU32) (tls_serialized_len : Std.Usize)
  (written : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.assert_written_bytes self tls_serialized_len written
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsByteVecU32.assert_written_bytes.post self tls_serialized_len
        written res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU32.assert_written_bytes]
  all_goals (try simp only [tls_vec.TlsByteVecU32.assert_written_bytes.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsByteVecU32.serialize_bytes_bytes.spec.functional_correctness   (self : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.serialize_bytes_bytes self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsByteVecU32.serialize_bytes_bytes.post self res).holds ⌝ ⦄ := by
  apply partial_triple_of_ok
  intro r hr
  have hP := ok_of_partial_triple (tls_vec.TlsByteVecU32.serialize_bytes_bytes_partial self) hr
  cases r with
  | Err e =>
    show (do let a ← tls_vec.TlsByteVecU32.serialize_bytes_bytes.post self (core.result.Result.Err e); pure (a = true)).holds
    simp only [tls_vec.TlsByteVecU32.serialize_bytes_bytes.post, core.result.Result.is_err]
    simp [RustM.holds]
    mvcgen
  | Ok out =>
    obtain ⟨hl, hb⟩ := hP out rfl
    show (do let a ← tls_vec.TlsByteVecU32.serialize_bytes_bytes.post self (core.result.Result.Ok out); pure (a = true)).holds
    simp only [tls_vec.TlsByteVecU32.serialize_bytes_bytes.post]
    mvcgen [core.result.Result.is_ok_and_spec, tls_vec.TlsByteVecU32.serialize_bytes_bytes._.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleVecU8Bool.call_once,
      alloc.vec.Vec.len_spec, tls_vec.TlsByteVecU32.serialized_len_char]
    all_goals (simp only [core.result.Result.Ok.injEq] at *; subst_vars)
    · scalar_tac
    · simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      simp only [Slice.len_val, Slice.length]
      omega

theorem tls_vec.TlsByteVecU32.tls_serialized_byte_length.spec.functional_correctness   (self : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.tls_serialized_byte_length self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsByteVecU32.tls_serialized_byte_length.post self
        res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU32.tls_serialized_byte_length, tls_vec.TlsByteVecU32.as_slice]
  simp only [tls_vec.TlsByteVecU32.tls_serialized_byte_length.post]
  all_goals (intros; mvcgen)

theorem tls_vec.TlsByteVecU32.deserialize_bytes_bytes.spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.deserialize_bytes_bytes bytes
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsByteVecU32.deserialize_bytes_bytes.post bytes res).holds ⌝ ⦄ := by
  apply partial_triple_of_ok
  intro r hr
  obtain ⟨r', hr', hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (tls_vec.TlsByteVecU32.deserialize_char bytes)
  rw [hr] at hr'
  have : r = r' := ok.inj hr'
  subst this
  cases r with
  | Err e =>
    show (do let a ← tls_vec.TlsByteVecU32.deserialize_bytes_bytes.post bytes (core.result.Result.Err e); pure (a = true)).holds
    simp only [tls_vec.TlsByteVecU32.deserialize_bytes_bytes.post, core.result.Result.is_err]
    simp [RustM.holds]
    mvcgen
  | Ok p =>
    have hl := hP p.1 p.2 rfl
    show (do let a ← tls_vec.TlsByteVecU32.deserialize_bytes_bytes.post bytes (core.result.Result.Ok p); pure (a = true)).holds
    simp only [tls_vec.TlsByteVecU32.deserialize_bytes_bytes.post]
    mvcgen [core.result.Result.is_ok_and_spec,
      tls_vec.TlsByteVecU32.deserialize_bytes_bytes._.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairTlsByteVecU32Shared0SliceU8Bool.call_once]
    · rename_i b h1 h2 t ht rM hM r2 hle rl hrl r3 hsum rb hb
      have htp := core.result.Result.Ok.inj ht
      subst htp
      simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      subst hM; subst hb
      simp only [Slice.len] at hsum ⊢
      scalar_tac
    · rename_i b h1 h2 t ht rM hM r2 hle rl hrl hov
      have htp := core.result.Result.Ok.inj ht
      subst htp
      exfalso
      simp only [Slice.len] at hov hM
      scalar_tac
    · rename_i b h1 h2 t ht rM hM hov
      have htp := core.result.Result.Ok.inj ht
      subst htp
      exfalso
      simp only [Slice.len] at hov hM
      scalar_tac

/-! ### tls_vec: TlsByteSliceU* -/

theorem tls_vec.TlsByteSliceU8.as_slice.spec.functional_correctness (self : tls_vec.TlsByteSliceU8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteSliceU8.as_slice self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteSliceU8.as_slice.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteSliceU8.as_slice]
  all_goals (try simp only [tls_vec.TlsByteSliceU8.as_slice.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsByteSliceU8.assert_written_bytes.spec.functional_correctness   (self : tls_vec.TlsByteSliceU8) (tls_serialized_len : Std.Usize)
  (written : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteSliceU8.assert_written_bytes self tls_serialized_len written
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsByteSliceU8.assert_written_bytes.post self tls_serialized_len
        written res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteSliceU8.assert_written_bytes]
  all_goals (try simp only [tls_vec.TlsByteSliceU8.assert_written_bytes.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsByteSliceU8.tls_serialized_byte_length.spec.functional_correctness   (self : tls_vec.TlsByteSliceU8) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteSliceU8.tls_serialized_byte_length self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsByteSliceU8.tls_serialized_byte_length.post self
        res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteSliceU8.tls_serialized_byte_length, tls_vec.TlsByteSliceU8.as_slice]
  simp only [tls_vec.TlsByteSliceU8.tls_serialized_byte_length.post]
  all_goals (intros; mvcgen)

theorem tls_vec.TlsByteSliceU16.as_slice.spec.functional_correctness (self : tls_vec.TlsByteSliceU16) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteSliceU16.as_slice self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteSliceU16.as_slice.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteSliceU16.as_slice]
  all_goals (try simp only [tls_vec.TlsByteSliceU16.as_slice.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsByteSliceU16.assert_written_bytes.spec.functional_correctness   (self : tls_vec.TlsByteSliceU16) (tls_serialized_len : Std.Usize)
  (written : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteSliceU16.assert_written_bytes self tls_serialized_len written
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsByteSliceU16.assert_written_bytes.post self
        tls_serialized_len written res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteSliceU16.assert_written_bytes]
  all_goals (try simp only [tls_vec.TlsByteSliceU16.assert_written_bytes.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsByteSliceU16.tls_serialized_byte_length.spec.functional_correctness   (self : tls_vec.TlsByteSliceU16) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteSliceU16.tls_serialized_byte_length self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsByteSliceU16.tls_serialized_byte_length.post self
        res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteSliceU16.tls_serialized_byte_length, tls_vec.TlsByteSliceU16.as_slice]
  simp only [tls_vec.TlsByteSliceU16.tls_serialized_byte_length.post]
  all_goals (intros; mvcgen)

theorem tls_vec.TlsByteSliceU24.as_slice.spec.functional_correctness (self : tls_vec.TlsByteSliceU24) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteSliceU24.as_slice self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteSliceU24.as_slice.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteSliceU24.as_slice]
  all_goals (try simp only [tls_vec.TlsByteSliceU24.as_slice.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsByteSliceU24.assert_written_bytes.spec.functional_correctness   (self : tls_vec.TlsByteSliceU24) (tls_serialized_len : Std.Usize)
  (written : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteSliceU24.assert_written_bytes self tls_serialized_len written
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsByteSliceU24.assert_written_bytes.post self
        tls_serialized_len written res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteSliceU24.assert_written_bytes]
  all_goals (try simp only [tls_vec.TlsByteSliceU24.assert_written_bytes.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsByteSliceU24.tls_serialized_byte_length.spec.functional_correctness   (self : tls_vec.TlsByteSliceU24) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteSliceU24.tls_serialized_byte_length self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsByteSliceU24.tls_serialized_byte_length.post self
        res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteSliceU24.tls_serialized_byte_length, tls_vec.TlsByteSliceU24.as_slice]
  simp only [tls_vec.TlsByteSliceU24.tls_serialized_byte_length.post]
  all_goals (intros; mvcgen)

theorem tls_vec.TlsByteSliceU32.as_slice.spec.functional_correctness (self : tls_vec.TlsByteSliceU32) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteSliceU32.as_slice self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsByteSliceU32.as_slice.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteSliceU32.as_slice]
  all_goals (try simp only [tls_vec.TlsByteSliceU32.as_slice.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsByteSliceU32.assert_written_bytes.spec.functional_correctness   (self : tls_vec.TlsByteSliceU32) (tls_serialized_len : Std.Usize)
  (written : Std.Usize) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteSliceU32.assert_written_bytes self tls_serialized_len written
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsByteSliceU32.assert_written_bytes.post self
        tls_serialized_len written res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteSliceU32.assert_written_bytes]
  all_goals (try simp only [tls_vec.TlsByteSliceU32.assert_written_bytes.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsByteSliceU32.tls_serialized_byte_length.spec.functional_correctness   (self : tls_vec.TlsByteSliceU32) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteSliceU32.tls_serialized_byte_length self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsByteSliceU32.tls_serialized_byte_length.post self
        res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteSliceU32.tls_serialized_byte_length, tls_vec.TlsByteSliceU32.as_slice]
  simp only [tls_vec.TlsByteSliceU32.tls_serialized_byte_length.post]
  all_goals (intros; mvcgen)

/-! ### tls_vec: TlsSliceU* -/

theorem tls_vec.TlsSliceU8.as_slice.spec.functional_correctness   {T : Type _} (self : tls_vec.TlsSliceU8 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsSliceU8.as_slice self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsSliceU8.as_slice.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsSliceU8.as_slice]
  all_goals (try simp only [tls_vec.TlsSliceU8.as_slice.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsSliceU16.as_slice.spec.functional_correctness   {T : Type _} (self : tls_vec.TlsSliceU16 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsSliceU16.as_slice self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsSliceU16.as_slice.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsSliceU16.as_slice]
  all_goals (try simp only [tls_vec.TlsSliceU16.as_slice.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsSliceU24.as_slice.spec.functional_correctness   {T : Type _} (self : tls_vec.TlsSliceU24 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsSliceU24.as_slice self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsSliceU24.as_slice.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsSliceU24.as_slice]
  all_goals (try simp only [tls_vec.TlsSliceU24.as_slice.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsSliceU32.as_slice.spec.functional_correctness   {T : Type _} (self : tls_vec.TlsSliceU32 T) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsSliceU32.as_slice self
  ⦃ ⇓? res => ⌜ (tls_vec.TlsSliceU32.as_slice.post self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsSliceU32.as_slice]
  all_goals (try simp only [tls_vec.TlsSliceU32.as_slice.post])
  all_goals (try (intros; mvcgen))


/-! ## 1b. Function specs: generic

Function specs over trait instances. Since the trait-level specs, the instance arguments come with `…InstLawful` hypotheses (the trait contracts), usable through `TInstLawful.m_spec` (e.g. as an `mvcgen` spec). -/

/-! ### Option / tuples / PhantomData / Box (primitives.rs) -/

theorem core.option.Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec.functional_correctness   {T : Type _} (SerializeBytesInst : SerializeBytes T)
  (self : core.option.Option T)
  (SerializeBytesInstLawful : SerializeBytes.Lawful T SerializeBytesInst) :
  ⦃ ⌜ True ⌝ ⦄
  core.option.Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes
    SerializeBytesInst self
  ⦃ ⇓? res =>
    ⌜ (core.option.Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.post
        SerializeBytesInst self res).holds ⌝ ⦄ := by
  obtain ⟨v, hv, hP, hN⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (Option_serialize_char SerializeBytesInst SerializeBytesInstLawful self)
  rw [hv]
  apply RustM.ok_spec
  show (core.option.Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.post
      SerializeBytesInst self v).holds
  cases self with
  | none =>
    obtain ⟨out, rfl⟩ := hN rfl
    have hb := (out : Slice Std.U8).property
    obtain ⟨-, ho⟩ | ⟨e, n, w, he, -⟩ := hP out rfl
    · unfold RustM.holds
      simp only [core.option.Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.post,
        core.option.Option.is_none, core.result.Result.is_ok_and,
        primitives.SerializeBytesOption.tls_serialize_bytes._.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleVecU8Bool.call_once]
      mvcgen [core.option.Option.is_some_spec, alloc.slice.Slice.into_vec_spec,
        Option_size_none]
      · subst_vars
        have h1 : lenAddVal 1#usize 0#usize = 1#usize := by
          apply UScalar.eq_of_val_eq
          rw [lenAddVal_val _ _ (by scalar_tac)]
          rfl
        simp [h1, ho, Slice.len]
        rfl
      · subst_vars
        rename_i hne
        exfalso
        apply hne
        simp [Std.Array.to_slice, ho]
      · subst_vars
        simp_all
    · cases he
  | some e =>
    cases v with
    | Err e' =>
      unfold RustM.holds
      simp only [core.option.Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.post,
        core.option.Option.is_none, core.result.Result.is_ok_and]
      mvcgen [core.option.Option.is_some_spec]
      all_goals (subst_vars; simp_all)
    | Ok out =>
      have hb := (out : Slice Std.U8).property
      obtain ⟨he, -⟩ | ⟨e0, n, w, he, hn, hw, ho⟩ := hP out rfl
      · cases he
      · cases he
        unfold RustM.holds
        simp only [core.option.Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.post,
          core.option.Option.is_none, core.result.Result.is_ok_and,
          core.result.Result.is_err,
          primitives.SerializeBytesOption.tls_serialize_bytes._.ensures.closure_1.Insts.CoreOpsFunctionFnOnceTupleVecU8Bool.call_once]
        have hsz := Option_size_some SerializeBytesInst.SizeInst _ _ hn
        mvcgen [core.option.Option.is_some_spec, core.slice.Slice.first_spec, Option_U8_eq_spec, hsz,
          core.option.Option.is_some_and,
          primitives.SerializeBytesOption.tls_serialize_bytes._.ensures.closure_1.closure.Insts.CoreOpsFunctionFnOnceTupleShared0U8Bool.call_once]
        · exfalso
          subst_vars
          simp_all
        · subst_vars
          have hle : (1#usize).val + n.val ≤ Usize.max := by
            rw [ho] at hb
            simp only [List.length_cons] at hb
            scalar_tac
          have h1 : (lenAddVal 1#usize n).val = 1 + n.val := by
            rw [lenAddVal_val _ _ hle]
            simp
          simp only [decide_eq_true_eq]
          apply UScalar.eq_of_val_eq
          simp [h1, Slice.len, ho, hw]
          omega
        all_goals (exfalso; subst_vars; simp_all)

theorem core.option.Option.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.functional_correctness   {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (bytes : Slice Std.U8)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) :
  ⦃ ⌜ True ⌝ ⦄
  core.option.Option.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes
    DeserializeBytesInst bytes
  ⦃ ⇓? res =>
    ⌜ (core.option.Option.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post
        DeserializeBytesInst bytes res).holds ⌝ ⦄ := by
  obtain ⟨v, hv, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (Option_deserialize_char DeserializeBytesInst DeserializeBytesInstLawful bytes)
  rw [hv]
  apply RustM.ok_spec
  show (core.option.Option.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post
      DeserializeBytesInst bytes v).holds
  have hb := bytes.property
  cases v with
  | Err e =>
    unfold RustM.holds
    simp only [core.option.Option.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post,
      core.result.Result.is_err]
    mvcgen
  | Ok p =>
    obtain ⟨val, rem⟩ := p
    obtain ⟨l, ⟨hl, rfl, hr⟩ | ⟨hl, e, n, rfl, hn, hr⟩⟩ := hP val rem rfl
    · unfold RustM.holds
      simp only [core.option.Option.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post,
        core.result.Result.is_err, core.result.Result.is_ok_and,
        primitives.DeserializeBytesOption.tls_deserialize_bytes._.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairOptionShared0SliceU8Bool.call_once]
      have h1 : (lenAddVal 1#usize 0#usize).val = 1 := by
        rw [lenAddVal_val _ _ (by scalar_tac)]
        rfl
      obtain ⟨fv, hf, hfv⟩ := Aeneas.Std.triple_iff_exists_ok.mp (core.slice.Slice.first_spec bytes)
      have hh : bytes.val.head? = some 0#u8 := by rw [hl]; rfl
      rw [hfv, hh] at hf
      have hlen : ∀ (s : Slice Std.U8), core.slice.Slice.len s = ok (Slice.len s) := by
        intro s; unfold core.slice.Slice.len; rfl
      simp [core.option.Option.is_some, hf, hlen, Option_size_none]
      clear hv hP
      mvcgen [Option_U8_eq_spec]
      · rename_i b hb0 hle r ha hbd
        simp only [decide_eq_true_eq]
        apply UScalar.eq_of_val_eq
        rw [ha, h1]
        simp [hl, hr]
      · rename_i b hb0 hle ha hbd
        exfalso
        rw [h1] at ha
        have := rem.property
        simp only [Slice.len_val, Slice.length] at ha
        scalar_tac
      · rename_i b hb0 hle hbd
        exfalso
        apply hle
        simp [hl, hr]
    · unfold RustM.holds
      simp only [core.option.Option.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.post,
        core.result.Result.is_err, core.result.Result.is_ok_and,
        primitives.DeserializeBytesOption.tls_deserialize_bytes._.ensures.closure.Insts.CoreOpsFunctionFnOnceTuplePairOptionShared0SliceU8Bool.call_once]
      have h1 : (lenAddVal 1#usize n).val = 1 + n.val := by
        have hb' := hb
        rw [hl] at hb'
        simp only [List.length_cons] at hb'
        rw [lenAddVal_val _ _ (by scalar_tac)]
        simp
      obtain ⟨fv, hf, hfv⟩ := Aeneas.Std.triple_iff_exists_ok.mp (core.slice.Slice.first_spec bytes)
      have hh : bytes.val.head? = some 1#u8 := by rw [hl]; rfl
      rw [hfv, hh] at hf
      have hlen : ∀ (s : Slice Std.U8), core.slice.Slice.len s = ok (Slice.len s) := by
        intro s; unfold core.slice.Slice.len; rfl
      simp [core.option.Option.is_some, hf, hlen, Option_size_some _ _ _ hn]
      clear hv hP
      mvcgen [Option_U8_eq_spec]
      · rename_i b hb0 hle r ha hbd
        simp only [decide_eq_true_eq]
        apply UScalar.eq_of_val_eq
        rw [ha, h1]
        simp [hl]
        omega
      · rename_i b hb0 hle ha hbd
        exfalso
        rw [h1] at ha
        have := rem.property
        simp only [Slice.len_val, Slice.length] at ha
        simp only [hl, List.length_cons] at hb
        scalar_tac
      · rename_i b hb0 hle hbd
        exfalso
        apply hle
        simp [hl]
        omega

/-! ### tls_vec: TlsVecU* -/

theorem tls_vec.TlsVecU8.from_slice.spec.functional_correctness   {T : Type _} (corecloneCloneInst : core.clone.Clone T) (slice : Slice T)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU8.from_slice corecloneCloneInst slice
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsVecU8.from_slice.post corecloneCloneInst slice res).holds ⌝ ⦄ := by
  have h := alloc.slice.Slice.to_vec_len corecloneCloneInst corecloneCloneInstLawful.clone_spec slice
  mvcgen [tls_vec.TlsVecU8.from_slice, h]
  all_goals (try simp only [tls_vec.TlsVecU8.from_slice.post])
  all_goals (try (intros; mvcgen))
  all_goals (try scalar_tac)

theorem tls_vec.TlsVecU8.assert_written_bytes.spec.functional_correctness   {T : Type _} (SerializeInst : Serialize T) (self : tls_vec.TlsVecU8 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU8.assert_written_bytes SerializeInst self tls_serialized_len
    written
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsVecU8.assert_written_bytes.post SerializeInst self
        tls_serialized_len written res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU8.assert_written_bytes]
  all_goals (try simp only [tls_vec.TlsVecU8.assert_written_bytes.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsVecU8.tls_serialized_length.spec.functional_correctness   {T : Type _} (SizeInst : Size T) (self : tls_vec.TlsVecU8 T)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU8.tls_serialized_length SizeInst self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsVecU8.tls_serialized_length.post SizeInst self res).holds ⌝ ⦄ := by
  exact partial_triple_ok_true _ _ (fun _ => rfl)

theorem tls_vec.TlsVecU8.deserialize_bytes.spec.functional_correctness   {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (bytes : Slice Std.U8)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU8.deserialize_bytes DeserializeBytesInst bytes
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsVecU8.deserialize_bytes.post DeserializeBytesInst bytes
        res).holds ⌝ ⦄ := by
  exact tls_vec.TlsVecU8.deserialize_bytes_fc DeserializeBytesInst DeserializeBytesInstLawful bytes

theorem tls_vec.TlsVecU16.from_slice.spec.functional_correctness   {T : Type _} (corecloneCloneInst : core.clone.Clone T) (slice : Slice T)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU16.from_slice corecloneCloneInst slice
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsVecU16.from_slice.post corecloneCloneInst slice
        res).holds ⌝ ⦄ := by
  have h := alloc.slice.Slice.to_vec_len corecloneCloneInst corecloneCloneInstLawful.clone_spec slice
  mvcgen [tls_vec.TlsVecU16.from_slice, h]
  all_goals (try simp only [tls_vec.TlsVecU16.from_slice.post])
  all_goals (try (intros; mvcgen))
  all_goals (try scalar_tac)

theorem tls_vec.TlsVecU16.assert_written_bytes.spec.functional_correctness   {T : Type _} (SerializeInst : Serialize T) (self : tls_vec.TlsVecU16 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU16.assert_written_bytes SerializeInst self tls_serialized_len
    written
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsVecU16.assert_written_bytes.post SerializeInst self
        tls_serialized_len written res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU16.assert_written_bytes]
  all_goals (try simp only [tls_vec.TlsVecU16.assert_written_bytes.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsVecU16.tls_serialized_length.spec.functional_correctness   {T : Type _} (SizeInst : Size T) (self : tls_vec.TlsVecU16 T)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU16.tls_serialized_length SizeInst self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsVecU16.tls_serialized_length.post SizeInst self
        res).holds ⌝ ⦄ := by
  exact partial_triple_ok_true _ _ (fun _ => rfl)

theorem tls_vec.TlsVecU16.deserialize_bytes.spec.functional_correctness   {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (bytes : Slice Std.U8)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU16.deserialize_bytes DeserializeBytesInst bytes
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsVecU16.deserialize_bytes.post DeserializeBytesInst bytes
        res).holds ⌝ ⦄ := by
  exact tls_vec.TlsVecU16.deserialize_bytes_fc DeserializeBytesInst DeserializeBytesInstLawful bytes

theorem tls_vec.TlsVecU24.from_slice.spec.functional_correctness   {T : Type _} (corecloneCloneInst : core.clone.Clone T) (slice : Slice T)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU24.from_slice corecloneCloneInst slice
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsVecU24.from_slice.post corecloneCloneInst slice
        res).holds ⌝ ⦄ := by
  have h := alloc.slice.Slice.to_vec_len corecloneCloneInst corecloneCloneInstLawful.clone_spec slice
  mvcgen [tls_vec.TlsVecU24.from_slice, h]
  all_goals (try simp only [tls_vec.TlsVecU24.from_slice.post])
  all_goals (try (intros; mvcgen))
  all_goals (try scalar_tac)

theorem tls_vec.TlsVecU24.assert_written_bytes.spec.functional_correctness   {T : Type _} (SerializeInst : Serialize T) (self : tls_vec.TlsVecU24 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU24.assert_written_bytes SerializeInst self tls_serialized_len
    written
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsVecU24.assert_written_bytes.post SerializeInst self
        tls_serialized_len written res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU24.assert_written_bytes]
  all_goals (try simp only [tls_vec.TlsVecU24.assert_written_bytes.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsVecU24.tls_serialized_length.spec.functional_correctness   {T : Type _} (SizeInst : Size T) (self : tls_vec.TlsVecU24 T)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU24.tls_serialized_length SizeInst self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsVecU24.tls_serialized_length.post SizeInst self
        res).holds ⌝ ⦄ := by
  exact partial_triple_ok_true _ _ (fun _ => rfl)

theorem tls_vec.TlsVecU24.deserialize_bytes.spec.functional_correctness   {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (bytes : Slice Std.U8)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU24.deserialize_bytes DeserializeBytesInst bytes
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsVecU24.deserialize_bytes.post DeserializeBytesInst bytes
        res).holds ⌝ ⦄ := by
  exact tls_vec.TlsVecU24.deserialize_bytes_fc DeserializeBytesInst DeserializeBytesInstLawful bytes

theorem tls_vec.TlsVecU32.from_slice.spec.functional_correctness   {T : Type _} (corecloneCloneInst : core.clone.Clone T) (slice : Slice T)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU32.from_slice corecloneCloneInst slice
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsVecU32.from_slice.post corecloneCloneInst slice
        res).holds ⌝ ⦄ := by
  have h := alloc.slice.Slice.to_vec_len corecloneCloneInst corecloneCloneInstLawful.clone_spec slice
  mvcgen [tls_vec.TlsVecU32.from_slice, h]
  all_goals (try simp only [tls_vec.TlsVecU32.from_slice.post])
  all_goals (try (intros; mvcgen))
  all_goals (try scalar_tac)

theorem tls_vec.TlsVecU32.assert_written_bytes.spec.functional_correctness   {T : Type _} (SerializeInst : Serialize T) (self : tls_vec.TlsVecU32 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU32.assert_written_bytes SerializeInst self tls_serialized_len
    written
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsVecU32.assert_written_bytes.post SerializeInst self
        tls_serialized_len written res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsVecU32.assert_written_bytes]
  all_goals (try simp only [tls_vec.TlsVecU32.assert_written_bytes.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsVecU32.tls_serialized_length.spec.functional_correctness   {T : Type _} (SizeInst : Size T) (self : tls_vec.TlsVecU32 T)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU32.tls_serialized_length SizeInst self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsVecU32.tls_serialized_length.post SizeInst self
        res).holds ⌝ ⦄ := by
  exact partial_triple_ok_true _ _ (fun _ => rfl)

theorem tls_vec.TlsVecU32.deserialize_bytes.spec.functional_correctness   {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (bytes : Slice Std.U8)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsVecU32.deserialize_bytes DeserializeBytesInst bytes
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsVecU32.deserialize_bytes.post DeserializeBytesInst bytes
        res).holds ⌝ ⦄ := by
  exact tls_vec.TlsVecU32.deserialize_bytes_fc DeserializeBytesInst DeserializeBytesInstLawful bytes

/-! ### tls_vec: TlsByteVecU* -/

theorem tls_vec.TlsByteVecU8.from_slice.spec.functional_correctness   (corecloneCloneU8Inst : core.clone.Clone Std.U8) (slice : Slice Std.U8)
  (corecloneCloneU8InstLawful : core.clone.Clone.Lawful Std.U8
    corecloneCloneU8Inst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU8.from_slice corecloneCloneU8Inst slice
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsByteVecU8.from_slice.post corecloneCloneU8Inst slice
        res).holds ⌝ ⦄ := by
  have h := alloc.slice.Slice.to_vec_len corecloneCloneU8Inst corecloneCloneU8InstLawful.clone_spec slice
  mvcgen [tls_vec.TlsByteVecU8.from_slice, h]
  all_goals (try simp only [tls_vec.TlsByteVecU8.from_slice.post])
  all_goals (try mvcgen)
  all_goals (try scalar_tac)

theorem tls_vec.TlsByteVecU16.from_slice.spec.functional_correctness   (corecloneCloneU8Inst : core.clone.Clone Std.U8) (slice : Slice Std.U8)
  (corecloneCloneU8InstLawful : core.clone.Clone.Lawful Std.U8
    corecloneCloneU8Inst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU16.from_slice corecloneCloneU8Inst slice
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsByteVecU16.from_slice.post corecloneCloneU8Inst slice
        res).holds ⌝ ⦄ := by
  have h := alloc.slice.Slice.to_vec_len corecloneCloneU8Inst corecloneCloneU8InstLawful.clone_spec slice
  mvcgen [tls_vec.TlsByteVecU16.from_slice, h]
  all_goals (try simp only [tls_vec.TlsByteVecU16.from_slice.post])
  all_goals (try mvcgen)
  all_goals (try scalar_tac)

theorem tls_vec.TlsByteVecU24.from_slice.spec.functional_correctness   (corecloneCloneU8Inst : core.clone.Clone Std.U8) (slice : Slice Std.U8)
  (corecloneCloneU8InstLawful : core.clone.Clone.Lawful Std.U8
    corecloneCloneU8Inst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU24.from_slice corecloneCloneU8Inst slice
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsByteVecU24.from_slice.post corecloneCloneU8Inst slice
        res).holds ⌝ ⦄ := by
  have h := alloc.slice.Slice.to_vec_len corecloneCloneU8Inst corecloneCloneU8InstLawful.clone_spec slice
  mvcgen [tls_vec.TlsByteVecU24.from_slice, h]
  all_goals (try simp only [tls_vec.TlsByteVecU24.from_slice.post])
  all_goals (try mvcgen)
  all_goals (try scalar_tac)

theorem tls_vec.TlsByteVecU32.from_slice.spec.functional_correctness   (corecloneCloneU8Inst : core.clone.Clone Std.U8) (slice : Slice Std.U8)
  (corecloneCloneU8InstLawful : core.clone.Clone.Lawful Std.U8
    corecloneCloneU8Inst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsByteVecU32.from_slice corecloneCloneU8Inst slice
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsByteVecU32.from_slice.post corecloneCloneU8Inst slice
        res).holds ⌝ ⦄ := by
  have h := alloc.slice.Slice.to_vec_len corecloneCloneU8Inst corecloneCloneU8InstLawful.clone_spec slice
  mvcgen [tls_vec.TlsByteVecU32.from_slice, h]
  all_goals (try simp only [tls_vec.TlsByteVecU32.from_slice.post])
  all_goals (try mvcgen)
  all_goals (try scalar_tac)

/-! ### tls_vec: SecretTlsVecU* -/

theorem tls_vec.SecretTlsVecU8.new.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (vec : alloc.vec.Vec T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU8.new zeroizeZeroizeInst vec
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU8.new.post zeroizeZeroizeInst vec res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU8.new]
  all_goals (try simp only [tls_vec.SecretTlsVecU8.new.post])
  all_goals (try (intros; mvcgen))
  simp only [decide_eq_true_eq]
  simp_all [Slice.len]
  scalar_tac

theorem tls_vec.SecretTlsVecU8.from_slice.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecloneCloneInst :
  core.clone.Clone T) (slice : Slice T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU8.from_slice zeroizeZeroizeInst corecloneCloneInst slice
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU8.from_slice.post zeroizeZeroizeInst
        corecloneCloneInst slice res).holds ⌝ ⦄ := by
  have h := alloc.slice.Slice.to_vec_len corecloneCloneInst corecloneCloneInstLawful.clone_spec slice
  mvcgen [tls_vec.SecretTlsVecU8.from_slice, h]
  all_goals (try simp only [tls_vec.SecretTlsVecU8.from_slice.post])
  all_goals (try (intros; mvcgen))
  all_goals (try scalar_tac)

theorem tls_vec.SecretTlsVecU8.len.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU8 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU8.len zeroizeZeroizeInst self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU8.len.post zeroizeZeroizeInst self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU8.len]
  all_goals (try simp only [tls_vec.SecretTlsVecU8.len.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.SecretTlsVecU8.is_empty.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU8 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU8.is_empty zeroizeZeroizeInst self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU8.is_empty.post zeroizeZeroizeInst self
        res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU8.is_empty]
  all_goals (try simp only [tls_vec.SecretTlsVecU8.is_empty.post])
  all_goals (try (intros; mvcgen))
  simp_all [Slice.len]
  constructor <;> intro h <;> scalar_tac

theorem tls_vec.SecretTlsVecU8.into_vec.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU8 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU8.into_vec zeroizeZeroizeInst self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU8.into_vec.post zeroizeZeroizeInst self
        res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU8.into_vec]
  all_goals (try simp only [tls_vec.SecretTlsVecU8.into_vec.post])
  all_goals (try (intros; mvcgen))
  all_goals (try (intros; mvcgen))
  fc_arith

theorem tls_vec.SecretTlsVecU8.push.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU8 T) (value : T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU8.push.pre zeroizeZeroizeInst self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU8.push zeroizeZeroizeInst self value
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU8.push.post zeroizeZeroizeInst self value
        res).holds ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU8.push, tls_vec.SecretTlsVecU8.len]
  all_goals (try simp only [tls_vec.SecretTlsVecU8.push.post])
  all_goals (try (intros; mvcgen))
  fc_arith

theorem tls_vec.SecretTlsVecU8.pop.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU8 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU8.pop zeroizeZeroizeInst self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU8.pop.post zeroizeZeroizeInst self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU8.pop]
  all_goals (try simp only [tls_vec.SecretTlsVecU8.pop.post])
  all_goals (try (intros; mvcgen))
  all_goals (try simp only [decide_eq_true_eq, Slice.len, List.length_dropLast] at *)
  all_goals simp_all [List.getLast?_isSome, List.ne_nil_iff_length_pos]
  all_goals (try split_ifs at *)
  all_goals scalar_tac

theorem tls_vec.SecretTlsVecU8.remove.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU8 T) (index : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU8.remove.pre zeroizeZeroizeInst self index).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU8.remove zeroizeZeroizeInst self index
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU8.remove.post zeroizeZeroizeInst self index
        res).holds ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU8.remove, tls_vec.SecretTlsVecU8.len]
  all_goals (try simp only [tls_vec.SecretTlsVecU8.remove.post])
  all_goals (try (intros; mvcgen))
  all_goals (try simp only [decide_eq_true_eq, Slice.len] at *)
  all_goals (have hl := @List.length_eraseIdx _ self.vec.val index.val
             split at hl <;> scalar_tac)

theorem tls_vec.SecretTlsVecU8.get.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU8 T) (index : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU8.get zeroizeZeroizeInst self index
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU8.get.post zeroizeZeroizeInst self index
        res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU8.get]
  all_goals (try simp only [tls_vec.SecretTlsVecU8.get.post])
  all_goals (try (intros; mvcgen))
  subst_vars
  simp [*]

theorem tls_vec.SecretTlsVecU8.len_len.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU8.len_len zeroizeZeroizeInst
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU8.len_len.post zeroizeZeroizeInst res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU8.len_len]
  all_goals (try simp only [tls_vec.SecretTlsVecU8.len_len.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.SecretTlsVecU8.Insts.CoreOpsIndexIndexUsizeT.index.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU8 T) (i : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU8.Insts.CoreOpsIndexIndexUsizeT.index.pre
    zeroizeZeroizeInst self i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU8.Insts.CoreOpsIndexIndexUsizeT.index zeroizeZeroizeInst
    self i
  ⦃ ⇓? res => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU8.Insts.CoreOpsIndexIndexUsizeT.index, tls_vec.SecretTlsVecU8.len]
  fc_arith

theorem tls_vec.SecretTlsVecU8.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU8 T) (i : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU8.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.pre
    zeroizeZeroizeInst self i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU8.Insts.CoreOpsIndexIndexMutUsizeT.index_mut
    zeroizeZeroizeInst self i
  ⦃ ⇓? res => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU8.Insts.CoreOpsIndexIndexMutUsizeT.index_mut, tls_vec.SecretTlsVecU8.len]
  fc_arith

theorem tls_vec.SecretTlsVecU8.assert_written_bytes.spec.functional_correctness   {T : Type _} (SerializeInst : Serialize T) (zeroizeZeroizeInst :
  zeroize.Zeroize T) (self : tls_vec.SecretTlsVecU8 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU8.assert_written_bytes SerializeInst zeroizeZeroizeInst
    self tls_serialized_len written
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU8.assert_written_bytes.post SerializeInst
        zeroizeZeroizeInst self tls_serialized_len written res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU8.assert_written_bytes]
  all_goals (try simp only [tls_vec.SecretTlsVecU8.assert_written_bytes.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.SecretTlsVecU8.tls_serialized_length.spec.functional_correctness   {T : Type _} (SizeInst : Size T) (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU8 T) (SizeInstLawful : Size.Lawful T SizeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU8.tls_serialized_length SizeInst zeroizeZeroizeInst self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU8.tls_serialized_length.post SizeInst
        zeroizeZeroizeInst self res).holds ⌝ ⦄ := by
  exact partial_triple_ok_true _ _ (fun _ => rfl)

theorem tls_vec.SecretTlsVecU8.deserialize_bytes.spec.functional_correctness   {T : Type _} (DeserializeBytesInst : DeserializeBytes T) (zeroizeZeroizeInst
  : zeroize.Zeroize T) (bytes : Slice Std.U8)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU8.deserialize_bytes DeserializeBytesInst
    zeroizeZeroizeInst bytes
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU8.deserialize_bytes.post DeserializeBytesInst
        zeroizeZeroizeInst bytes res).holds ⌝ ⦄ := by
  exact tls_vec.SecretTlsVecU8.deserialize_bytes_fc DeserializeBytesInst zeroizeZeroizeInst DeserializeBytesInstLawful bytes

theorem tls_vec.SecretTlsVecU16.new.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (vec : alloc.vec.Vec T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU16.new zeroizeZeroizeInst vec
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU16.new.post zeroizeZeroizeInst vec res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU16.new]
  all_goals (try simp only [tls_vec.SecretTlsVecU16.new.post])
  all_goals (try (intros; mvcgen))
  simp only [decide_eq_true_eq]
  simp_all [Slice.len]
  scalar_tac

theorem tls_vec.SecretTlsVecU16.from_slice.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecloneCloneInst :
  core.clone.Clone T) (slice : Slice T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU16.from_slice zeroizeZeroizeInst corecloneCloneInst
    slice
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU16.from_slice.post zeroizeZeroizeInst
        corecloneCloneInst slice res).holds ⌝ ⦄ := by
  have h := alloc.slice.Slice.to_vec_len corecloneCloneInst corecloneCloneInstLawful.clone_spec slice
  mvcgen [tls_vec.SecretTlsVecU16.from_slice, h]
  all_goals (try simp only [tls_vec.SecretTlsVecU16.from_slice.post])
  all_goals (try mvcgen)
  all_goals (try scalar_tac)

theorem tls_vec.SecretTlsVecU16.len.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU16 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU16.len zeroizeZeroizeInst self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU16.len.post zeroizeZeroizeInst self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU16.len]
  all_goals (try simp only [tls_vec.SecretTlsVecU16.len.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.SecretTlsVecU16.is_empty.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU16 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU16.is_empty zeroizeZeroizeInst self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU16.is_empty.post zeroizeZeroizeInst self
        res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU16.is_empty]
  all_goals (try simp only [tls_vec.SecretTlsVecU16.is_empty.post])
  all_goals (try (intros; mvcgen))
  simp_all [Slice.len]
  constructor <;> intro h <;> scalar_tac

theorem tls_vec.SecretTlsVecU16.into_vec.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU16 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU16.into_vec zeroizeZeroizeInst self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU16.into_vec.post zeroizeZeroizeInst self
        res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU16.into_vec]
  all_goals (try simp only [tls_vec.SecretTlsVecU16.into_vec.post])
  all_goals (try (intros; mvcgen))
  all_goals (try (intros; mvcgen))
  fc_arith

theorem tls_vec.SecretTlsVecU16.push.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU16 T) (value : T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU16.push.pre zeroizeZeroizeInst self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU16.push zeroizeZeroizeInst self value
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU16.push.post zeroizeZeroizeInst self value
        res).holds ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU16.push, tls_vec.SecretTlsVecU16.len]
  all_goals (try simp only [tls_vec.SecretTlsVecU16.push.post])
  all_goals (try (intros; mvcgen))
  fc_arith

theorem tls_vec.SecretTlsVecU16.pop.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU16 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU16.pop zeroizeZeroizeInst self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU16.pop.post zeroizeZeroizeInst self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU16.pop]
  all_goals (try simp only [tls_vec.SecretTlsVecU16.pop.post])
  all_goals (try (intros; mvcgen))
  all_goals (try simp only [decide_eq_true_eq, Slice.len, List.length_dropLast] at *)
  all_goals simp_all [List.getLast?_isSome, List.ne_nil_iff_length_pos]
  all_goals (try split_ifs at *)
  all_goals scalar_tac

theorem tls_vec.SecretTlsVecU16.remove.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU16 T) (index : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU16.remove.pre zeroizeZeroizeInst self index).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU16.remove zeroizeZeroizeInst self index
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU16.remove.post zeroizeZeroizeInst self index
        res).holds ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU16.remove, tls_vec.SecretTlsVecU16.len]
  all_goals (try simp only [tls_vec.SecretTlsVecU16.remove.post])
  all_goals (try (intros; mvcgen))
  all_goals (try simp only [decide_eq_true_eq, Slice.len] at *)
  all_goals (have hl := @List.length_eraseIdx _ self.vec.val index.val
             split at hl <;> scalar_tac)

theorem tls_vec.SecretTlsVecU16.get.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU16 T) (index : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU16.get zeroizeZeroizeInst self index
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU16.get.post zeroizeZeroizeInst self index
        res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU16.get]
  all_goals (try simp only [tls_vec.SecretTlsVecU16.get.post])
  all_goals (try (intros; mvcgen))
  subst_vars
  simp [*]

theorem tls_vec.SecretTlsVecU16.len_len.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU16.len_len zeroizeZeroizeInst
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU16.len_len.post zeroizeZeroizeInst res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU16.len_len]
  all_goals (try simp only [tls_vec.SecretTlsVecU16.len_len.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.SecretTlsVecU16.Insts.CoreOpsIndexIndexUsizeT.index.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU16 T) (i : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU16.Insts.CoreOpsIndexIndexUsizeT.index.pre
    zeroizeZeroizeInst self i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU16.Insts.CoreOpsIndexIndexUsizeT.index
    zeroizeZeroizeInst self i
  ⦃ ⇓? res => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU16.Insts.CoreOpsIndexIndexUsizeT.index, tls_vec.SecretTlsVecU16.len]
  fc_arith

theorem tls_vec.SecretTlsVecU16.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU16 T) (i : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU16.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.pre
    zeroizeZeroizeInst self i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU16.Insts.CoreOpsIndexIndexMutUsizeT.index_mut
    zeroizeZeroizeInst self i
  ⦃ ⇓? res => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU16.Insts.CoreOpsIndexIndexMutUsizeT.index_mut, tls_vec.SecretTlsVecU16.len]
  fc_arith

theorem tls_vec.SecretTlsVecU16.assert_written_bytes.spec.functional_correctness   {T : Type _} (SerializeInst : Serialize T) (zeroizeZeroizeInst :
  zeroize.Zeroize T) (self : tls_vec.SecretTlsVecU16 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU16.assert_written_bytes SerializeInst zeroizeZeroizeInst
    self tls_serialized_len written
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU16.assert_written_bytes.post SerializeInst
        zeroizeZeroizeInst self tls_serialized_len written res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU16.assert_written_bytes]
  all_goals (try simp only [tls_vec.SecretTlsVecU16.assert_written_bytes.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.SecretTlsVecU16.tls_serialized_length.spec.functional_correctness   {T : Type _} (SizeInst : Size T) (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU16 T) (SizeInstLawful : Size.Lawful T SizeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU16.tls_serialized_length SizeInst zeroizeZeroizeInst
    self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU16.tls_serialized_length.post SizeInst
        zeroizeZeroizeInst self res).holds ⌝ ⦄ := by
  exact partial_triple_ok_true _ _ (fun _ => rfl)

theorem tls_vec.SecretTlsVecU16.deserialize_bytes.spec.functional_correctness   {T : Type _} (DeserializeBytesInst : DeserializeBytes T) (zeroizeZeroizeInst
  : zeroize.Zeroize T) (bytes : Slice Std.U8)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU16.deserialize_bytes DeserializeBytesInst
    zeroizeZeroizeInst bytes
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU16.deserialize_bytes.post DeserializeBytesInst
        zeroizeZeroizeInst bytes res).holds ⌝ ⦄ := by
  exact tls_vec.SecretTlsVecU16.deserialize_bytes_fc DeserializeBytesInst zeroizeZeroizeInst DeserializeBytesInstLawful bytes

theorem tls_vec.SecretTlsVecU24.new.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (vec : alloc.vec.Vec T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU24.new zeroizeZeroizeInst vec
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU24.new.post zeroizeZeroizeInst vec res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU24.new]
  all_goals (try simp only [tls_vec.SecretTlsVecU24.new.post])
  all_goals (try (intros; mvcgen))
  simp only [decide_eq_true_eq]
  simp_all [Slice.len]
  scalar_tac

theorem tls_vec.SecretTlsVecU24.from_slice.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecloneCloneInst :
  core.clone.Clone T) (slice : Slice T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU24.from_slice zeroizeZeroizeInst corecloneCloneInst
    slice
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU24.from_slice.post zeroizeZeroizeInst
        corecloneCloneInst slice res).holds ⌝ ⦄ := by
  have h := alloc.slice.Slice.to_vec_len corecloneCloneInst corecloneCloneInstLawful.clone_spec slice
  mvcgen [tls_vec.SecretTlsVecU24.from_slice, h]
  all_goals (try simp only [tls_vec.SecretTlsVecU24.from_slice.post])
  all_goals (try mvcgen)
  all_goals (try scalar_tac)

theorem tls_vec.SecretTlsVecU24.len.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU24 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU24.len zeroizeZeroizeInst self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU24.len.post zeroizeZeroizeInst self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU24.len]
  all_goals (try simp only [tls_vec.SecretTlsVecU24.len.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.SecretTlsVecU24.is_empty.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU24 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU24.is_empty zeroizeZeroizeInst self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU24.is_empty.post zeroizeZeroizeInst self
        res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU24.is_empty]
  all_goals (try simp only [tls_vec.SecretTlsVecU24.is_empty.post])
  all_goals (try (intros; mvcgen))
  simp_all [Slice.len]
  constructor <;> intro h <;> scalar_tac

theorem tls_vec.SecretTlsVecU24.into_vec.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU24 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU24.into_vec zeroizeZeroizeInst self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU24.into_vec.post zeroizeZeroizeInst self
        res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU24.into_vec]
  all_goals (try simp only [tls_vec.SecretTlsVecU24.into_vec.post])
  all_goals (try (intros; mvcgen))
  all_goals (try (intros; mvcgen))
  fc_arith

theorem tls_vec.SecretTlsVecU24.push.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU24 T) (value : T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU24.push.pre zeroizeZeroizeInst self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU24.push zeroizeZeroizeInst self value
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU24.push.post zeroizeZeroizeInst self value
        res).holds ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU24.push, tls_vec.SecretTlsVecU24.len]
  all_goals (try simp only [tls_vec.SecretTlsVecU24.push.post])
  all_goals (try (intros; mvcgen))
  fc_arith

theorem tls_vec.SecretTlsVecU24.pop.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU24 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU24.pop zeroizeZeroizeInst self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU24.pop.post zeroizeZeroizeInst self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU24.pop]
  all_goals (try simp only [tls_vec.SecretTlsVecU24.pop.post])
  all_goals (try (intros; mvcgen))
  all_goals (try simp only [decide_eq_true_eq, Slice.len, List.length_dropLast] at *)
  all_goals simp_all [List.getLast?_isSome, List.ne_nil_iff_length_pos]
  all_goals (try split_ifs at *)
  all_goals scalar_tac

theorem tls_vec.SecretTlsVecU24.remove.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU24 T) (index : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU24.remove.pre zeroizeZeroizeInst self index).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU24.remove zeroizeZeroizeInst self index
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU24.remove.post zeroizeZeroizeInst self index
        res).holds ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU24.remove, tls_vec.SecretTlsVecU24.len]
  all_goals (try simp only [tls_vec.SecretTlsVecU24.remove.post])
  all_goals (try (intros; mvcgen))
  all_goals (try simp only [decide_eq_true_eq, Slice.len] at *)
  all_goals (have hl := @List.length_eraseIdx _ self.vec.val index.val
             split at hl <;> scalar_tac)

theorem tls_vec.SecretTlsVecU24.get.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU24 T) (index : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU24.get zeroizeZeroizeInst self index
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU24.get.post zeroizeZeroizeInst self index
        res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU24.get]
  all_goals (try simp only [tls_vec.SecretTlsVecU24.get.post])
  all_goals (try (intros; mvcgen))
  subst_vars
  simp [*]

theorem tls_vec.SecretTlsVecU24.len_len.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU24.len_len zeroizeZeroizeInst
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU24.len_len.post zeroizeZeroizeInst res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU24.len_len]
  all_goals (try simp only [tls_vec.SecretTlsVecU24.len_len.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.SecretTlsVecU24.Insts.CoreOpsIndexIndexUsizeT.index.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU24 T) (i : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU24.Insts.CoreOpsIndexIndexUsizeT.index.pre
    zeroizeZeroizeInst self i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU24.Insts.CoreOpsIndexIndexUsizeT.index
    zeroizeZeroizeInst self i
  ⦃ ⇓? res => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU24.Insts.CoreOpsIndexIndexUsizeT.index, tls_vec.SecretTlsVecU24.len]
  fc_arith

theorem tls_vec.SecretTlsVecU24.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU24 T) (i : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU24.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.pre
    zeroizeZeroizeInst self i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU24.Insts.CoreOpsIndexIndexMutUsizeT.index_mut
    zeroizeZeroizeInst self i
  ⦃ ⇓? res => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU24.Insts.CoreOpsIndexIndexMutUsizeT.index_mut, tls_vec.SecretTlsVecU24.len]
  fc_arith

theorem tls_vec.SecretTlsVecU24.assert_written_bytes.spec.functional_correctness   {T : Type _} (SerializeInst : Serialize T) (zeroizeZeroizeInst :
  zeroize.Zeroize T) (self : tls_vec.SecretTlsVecU24 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU24.assert_written_bytes SerializeInst zeroizeZeroizeInst
    self tls_serialized_len written
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU24.assert_written_bytes.post SerializeInst
        zeroizeZeroizeInst self tls_serialized_len written res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU24.assert_written_bytes]
  all_goals (try simp only [tls_vec.SecretTlsVecU24.assert_written_bytes.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.SecretTlsVecU24.tls_serialized_length.spec.functional_correctness   {T : Type _} (SizeInst : Size T) (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU24 T) (SizeInstLawful : Size.Lawful T SizeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU24.tls_serialized_length SizeInst zeroizeZeroizeInst
    self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU24.tls_serialized_length.post SizeInst
        zeroizeZeroizeInst self res).holds ⌝ ⦄ := by
  exact partial_triple_ok_true _ _ (fun _ => rfl)

theorem tls_vec.SecretTlsVecU24.deserialize_bytes.spec.functional_correctness   {T : Type _} (DeserializeBytesInst : DeserializeBytes T) (zeroizeZeroizeInst
  : zeroize.Zeroize T) (bytes : Slice Std.U8)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU24.deserialize_bytes DeserializeBytesInst
    zeroizeZeroizeInst bytes
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU24.deserialize_bytes.post DeserializeBytesInst
        zeroizeZeroizeInst bytes res).holds ⌝ ⦄ := by
  exact tls_vec.SecretTlsVecU24.deserialize_bytes_fc DeserializeBytesInst zeroizeZeroizeInst DeserializeBytesInstLawful bytes

theorem tls_vec.SecretTlsVecU32.new.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (vec : alloc.vec.Vec T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU32.new zeroizeZeroizeInst vec
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU32.new.post zeroizeZeroizeInst vec res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU32.new]
  all_goals (try simp only [tls_vec.SecretTlsVecU32.new.post])
  all_goals (try (intros; mvcgen))
  simp only [decide_eq_true_eq]
  simp_all [Slice.len]
  scalar_tac

theorem tls_vec.SecretTlsVecU32.from_slice.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecloneCloneInst :
  core.clone.Clone T) (slice : Slice T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU32.from_slice zeroizeZeroizeInst corecloneCloneInst
    slice
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU32.from_slice.post zeroizeZeroizeInst
        corecloneCloneInst slice res).holds ⌝ ⦄ := by
  have h := alloc.slice.Slice.to_vec_len corecloneCloneInst corecloneCloneInstLawful.clone_spec slice
  mvcgen [tls_vec.SecretTlsVecU32.from_slice, h]
  all_goals (try simp only [tls_vec.SecretTlsVecU32.from_slice.post])
  all_goals (try mvcgen)
  all_goals (try scalar_tac)

theorem tls_vec.SecretTlsVecU32.len.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU32 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU32.len zeroizeZeroizeInst self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU32.len.post zeroizeZeroizeInst self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU32.len]
  all_goals (try simp only [tls_vec.SecretTlsVecU32.len.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.SecretTlsVecU32.is_empty.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU32 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU32.is_empty zeroizeZeroizeInst self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU32.is_empty.post zeroizeZeroizeInst self
        res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU32.is_empty]
  all_goals (try simp only [tls_vec.SecretTlsVecU32.is_empty.post])
  all_goals (try (intros; mvcgen))
  simp_all [Slice.len]
  constructor <;> intro h <;> scalar_tac

theorem tls_vec.SecretTlsVecU32.into_vec.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU32 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU32.into_vec zeroizeZeroizeInst self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU32.into_vec.post zeroizeZeroizeInst self
        res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU32.into_vec]
  all_goals (try simp only [tls_vec.SecretTlsVecU32.into_vec.post])
  all_goals (try (intros; mvcgen))
  all_goals (try (intros; mvcgen))
  fc_arith

theorem tls_vec.SecretTlsVecU32.push.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU32 T) (value : T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU32.push.pre zeroizeZeroizeInst self value).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU32.push zeroizeZeroizeInst self value
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU32.push.post zeroizeZeroizeInst self value
        res).holds ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU32.push, tls_vec.SecretTlsVecU32.len]
  all_goals (try simp only [tls_vec.SecretTlsVecU32.push.post])
  all_goals (try (intros; mvcgen))
  fc_arith

theorem tls_vec.SecretTlsVecU32.pop.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU32 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU32.pop zeroizeZeroizeInst self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU32.pop.post zeroizeZeroizeInst self res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU32.pop]
  all_goals (try simp only [tls_vec.SecretTlsVecU32.pop.post])
  all_goals (try (intros; mvcgen))
  all_goals (try simp only [decide_eq_true_eq, Slice.len, List.length_dropLast] at *)
  all_goals simp_all [List.getLast?_isSome, List.ne_nil_iff_length_pos]
  all_goals (try split_ifs at *)
  all_goals scalar_tac

theorem tls_vec.SecretTlsVecU32.remove.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU32 T) (index : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU32.remove.pre zeroizeZeroizeInst self index).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU32.remove zeroizeZeroizeInst self index
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU32.remove.post zeroizeZeroizeInst self index
        res).holds ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU32.remove, tls_vec.SecretTlsVecU32.len]
  all_goals (try simp only [tls_vec.SecretTlsVecU32.remove.post])
  all_goals (try (intros; mvcgen))
  all_goals (try simp only [decide_eq_true_eq, Slice.len] at *)
  all_goals (have hl := @List.length_eraseIdx _ self.vec.val index.val
             split at hl <;> scalar_tac)

theorem tls_vec.SecretTlsVecU32.get.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU32 T) (index : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU32.get zeroizeZeroizeInst self index
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU32.get.post zeroizeZeroizeInst self index
        res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU32.get]
  all_goals (try simp only [tls_vec.SecretTlsVecU32.get.post])
  all_goals (try (intros; mvcgen))
  subst_vars
  simp [*]

theorem tls_vec.SecretTlsVecU32.len_len.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU32.len_len zeroizeZeroizeInst
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU32.len_len.post zeroizeZeroizeInst res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU32.len_len]
  all_goals (try simp only [tls_vec.SecretTlsVecU32.len_len.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.SecretTlsVecU32.Insts.CoreOpsIndexIndexUsizeT.index.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU32 T) (i : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU32.Insts.CoreOpsIndexIndexUsizeT.index.pre
    zeroizeZeroizeInst self i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU32.Insts.CoreOpsIndexIndexUsizeT.index
    zeroizeZeroizeInst self i
  ⦃ ⇓? res => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU32.Insts.CoreOpsIndexIndexUsizeT.index, tls_vec.SecretTlsVecU32.len]
  fc_arith

theorem tls_vec.SecretTlsVecU32.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.functional_correctness   {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU32 T) (i : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  (tls_vec.SecretTlsVecU32.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.pre
    zeroizeZeroizeInst self i).holds →
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU32.Insts.CoreOpsIndexIndexMutUsizeT.index_mut
    zeroizeZeroizeInst self i
  ⦃ ⇓? res => ⌜ True ⌝ ⦄ := by
  hax_mvcgen [tls_vec.SecretTlsVecU32.Insts.CoreOpsIndexIndexMutUsizeT.index_mut, tls_vec.SecretTlsVecU32.len]
  fc_arith

theorem tls_vec.SecretTlsVecU32.assert_written_bytes.spec.functional_correctness   {T : Type _} (SerializeInst : Serialize T) (zeroizeZeroizeInst :
  zeroize.Zeroize T) (self : tls_vec.SecretTlsVecU32 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU32.assert_written_bytes SerializeInst zeroizeZeroizeInst
    self tls_serialized_len written
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU32.assert_written_bytes.post SerializeInst
        zeroizeZeroizeInst self tls_serialized_len written res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.SecretTlsVecU32.assert_written_bytes]
  all_goals (try simp only [tls_vec.SecretTlsVecU32.assert_written_bytes.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.SecretTlsVecU32.tls_serialized_length.spec.functional_correctness   {T : Type _} (SizeInst : Size T) (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU32 T) (SizeInstLawful : Size.Lawful T SizeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU32.tls_serialized_length SizeInst zeroizeZeroizeInst
    self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU32.tls_serialized_length.post SizeInst
        zeroizeZeroizeInst self res).holds ⌝ ⦄ := by
  exact partial_triple_ok_true _ _ (fun _ => rfl)

theorem tls_vec.SecretTlsVecU32.deserialize_bytes.spec.functional_correctness   {T : Type _} (DeserializeBytesInst : DeserializeBytes T) (zeroizeZeroizeInst
  : zeroize.Zeroize T) (bytes : Slice Std.U8)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.SecretTlsVecU32.deserialize_bytes DeserializeBytesInst
    zeroizeZeroizeInst bytes
  ⦃ ⇓? res =>
    ⌜ (tls_vec.SecretTlsVecU32.deserialize_bytes.post DeserializeBytesInst
        zeroizeZeroizeInst bytes res).holds ⌝ ⦄ := by
  exact tls_vec.SecretTlsVecU32.deserialize_bytes_fc DeserializeBytesInst zeroizeZeroizeInst DeserializeBytesInstLawful bytes

/-! ### tls_vec: TlsSliceU* -/

theorem tls_vec.TlsSliceU8.tls_serialized_length.spec.functional_correctness   {T : Type _} (SizeInst : Size T) (self : tls_vec.TlsSliceU8 T)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsSliceU8.tls_serialized_length SizeInst self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsSliceU8.tls_serialized_length.post SizeInst self
        res).holds ⌝ ⦄ := by
  exact partial_triple_ok_true _ _ (fun _ => rfl)

theorem tls_vec.TlsSliceU8.assert_written_bytes.spec.functional_correctness   {T : Type _} (SerializeInst : Serialize T) (self : tls_vec.TlsSliceU8 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsSliceU8.assert_written_bytes SerializeInst self tls_serialized_len
    written
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsSliceU8.assert_written_bytes.post SerializeInst self
        tls_serialized_len written res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsSliceU8.assert_written_bytes]
  all_goals (try simp only [tls_vec.TlsSliceU8.assert_written_bytes.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsSliceU16.tls_serialized_length.spec.functional_correctness   {T : Type _} (SizeInst : Size T) (self : tls_vec.TlsSliceU16 T)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsSliceU16.tls_serialized_length SizeInst self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsSliceU16.tls_serialized_length.post SizeInst self
        res).holds ⌝ ⦄ := by
  exact partial_triple_ok_true _ _ (fun _ => rfl)

theorem tls_vec.TlsSliceU16.assert_written_bytes.spec.functional_correctness   {T : Type _} (SerializeInst : Serialize T) (self : tls_vec.TlsSliceU16 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsSliceU16.assert_written_bytes SerializeInst self
    tls_serialized_len written
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsSliceU16.assert_written_bytes.post SerializeInst self
        tls_serialized_len written res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsSliceU16.assert_written_bytes]
  all_goals (try simp only [tls_vec.TlsSliceU16.assert_written_bytes.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsSliceU24.tls_serialized_length.spec.functional_correctness   {T : Type _} (SizeInst : Size T) (self : tls_vec.TlsSliceU24 T)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsSliceU24.tls_serialized_length SizeInst self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsSliceU24.tls_serialized_length.post SizeInst self
        res).holds ⌝ ⦄ := by
  exact partial_triple_ok_true _ _ (fun _ => rfl)

theorem tls_vec.TlsSliceU24.assert_written_bytes.spec.functional_correctness   {T : Type _} (SerializeInst : Serialize T) (self : tls_vec.TlsSliceU24 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsSliceU24.assert_written_bytes SerializeInst self
    tls_serialized_len written
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsSliceU24.assert_written_bytes.post SerializeInst self
        tls_serialized_len written res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsSliceU24.assert_written_bytes]
  all_goals (try simp only [tls_vec.TlsSliceU24.assert_written_bytes.post])
  all_goals (try (intros; mvcgen))

theorem tls_vec.TlsSliceU32.tls_serialized_length.spec.functional_correctness   {T : Type _} (SizeInst : Size T) (self : tls_vec.TlsSliceU32 T)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsSliceU32.tls_serialized_length SizeInst self
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsSliceU32.tls_serialized_length.post SizeInst self
        res).holds ⌝ ⦄ := by
  exact partial_triple_ok_true _ _ (fun _ => rfl)

theorem tls_vec.TlsSliceU32.assert_written_bytes.spec.functional_correctness   {T : Type _} (SerializeInst : Serialize T) (self : tls_vec.TlsSliceU32 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  ⦃ ⌜ True ⌝ ⦄
  tls_vec.TlsSliceU32.assert_written_bytes SerializeInst self
    tls_serialized_len written
  ⦃ ⇓? res =>
    ⌜ (tls_vec.TlsSliceU32.assert_written_bytes.post SerializeInst self
        tls_serialized_len written res).holds ⌝ ⦄ := by
  mvcgen [tls_vec.TlsSliceU32.assert_written_bytes]
  all_goals (try simp only [tls_vec.TlsSliceU32.assert_written_bytes.post])
  all_goals (try (intros; mvcgen))


/-! ## 2a. Per-impl `Lawful`: `SerializeBytes` / `DeserializeBytes`

Method fields of the crate's codec traits, one PF and one FC theorem per field. -/

/-! ### Arrays (arrays.rs) -/

theorem ArrayU8LEN.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness (LEN : Std.Usize) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (ArrayU8LEN.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes LEN) bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          (ArrayU8LEN.Insts.Tls_codecDeserializeBytes LEN).SizeInst (ArrayU8LEN.Insts.Tls_codecDeserializeBytes LEN) bytes
          res).holds ⌝ ⦄ := by
  obtain ⟨v, hv, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (ArrayU8LEN_deserialize_char LEN bytes)
  rw [hv]
  apply RustM.ok_spec
  by_cases hl : LEN.val ≤ bytes.val.length
  · obtain ⟨a, t, ha, ht, rfl⟩ := hP.1 hl
    refine DeserializeBytes.post_ok _ _ _ _ _ LEN ?_ ?_ ?_
    · rfl
    · simp [ht]; omega
    · rw [ht]; exact List.drop_suffix _ _
  · rw [hP.2 (by omega)]
    exact DeserializeBytes.post_err _ _ _ _

theorem ArrayU8LEN.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness (LEN : Std.Usize) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (ArrayU8LEN.Insts.Tls_codecDeserializeBytes LEN).tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          (ArrayU8LEN.Insts.Tls_codecDeserializeBytes LEN).SizeInst (ArrayU8LEN.Insts.Tls_codecDeserializeBytes LEN) bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc (ArrayU8LEN.Insts.Tls_codecDeserializeBytes LEN) bytes (ArrayU8LEN.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness LEN bytes)

theorem ArrayU8LEN.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness (LEN : Std.Usize) (self_ : (Array Std.U8 LEN)) :
  ⦃ ⌜ True ⌝ ⦄
    ArrayU8LEN.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓? res =>
      ⌜ (SerializeBytes.tls_serialize_bytes.post (ArrayU8LEN.Insts.Tls_codecSerializeBytes LEN).SizeInst
          (ArrayU8LEN.Insts.Tls_codecSerializeBytes LEN) self_ res).holds ⌝ ⦄ := by
  mvcgen [ArrayU8LEN.Insts.Tls_codecSerializeBytes.tls_serialize_bytes, alloc.slice.Slice.to_vec_U8_spec]
  simp only [SerializeBytes.tls_serialize_bytes.post]
  rintro ⟨v, rfl, hv⟩
  mvcgen [core.result.Result.is_ok_and_spec,
    __6.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleVecU8Bool.call_once,
    ArrayU8LEN.Insts.Tls_codecSize.tls_serialized_len]
  all_goals (try simp only [core.result.Result.Ok.injEq] at *)
  all_goals (try subst_vars)
  fc_arith

/-! ### Option / tuples / PhantomData / Box (primitives.rs) -/

theorem core.option.Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness {T : Type _} (SerializeBytesInst : SerializeBytes T)
  (SerializeBytesInstLawful : SerializeBytes.Lawful T SerializeBytesInst) (self_ : (core.option.Option T)) :
  ⦃ ⌜ True ⌝ ⦄
    (core.option.Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes SerializeBytesInst) self_
    ⦃ ⇓? res =>
      ⌜ (SerializeBytes.tls_serialize_bytes.post (core.option.Option.Insts.Tls_codecSerializeBytes SerializeBytesInst).SizeInst
          (core.option.Option.Insts.Tls_codecSerializeBytes SerializeBytesInst) self_ res).holds ⌝ ⦄ := by
  obtain ⟨v, hv, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (Option_serialize_char SerializeBytesInst SerializeBytesInstLawful self_)
  rw [hv]
  apply RustM.ok_spec
  cases v with
  | Err e => exact SerializeBytes.post_err _ _ _ _
  | Ok out =>
    have hb := (out : Slice Std.U8).property
    rcases hP.1 out rfl with ⟨rfl, ho⟩ | ⟨e, n, w, rfl, hn, hw, ho⟩
    · refine SerializeBytes.post_ok _ _ _ _ _ (Option_size_none SerializeBytesInst.SizeInst) ?_
      rw [lenAddVal_val _ _ (by scalar_tac), ho]
      rfl
    · refine SerializeBytes.post_ok _ _ _ _ _ (Option_size_some SerializeBytesInst.SizeInst _ _ hn) ?_
      rw [lenAddVal_val _ _ (by rw [ho] at hb; simp at hb; scalar_tac), ho]
      simp [hw]
      omega

theorem Shared0Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness {T : Type _} (SerializeBytesInst : SerializeBytes T)
  (SerializeBytesInstLawful : SerializeBytes.Lawful T SerializeBytesInst) (self_ : (core.option.Option T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes SerializeBytesInst) self_
    ⦃ ⇓? res =>
      ⌜ (SerializeBytes.tls_serialize_bytes.post (Shared0Option.Insts.Tls_codecSerializeBytes SerializeBytesInst).SizeInst
          (Shared0Option.Insts.Tls_codecSerializeBytes SerializeBytesInst) self_ res).holds ⌝ ⦄ := by
  exact core.option.Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
    SerializeBytesInst SerializeBytesInstLawful self_

theorem core.option.Option.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (core.option.Option.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes DeserializeBytesInst) bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          (core.option.Option.Insts.Tls_codecDeserializeBytes DeserializeBytesInst).SizeInst (core.option.Option.Insts.Tls_codecDeserializeBytes DeserializeBytesInst) bytes
          res).holds ⌝ ⦄ := by
  obtain ⟨v, hv, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (Option_deserialize_char DeserializeBytesInst DeserializeBytesInstLawful bytes)
  rw [hv]
  apply RustM.ok_spec
  have hb := bytes.property
  cases v with
  | Err e => exact DeserializeBytes.post_err _ _ _ _
  | Ok p =>
    obtain ⟨val, rem⟩ := p
    obtain ⟨l, ⟨hl, rfl, hr⟩ | ⟨hl, e, n, rfl, hn, hr, hs⟩⟩ := hP val rem rfl
    · refine DeserializeBytes.post_ok _ _ _ _ _ _ (Option_size_none DeserializeBytesInst.SizeInst) ?_
        (by rw [hl, hr]; exact List.suffix_cons _ _)
      rw [lenAddVal_val _ _ (by scalar_tac), hl, hr]
      simp
    · refine DeserializeBytes.post_ok _ _ _ _ _ _ (Option_size_some DeserializeBytesInst.SizeInst _ _ hn) ?_
        (by rw [hl]; exact hs.trans (List.suffix_cons _ _))
      rw [hl] at hb ⊢
      simp only [List.length_cons] at hb ⊢
      rw [lenAddVal_val _ _ (by scalar_tac)]
      simp
      omega

theorem core.option.Option.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (core.option.Option.Insts.Tls_codecDeserializeBytes DeserializeBytesInst).tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          (core.option.Option.Insts.Tls_codecDeserializeBytes DeserializeBytesInst).SizeInst (core.option.Option.Insts.Tls_codecDeserializeBytes DeserializeBytesInst) bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc (core.option.Option.Insts.Tls_codecDeserializeBytes DeserializeBytesInst) bytes (core.option.Option.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness DeserializeBytesInst DeserializeBytesInstLawful bytes)

theorem Pair.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness {T : Type _} {U : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInst1 : DeserializeBytes U)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  (DeserializeBytesInst1Lawful : DeserializeBytes.Lawful U
    DeserializeBytesInst1) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (Pair.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes DeserializeBytesInst DeserializeBytesInst1) bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          (Pair.Insts.Tls_codecDeserializeBytes DeserializeBytesInst DeserializeBytesInst1).SizeInst (Pair.Insts.Tls_codecDeserializeBytes DeserializeBytesInst DeserializeBytesInst1) bytes
          res).holds ⌝ ⦄ := by
  obtain ⟨v, hv, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (Pair_deserialize_char DeserializeBytesInst DeserializeBytesInst1 DeserializeBytesInstLawful
      DeserializeBytesInst1Lawful bytes)
  rw [hv]
  apply RustM.ok_spec
  have hb := bytes.property
  cases v with
  | Err e => exact DeserializeBytes.post_err _ _ _ _
  | Ok p =>
    obtain ⟨⟨a, b⟩, rem⟩ := p
    obtain ⟨n1, n2, hn1, hn2, hl, hs⟩ := hP a b rem rfl
    refine DeserializeBytes.post_ok _ _ _ _ _ _ (Pair_size _ _ _ _ _ _ hn1 hn2) ?_ hs
    rw [lenAddVal_val _ _ (by scalar_tac)]
    omega

theorem Pair.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness {T : Type _} {U : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInst1 : DeserializeBytes U)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  (DeserializeBytesInst1Lawful : DeserializeBytes.Lawful U
    DeserializeBytesInst1) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (Pair.Insts.Tls_codecDeserializeBytes DeserializeBytesInst DeserializeBytesInst1).tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          (Pair.Insts.Tls_codecDeserializeBytes DeserializeBytesInst DeserializeBytesInst1).SizeInst (Pair.Insts.Tls_codecDeserializeBytes DeserializeBytesInst DeserializeBytesInst1) bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc (Pair.Insts.Tls_codecDeserializeBytes DeserializeBytesInst DeserializeBytesInst1) bytes (Pair.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness DeserializeBytesInst DeserializeBytesInst1 DeserializeBytesInstLawful DeserializeBytesInst1Lawful bytes)

theorem TupleTUV.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness {T : Type _} {U : Type _} {V : Type _} (DeserializeBytesInst :
  DeserializeBytes T) (DeserializeBytesInst1 : DeserializeBytes U)
  (DeserializeBytesInst2 : DeserializeBytes V)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  (DeserializeBytesInst1Lawful : DeserializeBytes.Lawful U
    DeserializeBytesInst1)
  (DeserializeBytesInst2Lawful : DeserializeBytes.Lawful V
    DeserializeBytesInst2) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (TupleTUV.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes DeserializeBytesInst DeserializeBytesInst1 DeserializeBytesInst2) bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          (TupleTUV.Insts.Tls_codecDeserializeBytes DeserializeBytesInst DeserializeBytesInst1 DeserializeBytesInst2).SizeInst (TupleTUV.Insts.Tls_codecDeserializeBytes DeserializeBytesInst DeserializeBytesInst1 DeserializeBytesInst2) bytes
          res).holds ⌝ ⦄ := by
  obtain ⟨v, hv, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (TupleTUV_deserialize_char DeserializeBytesInst DeserializeBytesInst1 DeserializeBytesInst2
      DeserializeBytesInstLawful DeserializeBytesInst1Lawful DeserializeBytesInst2Lawful bytes)
  rw [hv]
  apply RustM.ok_spec
  have hb := bytes.property
  cases v with
  | Err e => exact DeserializeBytes.post_err _ _ _ _
  | Ok p =>
    obtain ⟨⟨a, b, c⟩, rem⟩ := p
    obtain ⟨n1, n2, n3, hn1, hn2, hn3, hl, hs⟩ := hP a b c rem rfl
    refine DeserializeBytes.post_ok _ _ _ _ _ _ (TupleTUV_size _ _ _ _ _ _ _ _ _ hn1 hn2 hn3) ?_ hs
    have h12 : (lenAddVal n1 n2).val = n1.val + n2.val := lenAddVal_val _ _ (by scalar_tac)
    rw [lenAddVal_val _ _ (by scalar_tac), h12]
    omega

theorem TupleTUV.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness {T : Type _} {U : Type _} {V : Type _} (DeserializeBytesInst :
  DeserializeBytes T) (DeserializeBytesInst1 : DeserializeBytes U)
  (DeserializeBytesInst2 : DeserializeBytes V)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  (DeserializeBytesInst1Lawful : DeserializeBytes.Lawful U
    DeserializeBytesInst1)
  (DeserializeBytesInst2Lawful : DeserializeBytes.Lawful V
    DeserializeBytesInst2) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (TupleTUV.Insts.Tls_codecDeserializeBytes DeserializeBytesInst DeserializeBytesInst1 DeserializeBytesInst2).tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          (TupleTUV.Insts.Tls_codecDeserializeBytes DeserializeBytesInst DeserializeBytesInst1 DeserializeBytesInst2).SizeInst (TupleTUV.Insts.Tls_codecDeserializeBytes DeserializeBytesInst DeserializeBytesInst1 DeserializeBytesInst2) bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc (TupleTUV.Insts.Tls_codecDeserializeBytes DeserializeBytesInst DeserializeBytesInst1 DeserializeBytesInst2) bytes (TupleTUV.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness DeserializeBytesInst DeserializeBytesInst1 DeserializeBytesInst2 DeserializeBytesInstLawful DeserializeBytesInst1Lawful DeserializeBytesInst2Lawful bytes)

theorem Tuple.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    Tuple.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          Tuple.Insts.Tls_codecDeserializeBytes.SizeInst Tuple.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  have h : Tuple.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes = ok (.Ok ((), bytes)) := rfl
  rw [h]
  apply RustM.ok_spec
  exact DeserializeBytes.post_ok _ _ _ _ _ 0#usize rfl (by simp) (List.suffix_refl _)

theorem Tuple.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    Tuple.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          Tuple.Insts.Tls_codecDeserializeBytes.SizeInst Tuple.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc Tuple.Insts.Tls_codecDeserializeBytes bytes (Tuple.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness bytes)

theorem core.marker.PhantomData.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness (T : Type _) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (core.marker.PhantomData.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes T) bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          (core.marker.PhantomData.Insts.Tls_codecDeserializeBytes T).SizeInst (core.marker.PhantomData.Insts.Tls_codecDeserializeBytes T) bytes
          res).holds ⌝ ⦄ := by
  refine DeserializeBytes.fc_of_len _ _ _ ?_ ?_
  · mvcgen [core.marker.PhantomData.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes]
    simp only [DeserializeBytes.post_len]
    mvcgen [core.result.Result.is_ok_and_spec,
      DeserializeBytes.PostLen.call_once,
      core.marker.PhantomData.Insts.Tls_codecSize.tls_serialized_len]
    all_goals (try simp only [core.result.Result.Ok.injEq] at *)
    all_goals (try subst_vars)
    fc_arith
  · mvcgen [core.marker.PhantomData.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes]
    intro v rem h
    simp only [core.result.Result.Ok.injEq, Prod.mk.injEq] at h
    obtain ⟨-, rfl⟩ := h
    exact List.suffix_refl _

theorem core.marker.PhantomData.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness (T : Type _) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (core.marker.PhantomData.Insts.Tls_codecDeserializeBytes T).tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          (core.marker.PhantomData.Insts.Tls_codecDeserializeBytes T).SizeInst (core.marker.PhantomData.Insts.Tls_codecDeserializeBytes T) bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc (core.marker.PhantomData.Insts.Tls_codecDeserializeBytes T) bytes (core.marker.PhantomData.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness T bytes)

theorem core.marker.PhantomData.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness (T : Type _) (self_ : (core.marker.PhantomData T)) :
  ⦃ ⌜ True ⌝ ⦄
    core.marker.PhantomData.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓? res =>
      ⌜ (SerializeBytes.tls_serialize_bytes.post (core.marker.PhantomData.Insts.Tls_codecSerializeBytes T).SizeInst
          (core.marker.PhantomData.Insts.Tls_codecSerializeBytes T) self_ res).holds ⌝ ⦄ := by
  mvcgen [core.marker.PhantomData.Insts.Tls_codecSerializeBytes.tls_serialize_bytes]
  simp only [SerializeBytes.tls_serialize_bytes.post]
  mvcgen [core.result.Result.is_ok_and_spec,
    __6.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleVecU8Bool.call_once,
    core.marker.PhantomData.Insts.Tls_codecSize.tls_serialized_len]
  all_goals (try simp only [core.result.Result.Ok.injEq] at *)
  all_goals (try subst_vars)
  simp only [Slice.new_val, Slice.len, decide_eq_true_eq]
  rfl

theorem Box.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness {T : Type _} (SerializeBytesInst : SerializeBytes T)
  (SerializeBytesInstLawful : SerializeBytes.Lawful T SerializeBytesInst) (self_ : T) :
  ⦃ ⌜ True ⌝ ⦄
    (Box.Insts.Tls_codecSerializeBytes.tls_serialize_bytes SerializeBytesInst) self_
    ⦃ ⇓? res =>
      ⌜ (SerializeBytes.tls_serialize_bytes.post (Box.Insts.Tls_codecSerializeBytes SerializeBytesInst).SizeInst
          (Box.Insts.Tls_codecSerializeBytes SerializeBytesInst) self_ res).holds ⌝ ⦄ := by
  rw [Box_serialize_eq]
  obtain ⟨v, hv, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (SerializeBytesInstLawful.tls_serialize_bytes_spec self_ (pre_holds_of_ok_true rfl))
  rw [hv]
  apply RustM.ok_spec
  cases v with
  | Err e => exact SerializeBytes.post_err _ _ _ _
  | Ok out =>
    obtain ⟨n, hn, hl⟩ := SerializeBytes.post_ok_elim _ _ _ _ hP
    exact SerializeBytes.post_ok _ _ _ _ _ (Box_size _ _ _ hn) hl

theorem Box.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (Box.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes DeserializeBytesInst) bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          (Box.Insts.Tls_codecDeserializeBytes DeserializeBytesInst).SizeInst (Box.Insts.Tls_codecDeserializeBytes DeserializeBytesInst) bytes
          res).holds ⌝ ⦄ := by
  rw [Box_deserialize_eq]
  obtain ⟨v, hv, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (DeserializeBytesInstLawful.tls_deserialize_bytes_spec bytes (pre_holds_of_ok_true rfl))
  rw [hv]
  apply RustM.ok_spec
  cases v with
  | Err e => exact DeserializeBytes.post_err _ _ _ _
  | Ok p =>
    obtain ⟨val, rem⟩ := p
    obtain ⟨n, hn, hl⟩ := DeserializeBytes.post_ok_elim _ _ _ _ _ hP
    exact DeserializeBytes.post_ok _ _ _ _ _ _ (Box_size _ _ _ hn) hl
      (DeserializeBytes.post_ok_suffix _ _ _ _ _ hP)

theorem Box.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (Box.Insts.Tls_codecDeserializeBytes DeserializeBytesInst).tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          (Box.Insts.Tls_codecDeserializeBytes DeserializeBytesInst).SizeInst (Box.Insts.Tls_codecDeserializeBytes DeserializeBytesInst) bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc (Box.Insts.Tls_codecDeserializeBytes DeserializeBytesInst) bytes (Box.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness DeserializeBytesInst DeserializeBytesInstLawful bytes)

/-! ### Integer primitives (primitives.rs) -/

theorem U8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          U8.Insts.Tls_codecDeserializeBytes.SizeInst U8.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  obtain ⟨v, hv, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (U8_deserialize_char bytes)
  rw [hv]
  apply RustM.ok_spec
  by_cases hl : 1 ≤ bytes.val.length
  · obtain ⟨a, t, ha, ht, rfl⟩ := hP.1 hl
    refine DeserializeBytes.post_ok _ _ _ _ _ 1#usize rfl ?_ (by rw [ht]; exact List.drop_suffix _ _)
    simp [ht]; omega
  · rw [hP.2 (by omega)]
    exact DeserializeBytes.post_err _ _ _ _

theorem U8.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U8.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          U8.Insts.Tls_codecDeserializeBytes.SizeInst U8.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc U8.Insts.Tls_codecDeserializeBytes bytes (U8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness bytes)

theorem Shared0U8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness (self_ : Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0U8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓? res =>
      ⌜ (SerializeBytes.tls_serialize_bytes.post Shared0U8.Insts.Tls_codecSerializeBytes.SizeInst
          Shared0U8.Insts.Tls_codecSerializeBytes self_ res).holds ⌝ ⦄ := by
  mvcgen [Shared0U8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes]
  simp only [SerializeBytes.tls_serialize_bytes.post]
  mvcgen [core.result.Result.is_ok_and_spec,
    __6.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleVecU8Bool.call_once,
    Shared0U8.Insts.Tls_codecSize.tls_serialized_len, U8.Insts.Tls_codecSize.tls_serialized_len]
  simp only [core.result.Result.Ok.injEq] at *
  subst_vars
  simp only [decide_eq_true_eq]
  scalar_tac

theorem U8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness (self_ : Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓? res =>
      ⌜ (SerializeBytes.tls_serialize_bytes.post U8.Insts.Tls_codecSerializeBytes.SizeInst
          U8.Insts.Tls_codecSerializeBytes self_ res).holds ⌝ ⦄ := by
  mvcgen [U8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes, Shared0U8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes]
  simp only [SerializeBytes.tls_serialize_bytes.post]
  rintro ⟨v, rfl, hv⟩
  mvcgen [core.result.Result.is_ok_and_spec,
    __6.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleVecU8Bool.call_once,
    Shared0U8.Insts.Tls_codecSize.tls_serialized_len, U8.Insts.Tls_codecSize.tls_serialized_len]
  simp only [core.result.Result.Ok.injEq] at *
  subst_vars
  simp only [decide_eq_true_eq]
  scalar_tac

theorem U16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          U16.Insts.Tls_codecDeserializeBytes.SizeInst U16.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  obtain ⟨v, hv, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (U16_deserialize_char bytes)
  rw [hv]
  apply RustM.ok_spec
  by_cases hl : 2 ≤ bytes.val.length
  · obtain ⟨a, t, ha, ht, rfl⟩ := hP.1 hl
    refine DeserializeBytes.post_ok _ _ _ _ _ 2#usize rfl ?_ (by rw [ht]; exact List.drop_suffix _ _)
    simp [ht]; omega
  · rw [hP.2 (by omega)]
    exact DeserializeBytes.post_err _ _ _ _

theorem U16.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U16.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          U16.Insts.Tls_codecDeserializeBytes.SizeInst U16.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc U16.Insts.Tls_codecDeserializeBytes bytes (U16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness bytes)

theorem Shared0U16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness (self_ : Std.U16) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0U16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓? res =>
      ⌜ (SerializeBytes.tls_serialize_bytes.post Shared0U16.Insts.Tls_codecSerializeBytes.SizeInst
          Shared0U16.Insts.Tls_codecSerializeBytes self_ res).holds ⌝ ⦄ := by
  mvcgen [Shared0U16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes]
  simp only [SerializeBytes.tls_serialize_bytes.post]
  mvcgen [core.result.Result.is_ok_and_spec,
    __6.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleVecU8Bool.call_once,
    Shared0U16.Insts.Tls_codecSize.tls_serialized_len, U16.Insts.Tls_codecSize.tls_serialized_len]
  simp only [core.result.Result.Ok.injEq] at *
  subst_vars
  simp only [decide_eq_true_eq]
  scalar_tac

theorem U16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness (self_ : Std.U16) :
  ⦃ ⌜ True ⌝ ⦄
    U16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓? res =>
      ⌜ (SerializeBytes.tls_serialize_bytes.post U16.Insts.Tls_codecSerializeBytes.SizeInst
          U16.Insts.Tls_codecSerializeBytes self_ res).holds ⌝ ⦄ := by
  mvcgen [U16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes, Shared0U16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes]
  simp only [SerializeBytes.tls_serialize_bytes.post]
  rintro ⟨v, rfl, hv⟩
  mvcgen [core.result.Result.is_ok_and_spec,
    __6.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleVecU8Bool.call_once,
    Shared0U16.Insts.Tls_codecSize.tls_serialized_len, U16.Insts.Tls_codecSize.tls_serialized_len]
  simp only [core.result.Result.Ok.injEq] at *
  subst_vars
  simp only [decide_eq_true_eq]
  scalar_tac

theorem U24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          U24.Insts.Tls_codecDeserializeBytes.SizeInst U24.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  obtain ⟨v, hv, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (U24_deserialize_char bytes)
  rw [hv]
  apply RustM.ok_spec
  by_cases hl : 3 ≤ bytes.val.length
  · obtain ⟨a, t, ha, ht, rfl⟩ := hP.1 hl
    refine DeserializeBytes.post_ok _ _ _ _ _ 3#usize rfl ?_ (by rw [ht]; exact List.drop_suffix _ _)
    simp [ht]; omega
  · rw [hP.2 (by omega)]
    exact DeserializeBytes.post_err _ _ _ _

theorem U24.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U24.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          U24.Insts.Tls_codecDeserializeBytes.SizeInst U24.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc U24.Insts.Tls_codecDeserializeBytes bytes (U24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness bytes)

theorem Shared0U24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness (self_ : U24) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0U24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓? res =>
      ⌜ (SerializeBytes.tls_serialize_bytes.post Shared0U24.Insts.Tls_codecSerializeBytes.SizeInst
          Shared0U24.Insts.Tls_codecSerializeBytes self_ res).holds ⌝ ⦄ := by
  mvcgen [Shared0U24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes, U24.to_be_bytes]
  simp only [SerializeBytes.tls_serialize_bytes.post]
  mvcgen [core.result.Result.is_ok_and_spec,
    __6.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleVecU8Bool.call_once,
    Shared0U24.Insts.Tls_codecSize.tls_serialized_len, U24.Insts.Tls_codecSize.tls_serialized_len]
  simp only [core.result.Result.Ok.injEq] at *
  subst_vars
  simp only [decide_eq_true_eq]
  scalar_tac

theorem U24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness (self_ : U24) :
  ⦃ ⌜ True ⌝ ⦄
    U24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓? res =>
      ⌜ (SerializeBytes.tls_serialize_bytes.post U24.Insts.Tls_codecSerializeBytes.SizeInst
          U24.Insts.Tls_codecSerializeBytes self_ res).holds ⌝ ⦄ := by
  mvcgen [U24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes, Shared0U24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes, U24.to_be_bytes]
  simp only [SerializeBytes.tls_serialize_bytes.post]
  rintro ⟨v, rfl, hv⟩
  mvcgen [core.result.Result.is_ok_and_spec,
    __6.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleVecU8Bool.call_once,
    Shared0U24.Insts.Tls_codecSize.tls_serialized_len, U24.Insts.Tls_codecSize.tls_serialized_len]
  simp only [core.result.Result.Ok.injEq] at *
  subst_vars
  simp only [decide_eq_true_eq]
  scalar_tac

theorem U32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          U32.Insts.Tls_codecDeserializeBytes.SizeInst U32.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  obtain ⟨v, hv, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (U32_deserialize_char bytes)
  rw [hv]
  apply RustM.ok_spec
  by_cases hl : 4 ≤ bytes.val.length
  · obtain ⟨a, t, ha, ht, rfl⟩ := hP.1 hl
    refine DeserializeBytes.post_ok _ _ _ _ _ 4#usize rfl ?_ (by rw [ht]; exact List.drop_suffix _ _)
    simp [ht]; omega
  · rw [hP.2 (by omega)]
    exact DeserializeBytes.post_err _ _ _ _

theorem U32.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U32.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          U32.Insts.Tls_codecDeserializeBytes.SizeInst U32.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc U32.Insts.Tls_codecDeserializeBytes bytes (U32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness bytes)

theorem Shared0U32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness (self_ : Std.U32) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0U32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓? res =>
      ⌜ (SerializeBytes.tls_serialize_bytes.post Shared0U32.Insts.Tls_codecSerializeBytes.SizeInst
          Shared0U32.Insts.Tls_codecSerializeBytes self_ res).holds ⌝ ⦄ := by
  mvcgen [Shared0U32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes]
  simp only [SerializeBytes.tls_serialize_bytes.post]
  mvcgen [core.result.Result.is_ok_and_spec,
    __6.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleVecU8Bool.call_once,
    Shared0U32.Insts.Tls_codecSize.tls_serialized_len, U32.Insts.Tls_codecSize.tls_serialized_len]
  simp only [core.result.Result.Ok.injEq] at *
  subst_vars
  simp only [decide_eq_true_eq]
  scalar_tac

theorem U32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness (self_ : Std.U32) :
  ⦃ ⌜ True ⌝ ⦄
    U32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓? res =>
      ⌜ (SerializeBytes.tls_serialize_bytes.post U32.Insts.Tls_codecSerializeBytes.SizeInst
          U32.Insts.Tls_codecSerializeBytes self_ res).holds ⌝ ⦄ := by
  mvcgen [U32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes, Shared0U32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes]
  simp only [SerializeBytes.tls_serialize_bytes.post]
  rintro ⟨v, rfl, hv⟩
  mvcgen [core.result.Result.is_ok_and_spec,
    __6.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleVecU8Bool.call_once,
    Shared0U32.Insts.Tls_codecSize.tls_serialized_len, U32.Insts.Tls_codecSize.tls_serialized_len]
  simp only [core.result.Result.Ok.injEq] at *
  subst_vars
  simp only [decide_eq_true_eq]
  scalar_tac

theorem U64.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U64.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          U64.Insts.Tls_codecDeserializeBytes.SizeInst U64.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  obtain ⟨v, hv, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (U64_deserialize_char bytes)
  rw [hv]
  apply RustM.ok_spec
  by_cases hl : 8 ≤ bytes.val.length
  · obtain ⟨a, t, ha, ht, rfl⟩ := hP.1 hl
    refine DeserializeBytes.post_ok _ _ _ _ _ 8#usize rfl ?_ (by rw [ht]; exact List.drop_suffix _ _)
    simp [ht]; omega
  · rw [hP.2 (by omega)]
    exact DeserializeBytes.post_err _ _ _ _

theorem U64.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U64.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          U64.Insts.Tls_codecDeserializeBytes.SizeInst U64.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc U64.Insts.Tls_codecDeserializeBytes bytes (U64.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness bytes)

theorem Shared0U64.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness (self_ : Std.U64) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0U64.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓? res =>
      ⌜ (SerializeBytes.tls_serialize_bytes.post Shared0U64.Insts.Tls_codecSerializeBytes.SizeInst
          Shared0U64.Insts.Tls_codecSerializeBytes self_ res).holds ⌝ ⦄ := by
  mvcgen [Shared0U64.Insts.Tls_codecSerializeBytes.tls_serialize_bytes]
  simp only [SerializeBytes.tls_serialize_bytes.post]
  mvcgen [core.result.Result.is_ok_and_spec,
    __6.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleVecU8Bool.call_once,
    Shared0U64.Insts.Tls_codecSize.tls_serialized_len, U64.Insts.Tls_codecSize.tls_serialized_len]
  simp only [core.result.Result.Ok.injEq] at *
  subst_vars
  simp only [decide_eq_true_eq]
  scalar_tac

theorem U64.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness (self_ : Std.U64) :
  ⦃ ⌜ True ⌝ ⦄
    U64.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓? res =>
      ⌜ (SerializeBytes.tls_serialize_bytes.post U64.Insts.Tls_codecSerializeBytes.SizeInst
          U64.Insts.Tls_codecSerializeBytes self_ res).holds ⌝ ⦄ := by
  mvcgen [U64.Insts.Tls_codecSerializeBytes.tls_serialize_bytes, Shared0U64.Insts.Tls_codecSerializeBytes.tls_serialize_bytes]
  simp only [SerializeBytes.tls_serialize_bytes.post]
  rintro ⟨v, rfl, hv⟩
  mvcgen [core.result.Result.is_ok_and_spec,
    __6.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleVecU8Bool.call_once,
    Shared0U64.Insts.Tls_codecSize.tls_serialized_len, U64.Insts.Tls_codecSize.tls_serialized_len]
  simp only [core.result.Result.Ok.injEq] at *
  subst_vars
  simp only [decide_eq_true_eq]
  scalar_tac

/-! ### quic_vec (VLBytes, ContentLength, Vec/Slice/Str/String) -/

theorem quic_vec.ContentLength.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.ContentLength.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          quic_vec.ContentLength.Insts.Tls_codecDeserializeBytes.SizeInst quic_vec.ContentLength.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  refine DeserializeBytes.fc_of_len _ _ _ ?_ (quic_vec.ContentLength.deserialize_suffix bytes)
  apply partial_triple_of_ok
  intro r hr
  obtain ⟨r', hr', hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (quic_vec.ContentLength.deserialize_char bytes)
  rw [hr] at hr'
  have : r = r' := ok.inj hr'
  subst this
  cases r with
  | Err e =>
    show (do let a ← DeserializeBytes.post_len quic_vec.ContentLength.Insts.Tls_codecDeserializeBytes.SizeInst quic_vec.ContentLength.Insts.Tls_codecDeserializeBytes bytes (core.result.Result.Err e); pure (a = true)).holds
    simp only [DeserializeBytes.post_len, core.result.Result.is_err]
    simp [RustM.holds]
    mvcgen
  | Ok p =>
    have hl := (hP p.1 p.2 rfl).2
    show (do let a ← DeserializeBytes.post_len quic_vec.ContentLength.Insts.Tls_codecDeserializeBytes.SizeInst quic_vec.ContentLength.Insts.Tls_codecDeserializeBytes bytes (core.result.Result.Ok p); pure (a = true)).holds
    simp only [DeserializeBytes.post_len]
    mvcgen [core.result.Result.is_ok_and_spec,
      DeserializeBytes.PostLen.call_once,
      quic_vec.ContentLength.Insts.Tls_codecSize.tls_serialized_len,
      varint.TlsVarInt.Insts.Tls_codecSize.tls_serialized_len, varint.TlsVarInt.bytes_len_spec]
    · rename_i b h1 h2 t ht rM hM r2 hle hM2 rl hb rs hsum
      have htp := core.result.Result.Ok.inj ht
      subst htp
      have hc := varint.lenOf_char _ _ hb
      simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      subst hM; subst hM2
      simp only [Slice.len] at hsum ⊢
      scalar_tac
    · rename_i b h1 h2 t ht rM hM r2 hle hM2 rl hb hov
      have htp := core.result.Result.Ok.inj ht
      subst htp
      have hc := varint.lenOf_char _ _ hb
      exfalso
      subst hM; subst hM2
      simp only [Slice.len] at hov
      scalar_tac
    · rename_i b h1 h2 t ht rM hM r2 hnle hM2
      have htp := core.result.Result.Ok.inj ht
      subst htp
      have h1 : 1 ≤ varint.lenOf p.1.val := by
        unfold varint.lenOf; split_ifs <;> omega
      exfalso
      subst hM; subst hM2
      simp only [Slice.len] at hnle
      scalar_tac

theorem quic_vec.ContentLength.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.ContentLength.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          quic_vec.ContentLength.Insts.Tls_codecDeserializeBytes.SizeInst quic_vec.ContentLength.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc quic_vec.ContentLength.Insts.Tls_codecDeserializeBytes bytes (quic_vec.ContentLength.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness bytes)

theorem alloc.vec.Vec.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (alloc.vec.Vec.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes DeserializeBytesInst) bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          (alloc.vec.Vec.Insts.Tls_codecDeserializeBytes DeserializeBytesInst).SizeInst (alloc.vec.Vec.Insts.Tls_codecDeserializeBytes DeserializeBytesInst) bytes
          res).holds ⌝ ⦄ := by
  exact alloc.vec.Vec.trait_fc DeserializeBytesInst DeserializeBytesInstLawful bytes

theorem alloc.vec.Vec.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (alloc.vec.Vec.Insts.Tls_codecDeserializeBytes DeserializeBytesInst).tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          (alloc.vec.Vec.Insts.Tls_codecDeserializeBytes DeserializeBytesInst).SizeInst (alloc.vec.Vec.Insts.Tls_codecDeserializeBytes DeserializeBytesInst) bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc (alloc.vec.Vec.Insts.Tls_codecDeserializeBytes DeserializeBytesInst) bytes (alloc.vec.Vec.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness DeserializeBytesInst DeserializeBytesInstLawful bytes)

theorem quic_vec.VLBytes.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness (self_ : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLBytes.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓? res =>
      ⌜ (SerializeBytes.tls_serialize_bytes.post quic_vec.VLBytes.Insts.Tls_codecSerializeBytes.SizeInst
          quic_vec.VLBytes.Insts.Tls_codecSerializeBytes self_ res).holds ⌝ ⦄ := by
  obtain ⟨r, hr, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (quic_vec.VLBytes.serialize_char self_)
  rw [hr]
  apply RustM.ok_spec
  by_cases hl : self_.vec.val.length ≤ 2 ^ 30 - 1
  · obtain ⟨out, rfl, hout⟩ := hP.1 hl
    obtain ⟨n, hn, hn'⟩ := Aeneas.Std.triple_iff_exists_ok.mp
      (quic_vec.VLBytes.serialized_len_char self_ hl)
    exact SerializeBytes.post_ok _ _ _ out n hn (by rw [hn']; exact hout)
  · obtain ⟨e, rfl⟩ := hP.2 (by omega)
    exact SerializeBytes.post_err _ _ _ _

theorem Shared0VLBytes.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness (self_ : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0VLBytes.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓? res =>
      ⌜ (SerializeBytes.tls_serialize_bytes.post Shared0VLBytes.Insts.Tls_codecSerializeBytes.SizeInst
          Shared0VLBytes.Insts.Tls_codecSerializeBytes self_ res).holds ⌝ ⦄ := by
  mvcgen [Shared0VLBytes.Insts.Tls_codecSerializeBytes.tls_serialize_bytes,
    quic_vec.VLBytes.serialize_char]
  simp only [SerializeBytes.tls_serialize_bytes.post]
  intro h1 h2
  by_cases hl : self_.vec.val.length ≤ 2 ^ 30 - 1
  · obtain ⟨out, rfl, hout⟩ := h1 hl
    mvcgen [core.result.Result.is_ok_and_spec,
      __6.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleVecU8Bool.call_once,
      Shared0VLBytes.Insts.Tls_codecSize.tls_serialized_len, quic_vec.VLBytes.serialized_len_char]
    all_goals (simp only [core.result.Result.Ok.injEq] at *; subst_vars)
    simp only [decide_eq_true_eq]
    apply UScalar.eq_of_val_eq
    simp only [Slice.len_val, Slice.length]
    omega
  · obtain ⟨e, rfl⟩ := h2 (by omega)
    mvcgen
    intro h
    contradiction

theorem Shared0Slice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness {T : Type _} (SerializeBytesInst : SerializeBytes T)
  (SerializeBytesInstLawful : SerializeBytes.Lawful T SerializeBytesInst) (self_ : (Slice T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0Slice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes SerializeBytesInst) self_
    ⦃ ⇓? res =>
      ⌜ (SerializeBytes.tls_serialize_bytes.post (Shared0Slice.Insts.Tls_codecSerializeBytes SerializeBytesInst).SizeInst
          (Shared0Slice.Insts.Tls_codecSerializeBytes SerializeBytesInst) self_ res).holds ⌝ ⦄ := by
  exact Shared0Slice.trait_fc SerializeBytesInst SerializeBytesInstLawful self_

theorem Shared0Vec.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness {T : Type _} (SerializeBytesInst : SerializeBytes T)
  (SerializeBytesInstLawful : SerializeBytes.Lawful T SerializeBytesInst) (self_ : (alloc.vec.Vec T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0Vec.Insts.Tls_codecSerializeBytes.tls_serialize_bytes SerializeBytesInst) self_
    ⦃ ⇓? res =>
      ⌜ (SerializeBytes.tls_serialize_bytes.post (Shared0Vec.Insts.Tls_codecSerializeBytes SerializeBytesInst).SizeInst
          (Shared0Vec.Insts.Tls_codecSerializeBytes SerializeBytesInst) self_ res).holds ⌝ ⦄ := by
  exact Shared0Vec.trait_fc SerializeBytesInst SerializeBytesInstLawful self_

theorem alloc.vec.Vec.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness {T : Type _} (SerializeBytesInst : SerializeBytes T)
  (SerializeBytesInstLawful : SerializeBytes.Lawful T SerializeBytesInst) (self_ : (alloc.vec.Vec T)) :
  ⦃ ⌜ True ⌝ ⦄
    (alloc.vec.Vec.Insts.Tls_codecSerializeBytes.tls_serialize_bytes SerializeBytesInst) self_
    ⦃ ⇓? res =>
      ⌜ (SerializeBytes.tls_serialize_bytes.post (alloc.vec.Vec.Insts.Tls_codecSerializeBytes SerializeBytesInst).SizeInst
          (alloc.vec.Vec.Insts.Tls_codecSerializeBytes SerializeBytesInst) self_ res).holds ⌝ ⦄ := by
  exact alloc.vec.Vec.ser_trait_fc SerializeBytesInst SerializeBytesInstLawful self_

theorem quic_vec.VLBytes.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLBytes.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          quic_vec.VLBytes.Insts.Tls_codecDeserializeBytes.SizeInst quic_vec.VLBytes.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  refine DeserializeBytes.fc_of_len _ _ _ ?_ (quic_vec.VLBytes.deserialize_suffix bytes)
  apply partial_triple_of_ok
  intro r hr
  obtain ⟨r', hr', hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (quic_vec.VLBytes.deserialize_char bytes)
  rw [hr] at hr'
  have : r = r' := ok.inj hr'
  subst this
  cases r with
  | Err e =>
    show (do let a ← DeserializeBytes.post_len quic_vec.VLBytes.Insts.Tls_codecDeserializeBytes.SizeInst quic_vec.VLBytes.Insts.Tls_codecDeserializeBytes bytes (core.result.Result.Err e); pure (a = true)).holds
    simp only [DeserializeBytes.post_len, core.result.Result.is_err]
    simp [RustM.holds]
    mvcgen
  | Ok p =>
    have hl := hP p.1 p.2 rfl
    show (do let a ← DeserializeBytes.post_len quic_vec.VLBytes.Insts.Tls_codecDeserializeBytes.SizeInst quic_vec.VLBytes.Insts.Tls_codecDeserializeBytes bytes (core.result.Result.Ok p); pure (a = true)).holds
    simp only [DeserializeBytes.post_len]
    mvcgen [core.result.Result.is_ok_and_spec,
      DeserializeBytes.PostLen.call_once,
      quic_vec.VLBytes.serialized_len_char]
    · rename_i b h1 h2 t ht rM hM r2 hle hM2
      have htp := core.result.Result.Ok.inj ht
      subst htp
      exact hl.1
    · rename_i b h1 h2 t ht rM hM r2 hle hM2 rl hrl rs hsum
      have htp := core.result.Result.Ok.inj ht
      subst htp
      simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      subst hM; subst hM2
      simp only [Slice.len] at hsum ⊢
      scalar_tac
    · rename_i b h1 h2 t ht rM hM r2 hle hM2 rl hrl hov
      have htp := core.result.Result.Ok.inj ht
      subst htp
      exfalso
      subst hM; subst hM2
      simp only [Slice.len] at hov
      scalar_tac
    · rename_i b h1 h2 t ht rM hM r2 hnle hM2
      have htp := core.result.Result.Ok.inj ht
      subst htp
      exfalso
      subst hM; subst hM2
      simp only [Slice.len] at hnle
      scalar_tac

theorem quic_vec.VLBytes.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLBytes.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          quic_vec.VLBytes.Insts.Tls_codecDeserializeBytes.SizeInst quic_vec.VLBytes.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc quic_vec.VLBytes.Insts.Tls_codecDeserializeBytes bytes (quic_vec.VLBytes.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness bytes)

theorem quic_vec.VLByteVec.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLByteVec.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          quic_vec.VLByteVec.Insts.Tls_codecDeserializeBytes.SizeInst quic_vec.VLByteVec.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  refine DeserializeBytes.fc_of_len _ _ _ ?_ (quic_vec.VLByteVec.deserialize_suffix bytes)
  apply partial_triple_of_ok
  intro r hr
  obtain ⟨r', hr', hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (quic_vec.VLByteVec.deserialize_char bytes)
  rw [hr] at hr'
  have : r = r' := ok.inj hr'
  subst this
  cases r with
  | Err e =>
    show (do let a ← DeserializeBytes.post_len quic_vec.VLByteVec.Insts.Tls_codecDeserializeBytes.SizeInst quic_vec.VLByteVec.Insts.Tls_codecDeserializeBytes bytes (core.result.Result.Err e); pure (a = true)).holds
    simp only [DeserializeBytes.post_len, core.result.Result.is_err]
    simp [RustM.holds]
    mvcgen
  | Ok p =>
    have hl := hP p.1 p.2 rfl
    show (do let a ← DeserializeBytes.post_len quic_vec.VLByteVec.Insts.Tls_codecDeserializeBytes.SizeInst quic_vec.VLByteVec.Insts.Tls_codecDeserializeBytes bytes (core.result.Result.Ok p); pure (a = true)).holds
    simp only [DeserializeBytes.post_len]
    mvcgen [core.result.Result.is_ok_and_spec,
      DeserializeBytes.PostLen.call_once,
      quic_vec.VLByteVec.serialized_len_char]
    · rename_i b h1 h2 t ht rM hM r2 hle hM2
      have htp := core.result.Result.Ok.inj ht
      subst htp
      exact hl.1
    · rename_i b h1 h2 t ht rM hM r2 hle hM2 rl hrl rs hsum
      have htp := core.result.Result.Ok.inj ht
      subst htp
      simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      subst hM; subst hM2
      simp only [Slice.len] at hsum ⊢
      scalar_tac
    · rename_i b h1 h2 t ht rM hM r2 hle hM2 rl hrl hov
      have htp := core.result.Result.Ok.inj ht
      subst htp
      exfalso
      subst hM; subst hM2
      simp only [Slice.len] at hov
      scalar_tac
    · rename_i b h1 h2 t ht rM hM r2 hnle hM2
      have htp := core.result.Result.Ok.inj ht
      subst htp
      exfalso
      subst hM; subst hM2
      simp only [Slice.len] at hnle
      scalar_tac

theorem quic_vec.VLByteVec.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLByteVec.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          quic_vec.VLByteVec.Insts.Tls_codecDeserializeBytes.SizeInst quic_vec.VLByteVec.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc quic_vec.VLByteVec.Insts.Tls_codecDeserializeBytes bytes (quic_vec.VLByteVec.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness bytes)

theorem quic_vec.ContentLength.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness (self_ : quic_vec.ContentLength) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.ContentLength.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓? res =>
      ⌜ (SerializeBytes.tls_serialize_bytes.post quic_vec.ContentLength.Insts.Tls_codecSerializeBytes.SizeInst
          quic_vec.ContentLength.Insts.Tls_codecSerializeBytes self_ res).holds ⌝ ⦄ := by
  obtain ⟨r, hr, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (varint.TlsVarInt.serialize_len_char self_)
  unfold quic_vec.ContentLength.Insts.Tls_codecSerializeBytes.tls_serialize_bytes
  rw [hr]
  apply RustM.ok_spec
  by_cases hle : self_.val ≤ 2 ^ 62 - 1
  · obtain ⟨v, rfl, hv⟩ := hP.1 hle
    show (do let a ← SerializeBytes.tls_serialize_bytes.post quic_vec.ContentLength.Insts.Tls_codecSerializeBytes.SizeInst quic_vec.ContentLength.Insts.Tls_codecSerializeBytes self_ (core.result.Result.Ok v); pure (a = true)).holds
    simp only [SerializeBytes.tls_serialize_bytes.post]
    mvcgen [core.result.Result.is_ok_and_spec,
      __6.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleVecU8Bool.call_once,
      quic_vec.ContentLength.Insts.Tls_codecSize.tls_serialized_len,
      varint.TlsVarInt.Insts.Tls_codecSize.tls_serialized_len, varint.TlsVarInt.bytes_len_spec]
    rename_i b hb1 hb2 t hok blen hbl len hlc
    rw [core.result.Result.Ok.injEq] at hok
    subst hok
    have hc := varint.lenOf_char _ _ hlc
    simp only [decide_eq_true_eq]
    apply UScalar.eq_of_val_eq
    subst hbl
    simp only [Slice.len]
    scalar_tac
  · obtain ⟨e, rfl⟩ := hP.2 (by omega)
    exact SerializeBytes.post_err _ _ _ _

theorem quic_vec.VLByteSlice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness (self_ : quic_vec.VLByteSlice) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLByteSlice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓? res =>
      ⌜ (SerializeBytes.tls_serialize_bytes.post quic_vec.VLByteSlice.Insts.Tls_codecSerializeBytes.SizeInst
          quic_vec.VLByteSlice.Insts.Tls_codecSerializeBytes self_ res).holds ⌝ ⦄ := by
  obtain ⟨r, hr, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (quic_vec.VLByteSlice.serialize_char self_)
  rw [hr]
  apply RustM.ok_spec
  by_cases hl : self_.val.length ≤ 2 ^ 30 - 1
  · obtain ⟨out, rfl, hout⟩ := hP.1 hl
    obtain ⟨n, hn, hn'⟩ := Aeneas.Std.triple_iff_exists_ok.mp
      (quic_vec.tls_serialize_bytes_len_char self_ hl)
    exact SerializeBytes.post_ok _ _ _ out n hn (by rw [hn']; exact hout)
  · obtain ⟨e, rfl⟩ := hP.2 (by omega)
    exact SerializeBytes.post_err _ _ _ _

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserializeBytes.SizeInst quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  rw [SecretVLBytes.deser_bytes_eq]
  exact quic_vec.VLBytes.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness bytes

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserializeBytes.SizeInst quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserializeBytes bytes (quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness bytes)

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserializeBytes.SizeInst quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  rw [SecretVLByteVec.deser_bytes_eq]
  exact quic_vec.VLByteVec.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness bytes

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserializeBytes.SizeInst quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserializeBytes bytes (quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness bytes)

theorem alloc.string.String.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    alloc.string.String.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          alloc.string.String.Insts.Tls_codecDeserializeBytes.SizeInst alloc.string.String.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  have hc := triple_and (alloc.string.String.deserialize_char bytes)
    (alloc.string.String.deserialize_suffix bytes)
  mvcgen [hc]
  rename_i r
  intro h hS
  rcases r with ⟨t, rem⟩ | e
  · obtain ⟨raw, hraw, hu⟩ := h t rem rfl
    obtain ⟨r0, hr0, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (quic_vec.VLByteVec.deserialize_char bytes)
    rw [hraw] at hr0
    obtain rfl := RustM.ok_injective hr0
    obtain ⟨hlen, hsum⟩ := hP raw rem rfl
    have hlen' : (alloc.string.String.utf8U8 t).length ≤ 2 ^ 30 - 1 := by rw [hu]; exact hlen
    obtain ⟨n, hn, hn'⟩ := Aeneas.Std.triple_iff_exists_ok.mp (alloc.string.String.size_char t hlen')
    have hs : rem.val <:+ bytes.val := hS t rem rfl
    refine DeserializeBytes.post_ok _ _ _ t rem n hn ?_ hs
    rw [hn', hu]
    exact hsum
  · exact DeserializeBytes.post_err _ _ _ _

theorem alloc.string.String.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    alloc.string.String.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          alloc.string.String.Insts.Tls_codecDeserializeBytes.SizeInst alloc.string.String.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc alloc.string.String.Insts.Tls_codecDeserializeBytes bytes (alloc.string.String.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness bytes)

theorem alloc.string.String.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness (self_ : alloc.string.String) :
  ⦃ ⌜ True ⌝ ⦄
    alloc.string.String.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓? res =>
      ⌜ (SerializeBytes.tls_serialize_bytes.post alloc.string.String.Insts.Tls_codecSerializeBytes.SizeInst
          alloc.string.String.Insts.Tls_codecSerializeBytes self_ res).holds ⌝ ⦄ := by
  mvcgen [alloc.string.String.Insts.Tls_codecSerializeBytes.tls_serialize_bytes,
    quic_vec.VLByteSlice.serialize_char]
  rename_i b hb r
  simp only [SerializeBytes.tls_serialize_bytes.post]
  intro h1 h2
  by_cases hl : b.val.length ≤ 2 ^ 30 - 1
  · obtain ⟨out, rfl, hout⟩ := h1 hl
    mvcgen [core.result.Result.is_ok_and_spec,
      __6.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleVecU8Bool.call_once,
      alloc.string.String.Insts.Tls_codecSize.tls_serialized_len, Shared0Slice.size_U8_char]
    simp only [core.result.Result.Ok.injEq] at *
    subst_vars
    rename_i out r1 hr1 r hr _
    rw [hr1, ← hb, if_pos hl] at hr
    simp only [decide_eq_true_eq]
    apply UScalar.eq_of_val_eq
    simp only [Slice.len_val, Slice.length]
    omega
  · obtain ⟨e, rfl⟩ := h2 (by omega)
    mvcgen
    intro h
    contradiction

theorem Str.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness (self_ : Str) :
  ⦃ ⌜ True ⌝ ⦄
    Str.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓? res =>
      ⌜ (SerializeBytes.tls_serialize_bytes.post Str.Insts.Tls_codecSerializeBytes.SizeInst
          Str.Insts.Tls_codecSerializeBytes self_ res).holds ⌝ ⦄ := by
  mvcgen [Str.Insts.Tls_codecSerializeBytes.tls_serialize_bytes,
    Shared0Slice.serialize_U8_char]
  rename_i b hb r
  simp only [SerializeBytes.tls_serialize_bytes.post]
  intro h1 h2
  by_cases hl : b.val.length ≤ 2 ^ 30 - 1
  · obtain ⟨out, rfl, hout⟩ := h1 hl
    mvcgen [core.result.Result.is_ok_and_spec,
      __6.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleVecU8Bool.call_once,
      Str.Insts.Tls_codecSize.tls_serialized_len, Shared0Slice.size_U8_char]
    simp only [core.result.Result.Ok.injEq] at *
    subst_vars
    simp only [decide_eq_true_eq]
    apply UScalar.eq_of_val_eq
    simp_all
  · obtain ⟨e, rfl⟩ := h2 (by omega)
    mvcgen
    intro h
    contradiction

theorem Shared0Str.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness (self_ : Str) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0Str.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓? res =>
      ⌜ (SerializeBytes.tls_serialize_bytes.post Shared0Str.Insts.Tls_codecSerializeBytes.SizeInst
          Shared0Str.Insts.Tls_codecSerializeBytes self_ res).holds ⌝ ⦄ := by
  mvcgen [Shared0Str.Insts.Tls_codecSerializeBytes.tls_serialize_bytes,
    Shared0Slice.serialize_U8_char]
  rename_i b hb r
  simp only [SerializeBytes.tls_serialize_bytes.post]
  intro h1 h2
  by_cases hl : b.val.length ≤ 2 ^ 30 - 1
  · obtain ⟨out, rfl, hout⟩ := h1 hl
    mvcgen [core.result.Result.is_ok_and_spec,
      __6.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleVecU8Bool.call_once,
      Shared0Str.Insts.Tls_codecSize.tls_serialized_len, Shared0Slice.size_U8_char]
    simp only [core.result.Result.Ok.injEq] at *
    subst_vars
    simp only [decide_eq_true_eq]
    apply UScalar.eq_of_val_eq
    simp_all
  · obtain ⟨e, rfl⟩ := h2 (by omega)
    mvcgen
    intro h
    contradiction

/-! ### varint -/

theorem varint.TlsVarInt.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness (self_ : varint.TlsVarInt) :
  ⦃ ⌜ True ⌝ ⦄
    varint.TlsVarInt.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓? res =>
      ⌜ (SerializeBytes.tls_serialize_bytes.post varint.TlsVarInt.Insts.Tls_codecSerializeBytes.SizeInst
          varint.TlsVarInt.Insts.Tls_codecSerializeBytes self_ res).holds ⌝ ⦄ := by
  obtain ⟨r, hr, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (varint.TlsVarInt.serialize_len_char self_)
  rw [hr]
  apply RustM.ok_spec
  by_cases hle : self_.val ≤ 2 ^ 62 - 1
  · obtain ⟨v, rfl, hv⟩ := hP.1 hle
    obtain ⟨n, hn, hn'⟩ := Aeneas.Std.triple_iff_exists_ok.mp (varint.TlsVarInt.size_char self_)
    exact SerializeBytes.post_ok _ _ _ v n hn (by rw [hn']; exact hv)
  · obtain ⟨e, rfl⟩ := hP.2 (by omega)
    exact SerializeBytes.post_err _ _ _ _

theorem varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.SizeInst varint.TlsVarInt.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  obtain ⟨r, hr, hP, hS⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (triple_and (varint.TlsVarInt.deserialize_char bytes) (varint.TlsVarInt.deserialize_suffix bytes))
  rw [hr]
  apply RustM.ok_spec
  cases r with
  | Err e => exact DeserializeBytes.post_err _ _ _ _
  | Ok p =>
    obtain ⟨hv, hl⟩ := hP p.1 p.2 rfl
    obtain ⟨n, hn, hn'⟩ := Aeneas.Std.triple_iff_exists_ok.mp (varint.TlsVarInt.size_char p.1)
    exact DeserializeBytes.post_ok _ _ _ p.1 p.2 n hn (by rw [hn']; omega) (hS p.1 p.2 rfl)

theorem varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.SizeInst varint.TlsVarInt.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc varint.TlsVarInt.Insts.Tls_codecDeserializeBytes bytes (varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness bytes)

/-! ### tls_vec: TlsByteVecU* -/

theorem tls_vec.TlsByteVecU8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness (self_ : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓? res =>
      ⌜ (SerializeBytes.tls_serialize_bytes.post tls_vec.TlsByteVecU8.Insts.Tls_codecSerializeBytes.SizeInst
          tls_vec.TlsByteVecU8.Insts.Tls_codecSerializeBytes self_ res).holds ⌝ ⦄ := by
  unfold tls_vec.TlsByteVecU8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes
  apply partial_triple_of_ok
  intro r hr
  have hP := ok_of_partial_triple (tls_vec.TlsByteVecU8.serialize_bytes_bytes_partial self_) hr
  cases r with
  | Err e =>
    show (do let a ← SerializeBytes.tls_serialize_bytes.post tls_vec.TlsByteVecU8.Insts.Tls_codecSerializeBytes.SizeInst tls_vec.TlsByteVecU8.Insts.Tls_codecSerializeBytes self_ (core.result.Result.Err e); pure (a = true)).holds
    simp only [SerializeBytes.tls_serialize_bytes.post, core.result.Result.is_err]
    simp [RustM.holds]
    mvcgen
  | Ok out =>
    obtain ⟨hl, hb⟩ := hP out rfl
    show (do let a ← SerializeBytes.tls_serialize_bytes.post tls_vec.TlsByteVecU8.Insts.Tls_codecSerializeBytes.SizeInst tls_vec.TlsByteVecU8.Insts.Tls_codecSerializeBytes self_ (core.result.Result.Ok out); pure (a = true)).holds
    simp only [SerializeBytes.tls_serialize_bytes.post]
    mvcgen [core.result.Result.is_ok_and_spec, __6.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleVecU8Bool.call_once,
      alloc.vec.Vec.len_spec, tls_vec.TlsByteVecU8.serialized_len_char]
    all_goals (simp only [core.result.Result.Ok.injEq] at *; subst_vars)
    · scalar_tac
    · simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      simp only [Slice.len_val, Slice.length]
      omega

theorem tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes.SizeInst tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  refine DeserializeBytes.fc_of_len _ _ _ ?_ (tls_vec.TlsByteVecU8.deserialize_suffix bytes)
  apply partial_triple_of_ok
  intro r hr
  unfold tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes at hr
  obtain ⟨r', hr', hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (tls_vec.TlsByteVecU8.deserialize_char bytes)
  rw [hr] at hr'
  have : r = r' := ok.inj hr'
  subst this
  cases r with
  | Err e =>
    show (do let a ← DeserializeBytes.post_len tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes.SizeInst tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes bytes (core.result.Result.Err e); pure (a = true)).holds
    simp only [DeserializeBytes.post_len, core.result.Result.is_err]
    simp [RustM.holds]
    mvcgen
  | Ok p =>
    have hl := hP p.1 p.2 rfl
    show (do let a ← DeserializeBytes.post_len tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes.SizeInst tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes bytes (core.result.Result.Ok p); pure (a = true)).holds
    simp only [DeserializeBytes.post_len]
    mvcgen [core.result.Result.is_ok_and_spec,
      DeserializeBytes.PostLen.call_once,
      tls_vec.TlsByteVecU8.serialized_len_char]
    · rename_i b h1 h2 t ht rM hM r2 hle hM2
      have htp := core.result.Result.Ok.inj ht
      subst htp
      have hb := bytes.property
      omega
    · rename_i b h1 h2 t ht rM hM r2 hle hM2 rl hrl r3 hsum
      have htp := core.result.Result.Ok.inj ht
      subst htp
      simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      subst hM; subst hM2
      simp only [Slice.len] at hsum ⊢
      scalar_tac
    · rename_i b h1 h2 t ht rM hM r2 hle hM2 rl hrl hov
      have htp := core.result.Result.Ok.inj ht
      subst htp
      exfalso
      subst hM; subst hM2
      simp only [Slice.len] at hov hle
      scalar_tac
    · rename_i b h1 h2 t ht rM hM r2 hle hM2
      have htp := core.result.Result.Ok.inj ht
      subst htp
      exfalso
      subst hM; subst hM2
      simp only [Slice.len] at hle
      scalar_tac

theorem tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes.SizeInst tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes bytes (tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness bytes)

theorem tls_vec.TlsByteVecU16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness (self_ : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓? res =>
      ⌜ (SerializeBytes.tls_serialize_bytes.post tls_vec.TlsByteVecU16.Insts.Tls_codecSerializeBytes.SizeInst
          tls_vec.TlsByteVecU16.Insts.Tls_codecSerializeBytes self_ res).holds ⌝ ⦄ := by
  unfold tls_vec.TlsByteVecU16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes
  apply partial_triple_of_ok
  intro r hr
  have hP := ok_of_partial_triple (tls_vec.TlsByteVecU16.serialize_bytes_bytes_partial self_) hr
  cases r with
  | Err e =>
    show (do let a ← SerializeBytes.tls_serialize_bytes.post tls_vec.TlsByteVecU16.Insts.Tls_codecSerializeBytes.SizeInst tls_vec.TlsByteVecU16.Insts.Tls_codecSerializeBytes self_ (core.result.Result.Err e); pure (a = true)).holds
    simp only [SerializeBytes.tls_serialize_bytes.post, core.result.Result.is_err]
    simp [RustM.holds]
    mvcgen
  | Ok out =>
    obtain ⟨hl, hb⟩ := hP out rfl
    show (do let a ← SerializeBytes.tls_serialize_bytes.post tls_vec.TlsByteVecU16.Insts.Tls_codecSerializeBytes.SizeInst tls_vec.TlsByteVecU16.Insts.Tls_codecSerializeBytes self_ (core.result.Result.Ok out); pure (a = true)).holds
    simp only [SerializeBytes.tls_serialize_bytes.post]
    mvcgen [core.result.Result.is_ok_and_spec, __6.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleVecU8Bool.call_once,
      alloc.vec.Vec.len_spec, tls_vec.TlsByteVecU16.serialized_len_char]
    all_goals (simp only [core.result.Result.Ok.injEq] at *; subst_vars)
    · scalar_tac
    · simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      simp only [Slice.len_val, Slice.length]
      omega

theorem tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes.SizeInst tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  refine DeserializeBytes.fc_of_len _ _ _ ?_ (tls_vec.TlsByteVecU16.deserialize_suffix bytes)
  apply partial_triple_of_ok
  intro r hr
  unfold tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes at hr
  obtain ⟨r', hr', hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (tls_vec.TlsByteVecU16.deserialize_char bytes)
  rw [hr] at hr'
  have : r = r' := ok.inj hr'
  subst this
  cases r with
  | Err e =>
    show (do let a ← DeserializeBytes.post_len tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes.SizeInst tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes bytes (core.result.Result.Err e); pure (a = true)).holds
    simp only [DeserializeBytes.post_len, core.result.Result.is_err]
    simp [RustM.holds]
    mvcgen
  | Ok p =>
    have hl := hP p.1 p.2 rfl
    show (do let a ← DeserializeBytes.post_len tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes.SizeInst tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes bytes (core.result.Result.Ok p); pure (a = true)).holds
    simp only [DeserializeBytes.post_len]
    mvcgen [core.result.Result.is_ok_and_spec,
      DeserializeBytes.PostLen.call_once,
      tls_vec.TlsByteVecU16.serialized_len_char]
    · rename_i b h1 h2 t ht rM hM r2 hle hM2
      have htp := core.result.Result.Ok.inj ht
      subst htp
      have hb := bytes.property
      omega
    · rename_i b h1 h2 t ht rM hM r2 hle hM2 rl hrl r3 hsum
      have htp := core.result.Result.Ok.inj ht
      subst htp
      simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      subst hM; subst hM2
      simp only [Slice.len] at hsum ⊢
      scalar_tac
    · rename_i b h1 h2 t ht rM hM r2 hle hM2 rl hrl hov
      have htp := core.result.Result.Ok.inj ht
      subst htp
      exfalso
      subst hM; subst hM2
      simp only [Slice.len] at hov hle
      scalar_tac
    · rename_i b h1 h2 t ht rM hM r2 hle hM2
      have htp := core.result.Result.Ok.inj ht
      subst htp
      exfalso
      subst hM; subst hM2
      simp only [Slice.len] at hle
      scalar_tac

theorem tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes.SizeInst tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes bytes (tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness bytes)

theorem tls_vec.TlsByteVecU24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness (self_ : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓? res =>
      ⌜ (SerializeBytes.tls_serialize_bytes.post tls_vec.TlsByteVecU24.Insts.Tls_codecSerializeBytes.SizeInst
          tls_vec.TlsByteVecU24.Insts.Tls_codecSerializeBytes self_ res).holds ⌝ ⦄ := by
  unfold tls_vec.TlsByteVecU24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes
  apply partial_triple_of_ok
  intro r hr
  have hP := ok_of_partial_triple (tls_vec.TlsByteVecU24.serialize_bytes_bytes_partial self_) hr
  cases r with
  | Err e =>
    show (do let a ← SerializeBytes.tls_serialize_bytes.post tls_vec.TlsByteVecU24.Insts.Tls_codecSerializeBytes.SizeInst tls_vec.TlsByteVecU24.Insts.Tls_codecSerializeBytes self_ (core.result.Result.Err e); pure (a = true)).holds
    simp only [SerializeBytes.tls_serialize_bytes.post, core.result.Result.is_err]
    simp [RustM.holds]
    mvcgen
  | Ok out =>
    have hl := hP out rfl
    show (do let a ← SerializeBytes.tls_serialize_bytes.post tls_vec.TlsByteVecU24.Insts.Tls_codecSerializeBytes.SizeInst tls_vec.TlsByteVecU24.Insts.Tls_codecSerializeBytes self_ (core.result.Result.Ok out); pure (a = true)).holds
    simp only [SerializeBytes.tls_serialize_bytes.post]
    mvcgen [core.result.Result.is_ok_and_spec, __6.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleVecU8Bool.call_once,
      alloc.vec.Vec.len_spec, tls_vec.TlsByteVecU24.serialized_len_char]
    all_goals (simp only [core.result.Result.Ok.injEq] at *; subst_vars)
    · scalar_tac
    · simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      simp only [Slice.len_val, Slice.length]
      omega

theorem tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes.SizeInst tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  refine DeserializeBytes.fc_of_len _ _ _ ?_ (tls_vec.TlsByteVecU24.deserialize_suffix bytes)
  apply partial_triple_of_ok
  intro r hr
  unfold tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes at hr
  have hP := ok_of_partial_triple (tls_vec.TlsByteVecU24.deserialize_char_partial bytes) hr
  cases r with
  | Err e =>
    show (do let a ← DeserializeBytes.post_len tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes.SizeInst tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes bytes (core.result.Result.Err e); pure (a = true)).holds
    simp only [DeserializeBytes.post_len, core.result.Result.is_err]
    simp [RustM.holds]
    mvcgen
  | Ok p =>
    have hl := hP p.1 p.2 rfl
    show (do let a ← DeserializeBytes.post_len tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes.SizeInst tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes bytes (core.result.Result.Ok p); pure (a = true)).holds
    simp only [DeserializeBytes.post_len]
    mvcgen [core.result.Result.is_ok_and_spec,
      DeserializeBytes.PostLen.call_once,
      tls_vec.TlsByteVecU24.serialized_len_char]
    · rename_i b h1 h2 t ht rM hM r2 hle hM2
      have htp := core.result.Result.Ok.inj ht
      subst htp
      have hb := bytes.property
      omega
    · rename_i b h1 h2 t ht rM hM r2 hle hM2 rl hrl r3 hsum
      have htp := core.result.Result.Ok.inj ht
      subst htp
      simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      subst hM; subst hM2
      simp only [Slice.len] at hsum ⊢
      scalar_tac
    · rename_i b h1 h2 t ht rM hM r2 hle hM2 rl hrl hov
      have htp := core.result.Result.Ok.inj ht
      subst htp
      exfalso
      subst hM; subst hM2
      simp only [Slice.len] at hov hle
      scalar_tac
    · rename_i b h1 h2 t ht rM hM r2 hle hM2
      have htp := core.result.Result.Ok.inj ht
      subst htp
      exfalso
      subst hM; subst hM2
      simp only [Slice.len] at hle
      scalar_tac

theorem tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes.SizeInst tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes bytes (tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness bytes)

theorem tls_vec.TlsByteVecU32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness (self_ : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes self_
    ⦃ ⇓? res =>
      ⌜ (SerializeBytes.tls_serialize_bytes.post tls_vec.TlsByteVecU32.Insts.Tls_codecSerializeBytes.SizeInst
          tls_vec.TlsByteVecU32.Insts.Tls_codecSerializeBytes self_ res).holds ⌝ ⦄ := by
  unfold tls_vec.TlsByteVecU32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes
  apply partial_triple_of_ok
  intro r hr
  have hP := ok_of_partial_triple (tls_vec.TlsByteVecU32.serialize_bytes_bytes_partial self_) hr
  cases r with
  | Err e =>
    show (do let a ← SerializeBytes.tls_serialize_bytes.post tls_vec.TlsByteVecU32.Insts.Tls_codecSerializeBytes.SizeInst tls_vec.TlsByteVecU32.Insts.Tls_codecSerializeBytes self_ (core.result.Result.Err e); pure (a = true)).holds
    simp only [SerializeBytes.tls_serialize_bytes.post, core.result.Result.is_err]
    simp [RustM.holds]
    mvcgen
  | Ok out =>
    obtain ⟨hl, hb⟩ := hP out rfl
    show (do let a ← SerializeBytes.tls_serialize_bytes.post tls_vec.TlsByteVecU32.Insts.Tls_codecSerializeBytes.SizeInst tls_vec.TlsByteVecU32.Insts.Tls_codecSerializeBytes self_ (core.result.Result.Ok out); pure (a = true)).holds
    simp only [SerializeBytes.tls_serialize_bytes.post]
    mvcgen [core.result.Result.is_ok_and_spec, __6.ensures.closure.Insts.CoreOpsFunctionFnOnceTupleVecU8Bool.call_once,
      alloc.vec.Vec.len_spec, tls_vec.TlsByteVecU32.serialized_len_char]
    all_goals (simp only [core.result.Result.Ok.injEq] at *; subst_vars)
    · scalar_tac
    · simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      simp only [Slice.len_val, Slice.length]
      omega

theorem tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes.SizeInst tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  refine DeserializeBytes.fc_of_len _ _ _ ?_ (tls_vec.TlsByteVecU32.deserialize_suffix bytes)
  apply partial_triple_of_ok
  intro r hr
  unfold tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes at hr
  obtain ⟨r', hr', hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (tls_vec.TlsByteVecU32.deserialize_char bytes)
  rw [hr] at hr'
  have : r = r' := ok.inj hr'
  subst this
  cases r with
  | Err e =>
    show (do let a ← DeserializeBytes.post_len tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes.SizeInst tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes bytes (core.result.Result.Err e); pure (a = true)).holds
    simp only [DeserializeBytes.post_len, core.result.Result.is_err]
    simp [RustM.holds]
    mvcgen
  | Ok p =>
    have hl := hP p.1 p.2 rfl
    show (do let a ← DeserializeBytes.post_len tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes.SizeInst tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes bytes (core.result.Result.Ok p); pure (a = true)).holds
    simp only [DeserializeBytes.post_len]
    mvcgen [core.result.Result.is_ok_and_spec,
      DeserializeBytes.PostLen.call_once,
      tls_vec.TlsByteVecU32.serialized_len_char]
    · rename_i b h1 h2 t ht rM hM r2 hle hM2
      have htp := core.result.Result.Ok.inj ht
      subst htp
      have hb := bytes.property
      omega
    · rename_i b h1 h2 t ht rM hM r2 hle hM2 rl hrl r3 hsum
      have htp := core.result.Result.Ok.inj ht
      subst htp
      simp only [decide_eq_true_eq]
      apply UScalar.eq_of_val_eq
      subst hM; subst hM2
      simp only [Slice.len] at hsum ⊢
      scalar_tac
    · rename_i b h1 h2 t ht rM hM r2 hle hM2 rl hrl hov
      have htp := core.result.Result.Ok.inj ht
      subst htp
      exfalso
      subst hM; subst hM2
      simp only [Slice.len] at hov hle
      scalar_tac
    · rename_i b h1 h2 t ht rM hM r2 hle hM2
      have htp := core.result.Result.Ok.inj ht
      subst htp
      exfalso
      subst hM; subst hM2
      simp only [Slice.len] at hle
      scalar_tac

theorem tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes.SizeInst tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes bytes (tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness bytes)

/-! ### tls_vec: TlsVecU* -/

theorem tls_vec.TlsVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes DeserializeBytesInst) bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          (tls_vec.TlsVecU8.Insts.Tls_codecDeserializeBytes DeserializeBytesInst).SizeInst (tls_vec.TlsVecU8.Insts.Tls_codecDeserializeBytes DeserializeBytesInst) bytes
          res).holds ⌝ ⦄ := by
  exact tls_vec.TlsVecU8.trait_fc DeserializeBytesInst DeserializeBytesInstLawful bytes

theorem tls_vec.TlsVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsVecU8.Insts.Tls_codecDeserializeBytes DeserializeBytesInst).tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          (tls_vec.TlsVecU8.Insts.Tls_codecDeserializeBytes DeserializeBytesInst).SizeInst (tls_vec.TlsVecU8.Insts.Tls_codecDeserializeBytes DeserializeBytesInst) bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc (tls_vec.TlsVecU8.Insts.Tls_codecDeserializeBytes DeserializeBytesInst) bytes (tls_vec.TlsVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness DeserializeBytesInst DeserializeBytesInstLawful bytes)

theorem tls_vec.TlsVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes DeserializeBytesInst) bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          (tls_vec.TlsVecU16.Insts.Tls_codecDeserializeBytes DeserializeBytesInst).SizeInst (tls_vec.TlsVecU16.Insts.Tls_codecDeserializeBytes DeserializeBytesInst) bytes
          res).holds ⌝ ⦄ := by
  exact tls_vec.TlsVecU16.trait_fc DeserializeBytesInst DeserializeBytesInstLawful bytes

theorem tls_vec.TlsVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsVecU16.Insts.Tls_codecDeserializeBytes DeserializeBytesInst).tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          (tls_vec.TlsVecU16.Insts.Tls_codecDeserializeBytes DeserializeBytesInst).SizeInst (tls_vec.TlsVecU16.Insts.Tls_codecDeserializeBytes DeserializeBytesInst) bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc (tls_vec.TlsVecU16.Insts.Tls_codecDeserializeBytes DeserializeBytesInst) bytes (tls_vec.TlsVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness DeserializeBytesInst DeserializeBytesInstLawful bytes)

theorem tls_vec.TlsVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes DeserializeBytesInst) bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          (tls_vec.TlsVecU24.Insts.Tls_codecDeserializeBytes DeserializeBytesInst).SizeInst (tls_vec.TlsVecU24.Insts.Tls_codecDeserializeBytes DeserializeBytesInst) bytes
          res).holds ⌝ ⦄ := by
  exact tls_vec.TlsVecU24.trait_fc DeserializeBytesInst DeserializeBytesInstLawful bytes

theorem tls_vec.TlsVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsVecU24.Insts.Tls_codecDeserializeBytes DeserializeBytesInst).tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          (tls_vec.TlsVecU24.Insts.Tls_codecDeserializeBytes DeserializeBytesInst).SizeInst (tls_vec.TlsVecU24.Insts.Tls_codecDeserializeBytes DeserializeBytesInst) bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc (tls_vec.TlsVecU24.Insts.Tls_codecDeserializeBytes DeserializeBytesInst) bytes (tls_vec.TlsVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness DeserializeBytesInst DeserializeBytesInstLawful bytes)

theorem tls_vec.TlsVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes DeserializeBytesInst) bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          (tls_vec.TlsVecU32.Insts.Tls_codecDeserializeBytes DeserializeBytesInst).SizeInst (tls_vec.TlsVecU32.Insts.Tls_codecDeserializeBytes DeserializeBytesInst) bytes
          res).holds ⌝ ⦄ := by
  exact tls_vec.TlsVecU32.trait_fc DeserializeBytesInst DeserializeBytesInstLawful bytes

theorem tls_vec.TlsVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsVecU32.Insts.Tls_codecDeserializeBytes DeserializeBytesInst).tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          (tls_vec.TlsVecU32.Insts.Tls_codecDeserializeBytes DeserializeBytesInst).SizeInst (tls_vec.TlsVecU32.Insts.Tls_codecDeserializeBytes DeserializeBytesInst) bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc (tls_vec.TlsVecU32.Insts.Tls_codecDeserializeBytes DeserializeBytesInst) bytes (tls_vec.TlsVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness DeserializeBytesInst DeserializeBytesInstLawful bytes)

/-! ### tls_vec: SecretTlsVecU* -/

theorem tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeBytesInst :
  DeserializeBytes T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes zeroizeZeroizeInst DeserializeBytesInst) bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          (tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst).SizeInst (tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst) bytes
          res).holds ⌝ ⦄ := by
  exact tls_vec.SecretTlsVecU8.trait_fc DeserializeBytesInst zeroizeZeroizeInst DeserializeBytesInstLawful bytes

theorem tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeBytesInst :
  DeserializeBytes T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst).tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          (tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst).SizeInst (tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst) bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc (tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst) bytes (tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness zeroizeZeroizeInst DeserializeBytesInst zeroizeZeroizeInstLawful DeserializeBytesInstLawful bytes)

theorem tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeBytesInst :
  DeserializeBytes T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes zeroizeZeroizeInst DeserializeBytesInst) bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          (tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst).SizeInst (tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst) bytes
          res).holds ⌝ ⦄ := by
  exact tls_vec.SecretTlsVecU16.trait_fc DeserializeBytesInst zeroizeZeroizeInst DeserializeBytesInstLawful bytes

theorem tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeBytesInst :
  DeserializeBytes T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst).tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          (tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst).SizeInst (tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst) bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc (tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst) bytes (tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness zeroizeZeroizeInst DeserializeBytesInst zeroizeZeroizeInstLawful DeserializeBytesInstLawful bytes)

theorem tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeBytesInst :
  DeserializeBytes T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes zeroizeZeroizeInst DeserializeBytesInst) bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          (tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst).SizeInst (tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst) bytes
          res).holds ⌝ ⦄ := by
  exact tls_vec.SecretTlsVecU24.trait_fc DeserializeBytesInst zeroizeZeroizeInst DeserializeBytesInstLawful bytes

theorem tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeBytesInst :
  DeserializeBytes T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst).tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          (tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst).SizeInst (tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst) bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc (tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst) bytes (tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness zeroizeZeroizeInst DeserializeBytesInst zeroizeZeroizeInstLawful DeserializeBytesInstLawful bytes)

theorem tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeBytesInst :
  DeserializeBytes T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes zeroizeZeroizeInst DeserializeBytesInst) bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_bytes.post
          (tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst).SizeInst (tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst) bytes
          res).holds ⌝ ⦄ := by
  exact tls_vec.SecretTlsVecU32.trait_fc DeserializeBytesInst zeroizeZeroizeInst DeserializeBytesInstLawful bytes

theorem tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeBytesInst :
  DeserializeBytes T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst) (bytes : Slice Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst).tls_deserialize_exact_bytes bytes
    ⦃ ⇓? res =>
      ⌜ (DeserializeBytes.tls_deserialize_exact_bytes.post
          (tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst).SizeInst (tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst) bytes
          res).holds ⌝ ⦄ := by
  exact DeserializeBytes.exact_default_fc (tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst DeserializeBytesInst) bytes (tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness zeroizeZeroizeInst DeserializeBytesInst zeroizeZeroizeInstLawful DeserializeBytesInstLawful bytes)


/-! ## 2c. Per-impl `Lawful`: `Serialize` / `Deserialize` (`std` path)

Method fields of the `std` codec traits, one PF and one FC theorem per field; the `Size` parent from the `Size` impl's `Lawful` theorem (or a `…InstLawful` hypothesis). -/

/-! ### Arrays (arrays.rs) -/

theorem ArrayU8LEN.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness (LEN : Std.Usize) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (Array Std.U8 LEN)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (ArrayU8LEN.Insts.Tls_codecSerialize LEN).SizeInst
      (ArrayU8LEN.Insts.Tls_codecSerialize LEN) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => ArrayU8LEN.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (ArrayU8LEN.Insts.Tls_codecSerialize LEN).SizeInst (ArrayU8LEN.Insts.Tls_codecSerialize LEN) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total ((ArrayU8.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem ArrayU8LEN.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (LEN : Std.Usize) (self_ : (Array Std.U8 LEN)) :
  ⦃ ⌜ True ⌝ ⦄
    (ArrayU8LEN.Insts.Tls_codecSerialize LEN).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (ArrayU8LEN.Insts.Tls_codecSerialize LEN).SizeInst
          (ArrayU8LEN.Insts.Tls_codecSerialize LEN) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (SerSpec.detached (ArrayU8.serSpec self_) (⟨_, rfl⟩))

theorem ArrayU8LEN.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness (LEN : Std.Usize) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => ArrayU8LEN.Insts.Tls_codecDeserialize.tls_deserialize LEN allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          (ArrayU8LEN.Insts.Tls_codecDeserialize LEN).SizeInst (ArrayU8LEN.Insts.Tls_codecDeserialize LEN) bytes res).holds ⌝ ⦄ := by
  exact partial_of_total ((ArrayU8.deSpec LEN) _ allocioreadReadInst allocioreadReadInstLawful bytes)

theorem ArrayU8LEN.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness (LEN : Std.Usize) {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default (ArrayU8LEN.Insts.Tls_codecDeserialize LEN) coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post (ArrayU8LEN.Insts.Tls_codecDeserialize LEN).SizeInst
          (ArrayU8LEN.Insts.Tls_codecDeserialize LEN) coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (DeSpec.exact (ArrayU8.deSpec LEN) coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes)

/-! ### Option / tuples / PhantomData / Box (primitives.rs) -/

theorem core.option.Option.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (core.option.Option T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (core.option.Option.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (core.option.Option.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => core.option.Option.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (core.option.Option.Insts.Tls_codecSerialize SerializeInst).SizeInst (core.option.Option.Insts.Tls_codecSerialize SerializeInst) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (Option.ser_spec SerializeInstLawful coreiowriteWriteInst coreiowriteWriteInstLawful self_ writer hpre)

theorem core.option.Option.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (core.option.Option T)) :
  ⦃ ⌜ True ⌝ ⦄
    (core.option.Option.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (core.option.Option.Insts.Tls_codecSerialize SerializeInst).SizeInst
          (core.option.Option.Insts.Tls_codecSerialize SerializeInst) self_ res).holds ⌝ ⦄ := by
  obtain ⟨sz, hsz⟩ := Option.size_ok SerializeInstLawful.SizeInstLawful self_
  exact partial_of_total (Serialize.tls_serialize_detached.default_spec _ self_ sz hsz (fun w hpre => Option.ser_spec SerializeInstLawful _ StdIo.vec_lawful self_ w hpre))

theorem Shared0Option.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (core.option.Option T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Shared0Option.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (Shared0Option.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0Option.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (Shared0Option.Insts.Tls_codecSerialize SerializeInst).SizeInst (Shared0Option.Insts.Tls_codecSerialize SerializeInst) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total ((Shared0Option.serSpec SerializeInstLawful self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0Option.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (core.option.Option T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0Option.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (Shared0Option.Insts.Tls_codecSerialize SerializeInst).SizeInst
          (Shared0Option.Insts.Tls_codecSerialize SerializeInst) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (SerSpec.detached (Shared0Option.serSpec SerializeInstLawful self_) (Option.size_ok SerializeInstLawful.SizeInstLawful self_))

theorem core.option.Option.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => core.option.Option.Insts.Tls_codecDeserialize.tls_deserialize DeserializeInst allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          (core.option.Option.Insts.Tls_codecDeserialize DeserializeInst).SizeInst (core.option.Option.Insts.Tls_codecDeserialize DeserializeInst) bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (Option.de_spec DeserializeInstLawful allocioreadReadInst allocioreadReadInstLawful bytes)

theorem core.option.Option.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default (core.option.Option.Insts.Tls_codecDeserialize DeserializeInst) coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post (core.option.Option.Insts.Tls_codecDeserialize DeserializeInst).SizeInst
          (core.option.Option.Insts.Tls_codecDeserialize DeserializeInst) coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (Deserialize.tls_deserialize_exact.default_spec _ coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes (fun s => Option.de_spec DeserializeInstLawful _ StdIo.slice_lawful s))

theorem Pair.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness {T : Type _} {U : Type _} (DeserializeInst : Deserialize T) (DeserializeInst1
  : Deserialize U)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst)
  (DeserializeInst1Lawful : Deserialize.Lawful U DeserializeInst1) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => Pair.Insts.Tls_codecDeserialize.tls_deserialize DeserializeInst DeserializeInst1 allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          (Pair.Insts.Tls_codecDeserialize DeserializeInst DeserializeInst1).SizeInst (Pair.Insts.Tls_codecDeserialize DeserializeInst DeserializeInst1) bytes res).holds ⌝ ⦄ := by
  exact partial_of_total ((Pair.deSpec' DeserializeInstLawful DeserializeInst1Lawful) _ allocioreadReadInst allocioreadReadInstLawful bytes)

theorem Pair.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness {T : Type _} {U : Type _} (DeserializeInst : Deserialize T) (DeserializeInst1
  : Deserialize U)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst)
  (DeserializeInst1Lawful : Deserialize.Lawful U DeserializeInst1) {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default (Pair.Insts.Tls_codecDeserialize DeserializeInst DeserializeInst1) coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post (Pair.Insts.Tls_codecDeserialize DeserializeInst DeserializeInst1).SizeInst
          (Pair.Insts.Tls_codecDeserialize DeserializeInst DeserializeInst1) coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (DeSpec.exact (Pair.deSpec' DeserializeInstLawful DeserializeInst1Lawful) coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes)

theorem Pair.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} {U : Type _} (SerializeInst : Serialize T) (SerializeInst1 :
  Serialize U) (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (SerializeInst1Lawful : Serialize.Lawful U SerializeInst1) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (T × U)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Pair.Insts.Tls_codecSerialize SerializeInst SerializeInst1).SizeInst
      (Pair.Insts.Tls_codecSerialize SerializeInst SerializeInst1) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Pair.Insts.Tls_codecSerialize.tls_serialize SerializeInst SerializeInst1 coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (Pair.Insts.Tls_codecSerialize SerializeInst SerializeInst1).SizeInst (Pair.Insts.Tls_codecSerialize SerializeInst SerializeInst1) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total ((Pair.serSpec' SerializeInstLawful SerializeInst1Lawful self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Pair.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} {U : Type _} (SerializeInst : Serialize T) (SerializeInst1 :
  Serialize U) (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (SerializeInst1Lawful : Serialize.Lawful U SerializeInst1) (self_ : (T × U)) :
  ⦃ ⌜ True ⌝ ⦄
    (Pair.Insts.Tls_codecSerialize SerializeInst SerializeInst1).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (Pair.Insts.Tls_codecSerialize SerializeInst SerializeInst1).SizeInst
          (Pair.Insts.Tls_codecSerialize SerializeInst SerializeInst1) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (SerSpec.detached (Pair.serSpec' SerializeInstLawful SerializeInst1Lawful self_) (Pair.size_ex SerializeInstLawful SerializeInst1Lawful self_))

theorem TupleTUV.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness {T : Type _} {U : Type _} {V : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInst1 : Deserialize U) (DeserializeInst2 : Deserialize V)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst)
  (DeserializeInst1Lawful : Deserialize.Lawful U DeserializeInst1)
  (DeserializeInst2Lawful : Deserialize.Lawful V DeserializeInst2) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => TupleTUV.Insts.Tls_codecDeserialize.tls_deserialize DeserializeInst DeserializeInst1 DeserializeInst2 allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          (TupleTUV.Insts.Tls_codecDeserialize DeserializeInst DeserializeInst1 DeserializeInst2).SizeInst (TupleTUV.Insts.Tls_codecDeserialize DeserializeInst DeserializeInst1 DeserializeInst2) bytes res).holds ⌝ ⦄ := by
  exact partial_of_total ((Triple.deSpec' DeserializeInstLawful DeserializeInst1Lawful DeserializeInst2Lawful) _ allocioreadReadInst allocioreadReadInstLawful bytes)

theorem TupleTUV.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness {T : Type _} {U : Type _} {V : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInst1 : Deserialize U) (DeserializeInst2 : Deserialize V)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst)
  (DeserializeInst1Lawful : Deserialize.Lawful U DeserializeInst1)
  (DeserializeInst2Lawful : Deserialize.Lawful V DeserializeInst2) {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default (TupleTUV.Insts.Tls_codecDeserialize DeserializeInst DeserializeInst1 DeserializeInst2) coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post (TupleTUV.Insts.Tls_codecDeserialize DeserializeInst DeserializeInst1 DeserializeInst2).SizeInst
          (TupleTUV.Insts.Tls_codecDeserialize DeserializeInst DeserializeInst1 DeserializeInst2) coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (DeSpec.exact (Triple.deSpec' DeserializeInstLawful DeserializeInst1Lawful DeserializeInst2Lawful) coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes)

theorem TupleTUV.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} {U : Type _} {V : Type _} (SerializeInst : Serialize T)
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
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (TupleTUV.Insts.Tls_codecSerialize SerializeInst SerializeInst1 SerializeInst2).SizeInst (TupleTUV.Insts.Tls_codecSerialize SerializeInst SerializeInst1 SerializeInst2) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total ((Triple.serSpec' SerializeInstLawful SerializeInst1Lawful SerializeInst2Lawful self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem TupleTUV.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} {U : Type _} {V : Type _} (SerializeInst : Serialize T)
  (SerializeInst1 : Serialize U) (SerializeInst2 : Serialize V)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (SerializeInst1Lawful : Serialize.Lawful U SerializeInst1)
  (SerializeInst2Lawful : Serialize.Lawful V SerializeInst2) (self_ : (T × U × V)) :
  ⦃ ⌜ True ⌝ ⦄
    (TupleTUV.Insts.Tls_codecSerialize SerializeInst SerializeInst1 SerializeInst2).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (TupleTUV.Insts.Tls_codecSerialize SerializeInst SerializeInst1 SerializeInst2).SizeInst
          (TupleTUV.Insts.Tls_codecSerialize SerializeInst SerializeInst1 SerializeInst2) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (SerSpec.detached (Triple.serSpec' SerializeInstLawful SerializeInst1Lawful SerializeInst2Lawful self_) (Triple.size_ex SerializeInstLawful SerializeInst1Lawful SerializeInst2Lawful self_))

theorem Tuple.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => Tuple.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          Tuple.Insts.Tls_codecDeserialize.SizeInst Tuple.Insts.Tls_codecDeserialize bytes res).holds ⌝ ⦄ := by
  exact partial_of_total ((Unit.deSpec) _ allocioreadReadInst allocioreadReadInstLawful bytes)

theorem Tuple.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default Tuple.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post Tuple.Insts.Tls_codecDeserialize.SizeInst
          Tuple.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (DeSpec.exact (Unit.deSpec) coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes)

theorem Tuple.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : Unit) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Tuple.Insts.Tls_codecSerialize.SizeInst
      Tuple.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Tuple.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          Tuple.Insts.Tls_codecSerialize.SizeInst Tuple.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total ((Unit.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Tuple.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : Unit) :
  ⦃ ⌜ True ⌝ ⦄
    Tuple.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post Tuple.Insts.Tls_codecSerialize.SizeInst
          Tuple.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (SerSpec.detached (Unit.serSpec self_) (⟨_, rfl⟩))

theorem core.marker.PhantomData.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness (T : Type _) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => core.marker.PhantomData.Insts.Tls_codecDeserialize.tls_deserialize T allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          (core.marker.PhantomData.Insts.Tls_codecDeserialize T).SizeInst (core.marker.PhantomData.Insts.Tls_codecDeserialize T) bytes res).holds ⌝ ⦄ := by
  exact partial_of_total ((Phantom.deSpec T) _ allocioreadReadInst allocioreadReadInstLawful bytes)

theorem core.marker.PhantomData.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness (T : Type _) {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default (core.marker.PhantomData.Insts.Tls_codecDeserialize T) coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post (core.marker.PhantomData.Insts.Tls_codecDeserialize T).SizeInst
          (core.marker.PhantomData.Insts.Tls_codecDeserialize T) coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (DeSpec.exact (Phantom.deSpec T) coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes)

theorem core.marker.PhantomData.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness (T : Type _) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (core.marker.PhantomData T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (core.marker.PhantomData.Insts.Tls_codecSerialize T).SizeInst
      (core.marker.PhantomData.Insts.Tls_codecSerialize T) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => core.marker.PhantomData.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (core.marker.PhantomData.Insts.Tls_codecSerialize T).SizeInst (core.marker.PhantomData.Insts.Tls_codecSerialize T) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total ((Phantom.serSpec T self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem core.marker.PhantomData.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (T : Type _) (self_ : (core.marker.PhantomData T)) :
  ⦃ ⌜ True ⌝ ⦄
    (core.marker.PhantomData.Insts.Tls_codecSerialize T).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (core.marker.PhantomData.Insts.Tls_codecSerialize T).SizeInst
          (core.marker.PhantomData.Insts.Tls_codecSerialize T) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (SerSpec.detached (Phantom.serSpec T self_) (⟨_, rfl⟩))

theorem Box.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : T) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Box.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (Box.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Box.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (Box.Insts.Tls_codecSerialize SerializeInst).SizeInst (Box.Insts.Tls_codecSerialize SerializeInst) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total ((Box.serSpec SerializeInstLawful self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Box.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : T) :
  ⦃ ⌜ True ⌝ ⦄
    (Box.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (Box.Insts.Tls_codecSerialize SerializeInst).SizeInst
          (Box.Insts.Tls_codecSerialize SerializeInst) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (SerSpec.detached (Box.serSpec SerializeInstLawful self_) (Box.size_ex SerializeInstLawful self_))

theorem Box.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => Box.Insts.Tls_codecDeserialize.tls_deserialize DeserializeInst allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          (Box.Insts.Tls_codecDeserialize DeserializeInst).SizeInst (Box.Insts.Tls_codecDeserialize DeserializeInst) bytes res).holds ⌝ ⦄ := by
  exact partial_of_total ((Box.deSpec DeserializeInstLawful) _ allocioreadReadInst allocioreadReadInstLawful bytes)

theorem Box.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default (Box.Insts.Tls_codecDeserialize DeserializeInst) coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post (Box.Insts.Tls_codecDeserialize DeserializeInst).SizeInst
          (Box.Insts.Tls_codecDeserialize DeserializeInst) coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (DeSpec.exact (Box.deSpec DeserializeInstLawful) coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes)

/-! ### Integer primitives (primitives.rs) -/

theorem U8.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => U8.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          U8.Insts.Tls_codecDeserialize.SizeInst U8.Insts.Tls_codecDeserialize bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (U8.de_spec allocioreadReadInst allocioreadReadInstLawful bytes)

theorem U8.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default U8.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post U8.Insts.Tls_codecDeserialize.SizeInst
          U8.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (Deserialize.tls_deserialize_exact.default_spec U8.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes (fun s => U8.de_spec _ StdIo.slice_lawful s))

theorem U8.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : Std.U8) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst U8.Insts.Tls_codecSerialize.SizeInst
      U8.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => U8.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          U8.Insts.Tls_codecSerialize.SizeInst U8.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (U8.ser_spec coreiowriteWriteInst coreiowriteWriteInstLawful self_ writer hpre)

theorem U8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U8.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post U8.Insts.Tls_codecSerialize.SizeInst
          U8.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (Serialize.tls_serialize_detached.default_spec U8.Insts.Tls_codecSerialize self_ 1#usize rfl (fun w hpre => U8.ser_spec _ StdIo.vec_lawful self_ w hpre))

theorem Shared0U8.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : Std.U8) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0U8.Insts.Tls_codecSerialize.SizeInst
      Shared0U8.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0U8.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          Shared0U8.Insts.Tls_codecSerialize.SizeInst Shared0U8.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total ((Shared0U8.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0U8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0U8.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post Shared0U8.Insts.Tls_codecSerialize.SizeInst
          Shared0U8.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (SerSpec.detached (Shared0U8.serSpec self_) (⟨_, rfl⟩))

theorem U16.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => U16.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          U16.Insts.Tls_codecDeserialize.SizeInst U16.Insts.Tls_codecDeserialize bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (U16.de_spec allocioreadReadInst allocioreadReadInstLawful bytes)

theorem U16.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default U16.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post U16.Insts.Tls_codecDeserialize.SizeInst
          U16.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (Deserialize.tls_deserialize_exact.default_spec U16.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes (fun s => U16.de_spec _ StdIo.slice_lawful s))

theorem U16.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : Std.U16) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst U16.Insts.Tls_codecSerialize.SizeInst
      U16.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => U16.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          U16.Insts.Tls_codecSerialize.SizeInst U16.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (U16.ser_spec coreiowriteWriteInst coreiowriteWriteInstLawful self_ writer hpre)

theorem U16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : Std.U16) :
  ⦃ ⌜ True ⌝ ⦄
    U16.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post U16.Insts.Tls_codecSerialize.SizeInst
          U16.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (Serialize.tls_serialize_detached.default_spec U16.Insts.Tls_codecSerialize self_ 2#usize rfl (fun w hpre => U16.ser_spec _ StdIo.vec_lawful self_ w hpre))

theorem Shared0U16.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : Std.U16) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0U16.Insts.Tls_codecSerialize.SizeInst
      Shared0U16.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0U16.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          Shared0U16.Insts.Tls_codecSerialize.SizeInst Shared0U16.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total ((Shared0U16.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0U16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : Std.U16) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0U16.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post Shared0U16.Insts.Tls_codecSerialize.SizeInst
          Shared0U16.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (SerSpec.detached (Shared0U16.serSpec self_) (⟨_, rfl⟩))

theorem U24.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => U24.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          U24.Insts.Tls_codecDeserialize.SizeInst U24.Insts.Tls_codecDeserialize bytes res).holds ⌝ ⦄ := by
  exact partial_of_total ((U24.deSpec) _ allocioreadReadInst allocioreadReadInstLawful bytes)

theorem U24.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default U24.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post U24.Insts.Tls_codecDeserialize.SizeInst
          U24.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (DeSpec.exact (U24.deSpec) coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes)

theorem U24.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : U24) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst U24.Insts.Tls_codecSerialize.SizeInst
      U24.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => U24.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          U24.Insts.Tls_codecSerialize.SizeInst U24.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total ((U24.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem U24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : U24) :
  ⦃ ⌜ True ⌝ ⦄
    U24.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post U24.Insts.Tls_codecSerialize.SizeInst
          U24.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (SerSpec.detached (U24.serSpec self_) (⟨_, rfl⟩))

theorem Shared0U24.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : U24) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0U24.Insts.Tls_codecSerialize.SizeInst
      Shared0U24.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0U24.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          Shared0U24.Insts.Tls_codecSerialize.SizeInst Shared0U24.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total ((Shared0U24.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0U24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : U24) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0U24.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post Shared0U24.Insts.Tls_codecSerialize.SizeInst
          Shared0U24.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (SerSpec.detached (Shared0U24.serSpec self_) (⟨_, rfl⟩))

theorem U32.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => U32.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          U32.Insts.Tls_codecDeserialize.SizeInst U32.Insts.Tls_codecDeserialize bytes res).holds ⌝ ⦄ := by
  exact partial_of_total ((U32.deSpec) _ allocioreadReadInst allocioreadReadInstLawful bytes)

theorem U32.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default U32.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post U32.Insts.Tls_codecDeserialize.SizeInst
          U32.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (DeSpec.exact (U32.deSpec) coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes)

theorem U32.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : Std.U32) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst U32.Insts.Tls_codecSerialize.SizeInst
      U32.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => U32.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          U32.Insts.Tls_codecSerialize.SizeInst U32.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total ((U32.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem U32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : Std.U32) :
  ⦃ ⌜ True ⌝ ⦄
    U32.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post U32.Insts.Tls_codecSerialize.SizeInst
          U32.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (SerSpec.detached (U32.serSpec self_) (⟨_, rfl⟩))

theorem Shared0U32.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : Std.U32) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0U32.Insts.Tls_codecSerialize.SizeInst
      Shared0U32.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0U32.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          Shared0U32.Insts.Tls_codecSerialize.SizeInst Shared0U32.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total ((Shared0U32.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0U32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : Std.U32) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0U32.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post Shared0U32.Insts.Tls_codecSerialize.SizeInst
          Shared0U32.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (SerSpec.detached (Shared0U32.serSpec self_) (⟨_, rfl⟩))

theorem U64.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => U64.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          U64.Insts.Tls_codecDeserialize.SizeInst U64.Insts.Tls_codecDeserialize bytes res).holds ⌝ ⦄ := by
  exact partial_of_total ((U64.deSpec) _ allocioreadReadInst allocioreadReadInstLawful bytes)

theorem U64.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default U64.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post U64.Insts.Tls_codecDeserialize.SizeInst
          U64.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (DeSpec.exact (U64.deSpec) coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes)

theorem U64.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : Std.U64) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst U64.Insts.Tls_codecSerialize.SizeInst
      U64.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => U64.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          U64.Insts.Tls_codecSerialize.SizeInst U64.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total ((U64.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem U64.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : Std.U64) :
  ⦃ ⌜ True ⌝ ⦄
    U64.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post U64.Insts.Tls_codecSerialize.SizeInst
          U64.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (SerSpec.detached (U64.serSpec self_) (⟨_, rfl⟩))

theorem Shared0U64.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : Std.U64) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0U64.Insts.Tls_codecSerialize.SizeInst
      Shared0U64.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0U64.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          Shared0U64.Insts.Tls_codecSerialize.SizeInst Shared0U64.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total ((Shared0U64.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0U64.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : Std.U64) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0U64.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post Shared0U64.Insts.Tls_codecSerialize.SizeInst
          Shared0U64.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (SerSpec.detached (Shared0U64.serSpec self_) (⟨_, rfl⟩))

/-! ### quic_vec (VLBytes, ContentLength, Vec/Slice/Str/String) -/

theorem quic_vec.ContentLength.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => quic_vec.ContentLength.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          quic_vec.ContentLength.Insts.Tls_codecDeserialize.SizeInst quic_vec.ContentLength.Insts.Tls_codecDeserialize bytes res).holds ⌝ ⦄ := by
  exact partial_of_total ((ContentLength.deSpec) _ allocioreadReadInst allocioreadReadInstLawful bytes)

theorem quic_vec.ContentLength.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default quic_vec.ContentLength.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post quic_vec.ContentLength.Insts.Tls_codecDeserialize.SizeInst
          quic_vec.ContentLength.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (DeSpec.exact (ContentLength.deSpec) coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes)

theorem quic_vec.ContentLength.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : quic_vec.ContentLength) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst quic_vec.ContentLength.Insts.Tls_codecSerialize.SizeInst
      quic_vec.ContentLength.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => quic_vec.ContentLength.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          quic_vec.ContentLength.Insts.Tls_codecSerialize.SizeInst quic_vec.ContentLength.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total ((ContentLength.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem quic_vec.ContentLength.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : quic_vec.ContentLength) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.ContentLength.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post quic_vec.ContentLength.Insts.Tls_codecSerialize.SizeInst
          quic_vec.ContentLength.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (SerSpec.detached (ContentLength.serSpec self_) (ContentLength.size_ex self_))

theorem alloc.vec.Vec.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => alloc.vec.Vec.Insts.Tls_codecDeserialize.tls_deserialize DeserializeInst allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          (alloc.vec.Vec.Insts.Tls_codecDeserialize DeserializeInst).SizeInst (alloc.vec.Vec.Insts.Tls_codecDeserialize DeserializeInst) bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (Vec.de_spec DeserializeInstLawful allocioreadReadInst allocioreadReadInstLawful bytes)

theorem alloc.vec.Vec.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default (alloc.vec.Vec.Insts.Tls_codecDeserialize DeserializeInst) coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post (alloc.vec.Vec.Insts.Tls_codecDeserialize DeserializeInst).SizeInst
          (alloc.vec.Vec.Insts.Tls_codecDeserialize DeserializeInst) coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (Deserialize.tls_deserialize_exact.default_spec _ coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes (fun s => Vec.de_spec DeserializeInstLawful _ StdIo.slice_lawful s))

theorem alloc.vec.Vec.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T) (corefmtDebugInst : core.fmt.Debug
  T) (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (corefmtDebugInstLawful : core.fmt.Debug.Lawful T corefmtDebugInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (alloc.vec.Vec T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (alloc.vec.Vec.Insts.Tls_codecSerialize SerializeInst corefmtDebugInst).SizeInst
      (alloc.vec.Vec.Insts.Tls_codecSerialize SerializeInst corefmtDebugInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => alloc.vec.Vec.Insts.Tls_codecSerialize.tls_serialize SerializeInst corefmtDebugInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (alloc.vec.Vec.Insts.Tls_codecSerialize SerializeInst corefmtDebugInst).SizeInst (alloc.vec.Vec.Insts.Tls_codecSerialize SerializeInst corefmtDebugInst) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (Vec.ser_spec write_length_runs corefmtDebugInst SerializeInstLawful coreiowriteWriteInst coreiowriteWriteInstLawful self_ writer hpre)

theorem alloc.vec.Vec.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T) (corefmtDebugInst : core.fmt.Debug
  T) (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (corefmtDebugInstLawful : core.fmt.Debug.Lawful T corefmtDebugInst) (self_ : (alloc.vec.Vec T)) :
  ⦃ ⌜ True ⌝ ⦄
    (alloc.vec.Vec.Insts.Tls_codecSerialize SerializeInst corefmtDebugInst).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (alloc.vec.Vec.Insts.Tls_codecSerialize SerializeInst corefmtDebugInst).SizeInst
          (alloc.vec.Vec.Insts.Tls_codecSerialize SerializeInst corefmtDebugInst) self_ res).holds ⌝ ⦄ := by
  obtain ⟨sz, hsz, -⟩ := Aeneas.Std.triple_iff_exists_ok.mp (alloc.vec.Vec.size_rel SerializeInst.SizeInst SerializeInstLawful.SizeInstLawful self_)
  exact partial_of_total (Serialize.tls_serialize_detached.default_spec _ self_ sz hsz (fun w hpre => Vec.ser_spec write_length_runs corefmtDebugInst SerializeInstLawful _ StdIo.vec_lawful self_ w hpre))

theorem Shared0Slice.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T) (corefmtDebugInst : core.fmt.Debug
  T) (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (corefmtDebugInstLawful : core.fmt.Debug.Lawful T corefmtDebugInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (Slice T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Shared0Slice.Insts.Tls_codecSerialize SerializeInst corefmtDebugInst).SizeInst
      (Shared0Slice.Insts.Tls_codecSerialize SerializeInst corefmtDebugInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0Slice.Insts.Tls_codecSerialize.tls_serialize SerializeInst corefmtDebugInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (Shared0Slice.Insts.Tls_codecSerialize SerializeInst corefmtDebugInst).SizeInst (Shared0Slice.Insts.Tls_codecSerialize SerializeInst corefmtDebugInst) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total ((Shared0Slice.serSpec corefmtDebugInst SerializeInstLawful self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0Slice.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T) (corefmtDebugInst : core.fmt.Debug
  T) (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (corefmtDebugInstLawful : core.fmt.Debug.Lawful T corefmtDebugInst) (self_ : (Slice T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0Slice.Insts.Tls_codecSerialize SerializeInst corefmtDebugInst).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (Shared0Slice.Insts.Tls_codecSerialize SerializeInst corefmtDebugInst).SizeInst
          (Shared0Slice.Insts.Tls_codecSerialize SerializeInst corefmtDebugInst) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (SerSpec.detached (Shared0Slice.serSpec corefmtDebugInst SerializeInstLawful self_) (Shared0Slice.size_ex SerializeInstLawful self_))

theorem quic_vec.VLBytes.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : quic_vec.VLBytes) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst quic_vec.VLBytes.Insts.Tls_codecSerialize.SizeInst
      quic_vec.VLBytes.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => quic_vec.VLBytes.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          quic_vec.VLBytes.Insts.Tls_codecSerialize.SizeInst quic_vec.VLBytes.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (VLBytes.ser_spec coreiowriteWriteInst coreiowriteWriteInstLawful self_ writer hpre)

theorem quic_vec.VLBytes.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLBytes.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post quic_vec.VLBytes.Insts.Tls_codecSerialize.SizeInst
          quic_vec.VLBytes.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (VLBytes.detached_spec self_)

theorem Shared0VLBytes.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : quic_vec.VLBytes) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0VLBytes.Insts.Tls_codecSerialize.SizeInst
      Shared0VLBytes.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0VLBytes.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          Shared0VLBytes.Insts.Tls_codecSerialize.SizeInst Shared0VLBytes.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total ((Shared0VLBytes.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0VLBytes.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0VLBytes.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post Shared0VLBytes.Insts.Tls_codecSerialize.SizeInst
          Shared0VLBytes.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (SerSpec.detached (Shared0VLBytes.serSpec self_) (VLBytes.size_ex self_))

theorem quic_vec.VLBytes.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => quic_vec.VLBytes.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          quic_vec.VLBytes.Insts.Tls_codecDeserialize.SizeInst quic_vec.VLBytes.Insts.Tls_codecDeserialize bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (VLBytes.de_spec allocioreadReadInst allocioreadReadInstLawful bytes)

theorem quic_vec.VLBytes.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default quic_vec.VLBytes.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post quic_vec.VLBytes.Insts.Tls_codecDeserialize.SizeInst
          quic_vec.VLBytes.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (VLBytes.exact_spec coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes)

theorem quic_vec.VLByteVec.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : quic_vec.VLByteVec) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst quic_vec.VLByteVec.Insts.Tls_codecSerialize.SizeInst
      quic_vec.VLByteVec.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => quic_vec.VLByteVec.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          quic_vec.VLByteVec.Insts.Tls_codecSerialize.SizeInst quic_vec.VLByteVec.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total ((VLByteVec.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem quic_vec.VLByteVec.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : quic_vec.VLByteVec) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLByteVec.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post quic_vec.VLByteVec.Insts.Tls_codecSerialize.SizeInst
          quic_vec.VLByteVec.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (SerSpec.detached (VLByteVec.serSpec self_) (VLByteVec.size_ex self_))

theorem Shared0VLByteVec.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : quic_vec.VLByteVec) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0VLByteVec.Insts.Tls_codecSerialize.SizeInst
      Shared0VLByteVec.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0VLByteVec.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          Shared0VLByteVec.Insts.Tls_codecSerialize.SizeInst Shared0VLByteVec.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total ((Shared0VLByteVec.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0VLByteVec.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : quic_vec.VLByteVec) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0VLByteVec.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post Shared0VLByteVec.Insts.Tls_codecSerialize.SizeInst
          Shared0VLByteVec.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (SerSpec.detached (Shared0VLByteVec.serSpec self_) (VLByteVec.size_ex self_))

theorem quic_vec.VLByteVec.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => quic_vec.VLByteVec.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          quic_vec.VLByteVec.Insts.Tls_codecDeserialize.SizeInst quic_vec.VLByteVec.Insts.Tls_codecDeserialize bytes res).holds ⌝ ⦄ := by
  exact partial_of_total ((VLByteVec.deSpec) _ allocioreadReadInst allocioreadReadInstLawful bytes)

theorem quic_vec.VLByteVec.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default quic_vec.VLByteVec.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post quic_vec.VLByteVec.Insts.Tls_codecDeserialize.SizeInst
          quic_vec.VLByteVec.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (DeSpec.exact (VLByteVec.deSpec) coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes)

theorem Shared0VLByteSlice.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : quic_vec.VLByteSlice) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0VLByteSlice.Insts.Tls_codecSerialize.SizeInst
      Shared0VLByteSlice.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0VLByteSlice.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          Shared0VLByteSlice.Insts.Tls_codecSerialize.SizeInst Shared0VLByteSlice.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total ((Shared0VLByteSlice.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0VLByteSlice.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : quic_vec.VLByteSlice) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0VLByteSlice.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post Shared0VLByteSlice.Insts.Tls_codecSerialize.SizeInst
          Shared0VLByteSlice.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (SerSpec.detached (Shared0VLByteSlice.serSpec self_) (VLByteSlice.size_ex self_))

theorem quic_vec.VLByteSlice.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : quic_vec.VLByteSlice) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst quic_vec.VLByteSlice.Insts.Tls_codecSerialize.SizeInst
      quic_vec.VLByteSlice.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => quic_vec.VLByteSlice.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          quic_vec.VLByteSlice.Insts.Tls_codecSerialize.SizeInst quic_vec.VLByteSlice.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total ((VLByteSlice.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem quic_vec.VLByteSlice.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : quic_vec.VLByteSlice) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLByteSlice.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post quic_vec.VLByteSlice.Insts.Tls_codecSerialize.SizeInst
          quic_vec.VLByteSlice.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (SerSpec.detached (VLByteSlice.serSpec self_) (VLByteSlice.size_ex self_))

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : quic_vec.secret_bytes.SecretVLBytes) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSerialize.SizeInst
      quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSerialize.SizeInst quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total ((SecretVLBytes.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : quic_vec.secret_bytes.SecretVLBytes) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSerialize.SizeInst
          quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (SerSpec.detached (SecretVLBytes.serSpec self_) (VLBytes.size_ex self_))

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserialize.SizeInst quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserialize bytes res).holds ⌝ ⦄ := by
  exact partial_of_total ((SecretVLBytes.deSpec) _ allocioreadReadInst allocioreadReadInstLawful bytes)

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserialize.SizeInst
          quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (DeSpec.exact (SecretVLBytes.deSpec) coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes)

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : quic_vec.secret_byte_vec.SecretVLByteVec) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecSerialize.SizeInst
      quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecSerialize.SizeInst quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total ((SecretVLByteVec.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : quic_vec.secret_byte_vec.SecretVLByteVec) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecSerialize.SizeInst
          quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (SerSpec.detached (SecretVLByteVec.serSpec self_) (VLByteVec.size_ex self_))

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserialize.SizeInst quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserialize bytes res).holds ⌝ ⦄ := by
  exact partial_of_total ((SecretVLByteVec.deSpec) _ allocioreadReadInst allocioreadReadInstLawful bytes)

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserialize.SizeInst
          quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (DeSpec.exact (SecretVLByteVec.deSpec) coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes)

theorem alloc.string.String.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : alloc.string.String) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst alloc.string.String.Insts.Tls_codecSerialize.SizeInst
      alloc.string.String.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => alloc.string.String.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          alloc.string.String.Insts.Tls_codecSerialize.SizeInst alloc.string.String.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total ((String.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem alloc.string.String.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : alloc.string.String) :
  ⦃ ⌜ True ⌝ ⦄
    alloc.string.String.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post alloc.string.String.Insts.Tls_codecSerialize.SizeInst
          alloc.string.String.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (SerSpec.detached (String.serSpec self_) (String.size_ex self_))

theorem Str.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : Str) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Str.Insts.Tls_codecSerialize.SizeInst
      Str.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Str.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          Str.Insts.Tls_codecSerialize.SizeInst Str.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total ((Str.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Str.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : Str) :
  ⦃ ⌜ True ⌝ ⦄
    Str.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post Str.Insts.Tls_codecSerialize.SizeInst
          Str.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (SerSpec.detached (Str.serSpec self_) (Str.size_ex self_))

theorem Shared0Str.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : Str) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0Str.Insts.Tls_codecSerialize.SizeInst
      Shared0Str.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0Str.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          Shared0Str.Insts.Tls_codecSerialize.SizeInst Shared0Str.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total ((Shared0Str.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0Str.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : Str) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0Str.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post Shared0Str.Insts.Tls_codecSerialize.SizeInst
          Shared0Str.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (SerSpec.detached (Shared0Str.serSpec self_) (Shared0Str.size_ex self_))

theorem alloc.string.String.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => alloc.string.String.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          alloc.string.String.Insts.Tls_codecDeserialize.SizeInst alloc.string.String.Insts.Tls_codecDeserialize bytes res).holds ⌝ ⦄ := by
  exact partial_of_total ((String.deSpec) _ allocioreadReadInst allocioreadReadInstLawful bytes)

theorem alloc.string.String.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default alloc.string.String.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post alloc.string.String.Insts.Tls_codecDeserialize.SizeInst
          alloc.string.String.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (DeSpec.exact (String.deSpec) coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes)

/-! ### tls_vec: TlsVecU* -/

theorem tls_vec.TlsVecU8.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsVecU8 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (tls_vec.TlsVecU8.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (tls_vec.TlsVecU8.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsVecU8.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (tls_vec.TlsVecU8.Insts.Tls_codecSerialize SerializeInst).SizeInst (tls_vec.TlsVecU8.Insts.Tls_codecSerialize SerializeInst) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (tls_vec.TlsVecU8.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem tls_vec.TlsVecU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsVecU8 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsVecU8.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (tls_vec.TlsVecU8.Insts.Tls_codecSerialize SerializeInst).SizeInst
          (tls_vec.TlsVecU8.Insts.Tls_codecSerialize SerializeInst) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.TlsVecU8.serDetached SerializeInstLawful self_)

theorem Shared0TlsVecU8.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsVecU8 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Shared0TlsVecU8.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (Shared0TlsVecU8.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsVecU8.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (Shared0TlsVecU8.Insts.Tls_codecSerialize SerializeInst).SizeInst (Shared0TlsVecU8.Insts.Tls_codecSerialize SerializeInst) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (Shared0TlsVecU8.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0TlsVecU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsVecU8 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0TlsVecU8.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (Shared0TlsVecU8.Insts.Tls_codecSerialize SerializeInst).SizeInst
          (Shared0TlsVecU8.Insts.Tls_codecSerialize SerializeInst) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (Shared0TlsVecU8.serDetached SerializeInstLawful self_)

theorem tls_vec.TlsVecU8.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => tls_vec.TlsVecU8.Insts.Tls_codecDeserialize.tls_deserialize DeserializeInst allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          (tls_vec.TlsVecU8.Insts.Tls_codecDeserialize DeserializeInst).SizeInst (tls_vec.TlsVecU8.Insts.Tls_codecDeserialize DeserializeInst) bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.TlsVecU8.deSpec DeserializeInstLawful _ allocioreadReadInst allocioreadReadInstLawful bytes)

theorem tls_vec.TlsVecU8.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default (tls_vec.TlsVecU8.Insts.Tls_codecDeserialize DeserializeInst) coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post (tls_vec.TlsVecU8.Insts.Tls_codecDeserialize DeserializeInst).SizeInst
          (tls_vec.TlsVecU8.Insts.Tls_codecDeserialize DeserializeInst) coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total ((tls_vec.TlsVecU8.deSpec DeserializeInstLawful).exact coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes)

theorem tls_vec.TlsVecU16.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsVecU16 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (tls_vec.TlsVecU16.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (tls_vec.TlsVecU16.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsVecU16.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (tls_vec.TlsVecU16.Insts.Tls_codecSerialize SerializeInst).SizeInst (tls_vec.TlsVecU16.Insts.Tls_codecSerialize SerializeInst) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (tls_vec.TlsVecU16.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem tls_vec.TlsVecU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsVecU16 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsVecU16.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (tls_vec.TlsVecU16.Insts.Tls_codecSerialize SerializeInst).SizeInst
          (tls_vec.TlsVecU16.Insts.Tls_codecSerialize SerializeInst) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.TlsVecU16.serDetached SerializeInstLawful self_)

theorem Shared0TlsVecU16.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsVecU16 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Shared0TlsVecU16.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (Shared0TlsVecU16.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsVecU16.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (Shared0TlsVecU16.Insts.Tls_codecSerialize SerializeInst).SizeInst (Shared0TlsVecU16.Insts.Tls_codecSerialize SerializeInst) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (Shared0TlsVecU16.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0TlsVecU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsVecU16 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0TlsVecU16.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (Shared0TlsVecU16.Insts.Tls_codecSerialize SerializeInst).SizeInst
          (Shared0TlsVecU16.Insts.Tls_codecSerialize SerializeInst) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (Shared0TlsVecU16.serDetached SerializeInstLawful self_)

theorem tls_vec.TlsVecU16.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => tls_vec.TlsVecU16.Insts.Tls_codecDeserialize.tls_deserialize DeserializeInst allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          (tls_vec.TlsVecU16.Insts.Tls_codecDeserialize DeserializeInst).SizeInst (tls_vec.TlsVecU16.Insts.Tls_codecDeserialize DeserializeInst) bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.TlsVecU16.deSpec DeserializeInstLawful _ allocioreadReadInst allocioreadReadInstLawful bytes)

theorem tls_vec.TlsVecU16.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default (tls_vec.TlsVecU16.Insts.Tls_codecDeserialize DeserializeInst) coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post (tls_vec.TlsVecU16.Insts.Tls_codecDeserialize DeserializeInst).SizeInst
          (tls_vec.TlsVecU16.Insts.Tls_codecDeserialize DeserializeInst) coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total ((tls_vec.TlsVecU16.deSpec DeserializeInstLawful).exact coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes)

theorem tls_vec.TlsVecU24.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsVecU24 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (tls_vec.TlsVecU24.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (tls_vec.TlsVecU24.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsVecU24.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (tls_vec.TlsVecU24.Insts.Tls_codecSerialize SerializeInst).SizeInst (tls_vec.TlsVecU24.Insts.Tls_codecSerialize SerializeInst) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (tls_vec.TlsVecU24.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem tls_vec.TlsVecU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsVecU24 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsVecU24.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (tls_vec.TlsVecU24.Insts.Tls_codecSerialize SerializeInst).SizeInst
          (tls_vec.TlsVecU24.Insts.Tls_codecSerialize SerializeInst) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.TlsVecU24.serDetached SerializeInstLawful self_)

theorem Shared0TlsVecU24.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsVecU24 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Shared0TlsVecU24.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (Shared0TlsVecU24.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsVecU24.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (Shared0TlsVecU24.Insts.Tls_codecSerialize SerializeInst).SizeInst (Shared0TlsVecU24.Insts.Tls_codecSerialize SerializeInst) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (Shared0TlsVecU24.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0TlsVecU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsVecU24 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0TlsVecU24.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (Shared0TlsVecU24.Insts.Tls_codecSerialize SerializeInst).SizeInst
          (Shared0TlsVecU24.Insts.Tls_codecSerialize SerializeInst) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (Shared0TlsVecU24.serDetached SerializeInstLawful self_)

theorem tls_vec.TlsVecU24.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => tls_vec.TlsVecU24.Insts.Tls_codecDeserialize.tls_deserialize DeserializeInst allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          (tls_vec.TlsVecU24.Insts.Tls_codecDeserialize DeserializeInst).SizeInst (tls_vec.TlsVecU24.Insts.Tls_codecDeserialize DeserializeInst) bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.TlsVecU24.deSpec DeserializeInstLawful _ allocioreadReadInst allocioreadReadInstLawful bytes)

theorem tls_vec.TlsVecU24.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default (tls_vec.TlsVecU24.Insts.Tls_codecDeserialize DeserializeInst) coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post (tls_vec.TlsVecU24.Insts.Tls_codecDeserialize DeserializeInst).SizeInst
          (tls_vec.TlsVecU24.Insts.Tls_codecDeserialize DeserializeInst) coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total ((tls_vec.TlsVecU24.deSpec DeserializeInstLawful).exact coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes)

theorem tls_vec.TlsVecU32.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsVecU32 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (tls_vec.TlsVecU32.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (tls_vec.TlsVecU32.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsVecU32.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (tls_vec.TlsVecU32.Insts.Tls_codecSerialize SerializeInst).SizeInst (tls_vec.TlsVecU32.Insts.Tls_codecSerialize SerializeInst) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (tls_vec.TlsVecU32.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem tls_vec.TlsVecU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsVecU32 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsVecU32.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (tls_vec.TlsVecU32.Insts.Tls_codecSerialize SerializeInst).SizeInst
          (tls_vec.TlsVecU32.Insts.Tls_codecSerialize SerializeInst) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.TlsVecU32.serDetached SerializeInstLawful self_)

theorem Shared0TlsVecU32.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsVecU32 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Shared0TlsVecU32.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (Shared0TlsVecU32.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsVecU32.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (Shared0TlsVecU32.Insts.Tls_codecSerialize SerializeInst).SizeInst (Shared0TlsVecU32.Insts.Tls_codecSerialize SerializeInst) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (Shared0TlsVecU32.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0TlsVecU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsVecU32 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0TlsVecU32.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (Shared0TlsVecU32.Insts.Tls_codecSerialize SerializeInst).SizeInst
          (Shared0TlsVecU32.Insts.Tls_codecSerialize SerializeInst) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (Shared0TlsVecU32.serDetached SerializeInstLawful self_)

theorem tls_vec.TlsVecU32.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => tls_vec.TlsVecU32.Insts.Tls_codecDeserialize.tls_deserialize DeserializeInst allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          (tls_vec.TlsVecU32.Insts.Tls_codecDeserialize DeserializeInst).SizeInst (tls_vec.TlsVecU32.Insts.Tls_codecDeserialize DeserializeInst) bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.TlsVecU32.deSpec DeserializeInstLawful _ allocioreadReadInst allocioreadReadInstLawful bytes)

theorem tls_vec.TlsVecU32.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default (tls_vec.TlsVecU32.Insts.Tls_codecDeserialize DeserializeInst) coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post (tls_vec.TlsVecU32.Insts.Tls_codecDeserialize DeserializeInst).SizeInst
          (tls_vec.TlsVecU32.Insts.Tls_codecDeserialize DeserializeInst) coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total ((tls_vec.TlsVecU32.deSpec DeserializeInstLawful).exact coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes)

/-! ### tls_vec: TlsByteVecU* -/

theorem tls_vec.TlsByteVecU8.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteVecU8) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst tls_vec.TlsByteVecU8.Insts.Tls_codecSerialize.SizeInst
      tls_vec.TlsByteVecU8.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsByteVecU8.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          tls_vec.TlsByteVecU8.Insts.Tls_codecSerialize.SizeInst tls_vec.TlsByteVecU8.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (tls_vec.TlsByteVecU8.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem tls_vec.TlsByteVecU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU8.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post tls_vec.TlsByteVecU8.Insts.Tls_codecSerialize.SizeInst
          tls_vec.TlsByteVecU8.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.TlsByteVecU8.serDetached self_)

theorem Shared0TlsByteVecU8.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteVecU8) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0TlsByteVecU8.Insts.Tls_codecSerialize.SizeInst
      Shared0TlsByteVecU8.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsByteVecU8.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          Shared0TlsByteVecU8.Insts.Tls_codecSerialize.SizeInst Shared0TlsByteVecU8.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (Shared0TlsByteVecU8.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0TlsByteVecU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0TlsByteVecU8.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post Shared0TlsByteVecU8.Insts.Tls_codecSerialize.SizeInst
          Shared0TlsByteVecU8.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (Shared0TlsByteVecU8.serDetached self_)

theorem tls_vec.TlsByteVecU8.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => tls_vec.TlsByteVecU8.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          tls_vec.TlsByteVecU8.Insts.Tls_codecDeserialize.SizeInst tls_vec.TlsByteVecU8.Insts.Tls_codecDeserialize bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.TlsByteVecU8.deSpec _ allocioreadReadInst allocioreadReadInstLawful bytes)

theorem tls_vec.TlsByteVecU8.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default tls_vec.TlsByteVecU8.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post tls_vec.TlsByteVecU8.Insts.Tls_codecDeserialize.SizeInst
          tls_vec.TlsByteVecU8.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total ((tls_vec.TlsByteVecU8.deSpec).exact coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes)

theorem tls_vec.TlsByteVecU16.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteVecU16) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst tls_vec.TlsByteVecU16.Insts.Tls_codecSerialize.SizeInst
      tls_vec.TlsByteVecU16.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsByteVecU16.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          tls_vec.TlsByteVecU16.Insts.Tls_codecSerialize.SizeInst tls_vec.TlsByteVecU16.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (tls_vec.TlsByteVecU16.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem tls_vec.TlsByteVecU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU16.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post tls_vec.TlsByteVecU16.Insts.Tls_codecSerialize.SizeInst
          tls_vec.TlsByteVecU16.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.TlsByteVecU16.serDetached self_)

theorem Shared0TlsByteVecU16.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteVecU16) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0TlsByteVecU16.Insts.Tls_codecSerialize.SizeInst
      Shared0TlsByteVecU16.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsByteVecU16.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          Shared0TlsByteVecU16.Insts.Tls_codecSerialize.SizeInst Shared0TlsByteVecU16.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (Shared0TlsByteVecU16.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0TlsByteVecU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0TlsByteVecU16.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post Shared0TlsByteVecU16.Insts.Tls_codecSerialize.SizeInst
          Shared0TlsByteVecU16.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (Shared0TlsByteVecU16.serDetached self_)

theorem tls_vec.TlsByteVecU16.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => tls_vec.TlsByteVecU16.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          tls_vec.TlsByteVecU16.Insts.Tls_codecDeserialize.SizeInst tls_vec.TlsByteVecU16.Insts.Tls_codecDeserialize bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.TlsByteVecU16.deSpec _ allocioreadReadInst allocioreadReadInstLawful bytes)

theorem tls_vec.TlsByteVecU16.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default tls_vec.TlsByteVecU16.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post tls_vec.TlsByteVecU16.Insts.Tls_codecDeserialize.SizeInst
          tls_vec.TlsByteVecU16.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total ((tls_vec.TlsByteVecU16.deSpec).exact coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes)

theorem tls_vec.TlsByteVecU24.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteVecU24) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst tls_vec.TlsByteVecU24.Insts.Tls_codecSerialize.SizeInst
      tls_vec.TlsByteVecU24.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsByteVecU24.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          tls_vec.TlsByteVecU24.Insts.Tls_codecSerialize.SizeInst tls_vec.TlsByteVecU24.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (tls_vec.TlsByteVecU24.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem tls_vec.TlsByteVecU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU24.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post tls_vec.TlsByteVecU24.Insts.Tls_codecSerialize.SizeInst
          tls_vec.TlsByteVecU24.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.TlsByteVecU24.serDetached self_)

theorem Shared0TlsByteVecU24.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteVecU24) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0TlsByteVecU24.Insts.Tls_codecSerialize.SizeInst
      Shared0TlsByteVecU24.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsByteVecU24.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          Shared0TlsByteVecU24.Insts.Tls_codecSerialize.SizeInst Shared0TlsByteVecU24.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (Shared0TlsByteVecU24.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0TlsByteVecU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0TlsByteVecU24.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post Shared0TlsByteVecU24.Insts.Tls_codecSerialize.SizeInst
          Shared0TlsByteVecU24.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (Shared0TlsByteVecU24.serDetached self_)

theorem tls_vec.TlsByteVecU24.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => tls_vec.TlsByteVecU24.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          tls_vec.TlsByteVecU24.Insts.Tls_codecDeserialize.SizeInst tls_vec.TlsByteVecU24.Insts.Tls_codecDeserialize bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.TlsByteVecU24.deSpec _ allocioreadReadInst allocioreadReadInstLawful bytes)

theorem tls_vec.TlsByteVecU24.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default tls_vec.TlsByteVecU24.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post tls_vec.TlsByteVecU24.Insts.Tls_codecDeserialize.SizeInst
          tls_vec.TlsByteVecU24.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total ((tls_vec.TlsByteVecU24.deSpec).exact coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes)

theorem tls_vec.TlsByteVecU32.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteVecU32) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst tls_vec.TlsByteVecU32.Insts.Tls_codecSerialize.SizeInst
      tls_vec.TlsByteVecU32.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsByteVecU32.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          tls_vec.TlsByteVecU32.Insts.Tls_codecSerialize.SizeInst tls_vec.TlsByteVecU32.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (tls_vec.TlsByteVecU32.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem tls_vec.TlsByteVecU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU32.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post tls_vec.TlsByteVecU32.Insts.Tls_codecSerialize.SizeInst
          tls_vec.TlsByteVecU32.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.TlsByteVecU32.serDetached self_)

theorem Shared0TlsByteVecU32.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteVecU32) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0TlsByteVecU32.Insts.Tls_codecSerialize.SizeInst
      Shared0TlsByteVecU32.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsByteVecU32.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          Shared0TlsByteVecU32.Insts.Tls_codecSerialize.SizeInst Shared0TlsByteVecU32.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (Shared0TlsByteVecU32.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0TlsByteVecU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0TlsByteVecU32.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post Shared0TlsByteVecU32.Insts.Tls_codecSerialize.SizeInst
          Shared0TlsByteVecU32.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (Shared0TlsByteVecU32.serDetached self_)

theorem tls_vec.TlsByteVecU32.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => tls_vec.TlsByteVecU32.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          tls_vec.TlsByteVecU32.Insts.Tls_codecDeserialize.SizeInst tls_vec.TlsByteVecU32.Insts.Tls_codecDeserialize bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.TlsByteVecU32.deSpec _ allocioreadReadInst allocioreadReadInstLawful bytes)

theorem tls_vec.TlsByteVecU32.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default tls_vec.TlsByteVecU32.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post tls_vec.TlsByteVecU32.Insts.Tls_codecDeserialize.SizeInst
          tls_vec.TlsByteVecU32.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total ((tls_vec.TlsByteVecU32.deSpec).exact coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes)

/-! ### tls_vec: SecretTlsVecU* -/

theorem tls_vec.SecretTlsVecU8.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.SecretTlsVecU8 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (tls_vec.SecretTlsVecU8.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst
      (tls_vec.SecretTlsVecU8.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.SecretTlsVecU8.Insts.Tls_codecSerialize.tls_serialize zeroizeZeroizeInst SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (tls_vec.SecretTlsVecU8.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst (tls_vec.SecretTlsVecU8.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (tls_vec.SecretTlsVecU8.serSpec zeroizeZeroizeInst SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem tls_vec.SecretTlsVecU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.SecretTlsVecU8 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.SecretTlsVecU8.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (tls_vec.SecretTlsVecU8.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst
          (tls_vec.SecretTlsVecU8.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.SecretTlsVecU8.serDetached zeroizeZeroizeInst SerializeInstLawful self_)

theorem Shared0SecretTlsVecU8.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.SecretTlsVecU8 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Shared0SecretTlsVecU8.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst
      (Shared0SecretTlsVecU8.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0SecretTlsVecU8.Insts.Tls_codecSerialize.tls_serialize zeroizeZeroizeInst SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (Shared0SecretTlsVecU8.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst (Shared0SecretTlsVecU8.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (Shared0SecretTlsVecU8.serSpec zeroizeZeroizeInst SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0SecretTlsVecU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.SecretTlsVecU8 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0SecretTlsVecU8.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (Shared0SecretTlsVecU8.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst
          (Shared0SecretTlsVecU8.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (Shared0SecretTlsVecU8.serDetached zeroizeZeroizeInst SerializeInstLawful self_)

theorem tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeInst :
  Deserialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserialize.tls_deserialize zeroizeZeroizeInst DeserializeInst allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          (tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserialize zeroizeZeroizeInst DeserializeInst).SizeInst (tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserialize zeroizeZeroizeInst DeserializeInst) bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.SecretTlsVecU8.deSpec zeroizeZeroizeInst DeserializeInstLawful _ allocioreadReadInst allocioreadReadInstLawful bytes)

theorem tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeInst :
  Deserialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default (tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserialize zeroizeZeroizeInst DeserializeInst) coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post (tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserialize zeroizeZeroizeInst DeserializeInst).SizeInst
          (tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserialize zeroizeZeroizeInst DeserializeInst) coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total ((tls_vec.SecretTlsVecU8.deSpec zeroizeZeroizeInst DeserializeInstLawful).exact coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes)

theorem tls_vec.SecretTlsVecU16.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.SecretTlsVecU16 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (tls_vec.SecretTlsVecU16.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst
      (tls_vec.SecretTlsVecU16.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.SecretTlsVecU16.Insts.Tls_codecSerialize.tls_serialize zeroizeZeroizeInst SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (tls_vec.SecretTlsVecU16.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst (tls_vec.SecretTlsVecU16.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (tls_vec.SecretTlsVecU16.serSpec zeroizeZeroizeInst SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem tls_vec.SecretTlsVecU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.SecretTlsVecU16 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.SecretTlsVecU16.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (tls_vec.SecretTlsVecU16.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst
          (tls_vec.SecretTlsVecU16.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.SecretTlsVecU16.serDetached zeroizeZeroizeInst SerializeInstLawful self_)

theorem Shared0SecretTlsVecU16.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.SecretTlsVecU16 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Shared0SecretTlsVecU16.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst
      (Shared0SecretTlsVecU16.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0SecretTlsVecU16.Insts.Tls_codecSerialize.tls_serialize zeroizeZeroizeInst SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (Shared0SecretTlsVecU16.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst (Shared0SecretTlsVecU16.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (Shared0SecretTlsVecU16.serSpec zeroizeZeroizeInst SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0SecretTlsVecU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.SecretTlsVecU16 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0SecretTlsVecU16.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (Shared0SecretTlsVecU16.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst
          (Shared0SecretTlsVecU16.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (Shared0SecretTlsVecU16.serDetached zeroizeZeroizeInst SerializeInstLawful self_)

theorem tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeInst :
  Deserialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserialize.tls_deserialize zeroizeZeroizeInst DeserializeInst allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          (tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserialize zeroizeZeroizeInst DeserializeInst).SizeInst (tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserialize zeroizeZeroizeInst DeserializeInst) bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.SecretTlsVecU16.deSpec zeroizeZeroizeInst DeserializeInstLawful _ allocioreadReadInst allocioreadReadInstLawful bytes)

theorem tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeInst :
  Deserialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default (tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserialize zeroizeZeroizeInst DeserializeInst) coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post (tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserialize zeroizeZeroizeInst DeserializeInst).SizeInst
          (tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserialize zeroizeZeroizeInst DeserializeInst) coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total ((tls_vec.SecretTlsVecU16.deSpec zeroizeZeroizeInst DeserializeInstLawful).exact coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes)

theorem tls_vec.SecretTlsVecU24.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.SecretTlsVecU24 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (tls_vec.SecretTlsVecU24.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst
      (tls_vec.SecretTlsVecU24.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.SecretTlsVecU24.Insts.Tls_codecSerialize.tls_serialize zeroizeZeroizeInst SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (tls_vec.SecretTlsVecU24.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst (tls_vec.SecretTlsVecU24.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (tls_vec.SecretTlsVecU24.serSpec zeroizeZeroizeInst SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem tls_vec.SecretTlsVecU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.SecretTlsVecU24 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.SecretTlsVecU24.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (tls_vec.SecretTlsVecU24.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst
          (tls_vec.SecretTlsVecU24.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.SecretTlsVecU24.serDetached zeroizeZeroizeInst SerializeInstLawful self_)

theorem Shared0SecretTlsVecU24.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.SecretTlsVecU24 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Shared0SecretTlsVecU24.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst
      (Shared0SecretTlsVecU24.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0SecretTlsVecU24.Insts.Tls_codecSerialize.tls_serialize zeroizeZeroizeInst SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (Shared0SecretTlsVecU24.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst (Shared0SecretTlsVecU24.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (Shared0SecretTlsVecU24.serSpec zeroizeZeroizeInst SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0SecretTlsVecU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.SecretTlsVecU24 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0SecretTlsVecU24.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (Shared0SecretTlsVecU24.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst
          (Shared0SecretTlsVecU24.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (Shared0SecretTlsVecU24.serDetached zeroizeZeroizeInst SerializeInstLawful self_)

theorem tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeInst :
  Deserialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserialize.tls_deserialize zeroizeZeroizeInst DeserializeInst allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          (tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserialize zeroizeZeroizeInst DeserializeInst).SizeInst (tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserialize zeroizeZeroizeInst DeserializeInst) bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.SecretTlsVecU24.deSpec zeroizeZeroizeInst DeserializeInstLawful _ allocioreadReadInst allocioreadReadInstLawful bytes)

theorem tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeInst :
  Deserialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default (tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserialize zeroizeZeroizeInst DeserializeInst) coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post (tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserialize zeroizeZeroizeInst DeserializeInst).SizeInst
          (tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserialize zeroizeZeroizeInst DeserializeInst) coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total ((tls_vec.SecretTlsVecU24.deSpec zeroizeZeroizeInst DeserializeInstLawful).exact coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes)

theorem tls_vec.SecretTlsVecU32.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.SecretTlsVecU32 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (tls_vec.SecretTlsVecU32.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst
      (tls_vec.SecretTlsVecU32.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.SecretTlsVecU32.Insts.Tls_codecSerialize.tls_serialize zeroizeZeroizeInst SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (tls_vec.SecretTlsVecU32.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst (tls_vec.SecretTlsVecU32.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (tls_vec.SecretTlsVecU32.serSpec zeroizeZeroizeInst SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem tls_vec.SecretTlsVecU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.SecretTlsVecU32 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.SecretTlsVecU32.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (tls_vec.SecretTlsVecU32.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst
          (tls_vec.SecretTlsVecU32.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.SecretTlsVecU32.serDetached zeroizeZeroizeInst SerializeInstLawful self_)

theorem Shared0SecretTlsVecU32.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.SecretTlsVecU32 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Shared0SecretTlsVecU32.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst
      (Shared0SecretTlsVecU32.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0SecretTlsVecU32.Insts.Tls_codecSerialize.tls_serialize zeroizeZeroizeInst SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (Shared0SecretTlsVecU32.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst (Shared0SecretTlsVecU32.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (Shared0SecretTlsVecU32.serSpec zeroizeZeroizeInst SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0SecretTlsVecU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.SecretTlsVecU32 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0SecretTlsVecU32.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (Shared0SecretTlsVecU32.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst).SizeInst
          (Shared0SecretTlsVecU32.Insts.Tls_codecSerialize zeroizeZeroizeInst SerializeInst) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (Shared0SecretTlsVecU32.serDetached zeroizeZeroizeInst SerializeInstLawful self_)

theorem tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeInst :
  Deserialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserialize.tls_deserialize zeroizeZeroizeInst DeserializeInst allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          (tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserialize zeroizeZeroizeInst DeserializeInst).SizeInst (tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserialize zeroizeZeroizeInst DeserializeInst) bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.SecretTlsVecU32.deSpec zeroizeZeroizeInst DeserializeInstLawful _ allocioreadReadInst allocioreadReadInstLawful bytes)

theorem tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeInst :
  Deserialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default (tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserialize zeroizeZeroizeInst DeserializeInst) coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post (tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserialize zeroizeZeroizeInst DeserializeInst).SizeInst
          (tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserialize zeroizeZeroizeInst DeserializeInst) coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total ((tls_vec.SecretTlsVecU32.deSpec zeroizeZeroizeInst DeserializeInstLawful).exact coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes)

/-! ### tls_vec: TlsByteSliceU* -/

theorem Shared0TlsByteSliceU8.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteSliceU8) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0TlsByteSliceU8.Insts.Tls_codecSerialize.SizeInst
      Shared0TlsByteSliceU8.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsByteSliceU8.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          Shared0TlsByteSliceU8.Insts.Tls_codecSerialize.SizeInst Shared0TlsByteSliceU8.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (Shared0TlsByteSliceU8.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0TlsByteSliceU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : tls_vec.TlsByteSliceU8) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0TlsByteSliceU8.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post Shared0TlsByteSliceU8.Insts.Tls_codecSerialize.SizeInst
          Shared0TlsByteSliceU8.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (Shared0TlsByteSliceU8.serDetached self_)

theorem tls_vec.TlsByteSliceU8.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteSliceU8) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst tls_vec.TlsByteSliceU8.Insts.Tls_codecSerialize.SizeInst
      tls_vec.TlsByteSliceU8.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsByteSliceU8.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          tls_vec.TlsByteSliceU8.Insts.Tls_codecSerialize.SizeInst tls_vec.TlsByteSliceU8.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (tls_vec.TlsByteSliceU8.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem tls_vec.TlsByteSliceU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : tls_vec.TlsByteSliceU8) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteSliceU8.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post tls_vec.TlsByteSliceU8.Insts.Tls_codecSerialize.SizeInst
          tls_vec.TlsByteSliceU8.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.TlsByteSliceU8.serDetached self_)

theorem Shared0TlsByteSliceU16.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteSliceU16) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0TlsByteSliceU16.Insts.Tls_codecSerialize.SizeInst
      Shared0TlsByteSliceU16.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsByteSliceU16.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          Shared0TlsByteSliceU16.Insts.Tls_codecSerialize.SizeInst Shared0TlsByteSliceU16.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (Shared0TlsByteSliceU16.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0TlsByteSliceU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : tls_vec.TlsByteSliceU16) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0TlsByteSliceU16.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post Shared0TlsByteSliceU16.Insts.Tls_codecSerialize.SizeInst
          Shared0TlsByteSliceU16.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (Shared0TlsByteSliceU16.serDetached self_)

theorem tls_vec.TlsByteSliceU16.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteSliceU16) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst tls_vec.TlsByteSliceU16.Insts.Tls_codecSerialize.SizeInst
      tls_vec.TlsByteSliceU16.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsByteSliceU16.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          tls_vec.TlsByteSliceU16.Insts.Tls_codecSerialize.SizeInst tls_vec.TlsByteSliceU16.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (tls_vec.TlsByteSliceU16.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem tls_vec.TlsByteSliceU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : tls_vec.TlsByteSliceU16) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteSliceU16.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post tls_vec.TlsByteSliceU16.Insts.Tls_codecSerialize.SizeInst
          tls_vec.TlsByteSliceU16.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.TlsByteSliceU16.serDetached self_)

theorem Shared0TlsByteSliceU24.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteSliceU24) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0TlsByteSliceU24.Insts.Tls_codecSerialize.SizeInst
      Shared0TlsByteSliceU24.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsByteSliceU24.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          Shared0TlsByteSliceU24.Insts.Tls_codecSerialize.SizeInst Shared0TlsByteSliceU24.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (Shared0TlsByteSliceU24.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0TlsByteSliceU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : tls_vec.TlsByteSliceU24) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0TlsByteSliceU24.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post Shared0TlsByteSliceU24.Insts.Tls_codecSerialize.SizeInst
          Shared0TlsByteSliceU24.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (Shared0TlsByteSliceU24.serDetached self_)

theorem tls_vec.TlsByteSliceU24.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteSliceU24) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst tls_vec.TlsByteSliceU24.Insts.Tls_codecSerialize.SizeInst
      tls_vec.TlsByteSliceU24.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsByteSliceU24.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          tls_vec.TlsByteSliceU24.Insts.Tls_codecSerialize.SizeInst tls_vec.TlsByteSliceU24.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (tls_vec.TlsByteSliceU24.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem tls_vec.TlsByteSliceU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : tls_vec.TlsByteSliceU24) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteSliceU24.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post tls_vec.TlsByteSliceU24.Insts.Tls_codecSerialize.SizeInst
          tls_vec.TlsByteSliceU24.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.TlsByteSliceU24.serDetached self_)

theorem Shared0TlsByteSliceU32.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteSliceU32) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst Shared0TlsByteSliceU32.Insts.Tls_codecSerialize.SizeInst
      Shared0TlsByteSliceU32.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsByteSliceU32.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          Shared0TlsByteSliceU32.Insts.Tls_codecSerialize.SizeInst Shared0TlsByteSliceU32.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (Shared0TlsByteSliceU32.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0TlsByteSliceU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : tls_vec.TlsByteSliceU32) :
  ⦃ ⌜ True ⌝ ⦄
    Shared0TlsByteSliceU32.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post Shared0TlsByteSliceU32.Insts.Tls_codecSerialize.SizeInst
          Shared0TlsByteSliceU32.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (Shared0TlsByteSliceU32.serDetached self_)

theorem tls_vec.TlsByteSliceU32.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : tls_vec.TlsByteSliceU32) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst tls_vec.TlsByteSliceU32.Insts.Tls_codecSerialize.SizeInst
      tls_vec.TlsByteSliceU32.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsByteSliceU32.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          tls_vec.TlsByteSliceU32.Insts.Tls_codecSerialize.SizeInst tls_vec.TlsByteSliceU32.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (tls_vec.TlsByteSliceU32.serSpec self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem tls_vec.TlsByteSliceU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : tls_vec.TlsByteSliceU32) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteSliceU32.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post tls_vec.TlsByteSliceU32.Insts.Tls_codecSerialize.SizeInst
          tls_vec.TlsByteSliceU32.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.TlsByteSliceU32.serDetached self_)

/-! ### tls_vec: TlsSliceU* -/

theorem Shared0TlsSliceU8.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsSliceU8 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Shared0TlsSliceU8.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (Shared0TlsSliceU8.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsSliceU8.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (Shared0TlsSliceU8.Insts.Tls_codecSerialize SerializeInst).SizeInst (Shared0TlsSliceU8.Insts.Tls_codecSerialize SerializeInst) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (Shared0TlsSliceU8.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0TlsSliceU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsSliceU8 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0TlsSliceU8.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (Shared0TlsSliceU8.Insts.Tls_codecSerialize SerializeInst).SizeInst
          (Shared0TlsSliceU8.Insts.Tls_codecSerialize SerializeInst) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (Shared0TlsSliceU8.serDetached SerializeInstLawful self_)

theorem tls_vec.TlsSliceU8.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsSliceU8 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (tls_vec.TlsSliceU8.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (tls_vec.TlsSliceU8.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsSliceU8.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (tls_vec.TlsSliceU8.Insts.Tls_codecSerialize SerializeInst).SizeInst (tls_vec.TlsSliceU8.Insts.Tls_codecSerialize SerializeInst) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (tls_vec.TlsSliceU8.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem tls_vec.TlsSliceU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsSliceU8 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsSliceU8.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (tls_vec.TlsSliceU8.Insts.Tls_codecSerialize SerializeInst).SizeInst
          (tls_vec.TlsSliceU8.Insts.Tls_codecSerialize SerializeInst) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.TlsSliceU8.serDetached SerializeInstLawful self_)

theorem Shared0TlsSliceU16.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsSliceU16 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Shared0TlsSliceU16.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (Shared0TlsSliceU16.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsSliceU16.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (Shared0TlsSliceU16.Insts.Tls_codecSerialize SerializeInst).SizeInst (Shared0TlsSliceU16.Insts.Tls_codecSerialize SerializeInst) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (Shared0TlsSliceU16.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0TlsSliceU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsSliceU16 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0TlsSliceU16.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (Shared0TlsSliceU16.Insts.Tls_codecSerialize SerializeInst).SizeInst
          (Shared0TlsSliceU16.Insts.Tls_codecSerialize SerializeInst) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (Shared0TlsSliceU16.serDetached SerializeInstLawful self_)

theorem tls_vec.TlsSliceU16.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsSliceU16 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (tls_vec.TlsSliceU16.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (tls_vec.TlsSliceU16.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsSliceU16.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (tls_vec.TlsSliceU16.Insts.Tls_codecSerialize SerializeInst).SizeInst (tls_vec.TlsSliceU16.Insts.Tls_codecSerialize SerializeInst) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (tls_vec.TlsSliceU16.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem tls_vec.TlsSliceU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsSliceU16 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsSliceU16.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (tls_vec.TlsSliceU16.Insts.Tls_codecSerialize SerializeInst).SizeInst
          (tls_vec.TlsSliceU16.Insts.Tls_codecSerialize SerializeInst) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.TlsSliceU16.serDetached SerializeInstLawful self_)

theorem Shared0TlsSliceU24.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsSliceU24 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Shared0TlsSliceU24.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (Shared0TlsSliceU24.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsSliceU24.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (Shared0TlsSliceU24.Insts.Tls_codecSerialize SerializeInst).SizeInst (Shared0TlsSliceU24.Insts.Tls_codecSerialize SerializeInst) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (Shared0TlsSliceU24.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0TlsSliceU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsSliceU24 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0TlsSliceU24.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (Shared0TlsSliceU24.Insts.Tls_codecSerialize SerializeInst).SizeInst
          (Shared0TlsSliceU24.Insts.Tls_codecSerialize SerializeInst) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (Shared0TlsSliceU24.serDetached SerializeInstLawful self_)

theorem tls_vec.TlsSliceU24.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsSliceU24 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (tls_vec.TlsSliceU24.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (tls_vec.TlsSliceU24.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsSliceU24.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (tls_vec.TlsSliceU24.Insts.Tls_codecSerialize SerializeInst).SizeInst (tls_vec.TlsSliceU24.Insts.Tls_codecSerialize SerializeInst) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (tls_vec.TlsSliceU24.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem tls_vec.TlsSliceU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsSliceU24 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsSliceU24.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (tls_vec.TlsSliceU24.Insts.Tls_codecSerialize SerializeInst).SizeInst
          (tls_vec.TlsSliceU24.Insts.Tls_codecSerialize SerializeInst) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.TlsSliceU24.serDetached SerializeInstLawful self_)

theorem Shared0TlsSliceU32.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsSliceU32 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (Shared0TlsSliceU32.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (Shared0TlsSliceU32.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => Shared0TlsSliceU32.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (Shared0TlsSliceU32.Insts.Tls_codecSerialize SerializeInst).SizeInst (Shared0TlsSliceU32.Insts.Tls_codecSerialize SerializeInst) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (Shared0TlsSliceU32.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem Shared0TlsSliceU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsSliceU32 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (Shared0TlsSliceU32.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (Shared0TlsSliceU32.Insts.Tls_codecSerialize SerializeInst).SizeInst
          (Shared0TlsSliceU32.Insts.Tls_codecSerialize SerializeInst) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (Shared0TlsSliceU32.serDetached SerializeInstLawful self_)

theorem tls_vec.TlsSliceU32.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : (tls_vec.TlsSliceU32 T)) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst (tls_vec.TlsSliceU32.Insts.Tls_codecSerialize SerializeInst).SizeInst
      (tls_vec.TlsSliceU32.Insts.Tls_codecSerialize SerializeInst) self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => tls_vec.TlsSliceU32.Insts.Tls_codecSerialize.tls_serialize SerializeInst coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          (tls_vec.TlsSliceU32.Insts.Tls_codecSerialize SerializeInst).SizeInst (tls_vec.TlsSliceU32.Insts.Tls_codecSerialize SerializeInst) self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (tls_vec.TlsSliceU32.serSpec SerializeInstLawful self_ _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem tls_vec.TlsSliceU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) (self_ : (tls_vec.TlsSliceU32 T)) :
  ⦃ ⌜ True ⌝ ⦄
    (tls_vec.TlsSliceU32.Insts.Tls_codecSerialize SerializeInst).tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post (tls_vec.TlsSliceU32.Insts.Tls_codecSerialize SerializeInst).SizeInst
          (tls_vec.TlsSliceU32.Insts.Tls_codecSerialize SerializeInst) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (tls_vec.TlsSliceU32.serDetached SerializeInstLawful self_)

/-! ### varint -/

theorem varint.TlsVarInt.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (bytes : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => varint.TlsVarInt.Insts.Tls_codecDeserialize.tls_deserialize allocioreadReadInst) allocioreadReadInst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize.post allocioreadReadInst
          varint.TlsVarInt.Insts.Tls_codecDeserialize.SizeInst varint.TlsVarInt.Insts.Tls_codecDeserialize bytes res).holds ⌝ ⦄ := by
  exact partial_of_total ((varint.deSpec) _ allocioreadReadInst allocioreadReadInstLawful bytes)

theorem varint.TlsVarInt.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness {T1 : Type}
    (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8))
    (coreconvertAsRefPSliceU8InstLawful : core.convert.AsRef.Lawful T1 (Slice
      Std.U8) coreconvertAsRefPSliceU8Inst) (bytes : T1) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {T1 : Type} (coreconvertAsRefPSliceU8Inst : core.convert.AsRef T1 (Slice Std.U8)) => Deserialize.tls_deserialize_exact.default varint.TlsVarInt.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst) coreconvertAsRefPSliceU8Inst bytes
    ⦃ ⇓? res =>
      ⌜ (Deserialize.tls_deserialize_exact.post varint.TlsVarInt.Insts.Tls_codecDeserialize.SizeInst
          varint.TlsVarInt.Insts.Tls_codecDeserialize coreconvertAsRefPSliceU8Inst bytes res).holds ⌝ ⦄ := by
  exact partial_of_total (DeSpec.exact (varint.deSpec) coreconvertAsRefPSliceU8Inst coreconvertAsRefPSliceU8InstLawful bytes)

theorem varint.TlsVarInt.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness {W : Type} (coreiowriteWriteInst : core.io.write.Write W)
    (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
      coreiowriteWriteInst) (self_ : varint.TlsVarInt) (writer : W) :
  (Serialize.tls_serialize.pre coreiowriteWriteInst varint.TlsVarInt.Insts.Tls_codecSerialize.SizeInst
      varint.TlsVarInt.Insts.Tls_codecSerialize self_ writer).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {W : Type} (coreiowriteWriteInst : core.io.write.Write W) => varint.TlsVarInt.Insts.Tls_codecSerialize.tls_serialize coreiowriteWriteInst) coreiowriteWriteInst self_ writer
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize.post coreiowriteWriteInst
          varint.TlsVarInt.Insts.Tls_codecSerialize.SizeInst varint.TlsVarInt.Insts.Tls_codecSerialize self_ writer res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total ((varint.serSpec self_) _ coreiowriteWriteInst coreiowriteWriteInstLawful writer hpre)

theorem varint.TlsVarInt.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness (self_ : varint.TlsVarInt) :
  ⦃ ⌜ True ⌝ ⦄
    varint.TlsVarInt.Insts.Tls_codecSerialize.tls_serialize_detached self_
    ⦃ ⇓? res =>
      ⌜ (Serialize.tls_serialize_detached.post varint.TlsVarInt.Insts.Tls_codecSerialize.SizeInst
          varint.TlsVarInt.Insts.Tls_codecSerialize self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (SerSpec.detached (varint.serSpec self_) (ContentLength.size_ex self_))


/-! ## 2d. Per-impl `Lawful`: core / third-party traits

Structures of `Assumptions/MissingCoreModels.lean`: no-failure fields (`Clone`, `PartialEq`, `From`, `TryFrom`, `Default`, `Borrow`, `AsRef`) and `Eq.eq_spec` (`eq` decides `=`); the other core traits have no field. -/

/-! ### core.cmp.PartialEq -/

theorem Error.Insts.CoreCmpPartialEqError.eq_spec.functional_correctness (x : Error) (y : Error) :
  ⦃ ⌜ True ⌝ ⦄ Error.Insts.CoreCmpPartialEqError.eq x y ⦃ ⇓? r => ⌜ r = true ↔ HEq x y ⌝ ⦄ := by
  simp only [heq_iff_eq]
  mvcgen [Error.Insts.CoreCmpPartialEqError.eq, alloc.string.String.Insts.CoreCmpPartialEqString.eq_spec]
  all_goals try (subst_vars; simp_all (config := { zetaDelta := true }) [Error.read_discriminant])
  all_goals first | (rintro rfl; simp_all) | (cases y <;> simp_all)

theorem U24.Insts.CoreCmpPartialEqU24.eq_spec.functional_correctness (x : U24) (y : U24) :
  ⦃ ⌜ True ⌝ ⦄ U24.Insts.CoreCmpPartialEqU24.eq x y ⦃ ⇓? r => ⌜ r = true ↔ HEq x y ⌝ ⦄ := by
  simp only [heq_iff_eq]
  have h := U24_eq_spec x y
  mvcgen [h]
  intro hr
  rw [hr]
  simp [Slice.eq_iff, Std.Array.eq_iff]

theorem U24OverflowError.Insts.CoreCmpPartialEqU24OverflowError.eq_spec.functional_correctness (x : U24OverflowError) (y : U24OverflowError) :
  ⦃ ⌜ True ⌝ ⦄ U24OverflowError.Insts.CoreCmpPartialEqU24OverflowError.eq x y ⦃ ⇓? r => ⌜ r = true ↔ HEq x y ⌝ ⦄ := by
  simp only [heq_iff_eq]
  mvcgen [U24OverflowError.Insts.CoreCmpPartialEqU24OverflowError.eq]

theorem quic_vec.VLBytes.Insts.CoreCmpPartialEqVLBytes.eq_spec.functional_correctness (x : quic_vec.VLBytes) (y : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.VLBytes.Insts.CoreCmpPartialEqVLBytes.eq x y ⦃ ⇓? r => ⌜ r = true ↔ HEq x y ⌝ ⦄ := by
  simp only [heq_iff_eq]
  mvcgen [quic_vec.VLBytes.Insts.CoreCmpPartialEqVLBytes.eq]
  rintro rfl
  cases x
  cases y
  simp [Slice.eq_iff, Std.Array.eq_iff]

theorem quic_vec.VLByteVec.Insts.CoreCmpPartialEqVLByteVec.eq_spec.functional_correctness (x : quic_vec.VLByteVec) (y : quic_vec.VLByteVec) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.VLByteVec.Insts.CoreCmpPartialEqVLByteVec.eq x y ⦃ ⇓? r => ⌜ r = true ↔ HEq x y ⌝ ⦄ := by
  simp only [heq_iff_eq]
  mvcgen [quic_vec.VLByteVec.Insts.CoreCmpPartialEqVLByteVec.eq]
  rintro rfl
  cases x
  cases y
  simp [Slice.eq_iff, Std.Array.eq_iff]

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.CoreCmpPartialEqSecretVLBytes.eq_spec.functional_correctness (x : quic_vec.secret_bytes.SecretVLBytes) (y : quic_vec.secret_bytes.SecretVLBytes) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.secret_bytes.SecretVLBytes.Insts.CoreCmpPartialEqSecretVLBytes.eq x y ⦃ ⇓? r => ⌜ r = true ↔ HEq x y ⌝ ⦄ := by
  exact quic_vec.VLBytes.Insts.CoreCmpPartialEqVLBytes.eq_spec.functional_correctness x y

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreCmpPartialEqSecretVLByteVec.eq_spec.functional_correctness (x : quic_vec.secret_byte_vec.SecretVLByteVec) (y : quic_vec.secret_byte_vec.SecretVLByteVec) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreCmpPartialEqSecretVLByteVec.eq x y ⦃ ⇓? r => ⌜ r = true ↔ HEq x y ⌝ ⦄ := by
  exact quic_vec.VLByteVec.Insts.CoreCmpPartialEqVLByteVec.eq_spec.functional_correctness x y

theorem varint.TlsVarInt.Insts.CoreCmpPartialEqTlsVarInt.eq_spec.functional_correctness (x : varint.TlsVarInt) (y : varint.TlsVarInt) :
  ⦃ ⌜ True ⌝ ⦄ varint.TlsVarInt.Insts.CoreCmpPartialEqTlsVarInt.eq x y ⦃ ⇓? r => ⌜ r = true ↔ HEq x y ⌝ ⦄ := by
  simp only [heq_iff_eq]
  mvcgen [varint.TlsVarInt.Insts.CoreCmpPartialEqTlsVarInt.eq]
  simp

theorem tls_vec.TlsByteVecU8.Insts.CoreCmpPartialEqTlsByteVecU8.eq_spec.functional_correctness (x : tls_vec.TlsByteVecU8) (y : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU8.Insts.CoreCmpPartialEqTlsByteVecU8.eq x y ⦃ ⇓? r => ⌜ r = true ↔ HEq x y ⌝ ⦄ := by
  simp only [heq_iff_eq]
  mvcgen [tls_vec.TlsByteVecU8.Insts.CoreCmpPartialEqTlsByteVecU8.eq]
  rintro rfl
  cases x
  cases y
  simp [Slice.eq_iff, Std.Array.eq_iff]

theorem tls_vec.TlsByteVecU16.Insts.CoreCmpPartialEqTlsByteVecU16.eq_spec.functional_correctness (x : tls_vec.TlsByteVecU16) (y : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU16.Insts.CoreCmpPartialEqTlsByteVecU16.eq x y ⦃ ⇓? r => ⌜ r = true ↔ HEq x y ⌝ ⦄ := by
  simp only [heq_iff_eq]
  mvcgen [tls_vec.TlsByteVecU16.Insts.CoreCmpPartialEqTlsByteVecU16.eq]
  rintro rfl
  cases x
  cases y
  simp [Slice.eq_iff, Std.Array.eq_iff]

theorem tls_vec.TlsByteVecU24.Insts.CoreCmpPartialEqTlsByteVecU24.eq_spec.functional_correctness (x : tls_vec.TlsByteVecU24) (y : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU24.Insts.CoreCmpPartialEqTlsByteVecU24.eq x y ⦃ ⇓? r => ⌜ r = true ↔ HEq x y ⌝ ⦄ := by
  simp only [heq_iff_eq]
  mvcgen [tls_vec.TlsByteVecU24.Insts.CoreCmpPartialEqTlsByteVecU24.eq]
  rintro rfl
  cases x
  cases y
  simp [Slice.eq_iff, Std.Array.eq_iff]

theorem tls_vec.TlsByteVecU32.Insts.CoreCmpPartialEqTlsByteVecU32.eq_spec.functional_correctness (x : tls_vec.TlsByteVecU32) (y : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU32.Insts.CoreCmpPartialEqTlsByteVecU32.eq x y ⦃ ⇓? r => ⌜ r = true ↔ HEq x y ⌝ ⦄ := by
  simp only [heq_iff_eq]
  mvcgen [tls_vec.TlsByteVecU32.Insts.CoreCmpPartialEqTlsByteVecU32.eq]
  rintro rfl
  cases x
  cases y
  simp [Slice.eq_iff, Std.Array.eq_iff]

theorem tls_vec.TlsVecU8.Insts.CoreCmpPartialEqTlsVecU8.eq_spec.functional_correctness {T : Type _} (corecmpPartialEqInst : core.cmp.PartialEq T T)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) (x : (tls_vec.TlsVecU8 T)) (y : (tls_vec.TlsVecU8 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU8.Insts.CoreCmpPartialEqTlsVecU8.eq corecmpPartialEqInst) x y ⦃ ⇓? r => ⌜ r = true ↔ HEq x y ⌝ ⦄ := by
  have h := alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_iff_of_lawful _ x.vec y.vec corecmpPartialEqInstLawful
  mvcgen [tls_vec.TlsVecU8.Insts.CoreCmpPartialEqTlsVecU8, tls_vec.TlsVecU8.Insts.CoreCmpPartialEqTlsVecU8.eq, h]
  intro hr
  rw [hr, heq_iff_eq]
  cases x
  cases y
  simp

theorem tls_vec.TlsVecU16.Insts.CoreCmpPartialEqTlsVecU16.eq_spec.functional_correctness {T : Type _} (corecmpPartialEqInst : core.cmp.PartialEq T T)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) (x : (tls_vec.TlsVecU16 T)) (y : (tls_vec.TlsVecU16 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU16.Insts.CoreCmpPartialEqTlsVecU16.eq corecmpPartialEqInst) x y ⦃ ⇓? r => ⌜ r = true ↔ HEq x y ⌝ ⦄ := by
  have h := alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_iff_of_lawful _ x.vec y.vec corecmpPartialEqInstLawful
  mvcgen [tls_vec.TlsVecU16.Insts.CoreCmpPartialEqTlsVecU16, tls_vec.TlsVecU16.Insts.CoreCmpPartialEqTlsVecU16.eq, h]
  intro hr
  rw [hr, heq_iff_eq]
  cases x
  cases y
  simp

theorem tls_vec.TlsVecU24.Insts.CoreCmpPartialEqTlsVecU24.eq_spec.functional_correctness {T : Type _} (corecmpPartialEqInst : core.cmp.PartialEq T T)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) (x : (tls_vec.TlsVecU24 T)) (y : (tls_vec.TlsVecU24 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU24.Insts.CoreCmpPartialEqTlsVecU24.eq corecmpPartialEqInst) x y ⦃ ⇓? r => ⌜ r = true ↔ HEq x y ⌝ ⦄ := by
  have h := alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_iff_of_lawful _ x.vec y.vec corecmpPartialEqInstLawful
  mvcgen [tls_vec.TlsVecU24.Insts.CoreCmpPartialEqTlsVecU24, tls_vec.TlsVecU24.Insts.CoreCmpPartialEqTlsVecU24.eq, h]
  intro hr
  rw [hr, heq_iff_eq]
  cases x
  cases y
  simp

theorem tls_vec.TlsVecU32.Insts.CoreCmpPartialEqTlsVecU32.eq_spec.functional_correctness {T : Type _} (corecmpPartialEqInst : core.cmp.PartialEq T T)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) (x : (tls_vec.TlsVecU32 T)) (y : (tls_vec.TlsVecU32 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU32.Insts.CoreCmpPartialEqTlsVecU32.eq corecmpPartialEqInst) x y ⦃ ⇓? r => ⌜ r = true ↔ HEq x y ⌝ ⦄ := by
  have h := alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_iff_of_lawful _ x.vec y.vec corecmpPartialEqInstLawful
  mvcgen [tls_vec.TlsVecU32.Insts.CoreCmpPartialEqTlsVecU32, tls_vec.TlsVecU32.Insts.CoreCmpPartialEqTlsVecU32.eq, h]
  intro hr
  rw [hr, heq_iff_eq]
  cases x
  cases y
  simp

theorem tls_vec.SecretTlsVecU8.Insts.CoreCmpPartialEqSecretTlsVecU8.eq_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecmpPartialEqInst :
  core.cmp.PartialEq T T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) (x : (tls_vec.SecretTlsVecU8 T)) (y : (tls_vec.SecretTlsVecU8 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU8.Insts.CoreCmpPartialEqSecretTlsVecU8.eq zeroizeZeroizeInst corecmpPartialEqInst) x y ⦃ ⇓? r => ⌜ r = true ↔ HEq x y ⌝ ⦄ := by
  have h := alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_iff_of_lawful _ x.vec y.vec corecmpPartialEqInstLawful
  mvcgen [tls_vec.SecretTlsVecU8.Insts.CoreCmpPartialEqSecretTlsVecU8, tls_vec.SecretTlsVecU8.Insts.CoreCmpPartialEqSecretTlsVecU8.eq, h]
  intro hr
  rw [hr, heq_iff_eq]
  cases x
  cases y
  simp

theorem tls_vec.SecretTlsVecU16.Insts.CoreCmpPartialEqSecretTlsVecU16.eq_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecmpPartialEqInst :
  core.cmp.PartialEq T T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) (x : (tls_vec.SecretTlsVecU16 T)) (y : (tls_vec.SecretTlsVecU16 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU16.Insts.CoreCmpPartialEqSecretTlsVecU16.eq zeroizeZeroizeInst corecmpPartialEqInst) x y ⦃ ⇓? r => ⌜ r = true ↔ HEq x y ⌝ ⦄ := by
  have h := alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_iff_of_lawful _ x.vec y.vec corecmpPartialEqInstLawful
  mvcgen [tls_vec.SecretTlsVecU16.Insts.CoreCmpPartialEqSecretTlsVecU16, tls_vec.SecretTlsVecU16.Insts.CoreCmpPartialEqSecretTlsVecU16.eq, h]
  intro hr
  rw [hr, heq_iff_eq]
  cases x
  cases y
  simp

theorem tls_vec.SecretTlsVecU24.Insts.CoreCmpPartialEqSecretTlsVecU24.eq_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecmpPartialEqInst :
  core.cmp.PartialEq T T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) (x : (tls_vec.SecretTlsVecU24 T)) (y : (tls_vec.SecretTlsVecU24 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU24.Insts.CoreCmpPartialEqSecretTlsVecU24.eq zeroizeZeroizeInst corecmpPartialEqInst) x y ⦃ ⇓? r => ⌜ r = true ↔ HEq x y ⌝ ⦄ := by
  have h := alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_iff_of_lawful _ x.vec y.vec corecmpPartialEqInstLawful
  mvcgen [tls_vec.SecretTlsVecU24.Insts.CoreCmpPartialEqSecretTlsVecU24, tls_vec.SecretTlsVecU24.Insts.CoreCmpPartialEqSecretTlsVecU24.eq, h]
  intro hr
  rw [hr, heq_iff_eq]
  cases x
  cases y
  simp

theorem tls_vec.SecretTlsVecU32.Insts.CoreCmpPartialEqSecretTlsVecU32.eq_spec.functional_correctness {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecmpPartialEqInst :
  core.cmp.PartialEq T T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) (x : (tls_vec.SecretTlsVecU32 T)) (y : (tls_vec.SecretTlsVecU32 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU32.Insts.CoreCmpPartialEqSecretTlsVecU32.eq zeroizeZeroizeInst corecmpPartialEqInst) x y ⦃ ⇓? r => ⌜ r = true ↔ HEq x y ⌝ ⦄ := by
  have h := alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_iff_of_lawful _ x.vec y.vec corecmpPartialEqInstLawful
  mvcgen [tls_vec.SecretTlsVecU32.Insts.CoreCmpPartialEqSecretTlsVecU32, tls_vec.SecretTlsVecU32.Insts.CoreCmpPartialEqSecretTlsVecU32.eq, h]
  intro hr
  rw [hr, heq_iff_eq]
  cases x
  cases y
  simp

/-! ### core.cmp.Eq -/

theorem Error.Insts.CoreCmpEq.eq_spec.functional_correctness (x y : Error) :
  ⦃ ⌜ True ⌝ ⦄ Error.Insts.CoreCmpPartialEqError.eq x y ⦃ ⇓? r => ⌜ r = true ↔ x = y ⌝ ⦄ := by
  mvcgen [Error.Insts.CoreCmpPartialEqError.eq, alloc.string.String.Insts.CoreCmpPartialEqString.eq_spec]
  all_goals try (subst_vars; simp_all (config := { zetaDelta := true }) [Error.read_discriminant])
  all_goals first | (rintro rfl; simp_all) | (cases y <;> simp_all)

theorem U24.Insts.CoreCmpEq.eq_spec.functional_correctness (x y : U24) :
  ⦃ ⌜ True ⌝ ⦄ U24.Insts.CoreCmpPartialEqU24.eq x y ⦃ ⇓? r => ⌜ r = true ↔ x = y ⌝ ⦄ := by
  have h := U24_eq_spec x y
  mvcgen [h]
  intro hr
  rw [hr]
  simp [Slice.eq_iff, Std.Array.eq_iff]

theorem U24OverflowError.Insts.CoreCmpEq.eq_spec.functional_correctness (x y : U24OverflowError) :
  ⦃ ⌜ True ⌝ ⦄ U24OverflowError.Insts.CoreCmpPartialEqU24OverflowError.eq x y ⦃ ⇓? r => ⌜ r = true ↔ x = y ⌝ ⦄ := by
  mvcgen [U24OverflowError.Insts.CoreCmpPartialEqU24OverflowError.eq]

theorem quic_vec.VLBytes.Insts.CoreCmpEq.eq_spec.functional_correctness (x y : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.VLBytes.Insts.CoreCmpPartialEqVLBytes.eq x y ⦃ ⇓? r => ⌜ r = true ↔ x = y ⌝ ⦄ := by
  mvcgen [quic_vec.VLBytes.Insts.CoreCmpPartialEqVLBytes.eq]
  rintro rfl
  cases x
  cases y
  simp [Slice.eq_iff, Std.Array.eq_iff]

theorem quic_vec.VLByteVec.Insts.CoreCmpEq.eq_spec.functional_correctness (x y : quic_vec.VLByteVec) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.VLByteVec.Insts.CoreCmpPartialEqVLByteVec.eq x y ⦃ ⇓? r => ⌜ r = true ↔ x = y ⌝ ⦄ := by
  mvcgen [quic_vec.VLByteVec.Insts.CoreCmpPartialEqVLByteVec.eq]
  rintro rfl
  cases x
  cases y
  simp [Slice.eq_iff, Std.Array.eq_iff]

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.CoreCmpEq.eq_spec.functional_correctness (x y : quic_vec.secret_bytes.SecretVLBytes) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.secret_bytes.SecretVLBytes.Insts.CoreCmpPartialEqSecretVLBytes.eq x y ⦃ ⇓? r => ⌜ r = true ↔ x = y ⌝ ⦄ := by
  exact quic_vec.VLBytes.Insts.CoreCmpEq.eq_spec.functional_correctness x y

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreCmpEq.eq_spec.functional_correctness (x y : quic_vec.secret_byte_vec.SecretVLByteVec) :
  ⦃ ⌜ True ⌝ ⦄ quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreCmpPartialEqSecretVLByteVec.eq x y ⦃ ⇓? r => ⌜ r = true ↔ x = y ⌝ ⦄ := by
  exact quic_vec.VLByteVec.Insts.CoreCmpEq.eq_spec.functional_correctness x y

theorem tls_vec.TlsVecU8.Insts.CoreCmpEq.eq_spec.functional_correctness {T : Type _} (corecmpEqInst : core.cmp.Eq T)
  (corecmpEqInstLawful : core.cmp.Eq.Lawful T corecmpEqInst) (x y : (tls_vec.TlsVecU8 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU8.Insts.CoreCmpPartialEqTlsVecU8 corecmpEqInst.PartialEqInst).eq x y ⦃ ⇓? r => ⌜ r = true ↔ x = y ⌝ ⦄ := by
  have h := alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_iff _ x.vec y.vec fun a b => corecmpEqInstLawful.eq_spec a b
  mvcgen [tls_vec.TlsVecU8.Insts.CoreCmpPartialEqTlsVecU8, tls_vec.TlsVecU8.Insts.CoreCmpPartialEqTlsVecU8.eq, h]
  intro hr
  rw [hr]
  cases x
  cases y
  simp

theorem tls_vec.TlsVecU16.Insts.CoreCmpEq.eq_spec.functional_correctness {T : Type _} (corecmpEqInst : core.cmp.Eq T)
  (corecmpEqInstLawful : core.cmp.Eq.Lawful T corecmpEqInst) (x y : (tls_vec.TlsVecU16 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU16.Insts.CoreCmpPartialEqTlsVecU16 corecmpEqInst.PartialEqInst).eq x y ⦃ ⇓? r => ⌜ r = true ↔ x = y ⌝ ⦄ := by
  have h := alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_iff _ x.vec y.vec fun a b => corecmpEqInstLawful.eq_spec a b
  mvcgen [tls_vec.TlsVecU16.Insts.CoreCmpPartialEqTlsVecU16, tls_vec.TlsVecU16.Insts.CoreCmpPartialEqTlsVecU16.eq, h]
  intro hr
  rw [hr]
  cases x
  cases y
  simp

theorem tls_vec.TlsVecU24.Insts.CoreCmpEq.eq_spec.functional_correctness {T : Type _} (corecmpEqInst : core.cmp.Eq T)
  (corecmpEqInstLawful : core.cmp.Eq.Lawful T corecmpEqInst) (x y : (tls_vec.TlsVecU24 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU24.Insts.CoreCmpPartialEqTlsVecU24 corecmpEqInst.PartialEqInst).eq x y ⦃ ⇓? r => ⌜ r = true ↔ x = y ⌝ ⦄ := by
  have h := alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_iff _ x.vec y.vec fun a b => corecmpEqInstLawful.eq_spec a b
  mvcgen [tls_vec.TlsVecU24.Insts.CoreCmpPartialEqTlsVecU24, tls_vec.TlsVecU24.Insts.CoreCmpPartialEqTlsVecU24.eq, h]
  intro hr
  rw [hr]
  cases x
  cases y
  simp

theorem tls_vec.TlsVecU32.Insts.CoreCmpEq.eq_spec.functional_correctness {T : Type _} (corecmpEqInst : core.cmp.Eq T)
  (corecmpEqInstLawful : core.cmp.Eq.Lawful T corecmpEqInst) (x y : (tls_vec.TlsVecU32 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.TlsVecU32.Insts.CoreCmpPartialEqTlsVecU32 corecmpEqInst.PartialEqInst).eq x y ⦃ ⇓? r => ⌜ r = true ↔ x = y ⌝ ⦄ := by
  have h := alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_iff _ x.vec y.vec fun a b => corecmpEqInstLawful.eq_spec a b
  mvcgen [tls_vec.TlsVecU32.Insts.CoreCmpPartialEqTlsVecU32, tls_vec.TlsVecU32.Insts.CoreCmpPartialEqTlsVecU32.eq, h]
  intro hr
  rw [hr]
  cases x
  cases y
  simp

theorem tls_vec.TlsByteVecU8.Insts.CoreCmpEq.eq_spec.functional_correctness (x y : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU8.Insts.CoreCmpPartialEqTlsByteVecU8.eq x y ⦃ ⇓? r => ⌜ r = true ↔ x = y ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU8.Insts.CoreCmpPartialEqTlsByteVecU8.eq]
  rintro rfl
  cases x
  cases y
  simp [Slice.eq_iff, Std.Array.eq_iff]

theorem tls_vec.TlsByteVecU16.Insts.CoreCmpEq.eq_spec.functional_correctness (x y : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU16.Insts.CoreCmpPartialEqTlsByteVecU16.eq x y ⦃ ⇓? r => ⌜ r = true ↔ x = y ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU16.Insts.CoreCmpPartialEqTlsByteVecU16.eq]
  rintro rfl
  cases x
  cases y
  simp [Slice.eq_iff, Std.Array.eq_iff]

theorem tls_vec.TlsByteVecU24.Insts.CoreCmpEq.eq_spec.functional_correctness (x y : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU24.Insts.CoreCmpPartialEqTlsByteVecU24.eq x y ⦃ ⇓? r => ⌜ r = true ↔ x = y ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU24.Insts.CoreCmpPartialEqTlsByteVecU24.eq]
  rintro rfl
  cases x
  cases y
  simp [Slice.eq_iff, Std.Array.eq_iff]

theorem tls_vec.TlsByteVecU32.Insts.CoreCmpEq.eq_spec.functional_correctness (x y : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU32.Insts.CoreCmpPartialEqTlsByteVecU32.eq x y ⦃ ⇓? r => ⌜ r = true ↔ x = y ⌝ ⦄ := by
  mvcgen [tls_vec.TlsByteVecU32.Insts.CoreCmpPartialEqTlsByteVecU32.eq]
  rintro rfl
  cases x
  cases y
  simp [Slice.eq_iff, Std.Array.eq_iff]

theorem tls_vec.SecretTlsVecU8.Insts.CoreCmpEq.eq_spec.functional_correctness {T : Type _} (corecmpEqInst : core.cmp.Eq T) (zeroizeZeroizeInst :
  zeroize.Zeroize T) (corecmpEqInstLawful : core.cmp.Eq.Lawful T corecmpEqInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) (x y : (tls_vec.SecretTlsVecU8 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU8.Insts.CoreCmpPartialEqSecretTlsVecU8 zeroizeZeroizeInst corecmpEqInst.PartialEqInst).eq x y ⦃ ⇓? r => ⌜ r = true ↔ x = y ⌝ ⦄ := by
  have h := alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_iff _ x.vec y.vec fun a b => corecmpEqInstLawful.eq_spec a b
  mvcgen [tls_vec.SecretTlsVecU8.Insts.CoreCmpPartialEqSecretTlsVecU8, tls_vec.SecretTlsVecU8.Insts.CoreCmpPartialEqSecretTlsVecU8.eq, h]
  intro hr
  rw [hr]
  cases x
  cases y
  simp

theorem tls_vec.SecretTlsVecU16.Insts.CoreCmpEq.eq_spec.functional_correctness {T : Type _} (corecmpEqInst : core.cmp.Eq T) (zeroizeZeroizeInst :
  zeroize.Zeroize T) (corecmpEqInstLawful : core.cmp.Eq.Lawful T corecmpEqInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) (x y : (tls_vec.SecretTlsVecU16 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU16.Insts.CoreCmpPartialEqSecretTlsVecU16 zeroizeZeroizeInst corecmpEqInst.PartialEqInst).eq x y ⦃ ⇓? r => ⌜ r = true ↔ x = y ⌝ ⦄ := by
  have h := alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_iff _ x.vec y.vec fun a b => corecmpEqInstLawful.eq_spec a b
  mvcgen [tls_vec.SecretTlsVecU16.Insts.CoreCmpPartialEqSecretTlsVecU16, tls_vec.SecretTlsVecU16.Insts.CoreCmpPartialEqSecretTlsVecU16.eq, h]
  intro hr
  rw [hr]
  cases x
  cases y
  simp

theorem tls_vec.SecretTlsVecU24.Insts.CoreCmpEq.eq_spec.functional_correctness {T : Type _} (corecmpEqInst : core.cmp.Eq T) (zeroizeZeroizeInst :
  zeroize.Zeroize T) (corecmpEqInstLawful : core.cmp.Eq.Lawful T corecmpEqInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) (x y : (tls_vec.SecretTlsVecU24 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU24.Insts.CoreCmpPartialEqSecretTlsVecU24 zeroizeZeroizeInst corecmpEqInst.PartialEqInst).eq x y ⦃ ⇓? r => ⌜ r = true ↔ x = y ⌝ ⦄ := by
  have h := alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_iff _ x.vec y.vec fun a b => corecmpEqInstLawful.eq_spec a b
  mvcgen [tls_vec.SecretTlsVecU24.Insts.CoreCmpPartialEqSecretTlsVecU24, tls_vec.SecretTlsVecU24.Insts.CoreCmpPartialEqSecretTlsVecU24.eq, h]
  intro hr
  rw [hr]
  cases x
  cases y
  simp

theorem tls_vec.SecretTlsVecU32.Insts.CoreCmpEq.eq_spec.functional_correctness {T : Type _} (corecmpEqInst : core.cmp.Eq T) (zeroizeZeroizeInst :
  zeroize.Zeroize T) (corecmpEqInstLawful : core.cmp.Eq.Lawful T corecmpEqInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) (x y : (tls_vec.SecretTlsVecU32 T)) :
  ⦃ ⌜ True ⌝ ⦄ (tls_vec.SecretTlsVecU32.Insts.CoreCmpPartialEqSecretTlsVecU32 zeroizeZeroizeInst corecmpEqInst.PartialEqInst).eq x y ⦃ ⇓? r => ⌜ r = true ↔ x = y ⌝ ⦄ := by
  have h := alloc.vec.Vec.Insts.CoreCmpPartialEqVec.eq_iff _ x.vec y.vec fun a b => corecmpEqInstLawful.eq_spec a b
  mvcgen [tls_vec.SecretTlsVecU32.Insts.CoreCmpPartialEqSecretTlsVecU32, tls_vec.SecretTlsVecU32.Insts.CoreCmpPartialEqSecretTlsVecU32.eq, h]
  intro hr
  rw [hr]
  cases x
  cases y
  simp

theorem varint.TlsVarInt.Insts.CoreCmpEq.eq_spec.functional_correctness (x y : varint.TlsVarInt) :
  ⦃ ⌜ True ⌝ ⦄ varint.TlsVarInt.Insts.CoreCmpPartialEqTlsVarInt.eq x y ⦃ ⇓? r => ⌜ r = true ↔ x = y ⌝ ⦄ := by
  mvcgen [varint.TlsVarInt.Insts.CoreCmpPartialEqTlsVarInt.eq]
  simp

/-! ### spec.RoundTrip -/

theorem U8.Insts.Tls_codecSpecRoundTrip.round_trip_spec.functional_correctness (self_ : Std.U8) (rest : Slice Std.U8) :
  (spec.RoundTrip.round_trip.pre U8.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
      U8.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst U8.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
      U8.Insts.Tls_codecSpecRoundTrip self_ rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    U8.Insts.Tls_codecSpecRoundTrip.round_trip self_ rest
    ⦃ ⇓? res =>
      ⌜ (spec.RoundTrip.round_trip.post U8.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
          U8.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst U8.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
          U8.Insts.Tls_codecSpecRoundTrip self_ rest res).holds ⌝ ⦄ := by
  intro hpre
  apply spec.RoundTrip.round_trip.default_fc U8.Insts.Tls_codecSpecRoundTrip self_ rest
    (Aeneas.Std.core.num.U8.to_be_bytes self_).val hpre ?_
    (U8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom self_)
    (U8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness self_) ?_
    (U8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom) ?_
  · have h := core.U8.Insts.CoreCmpPartialEqU8.eq_decide_spec self_ self_
    mvcgen [h]
    simp
  · have h := tls_codec.U8_serialize_char self_
    mvcgen [h]
    rintro ⟨v, rfl, hv⟩ w hw
    cases hw
    exact hv
  · intro s
    have h := tls_codec.U8_deserialize_char s
    mvcgen [h]
    rename_i hs _
    intro h1 _
    have hl : (Aeneas.Std.core.num.U8.to_be_bytes self_).val.length = 1 := by
      simp
    obtain ⟨a, t, ha, ht, hr⟩ := h1 (by rw [hs]; simp [hl])
    refine ⟨_, hr, ?_, ?_⟩
    · have : a = Aeneas.Std.core.num.U8.to_be_bytes self_ :=
        Std.Array.ext _ _ (by rw [ha, hs, List.take_left' hl])
      show Aeneas.Std.core.num.U8.from_be_bytes a = self_
      rw [this, tls_codec.U8_from_be_bytes_to_be_bytes]
    · show t.val = rest.val
      rw [ht, hs, List.drop_left' hl]

theorem U16.Insts.Tls_codecSpecRoundTrip.round_trip_spec.functional_correctness (self_ : Std.U16) (rest : Slice Std.U8) :
  (spec.RoundTrip.round_trip.pre U16.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
      U16.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst U16.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
      U16.Insts.Tls_codecSpecRoundTrip self_ rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    U16.Insts.Tls_codecSpecRoundTrip.round_trip self_ rest
    ⦃ ⇓? res =>
      ⌜ (spec.RoundTrip.round_trip.post U16.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
          U16.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst U16.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
          U16.Insts.Tls_codecSpecRoundTrip self_ rest res).holds ⌝ ⦄ := by
  intro hpre
  apply spec.RoundTrip.round_trip.default_fc U16.Insts.Tls_codecSpecRoundTrip self_ rest
    (Aeneas.Std.core.num.U16.to_be_bytes self_).val hpre ?_
    (U16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom self_)
    (U16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness self_) ?_
    (U16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom) ?_
  · have h := core.U16.Insts.CoreCmpPartialEqU16.eq_decide_spec self_ self_
    mvcgen [h]
    simp
  · have h := tls_codec.U16_serialize_char self_
    mvcgen [h]
    rintro ⟨v, rfl, hv⟩ w hw
    cases hw
    exact hv
  · intro s
    have h := tls_codec.U16_deserialize_char s
    mvcgen [h]
    rename_i hs _
    intro h1 _
    have hl : (Aeneas.Std.core.num.U16.to_be_bytes self_).val.length = 2 := by
      simp
    obtain ⟨a, t, ha, ht, hr⟩ := h1 (by rw [hs]; simp [hl])
    refine ⟨_, hr, ?_, ?_⟩
    · have : a = Aeneas.Std.core.num.U16.to_be_bytes self_ :=
        Std.Array.ext _ _ (by rw [ha, hs, List.take_left' hl])
      show Aeneas.Std.core.num.U16.from_be_bytes a = self_
      rw [this, tls_codec.U16_from_be_bytes_to_be_bytes]
    · show t.val = rest.val
      rw [ht, hs, List.drop_left' hl]

theorem U32.Insts.Tls_codecSpecRoundTrip.round_trip_spec.functional_correctness (self_ : Std.U32) (rest : Slice Std.U8) :
  (spec.RoundTrip.round_trip.pre U32.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
      U32.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst U32.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
      U32.Insts.Tls_codecSpecRoundTrip self_ rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    U32.Insts.Tls_codecSpecRoundTrip.round_trip self_ rest
    ⦃ ⇓? res =>
      ⌜ (spec.RoundTrip.round_trip.post U32.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
          U32.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst U32.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
          U32.Insts.Tls_codecSpecRoundTrip self_ rest res).holds ⌝ ⦄ := by
  intro hpre
  apply spec.RoundTrip.round_trip.default_fc U32.Insts.Tls_codecSpecRoundTrip self_ rest
    (Aeneas.Std.core.num.U32.to_be_bytes self_).val hpre ?_
    (U32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom self_)
    (U32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness self_) ?_
    (U32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom) ?_
  · simp only [core.U32.Insts.CoreCmpPartialEqU32]
    mvcgen
    simp
  · have h := tls_codec.U32_serialize_char self_
    mvcgen [h]
    rintro ⟨v, rfl, hv⟩ w hw
    cases hw
    exact hv
  · intro s
    have h := tls_codec.U32_deserialize_char s
    mvcgen [h]
    rename_i hs _
    intro h1 _
    have hl : (Aeneas.Std.core.num.U32.to_be_bytes self_).val.length = 4 := by
      simp
    obtain ⟨a, t, ha, ht, hr⟩ := h1 (by rw [hs]; simp [hl])
    refine ⟨_, hr, ?_, ?_⟩
    · have : a = Aeneas.Std.core.num.U32.to_be_bytes self_ :=
        Std.Array.ext _ _ (by rw [ha, hs, List.take_left' hl])
      show Aeneas.Std.core.num.U32.from_be_bytes a = self_
      rw [this, tls_codec.U32_from_be_bytes_to_be_bytes]
    · show t.val = rest.val
      rw [ht, hs, List.drop_left' hl]

theorem U64.Insts.Tls_codecSpecRoundTrip.round_trip_spec.functional_correctness (self_ : Std.U64) (rest : Slice Std.U8) :
  (spec.RoundTrip.round_trip.pre U64.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
      U64.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst U64.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
      U64.Insts.Tls_codecSpecRoundTrip self_ rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    U64.Insts.Tls_codecSpecRoundTrip.round_trip self_ rest
    ⦃ ⇓? res =>
      ⌜ (spec.RoundTrip.round_trip.post U64.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
          U64.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst U64.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
          U64.Insts.Tls_codecSpecRoundTrip self_ rest res).holds ⌝ ⦄ := by
  intro hpre
  apply spec.RoundTrip.round_trip.default_fc U64.Insts.Tls_codecSpecRoundTrip self_ rest
    (Aeneas.Std.core.num.U64.to_be_bytes self_).val hpre ?_
    (U64.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom self_)
    (U64.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness self_) ?_
    (U64.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom) ?_
  · simp only [core.U64.Insts.CoreCmpPartialEqU64]
    mvcgen
    simp
  · have h := tls_codec.U64_serialize_char self_
    mvcgen [h]
    rintro ⟨v, rfl, hv⟩ w hw
    cases hw
    exact hv
  · intro s
    have h := tls_codec.U64_deserialize_char s
    mvcgen [h]
    rename_i hs _
    intro h1 _
    have hl : (Aeneas.Std.core.num.U64.to_be_bytes self_).val.length = 8 := by
      simp
    obtain ⟨a, t, ha, ht, hr⟩ := h1 (by rw [hs]; simp [hl])
    refine ⟨_, hr, ?_, ?_⟩
    · have : a = Aeneas.Std.core.num.U64.to_be_bytes self_ :=
        Std.Array.ext _ _ (by rw [ha, hs, List.take_left' hl])
      show Aeneas.Std.core.num.U64.from_be_bytes a = self_
      rw [this, tls_codec.U64_from_be_bytes_to_be_bytes]
    · show t.val = rest.val
      rw [ht, hs, List.drop_left' hl]

theorem U24.Insts.Tls_codecSpecRoundTrip.round_trip_spec.functional_correctness (self_ : U24) (rest : Slice Std.U8) :
  (spec.RoundTrip.round_trip.pre U24.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
      U24.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst U24.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
      U24.Insts.Tls_codecSpecRoundTrip self_ rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    U24.Insts.Tls_codecSpecRoundTrip.round_trip self_ rest
    ⦃ ⇓? res =>
      ⌜ (spec.RoundTrip.round_trip.post U24.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
          U24.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst U24.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
          U24.Insts.Tls_codecSpecRoundTrip self_ rest res).holds ⌝ ⦄ := by
  intro hpre
  apply spec.RoundTrip.round_trip.default_fc U24.Insts.Tls_codecSpecRoundTrip self_ rest
    self_.val hpre ?_
    (U24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom self_)
    (U24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness self_) ?_
    (U24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom) ?_
  · have h := U24_eq_spec self_ self_
    simp only [U24.Insts.Tls_codecSpecRoundTrip]
    mvcgen [h]
    simp
  · have h := tls_codec.U24_serialize_char self_
    mvcgen [h]
    rintro ⟨v, rfl, hv⟩ w hw
    cases hw
    exact hv
  · intro s
    have h := tls_codec.U24_deserialize_char s
    mvcgen [h]
    rename_i hs _
    intro h1 _
    have hl : self_.val.length = 3 := by
      simp
    obtain ⟨a, t, ha, ht, hr⟩ := h1 (by rw [hs]; simp [hl])
    refine ⟨_, hr, ?_, ?_⟩
    · exact Std.Array.ext _ _ (by rw [ha, hs, List.take_left' hl])
    · show t.val = rest.val
      rw [ht, hs, List.drop_left' hl]

attribute [local spec high] tls_codec.ArrayU8LEN_deserialize_char in
theorem ArrayU84.Insts.Tls_codecSpecRoundTrip.round_trip_spec.functional_correctness (self_ : (Array Std.U8 4#usize)) (rest : Slice Std.U8) :
  (spec.RoundTrip.round_trip.pre ArrayU84.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
      ArrayU84.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst ArrayU84.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
      ArrayU84.Insts.Tls_codecSpecRoundTrip self_ rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    ArrayU84.Insts.Tls_codecSpecRoundTrip.round_trip self_ rest
    ⦃ ⇓? res =>
      ⌜ (spec.RoundTrip.round_trip.post ArrayU84.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
          ArrayU84.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst ArrayU84.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
          ArrayU84.Insts.Tls_codecSpecRoundTrip self_ rest res).holds ⌝ ⦄ := by
  intro hpre
  apply spec.RoundTrip.round_trip.default_fc ArrayU84.Insts.Tls_codecSpecRoundTrip self_ rest
    self_.val hpre ?_
    (ArrayU8LEN.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom 4#usize self_)
    (ArrayU8LEN.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness 4#usize self_) ?_
    (ArrayU8LEN.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom 4#usize ) ?_
  · have h := Array_U8_eq_spec self_ self_
    simp only [ArrayU84.Insts.Tls_codecSpecRoundTrip]
    mvcgen [h]
    simp
  · have h := tls_codec.ArrayU8LEN_serialize_char self_
    mvcgen [h]
    rintro ⟨v, rfl, hv⟩ w hw
    cases hw
    exact hv
  · intro s
    have h := tls_codec.ArrayU8LEN_deserialize_char 4#usize s
    mvcgen [h]
    rename_i hs _
    intro h1 _
    have hl : self_.val.length = 4 := by
      simp
    obtain ⟨a, t, ha, ht, hr⟩ := h1 (by rw [hs]; simp [hl])
    refine ⟨_, hr, ?_, ?_⟩
    · exact Std.Array.ext _ _ (by rw [ha, hs]; exact List.take_left' hl)
    · show t.val = rest.val
      rw [ht, hs]; exact List.drop_left' hl

theorem core.option.Option.Insts.Tls_codecSpecRoundTrip.round_trip_spec.functional_correctness {T : Type _} (RoundTripInst : spec.RoundTrip T)
  (RoundTripInstLawful : spec.RoundTrip.Lawful T RoundTripInst) (self_ : (core.option.Option T)) (rest : Slice Std.U8) :
  (spec.RoundTrip.round_trip.pre (core.option.Option.Insts.Tls_codecSpecRoundTrip RoundTripInst).SerializeBytesInst
      (core.option.Option.Insts.Tls_codecSpecRoundTrip RoundTripInst).DeserializeBytesInst (core.option.Option.Insts.Tls_codecSpecRoundTrip RoundTripInst).corecmpPartialEqInst
      (core.option.Option.Insts.Tls_codecSpecRoundTrip RoundTripInst) self_ rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    (core.option.Option.Insts.Tls_codecSpecRoundTrip RoundTripInst).round_trip self_ rest
    ⦃ ⇓? res =>
      ⌜ (spec.RoundTrip.round_trip.post (core.option.Option.Insts.Tls_codecSpecRoundTrip RoundTripInst).SerializeBytesInst
          (core.option.Option.Insts.Tls_codecSpecRoundTrip RoundTripInst).DeserializeBytesInst (core.option.Option.Insts.Tls_codecSpecRoundTrip RoundTripInst).corecmpPartialEqInst
          (core.option.Option.Insts.Tls_codecSpecRoundTrip RoundTripInst) self_ rest res).holds ⌝ ⦄ := by
  intro hpre
  have hS := RoundTripInstLawful.SerializeBytesInstLawful
  have hEq := core.option.Option.Insts.CoreCmpPartialEqOption.Lawful _
    RoundTripInstLawful.corecmpPartialEqInstLawful
  refine spec.RoundTrip.round_trip.default_fc_enc
    (core.option.Option.Insts.Tls_codecSpecRoundTrip RoundTripInst) self_ rest
    (fun v => (self_ = .None ∧ v.val = [0#u8]) ∨ ∃ (e : T) (b : alloc.vec.Vec Std.U8),
      self_ = .Some e ∧ RoundTripInst.SerializeBytesInst.tls_serialize_bytes e = ok (.Ok b) ∧
      v.val = 1#u8 :: b.val) hpre
    (triple_post_mono (hEq.eq_spec self_ self_) fun _ h => h.mpr HEq.rfl)
    (core.option.Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom _ hS self_)
    (core.option.Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness _ hS self_)
    (partial_of_total (Option_serialize_rt _ hS self_)) ?_
  intro s
  refine triple_pre_prop fun ⟨v, hE, hs⟩ => ?_
  rcases hE with ⟨rfl, hv⟩ | ⟨e, b, rfl, hb, hv⟩
  · exact triple_post_mono (Option_deserialize_none _ rest s (by rw [hs, hv]; rfl))
      fun _ ⟨p, hp, h1, h2⟩ => ⟨p, hp, h1, h2⟩
  · have hlen : b.val.length + rest.val.length ≤ Std.Usize.max := by
      have := s.property
      rw [hs, hv] at this
      simp at this
      scalar_tac
    exact Option_deserialize_some _ rest s e b.val (by rw [hs, hv]; rfl)
      (RoundTripInstLawful.dec e rest b hb hlen)

theorem varint.TlsVarInt.Insts.Tls_codecSpecRoundTrip.round_trip_spec.functional_correctness (self_ : varint.TlsVarInt) (rest : Slice Std.U8) :
  (spec.RoundTrip.round_trip.pre varint.TlsVarInt.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
      varint.TlsVarInt.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst varint.TlsVarInt.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
      varint.TlsVarInt.Insts.Tls_codecSpecRoundTrip self_ rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    varint.TlsVarInt.Insts.Tls_codecSpecRoundTrip.round_trip self_ rest
    ⦃ ⇓? res =>
      ⌜ (spec.RoundTrip.round_trip.post varint.TlsVarInt.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
          varint.TlsVarInt.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst varint.TlsVarInt.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
          varint.TlsVarInt.Insts.Tls_codecSpecRoundTrip self_ rest res).holds ⌝ ⦄ := by
  intro hpre
  refine spec.RoundTrip.round_trip.default_fc_enc
    varint.TlsVarInt.Insts.Tls_codecSpecRoundTrip self_ rest
    (fun v => self_.val ≤ 2 ^ 62 - 1 ∧ v.val.map (·.val) = varint.encList self_.val) hpre ?_
    (varint.TlsVarInt.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom self_)
    (varint.TlsVarInt.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness self_)
    ?_ ?_
  · show ⦃ ⌜ True ⌝ ⦄ varint.TlsVarInt.Insts.CoreCmpPartialEqTlsVarInt.eq self_ self_
      ⦃ ⇓ r => ⌜ r = true ⌝ ⦄
    unfold varint.TlsVarInt.Insts.CoreCmpPartialEqTlsVarInt.eq
    mvcgen
    simp
  · by_cases hle : self_.val ≤ 2 ^ 62 - 1
    · refine partial_of_total (triple_post_mono (varint.TlsVarInt.serialize_content self_ hle) ?_)
      rintro r ⟨v, rfl, hv⟩ w hw
      cases hw
      exact ⟨hle, hv⟩
    · refine partial_of_total (triple_post_mono (varint.TlsVarInt.serialize_len_char self_) ?_)
      rintro r ⟨-, h2⟩ w hw
      obtain ⟨e, rfl⟩ := h2 (by omega)
      cases hw
  · intro s
    refine triple_pre_prop fun ⟨v, ⟨hle, hv⟩, hs⟩ => ?_
    exact varint.TlsVarInt.deserialize_enc_rest self_ rest s hle (by rw [hs, List.map_append, hv])

theorem quic_vec.VLBytes.Insts.Tls_codecSpecRoundTrip.round_trip_spec.functional_correctness (self_ : quic_vec.VLBytes) (rest : Slice Std.U8) :
  (spec.RoundTrip.round_trip.pre quic_vec.VLBytes.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
      quic_vec.VLBytes.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst quic_vec.VLBytes.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
      quic_vec.VLBytes.Insts.Tls_codecSpecRoundTrip self_ rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLBytes.Insts.Tls_codecSpecRoundTrip.round_trip self_ rest
    ⦃ ⇓? res =>
      ⌜ (spec.RoundTrip.round_trip.post quic_vec.VLBytes.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
          quic_vec.VLBytes.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst quic_vec.VLBytes.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
          quic_vec.VLBytes.Insts.Tls_codecSpecRoundTrip self_ rest res).holds ⌝ ⦄ := by
  intro hpre
  refine spec.RoundTrip.round_trip.default_fc_enc_total
    quic_vec.VLBytes.Insts.Tls_codecSpecRoundTrip self_ rest
    (fun v => self_.vec.val.length ≤ 2 ^ 30 - 1 ∧ v.val.map (·.val) =
      varint.encList self_.vec.val.length ++ self_.vec.val.map (·.val)) hpre ?_
    (quic_vec.VLBytes.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom self_)
    (quic_vec.VLBytes.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness self_) ?_ ?_
  · have h := quic_vec.VLBytes.Insts.CoreCmpPartialEqVLBytes.eq_decide_spec self_ self_
    mvcgen [h]
    simp
  · have h := tls_codec.quic_vec.VLBytes.serialize_content self_
    mvcgen [h]
    intro h v hv
    exact h v hv
  · rintro v s ⟨hn, hv⟩ hs
    refine tls_codec.quic_vec.VLBytes.deserialize_enc_rest self_ rest s hn ?_
    rw [hs, List.map_append, hv, List.append_assoc]

theorem tls_vec.TlsByteVecU8.Insts.Tls_codecSpecRoundTrip.round_trip_spec.functional_correctness (self_ : tls_vec.TlsByteVecU8) (rest : Slice Std.U8) :
  (spec.RoundTrip.round_trip.pre tls_vec.TlsByteVecU8.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
      tls_vec.TlsByteVecU8.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst tls_vec.TlsByteVecU8.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
      tls_vec.TlsByteVecU8.Insts.Tls_codecSpecRoundTrip self_ rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU8.Insts.Tls_codecSpecRoundTrip.round_trip self_ rest
    ⦃ ⇓? res =>
      ⌜ (spec.RoundTrip.round_trip.post tls_vec.TlsByteVecU8.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
          tls_vec.TlsByteVecU8.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst tls_vec.TlsByteVecU8.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
          tls_vec.TlsByteVecU8.Insts.Tls_codecSpecRoundTrip self_ rest res).holds ⌝ ⦄ := by
  intro hpre
  refine TlsByteVecGen.rt_fc tls_vec.TlsByteVecU8.Insts.Tls_codecSpecRoundTrip
    tls_vec.TlsByteVecU8.vec tls_vec.TlsByteVecU8.mk (fun _ => rfl)
    (fun a b h => by cases a; cases b; exact congrArg _ h)
    (fun n : Std.U8 => (Aeneas.Std.core.num.U8.to_be_bytes n).val) (fun n => n.val) 1#usize
    (fun n => (Aeneas.Std.core.num.U8.to_be_bytes n).property) _
    (fun bytes a X hb => TlsByteVecGen.prefix_ok 1 (g := fun a => a.val) _
      Aeneas.Std.core.num.U8.to_be_bytes (fun _ => rfl) tls_codec.U8_from_be_bytes_to_be_bytes
      (fun a b h => Std.Array.ext _ _ h) (fun n => by simp) tls_codec.U8_deserialize_char bytes a X hb)
    _ (fun p => TlsByteVecGen.conv_total _
      core.convert.TryFromTUNever.Blanket.try_from_Usize_U8_spec (fun _ => by simp) p) _
    (funext fun s => congrFun tls_vec.TlsByteVecU8.deserialize_bytes_bytes_eq s)
    self_ rest hpre ?_
    (tls_vec.TlsByteVecU8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom self_)
    (tls_vec.TlsByteVecU8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness self_) ?_
  · have h := tls_vec.TlsByteVecU8.Insts.CoreCmpPartialEqTlsByteVecU8.eq_spec self_ self_
    mvcgen [h]
    simp
  · refine partial_triple_post_mono (tls_vec.TlsByteVecU8.serialize_bytes_bytes_content self_) ?_
    intro r h out hr
    obtain ⟨n, hn, ho⟩ := h out hr
    exact ⟨n, hn, by rw [ho, tls_codec.U8_to_be_bytes_val]; rfl⟩

theorem tls_vec.TlsByteVecU16.Insts.Tls_codecSpecRoundTrip.round_trip_spec.functional_correctness (self_ : tls_vec.TlsByteVecU16) (rest : Slice Std.U8) :
  (spec.RoundTrip.round_trip.pre tls_vec.TlsByteVecU16.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
      tls_vec.TlsByteVecU16.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst tls_vec.TlsByteVecU16.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
      tls_vec.TlsByteVecU16.Insts.Tls_codecSpecRoundTrip self_ rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU16.Insts.Tls_codecSpecRoundTrip.round_trip self_ rest
    ⦃ ⇓? res =>
      ⌜ (spec.RoundTrip.round_trip.post tls_vec.TlsByteVecU16.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
          tls_vec.TlsByteVecU16.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst tls_vec.TlsByteVecU16.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
          tls_vec.TlsByteVecU16.Insts.Tls_codecSpecRoundTrip self_ rest res).holds ⌝ ⦄ := by
  intro hpre
  refine TlsByteVecGen.rt_fc tls_vec.TlsByteVecU16.Insts.Tls_codecSpecRoundTrip
    tls_vec.TlsByteVecU16.vec tls_vec.TlsByteVecU16.mk (fun _ => rfl)
    (fun a b h => by cases a; cases b; exact congrArg _ h)
    (fun n : Std.U16 => (Aeneas.Std.core.num.U16.to_be_bytes n).val) (fun n => n.val) 2#usize
    (fun n => (Aeneas.Std.core.num.U16.to_be_bytes n).property) _
    (fun bytes a X hb => TlsByteVecGen.prefix_ok 2 (g := fun a => a.val) _
      Aeneas.Std.core.num.U16.to_be_bytes (fun _ => rfl) tls_codec.U16_from_be_bytes_to_be_bytes
      (fun a b h => Std.Array.ext _ _ h) (fun n => by simp) tls_codec.U16_deserialize_char bytes a X hb)
    _ (fun p => TlsByteVecGen.conv_total _
      core.convert.TryFromTUNever.Blanket.try_from_Usize_U16_spec (fun _ => by simp) p) _
    (funext fun s => congrFun tls_vec.TlsByteVecU16.deserialize_bytes_bytes_eq s)
    self_ rest hpre ?_
    (tls_vec.TlsByteVecU16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom self_)
    (tls_vec.TlsByteVecU16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness self_) ?_
  · have h := tls_vec.TlsByteVecU16.Insts.CoreCmpPartialEqTlsByteVecU16.eq_spec self_ self_
    mvcgen [h]
    simp
  · exact tls_vec.TlsByteVecU16.serialize_bytes_bytes_content self_

theorem tls_vec.TlsByteVecU24.Insts.Tls_codecSpecRoundTrip.round_trip_spec.functional_correctness (self_ : tls_vec.TlsByteVecU24) (rest : Slice Std.U8) :
  (spec.RoundTrip.round_trip.pre tls_vec.TlsByteVecU24.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
      tls_vec.TlsByteVecU24.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst tls_vec.TlsByteVecU24.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
      tls_vec.TlsByteVecU24.Insts.Tls_codecSpecRoundTrip self_ rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU24.Insts.Tls_codecSpecRoundTrip.round_trip self_ rest
    ⦃ ⇓? res =>
      ⌜ (spec.RoundTrip.round_trip.post tls_vec.TlsByteVecU24.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
          tls_vec.TlsByteVecU24.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst tls_vec.TlsByteVecU24.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
          tls_vec.TlsByteVecU24.Insts.Tls_codecSpecRoundTrip self_ rest res).holds ⌝ ⦄ := by
  intro hpre
  refine TlsByteVecGen.rt_fc tls_vec.TlsByteVecU24.Insts.Tls_codecSpecRoundTrip
    tls_vec.TlsByteVecU24.vec tls_vec.TlsByteVecU24.mk (fun _ => rfl)
    (fun a b h => by cases a; cases b; exact congrArg _ h)
    (fun a : Aeneas.Std.Array Std.U8 3#usize => a.val) tls_codec.U24.pval 3#usize
    (fun a => a.property) _
    (fun bytes a X hb => TlsByteVecGen.prefix_ok 3 (f := id) (g := fun a => a.val) _
      id (fun _ => rfl) (fun _ => rfl) (fun a b h => Std.Array.ext _ _ h) (fun a => a.property)
      tls_codec.U24_deserialize_char bytes a X hb)
    _ (fun p => tls_codec.core.convert.TryFromTUNever.Blanket.try_from_Usize_U24_val p) _
    (funext fun s => congrFun tls_vec.TlsByteVecU24.deserialize_bytes_bytes_eq s)
    self_ rest hpre ?_
    (tls_vec.TlsByteVecU24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom self_)
    (tls_vec.TlsByteVecU24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness self_) ?_
  · have h := tls_vec.TlsByteVecU24.Insts.CoreCmpPartialEqTlsByteVecU24.eq_spec self_ self_
    mvcgen [h]
    simp
  · refine partial_triple_post_mono (tls_vec.TlsByteVecU24.serialize_bytes_bytes_content self_) ?_
    intro r h out hr
    obtain ⟨b0, b1, b2, hn, ho⟩ := h out hr
    exact ⟨Std.Array.from [b0, b1, b2] (by simp), by simpa [tls_codec.U24.pval] using hn, by simp [ho]⟩

theorem tls_vec.TlsByteVecU32.Insts.Tls_codecSpecRoundTrip.round_trip_spec.functional_correctness (self_ : tls_vec.TlsByteVecU32) (rest : Slice Std.U8) :
  (spec.RoundTrip.round_trip.pre tls_vec.TlsByteVecU32.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
      tls_vec.TlsByteVecU32.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst tls_vec.TlsByteVecU32.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
      tls_vec.TlsByteVecU32.Insts.Tls_codecSpecRoundTrip self_ rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU32.Insts.Tls_codecSpecRoundTrip.round_trip self_ rest
    ⦃ ⇓? res =>
      ⌜ (spec.RoundTrip.round_trip.post tls_vec.TlsByteVecU32.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
          tls_vec.TlsByteVecU32.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst tls_vec.TlsByteVecU32.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
          tls_vec.TlsByteVecU32.Insts.Tls_codecSpecRoundTrip self_ rest res).holds ⌝ ⦄ := by
  intro hpre
  refine TlsByteVecGen.rt_fc tls_vec.TlsByteVecU32.Insts.Tls_codecSpecRoundTrip
    tls_vec.TlsByteVecU32.vec tls_vec.TlsByteVecU32.mk (fun _ => rfl)
    (fun a b h => by cases a; cases b; exact congrArg _ h)
    (fun n : Std.U32 => (Aeneas.Std.core.num.U32.to_be_bytes n).val) (fun n => n.val) 4#usize
    (fun n => (Aeneas.Std.core.num.U32.to_be_bytes n).property) _
    (fun bytes a X hb => TlsByteVecGen.prefix_ok 4 (g := fun a => a.val) _
      Aeneas.Std.core.num.U32.to_be_bytes (fun _ => rfl) tls_codec.U32_from_be_bytes_to_be_bytes
      (fun a b h => Std.Array.ext _ _ h) (fun n => by simp) tls_codec.U32_deserialize_char bytes a X hb)
    _ (fun p => TlsByteVecGen.conv_total _
      core.Usize.Insts.CoreConvertTryFromU32TryFromIntError.try_from_spec (fun _ => by simp) p) _
    (funext fun s => congrFun tls_vec.TlsByteVecU32.deserialize_bytes_bytes_eq s)
    self_ rest hpre ?_
    (tls_vec.TlsByteVecU32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom self_)
    (tls_vec.TlsByteVecU32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness self_) ?_
  · have h := tls_vec.TlsByteVecU32.Insts.CoreCmpPartialEqTlsByteVecU32.eq_spec self_ self_
    mvcgen [h]
    simp
  · exact tls_vec.TlsByteVecU32.serialize_bytes_bytes_content self_

theorem alloc.string.String.Insts.Tls_codecSpecRoundTrip.round_trip_spec.functional_correctness (self_ : alloc.string.String) (rest : Slice Std.U8) :
  (spec.RoundTrip.round_trip.pre alloc.string.String.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
      alloc.string.String.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst alloc.string.String.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
      alloc.string.String.Insts.Tls_codecSpecRoundTrip self_ rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    alloc.string.String.Insts.Tls_codecSpecRoundTrip.round_trip self_ rest
    ⦃ ⇓? res =>
      ⌜ (spec.RoundTrip.round_trip.post alloc.string.String.Insts.Tls_codecSpecRoundTrip.SerializeBytesInst
          alloc.string.String.Insts.Tls_codecSpecRoundTrip.DeserializeBytesInst alloc.string.String.Insts.Tls_codecSpecRoundTrip.corecmpPartialEqInst
          alloc.string.String.Insts.Tls_codecSpecRoundTrip self_ rest res).holds ⌝ ⦄ := by
  intro hpre
  refine spec.RoundTrip.round_trip.default_fc_enc_total
    alloc.string.String.Insts.Tls_codecSpecRoundTrip self_ rest
    (fun v => (alloc.string.String.utf8U8 self_).length ≤ 2 ^ 30 - 1 ∧ v.val.map (·.val) =
      tls_codec.varint.encList (alloc.string.String.utf8U8 self_).length ++
        (alloc.string.String.utf8U8 self_).map (·.val)) hpre ?_
    (alloc.string.String.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom self_)
    (alloc.string.String.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness self_) ?_ ?_
  · exact tls_codec.triple_post_mono (alloc.string.String.Insts.CoreCmpPartialEqString.eq_spec self_ self_)
      fun _ hr => hr.mpr rfl
  · have h := tls_codec.alloc.string.String.serialize_content self_
    mvcgen [h]
    intro h v hv
    exact h v hv
  · rintro v s ⟨hn, hv⟩ hs
    refine tls_codec.alloc.string.String.deserialize_enc_rest self_ rest s hn ?_
    rw [hs, List.map_append, hv, List.append_assoc]

theorem alloc.vec.Vec.Insts.Tls_codecSpecRoundTrip.round_trip_spec.functional_correctness {T : Type _} (NonEmptyInst : spec.NonEmpty T)
  (NonEmptyInstLawful : spec.NonEmpty.Lawful T NonEmptyInst) (self_ : (alloc.vec.Vec T)) (rest : Slice Std.U8) :
  (spec.RoundTrip.round_trip.pre (alloc.vec.Vec.Insts.Tls_codecSpecRoundTrip NonEmptyInst).SerializeBytesInst
      (alloc.vec.Vec.Insts.Tls_codecSpecRoundTrip NonEmptyInst).DeserializeBytesInst (alloc.vec.Vec.Insts.Tls_codecSpecRoundTrip NonEmptyInst).corecmpPartialEqInst
      (alloc.vec.Vec.Insts.Tls_codecSpecRoundTrip NonEmptyInst) self_ rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    (alloc.vec.Vec.Insts.Tls_codecSpecRoundTrip NonEmptyInst).round_trip self_ rest
    ⦃ ⇓? res =>
      ⌜ (spec.RoundTrip.round_trip.post (alloc.vec.Vec.Insts.Tls_codecSpecRoundTrip NonEmptyInst).SerializeBytesInst
          (alloc.vec.Vec.Insts.Tls_codecSpecRoundTrip NonEmptyInst).DeserializeBytesInst (alloc.vec.Vec.Insts.Tls_codecSpecRoundTrip NonEmptyInst).corecmpPartialEqInst
          (alloc.vec.Vec.Insts.Tls_codecSpecRoundTrip NonEmptyInst) self_ rest res).holds ⌝ ⦄ := by
  intro hpre
  have hl := NonEmptyInstLawful.RoundTripInstLawful
  have hS := hl.SerializeBytesInstLawful
  obtain ⟨enc, P, hs, hP⟩ := NonEmptyInstLawful.ser_enc
  have hEq := alloc.vec.Vec.Insts.CoreCmpPartialEqVec.Lawful _ hl.corecmpPartialEqInstLawful
  refine spec.RoundTrip.round_trip.default_fc_enc
    (alloc.vec.Vec.Insts.Tls_codecSpecRoundTrip NonEmptyInst) self_ rest
    (fun v => ((self_ : Slice T).val.flatMap enc).length ≤ 2 ^ 30 - 1 ∧
      v.val.map (·.val) = varint.encList ((self_ : Slice T).val.flatMap enc).length ++
        ((self_ : Slice T).val.flatMap enc).map (·.val) ∧ ∀ x ∈ (self_ : Slice T).val, P x) hpre
    (triple_post_mono (hEq.eq_spec self_ self_) fun _ h => h.mpr HEq.rfl)
    (alloc.vec.Vec.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom _ hS self_)
    (alloc.vec.Vec.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness _ hS self_)
    (alloc.vec.Vec.serialize_content_all _ enc P hs self_) ?_
  intro s
  refine triple_pre_prop fun ⟨v, ⟨hn, hv, hall⟩, hsv⟩ => ?_
  have hd : ∀ x ∈ (self_ : Slice T).val, ∀ (t : Slice Std.U8) (w : List Std.U8),
      t.val = enc x ++ w →
      ⦃ ⌜ True ⌝ ⦄ NonEmptyInst.RoundTripInst.DeserializeBytesInst.tls_deserialize_bytes t
      ⦃ ⇓ r => ⌜ ∃ p, r = .Ok p ∧ p.1 = x ∧ p.2.val = w ⌝ ⦄ := by
    intro x hx t w ht
    obtain ⟨_, b, hb, hbe⟩ := hP x (hall x hx)
    have hlen : b.val.length + w.length ≤ Std.Usize.max := by
      have := t.property
      simp [ht, ← hbe] at this
      scalar_tac
    exact triple_post_mono (hl.dec x (Slice.from w (by scalar_tac)) b hb (by simpa using hlen) t)
      fun _ h => by simpa using h (by simp [ht, hbe])
  have hb : s.val.map (·.val) = varint.encList ((self_ : Slice T).val.flatMap enc).length ++
      ((self_ : Slice T).val.flatMap enc).map (·.val) ++ rest.val.map (·.val) := by
    rw [hsv, List.map_append, hv]
  refine triple_post_mono (alloc.vec.Vec.deserialize_rt _ enc (self_ : Slice T).val hd
    (fun x hx => (hP x (hall x hx)).1) rest.val s hn hb) ?_
  rintro r ⟨p, rfl, h1, h2⟩
  exact ⟨p, rfl, Slice.ext _ _ h1, h2⟩

/-! ### spec.NonEmpty -/

theorem U8.Insts.Tls_codecSpecNonEmpty.nonempty_spec.functional_correctness (self_ : Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U8.Insts.Tls_codecSpecNonEmpty.nonempty self_
    ⦃ ⇓? res =>
      ⌜ (spec.NonEmpty.nonempty.post U8.Insts.Tls_codecSpecNonEmpty.RoundTripInst U8.Insts.Tls_codecSpecNonEmpty
          self_ res).holds ⌝ ⦄ := by
  refine spec.NonEmpty.nonempty.default_fc_size _ _ _ (U8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom self_)
    (U8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness self_) ?_
  mvcgen [U8.Insts.Tls_codecSize.tls_serialized_len]

theorem U16.Insts.Tls_codecSpecNonEmpty.nonempty_spec.functional_correctness (self_ : Std.U16) :
  ⦃ ⌜ True ⌝ ⦄
    U16.Insts.Tls_codecSpecNonEmpty.nonempty self_
    ⦃ ⇓? res =>
      ⌜ (spec.NonEmpty.nonempty.post U16.Insts.Tls_codecSpecNonEmpty.RoundTripInst U16.Insts.Tls_codecSpecNonEmpty
          self_ res).holds ⌝ ⦄ := by
  refine spec.NonEmpty.nonempty.default_fc_size _ _ _ (U16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom self_)
    (U16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness self_) ?_
  mvcgen [U16.Insts.Tls_codecSize.tls_serialized_len]

theorem U32.Insts.Tls_codecSpecNonEmpty.nonempty_spec.functional_correctness (self_ : Std.U32) :
  ⦃ ⌜ True ⌝ ⦄
    U32.Insts.Tls_codecSpecNonEmpty.nonempty self_
    ⦃ ⇓? res =>
      ⌜ (spec.NonEmpty.nonempty.post U32.Insts.Tls_codecSpecNonEmpty.RoundTripInst U32.Insts.Tls_codecSpecNonEmpty
          self_ res).holds ⌝ ⦄ := by
  refine spec.NonEmpty.nonempty.default_fc_size _ _ _ (U32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom self_)
    (U32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness self_) ?_
  mvcgen [U32.Insts.Tls_codecSize.tls_serialized_len]

theorem U64.Insts.Tls_codecSpecNonEmpty.nonempty_spec.functional_correctness (self_ : Std.U64) :
  ⦃ ⌜ True ⌝ ⦄
    U64.Insts.Tls_codecSpecNonEmpty.nonempty self_
    ⦃ ⇓? res =>
      ⌜ (spec.NonEmpty.nonempty.post U64.Insts.Tls_codecSpecNonEmpty.RoundTripInst U64.Insts.Tls_codecSpecNonEmpty
          self_ res).holds ⌝ ⦄ := by
  refine spec.NonEmpty.nonempty.default_fc_size _ _ _ (U64.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom self_)
    (U64.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness self_) ?_
  mvcgen [U64.Insts.Tls_codecSize.tls_serialized_len]

theorem U24.Insts.Tls_codecSpecNonEmpty.nonempty_spec.functional_correctness (self_ : U24) :
  ⦃ ⌜ True ⌝ ⦄
    U24.Insts.Tls_codecSpecNonEmpty.nonempty self_
    ⦃ ⇓? res =>
      ⌜ (spec.NonEmpty.nonempty.post U24.Insts.Tls_codecSpecNonEmpty.RoundTripInst U24.Insts.Tls_codecSpecNonEmpty
          self_ res).holds ⌝ ⦄ := by
  refine spec.NonEmpty.nonempty.default_fc_size _ _ _ (U24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom self_)
    (U24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness self_) ?_
  mvcgen [U24.Insts.Tls_codecSize.tls_serialized_len]

theorem ArrayU84.Insts.Tls_codecSpecNonEmpty.nonempty_spec.functional_correctness (self_ : (Array Std.U8 4#usize)) :
  ⦃ ⌜ True ⌝ ⦄
    ArrayU84.Insts.Tls_codecSpecNonEmpty.nonempty self_
    ⦃ ⇓? res =>
      ⌜ (spec.NonEmpty.nonempty.post ArrayU84.Insts.Tls_codecSpecNonEmpty.RoundTripInst ArrayU84.Insts.Tls_codecSpecNonEmpty
          self_ res).holds ⌝ ⦄ := by
  refine spec.NonEmpty.nonempty.default_fc_size _ _ _ (ArrayU8LEN.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom 4#usize self_)
    (ArrayU8LEN.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness 4#usize self_) ?_
  mvcgen [ArrayU8LEN.Insts.Tls_codecSize.tls_serialized_len]

theorem core.option.Option.Insts.Tls_codecSpecNonEmpty.nonempty_spec.functional_correctness {T : Type _} (RoundTripInst1 : spec.RoundTrip T)
  (RoundTripInst1Lawful : spec.RoundTrip.Lawful T RoundTripInst1) (self_ : (core.option.Option T)) :
  ⦃ ⌜ True ⌝ ⦄
    (core.option.Option.Insts.Tls_codecSpecNonEmpty RoundTripInst1).nonempty self_
    ⦃ ⇓? res =>
      ⌜ (spec.NonEmpty.nonempty.post (core.option.Option.Insts.Tls_codecSpecNonEmpty RoundTripInst1).RoundTripInst (core.option.Option.Insts.Tls_codecSpecNonEmpty RoundTripInst1)
          self_ res).holds ⌝ ⦄ := by
  have hS := RoundTripInst1Lawful.SerializeBytesInstLawful
  refine spec.NonEmpty.nonempty.default_fc _ _ _
    (core.option.Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom _ hS self_)
    (partial_of_total (triple_post_mono (Option_serialize_rt _ hS self_) ?_))
  intro r h out hr
  rcases h out hr with ⟨_, h⟩ | ⟨_, _, _, _, h⟩ <;> simp [h]

theorem varint.TlsVarInt.Insts.Tls_codecSpecNonEmpty.nonempty_spec.functional_correctness (self_ : varint.TlsVarInt) :
  ⦃ ⌜ True ⌝ ⦄
    varint.TlsVarInt.Insts.Tls_codecSpecNonEmpty.nonempty self_
    ⦃ ⇓? res =>
      ⌜ (spec.NonEmpty.nonempty.post varint.TlsVarInt.Insts.Tls_codecSpecNonEmpty.RoundTripInst varint.TlsVarInt.Insts.Tls_codecSpecNonEmpty
          self_ res).holds ⌝ ⦄ := by
  refine spec.NonEmpty.nonempty.default_fc_size _ _ _ (varint.TlsVarInt.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom self_)
    (varint.TlsVarInt.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness self_) ?_
  mvcgen [varint.TlsVarInt.size_char]
  have := varint.lenOf_pos self_.val
  omega

theorem quic_vec.VLBytes.Insts.Tls_codecSpecNonEmpty.nonempty_spec.functional_correctness (self_ : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLBytes.Insts.Tls_codecSpecNonEmpty.nonempty self_
    ⦃ ⇓? res =>
      ⌜ (spec.NonEmpty.nonempty.post quic_vec.VLBytes.Insts.Tls_codecSpecNonEmpty.RoundTripInst quic_vec.VLBytes.Insts.Tls_codecSpecNonEmpty
          self_ res).holds ⌝ ⦄ := by
  refine spec.NonEmpty.nonempty.default_fc_size _ _ _ (quic_vec.VLBytes.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom self_)
    (quic_vec.VLBytes.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness self_) ?_
  mvcgen [quic_vec.VLBytes.size_pos]

theorem tls_vec.TlsByteVecU8.Insts.Tls_codecSpecNonEmpty.nonempty_spec.functional_correctness (self_ : tls_vec.TlsByteVecU8) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU8.Insts.Tls_codecSpecNonEmpty.nonempty self_
    ⦃ ⇓? res =>
      ⌜ (spec.NonEmpty.nonempty.post tls_vec.TlsByteVecU8.Insts.Tls_codecSpecNonEmpty.RoundTripInst tls_vec.TlsByteVecU8.Insts.Tls_codecSpecNonEmpty
          self_ res).holds ⌝ ⦄ := by
  refine spec.NonEmpty.nonempty.default_fc _ _ _ (tls_vec.TlsByteVecU8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom self_)
    (partial_triple_post_mono (tls_vec.TlsByteVecU8.serialize_bytes_bytes_content self_) ?_)
  intro r h out hr
  obtain ⟨n, hn, ho⟩ := h out hr
  simp [ho]

theorem tls_vec.TlsByteVecU16.Insts.Tls_codecSpecNonEmpty.nonempty_spec.functional_correctness (self_ : tls_vec.TlsByteVecU16) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU16.Insts.Tls_codecSpecNonEmpty.nonempty self_
    ⦃ ⇓? res =>
      ⌜ (spec.NonEmpty.nonempty.post tls_vec.TlsByteVecU16.Insts.Tls_codecSpecNonEmpty.RoundTripInst tls_vec.TlsByteVecU16.Insts.Tls_codecSpecNonEmpty
          self_ res).holds ⌝ ⦄ := by
  refine spec.NonEmpty.nonempty.default_fc _ _ _ (tls_vec.TlsByteVecU16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom self_)
    (partial_triple_post_mono (tls_vec.TlsByteVecU16.serialize_bytes_bytes_content self_) ?_)
  intro r h out hr
  obtain ⟨n, hn, ho⟩ := h out hr
  simp [ho, (Aeneas.Std.core.num.U16.to_be_bytes n).property]

theorem tls_vec.TlsByteVecU24.Insts.Tls_codecSpecNonEmpty.nonempty_spec.functional_correctness (self_ : tls_vec.TlsByteVecU24) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU24.Insts.Tls_codecSpecNonEmpty.nonempty self_
    ⦃ ⇓? res =>
      ⌜ (spec.NonEmpty.nonempty.post tls_vec.TlsByteVecU24.Insts.Tls_codecSpecNonEmpty.RoundTripInst tls_vec.TlsByteVecU24.Insts.Tls_codecSpecNonEmpty
          self_ res).holds ⌝ ⦄ := by
  refine spec.NonEmpty.nonempty.default_fc _ _ _ (tls_vec.TlsByteVecU24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom self_)
    (partial_triple_post_mono (tls_vec.TlsByteVecU24.serialize_bytes_bytes_content self_) ?_)
  intro r h out hr
  obtain ⟨b0, b1, b2, hn, ho⟩ := h out hr
  simp [ho]

theorem tls_vec.TlsByteVecU32.Insts.Tls_codecSpecNonEmpty.nonempty_spec.functional_correctness (self_ : tls_vec.TlsByteVecU32) :
  ⦃ ⌜ True ⌝ ⦄
    tls_vec.TlsByteVecU32.Insts.Tls_codecSpecNonEmpty.nonempty self_
    ⦃ ⇓? res =>
      ⌜ (spec.NonEmpty.nonempty.post tls_vec.TlsByteVecU32.Insts.Tls_codecSpecNonEmpty.RoundTripInst tls_vec.TlsByteVecU32.Insts.Tls_codecSpecNonEmpty
          self_ res).holds ⌝ ⦄ := by
  refine spec.NonEmpty.nonempty.default_fc _ _ _ (tls_vec.TlsByteVecU32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom self_)
    (partial_triple_post_mono (tls_vec.TlsByteVecU32.serialize_bytes_bytes_content self_) ?_)
  intro r h out hr
  obtain ⟨n, hn, ho⟩ := h out hr
  simp [ho, (Aeneas.Std.core.num.U32.to_be_bytes n).property]

theorem alloc.string.String.Insts.Tls_codecSpecNonEmpty.nonempty_spec.functional_correctness (self_ : alloc.string.String) :
  ⦃ ⌜ True ⌝ ⦄
    alloc.string.String.Insts.Tls_codecSpecNonEmpty.nonempty self_
    ⦃ ⇓? res =>
      ⌜ (spec.NonEmpty.nonempty.post alloc.string.String.Insts.Tls_codecSpecNonEmpty.RoundTripInst alloc.string.String.Insts.Tls_codecSpecNonEmpty
          self_ res).holds ⌝ ⦄ := by
  refine spec.NonEmpty.nonempty.default_fc_size _ _ _ (alloc.string.String.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom self_)
    (alloc.string.String.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness self_) ?_
  mvcgen [alloc.string.String.size_pos]

theorem alloc.vec.Vec.Insts.Tls_codecSpecNonEmpty.nonempty_spec.functional_correctness {T : Type _} (NonEmptyInst : spec.NonEmpty T)
  (NonEmptyInstLawful : spec.NonEmpty.Lawful T NonEmptyInst) (self_ : (alloc.vec.Vec T)) :
  ⦃ ⌜ True ⌝ ⦄
    (alloc.vec.Vec.Insts.Tls_codecSpecNonEmpty NonEmptyInst).nonempty self_
    ⦃ ⇓? res =>
      ⌜ (spec.NonEmpty.nonempty.post (alloc.vec.Vec.Insts.Tls_codecSpecNonEmpty NonEmptyInst).RoundTripInst (alloc.vec.Vec.Insts.Tls_codecSpecNonEmpty NonEmptyInst)
          self_ res).holds ⌝ ⦄ := by
  have hS := NonEmptyInstLawful.RoundTripInstLawful.SerializeBytesInstLawful
  exact spec.NonEmpty.nonempty.default_fc_size _ _ _
    (alloc.vec.Vec.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom _ hS self_)
    (alloc.vec.Vec.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness _ hS self_)
    (alloc.vec.Vec.size_pos _ hS.SizeInstLawful self_)

/-! ### spec.io.RoundTripStd -/

theorem U8.Insts.Tls_codecSpecIoRoundTripStd.round_trip_std_spec.functional_correctness {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (self_ : Std.U8) (reader : R) (rest : Slice Std.U8) :
  (spec.io.RoundTripStd.round_trip_std.pre allocioreadReadInst
      U8.Insts.Tls_codecSpecIoRoundTripStd.SerializeInst U8.Insts.Tls_codecSpecIoRoundTripStd.DeserializeInst
      U8.Insts.Tls_codecSpecIoRoundTripStd.corecmpPartialEqInst U8.Insts.Tls_codecSpecIoRoundTripStd self_ reader
      rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => spec.io.RoundTripStd.round_trip_std.default allocioreadReadInst) allocioreadReadInst self_ reader rest
    ⦃ ⇓? res =>
      ⌜ (spec.io.RoundTripStd.round_trip_std.post allocioreadReadInst
          U8.Insts.Tls_codecSpecIoRoundTripStd.SerializeInst U8.Insts.Tls_codecSpecIoRoundTripStd.DeserializeInst
          U8.Insts.Tls_codecSpecIoRoundTripStd.corecmpPartialEqInst U8.Insts.Tls_codecSpecIoRoundTripStd self_ reader
          rest res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (U8.round_trip_std allocioreadReadInst allocioreadReadInstLawful self_ reader rest hpre)

theorem U8.Insts.Tls_codecSpecIoRoundTripStd.round_trip_exact_spec.functional_correctness (self_ : Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U8.Insts.Tls_codecSpecIoRoundTripStd.round_trip_exact self_
    ⦃ ⇓? res =>
      ⌜ (spec.io.RoundTripStd.round_trip_exact.post
          U8.Insts.Tls_codecSpecIoRoundTripStd.SerializeInst U8.Insts.Tls_codecSpecIoRoundTripStd.DeserializeInst
          U8.Insts.Tls_codecSpecIoRoundTripStd.corecmpPartialEqInst U8.Insts.Tls_codecSpecIoRoundTripStd self_
          res).holds ⌝ ⦄ := by
  exact partial_of_total (U8.round_trip_exact self_)

theorem quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripStd.round_trip_std_spec.functional_correctness {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (self_ : quic_vec.VLBytes) (reader : R) (rest : Slice Std.U8) :
  (spec.io.RoundTripStd.round_trip_std.pre allocioreadReadInst
      quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripStd.SerializeInst quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripStd.DeserializeInst
      quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripStd.corecmpPartialEqInst quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripStd self_ reader
      rest).holds →
    ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => spec.io.RoundTripStd.round_trip_std.default allocioreadReadInst) allocioreadReadInst self_ reader rest
    ⦃ ⇓? res =>
      ⌜ (spec.io.RoundTripStd.round_trip_std.post allocioreadReadInst
          quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripStd.SerializeInst quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripStd.DeserializeInst
          quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripStd.corecmpPartialEqInst quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripStd self_ reader
          rest res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (VLBytes.round_trip_std allocioreadReadInst allocioreadReadInstLawful self_ reader rest hpre)

theorem quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripStd.round_trip_exact_spec.functional_correctness (self_ : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripStd.round_trip_exact self_
    ⦃ ⇓? res =>
      ⌜ (spec.io.RoundTripStd.round_trip_exact.post
          quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripStd.SerializeInst quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripStd.DeserializeInst
          quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripStd.corecmpPartialEqInst quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripStd self_
          res).holds ⌝ ⦄ := by
  exact partial_of_total (VLBytes.round_trip_exact self_)

theorem alloc.vec.Vec.Insts.Tls_codecSpecIoRoundTripStd.round_trip_std_spec.functional_correctness {T : Type _} (NonEmptyStdInst : spec.io.NonEmptyStd T) (corefmtDebugInst :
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
    ⦃ ⇓? res =>
      ⌜ (spec.io.RoundTripStd.round_trip_std.post allocioreadReadInst
          (alloc.vec.Vec.Insts.Tls_codecSpecIoRoundTripStd NonEmptyStdInst corefmtDebugInst).SerializeInst (alloc.vec.Vec.Insts.Tls_codecSpecIoRoundTripStd NonEmptyStdInst corefmtDebugInst).DeserializeInst
          (alloc.vec.Vec.Insts.Tls_codecSpecIoRoundTripStd NonEmptyStdInst corefmtDebugInst).corecmpPartialEqInst (alloc.vec.Vec.Insts.Tls_codecSpecIoRoundTripStd NonEmptyStdInst corefmtDebugInst) self_ reader
          rest res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (Vec.round_trip_std NonEmptyStdInst corefmtDebugInst NonEmptyStdInstLawful allocioreadReadInst allocioreadReadInstLawful self_ reader rest hpre)

theorem alloc.vec.Vec.Insts.Tls_codecSpecIoRoundTripStd.round_trip_exact_spec.functional_correctness {T : Type _} (NonEmptyStdInst : spec.io.NonEmptyStd T) (corefmtDebugInst :
  core.fmt.Debug T)
  (NonEmptyStdInstLawful : spec.io.NonEmptyStd.Lawful T NonEmptyStdInst)
  (corefmtDebugInstLawful : core.fmt.Debug.Lawful T corefmtDebugInst) (self_ : (alloc.vec.Vec T)) :
  ⦃ ⌜ True ⌝ ⦄
    (alloc.vec.Vec.Insts.Tls_codecSpecIoRoundTripStd NonEmptyStdInst corefmtDebugInst).round_trip_exact self_
    ⦃ ⇓? res =>
      ⌜ (spec.io.RoundTripStd.round_trip_exact.post
          (alloc.vec.Vec.Insts.Tls_codecSpecIoRoundTripStd NonEmptyStdInst corefmtDebugInst).SerializeInst (alloc.vec.Vec.Insts.Tls_codecSpecIoRoundTripStd NonEmptyStdInst corefmtDebugInst).DeserializeInst
          (alloc.vec.Vec.Insts.Tls_codecSpecIoRoundTripStd NonEmptyStdInst corefmtDebugInst).corecmpPartialEqInst (alloc.vec.Vec.Insts.Tls_codecSpecIoRoundTripStd NonEmptyStdInst corefmtDebugInst) self_
          res).holds ⌝ ⦄ := by
  exact partial_of_total (Vec.round_trip_exact NonEmptyStdInst corefmtDebugInst NonEmptyStdInstLawful self_)

/-! ### spec.io.NonEmptyStd -/

theorem U8.Insts.Tls_codecSpecIoNonEmptyStd.nonempty_std_spec.functional_correctness (self_ : Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U8.Insts.Tls_codecSpecIoNonEmptyStd.nonempty_std self_
    ⦃ ⇓? res =>
      ⌜ (spec.io.NonEmptyStd.nonempty_std.post U8.Insts.Tls_codecSpecIoNonEmptyStd.RoundTripStdInst
          U8.Insts.Tls_codecSpecIoNonEmptyStd self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (U8.nonempty_std self_)

theorem quic_vec.VLBytes.Insts.Tls_codecSpecIoNonEmptyStd.nonempty_std_spec.functional_correctness (self_ : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLBytes.Insts.Tls_codecSpecIoNonEmptyStd.nonempty_std self_
    ⦃ ⇓? res =>
      ⌜ (spec.io.NonEmptyStd.nonempty_std.post quic_vec.VLBytes.Insts.Tls_codecSpecIoNonEmptyStd.RoundTripStdInst
          quic_vec.VLBytes.Insts.Tls_codecSpecIoNonEmptyStd self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (VLBytes.nonempty_std self_)

theorem alloc.vec.Vec.Insts.Tls_codecSpecIoNonEmptyStd.nonempty_std_spec.functional_correctness {T : Type _} (NonEmptyStdInst : spec.io.NonEmptyStd T) (corefmtDebugInst :
  core.fmt.Debug T)
  (NonEmptyStdInstLawful : spec.io.NonEmptyStd.Lawful T NonEmptyStdInst)
  (corefmtDebugInstLawful : core.fmt.Debug.Lawful T corefmtDebugInst) (self_ : (alloc.vec.Vec T)) :
  ⦃ ⌜ True ⌝ ⦄
    (alloc.vec.Vec.Insts.Tls_codecSpecIoNonEmptyStd NonEmptyStdInst corefmtDebugInst).nonempty_std self_
    ⦃ ⇓? res =>
      ⌜ (spec.io.NonEmptyStd.nonempty_std.post (alloc.vec.Vec.Insts.Tls_codecSpecIoNonEmptyStd NonEmptyStdInst corefmtDebugInst).RoundTripStdInst
          (alloc.vec.Vec.Insts.Tls_codecSpecIoNonEmptyStd NonEmptyStdInst corefmtDebugInst) self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (Vec.nonempty_std NonEmptyStdInst corefmtDebugInst NonEmptyStdInstLawful self_)

/-! ### spec.io.SameBytes -/

theorem U8.Insts.Tls_codecSpecIoSameBytes.same_bytes_spec.functional_correctness (self_ : Std.U8) :
  ⦃ ⌜ True ⌝ ⦄
    U8.Insts.Tls_codecSpecIoSameBytes.same_bytes self_
    ⦃ ⇓? res =>
      ⌜ (spec.io.SameBytes.same_bytes.post U8.Insts.Tls_codecSpecIoSameBytes.SerializeInst
          U8.Insts.Tls_codecSpecIoSameBytes.SerializeBytesInst U8.Insts.Tls_codecSpecIoSameBytes self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (U8.same_bytes self_)

theorem quic_vec.VLBytes.Insts.Tls_codecSpecIoSameBytes.same_bytes_spec.functional_correctness (self_ : quic_vec.VLBytes) :
  ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLBytes.Insts.Tls_codecSpecIoSameBytes.same_bytes self_
    ⦃ ⇓? res =>
      ⌜ (spec.io.SameBytes.same_bytes.post quic_vec.VLBytes.Insts.Tls_codecSpecIoSameBytes.SerializeInst
          quic_vec.VLBytes.Insts.Tls_codecSpecIoSameBytes.SerializeBytesInst quic_vec.VLBytes.Insts.Tls_codecSpecIoSameBytes self_ res).holds ⌝ ⦄ := by
  exact partial_of_total (VLBytes.same_bytes self_)

/-! ### spec.io.DecodersAgree -/

theorem U8.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.functional_correctness {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (reader : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => spec.io.DecodersAgree.decoders_agree.default Std.U8 allocioreadReadInst) allocioreadReadInst reader
    ⦃ ⇓? res =>
      ⌜ (spec.io.DecodersAgree.decoders_agree.post allocioreadReadInst
          U8.Insts.Tls_codecSpecIoDecodersAgree.DeserializeInst
          U8.Insts.Tls_codecSpecIoDecodersAgree.DeserializeBytesInst
          U8.Insts.Tls_codecSpecIoDecodersAgree.corecmpPartialEqInst U8.Insts.Tls_codecSpecIoDecodersAgree reader
          res).holds ⌝ ⦄ := by
  exact partial_of_total (ok_triple_of (decoders_agree_post_of _ core.U8.Insts.CoreCmpPartialEqU8.Lawful U8.agree.1
    allocioreadReadInst allocioreadReadInstLawful reader))

theorem U8.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.functional_correctness («prefix» : Slice Std.U8) (rest : Slice Std.U8)
    (bytes : Slice Std.U8) (other_rest : Slice Std.U8) (other : Slice Std.U8) :
  (spec.io.DecodersAgree.bytes_prefix_only.pre
      U8.Insts.Tls_codecSpecIoDecodersAgree.DeserializeInst U8.Insts.Tls_codecSpecIoDecodersAgree.DeserializeBytesInst
      U8.Insts.Tls_codecSpecIoDecodersAgree.corecmpPartialEqInst U8.Insts.Tls_codecSpecIoDecodersAgree «prefix» rest
      bytes other_rest other).holds →
    ⦃ ⌜ True ⌝ ⦄
    U8.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only «prefix» rest bytes other_rest other
    ⦃ ⇓? res =>
      ⌜ (spec.io.DecodersAgree.bytes_prefix_only.post
          U8.Insts.Tls_codecSpecIoDecodersAgree.DeserializeInst
          U8.Insts.Tls_codecSpecIoDecodersAgree.DeserializeBytesInst
          U8.Insts.Tls_codecSpecIoDecodersAgree.corecmpPartialEqInst U8.Insts.Tls_codecSpecIoDecodersAgree «prefix»
          rest bytes other_rest other res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (ok_triple_of (bytes_prefix_only_post_of _ U8.agree.1 core.U8.Insts.CoreCmpPartialEqU8.Lawful U8.agree.2
    «prefix» rest bytes other_rest other hpre))

theorem U16.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.functional_correctness {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (reader : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => spec.io.DecodersAgree.decoders_agree.default Std.U16 allocioreadReadInst) allocioreadReadInst reader
    ⦃ ⇓? res =>
      ⌜ (spec.io.DecodersAgree.decoders_agree.post allocioreadReadInst
          U16.Insts.Tls_codecSpecIoDecodersAgree.DeserializeInst
          U16.Insts.Tls_codecSpecIoDecodersAgree.DeserializeBytesInst
          U16.Insts.Tls_codecSpecIoDecodersAgree.corecmpPartialEqInst U16.Insts.Tls_codecSpecIoDecodersAgree reader
          res).holds ⌝ ⦄ := by
  exact partial_of_total (ok_triple_of (decoders_agree_post_of _ core.U16.Insts.CoreCmpPartialEqU16.Lawful U16.agree.1
    allocioreadReadInst allocioreadReadInstLawful reader))

theorem U16.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.functional_correctness («prefix» : Slice Std.U8) (rest : Slice Std.U8)
    (bytes : Slice Std.U8) (other_rest : Slice Std.U8) (other : Slice Std.U8) :
  (spec.io.DecodersAgree.bytes_prefix_only.pre
      U16.Insts.Tls_codecSpecIoDecodersAgree.DeserializeInst U16.Insts.Tls_codecSpecIoDecodersAgree.DeserializeBytesInst
      U16.Insts.Tls_codecSpecIoDecodersAgree.corecmpPartialEqInst U16.Insts.Tls_codecSpecIoDecodersAgree «prefix» rest
      bytes other_rest other).holds →
    ⦃ ⌜ True ⌝ ⦄
    U16.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only «prefix» rest bytes other_rest other
    ⦃ ⇓? res =>
      ⌜ (spec.io.DecodersAgree.bytes_prefix_only.post
          U16.Insts.Tls_codecSpecIoDecodersAgree.DeserializeInst
          U16.Insts.Tls_codecSpecIoDecodersAgree.DeserializeBytesInst
          U16.Insts.Tls_codecSpecIoDecodersAgree.corecmpPartialEqInst U16.Insts.Tls_codecSpecIoDecodersAgree «prefix»
          rest bytes other_rest other res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (ok_triple_of (bytes_prefix_only_post_of _ U16.agree.1 core.U16.Insts.CoreCmpPartialEqU16.Lawful U16.agree.2
    «prefix» rest bytes other_rest other hpre))

theorem U32.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.functional_correctness {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (reader : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => spec.io.DecodersAgree.decoders_agree.default Std.U32 allocioreadReadInst) allocioreadReadInst reader
    ⦃ ⇓? res =>
      ⌜ (spec.io.DecodersAgree.decoders_agree.post allocioreadReadInst
          U32.Insts.Tls_codecSpecIoDecodersAgree.DeserializeInst
          U32.Insts.Tls_codecSpecIoDecodersAgree.DeserializeBytesInst
          U32.Insts.Tls_codecSpecIoDecodersAgree.corecmpPartialEqInst U32.Insts.Tls_codecSpecIoDecodersAgree reader
          res).holds ⌝ ⦄ := by
  exact partial_of_total (ok_triple_of (decoders_agree_post_of _ core.U32.Insts.CoreCmpPartialEqU32.Lawful U32.agree.1
    allocioreadReadInst allocioreadReadInstLawful reader))

theorem U32.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.functional_correctness («prefix» : Slice Std.U8) (rest : Slice Std.U8)
    (bytes : Slice Std.U8) (other_rest : Slice Std.U8) (other : Slice Std.U8) :
  (spec.io.DecodersAgree.bytes_prefix_only.pre
      U32.Insts.Tls_codecSpecIoDecodersAgree.DeserializeInst U32.Insts.Tls_codecSpecIoDecodersAgree.DeserializeBytesInst
      U32.Insts.Tls_codecSpecIoDecodersAgree.corecmpPartialEqInst U32.Insts.Tls_codecSpecIoDecodersAgree «prefix» rest
      bytes other_rest other).holds →
    ⦃ ⌜ True ⌝ ⦄
    U32.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only «prefix» rest bytes other_rest other
    ⦃ ⇓? res =>
      ⌜ (spec.io.DecodersAgree.bytes_prefix_only.post
          U32.Insts.Tls_codecSpecIoDecodersAgree.DeserializeInst
          U32.Insts.Tls_codecSpecIoDecodersAgree.DeserializeBytesInst
          U32.Insts.Tls_codecSpecIoDecodersAgree.corecmpPartialEqInst U32.Insts.Tls_codecSpecIoDecodersAgree «prefix»
          rest bytes other_rest other res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (ok_triple_of (bytes_prefix_only_post_of _ U32.agree.1 core.U32.Insts.CoreCmpPartialEqU32.Lawful U32.agree.2
    «prefix» rest bytes other_rest other hpre))

theorem U64.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.functional_correctness {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (reader : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => spec.io.DecodersAgree.decoders_agree.default Std.U64 allocioreadReadInst) allocioreadReadInst reader
    ⦃ ⇓? res =>
      ⌜ (spec.io.DecodersAgree.decoders_agree.post allocioreadReadInst
          U64.Insts.Tls_codecSpecIoDecodersAgree.DeserializeInst
          U64.Insts.Tls_codecSpecIoDecodersAgree.DeserializeBytesInst
          U64.Insts.Tls_codecSpecIoDecodersAgree.corecmpPartialEqInst U64.Insts.Tls_codecSpecIoDecodersAgree reader
          res).holds ⌝ ⦄ := by
  exact partial_of_total (ok_triple_of (decoders_agree_post_of _ core.U64.Insts.CoreCmpPartialEqU64.Lawful U64.agree.1
    allocioreadReadInst allocioreadReadInstLawful reader))

theorem U64.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.functional_correctness («prefix» : Slice Std.U8) (rest : Slice Std.U8)
    (bytes : Slice Std.U8) (other_rest : Slice Std.U8) (other : Slice Std.U8) :
  (spec.io.DecodersAgree.bytes_prefix_only.pre
      U64.Insts.Tls_codecSpecIoDecodersAgree.DeserializeInst U64.Insts.Tls_codecSpecIoDecodersAgree.DeserializeBytesInst
      U64.Insts.Tls_codecSpecIoDecodersAgree.corecmpPartialEqInst U64.Insts.Tls_codecSpecIoDecodersAgree «prefix» rest
      bytes other_rest other).holds →
    ⦃ ⌜ True ⌝ ⦄
    U64.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only «prefix» rest bytes other_rest other
    ⦃ ⇓? res =>
      ⌜ (spec.io.DecodersAgree.bytes_prefix_only.post
          U64.Insts.Tls_codecSpecIoDecodersAgree.DeserializeInst
          U64.Insts.Tls_codecSpecIoDecodersAgree.DeserializeBytesInst
          U64.Insts.Tls_codecSpecIoDecodersAgree.corecmpPartialEqInst U64.Insts.Tls_codecSpecIoDecodersAgree «prefix»
          rest bytes other_rest other res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (ok_triple_of (bytes_prefix_only_post_of _ U64.agree.1 core.U64.Insts.CoreCmpPartialEqU64.Lawful U64.agree.2
    «prefix» rest bytes other_rest other hpre))

theorem ArrayU8LEN.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.functional_correctness (LEN : Std.Usize) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (reader : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => spec.io.DecodersAgree.decoders_agree.default (Array Std.U8 LEN) allocioreadReadInst) allocioreadReadInst reader
    ⦃ ⇓? res =>
      ⌜ (spec.io.DecodersAgree.decoders_agree.post allocioreadReadInst
          (ArrayU8LEN.Insts.Tls_codecSpecIoDecodersAgree LEN).DeserializeInst
          (ArrayU8LEN.Insts.Tls_codecSpecIoDecodersAgree LEN).DeserializeBytesInst
          (ArrayU8LEN.Insts.Tls_codecSpecIoDecodersAgree LEN).corecmpPartialEqInst (ArrayU8LEN.Insts.Tls_codecSpecIoDecodersAgree LEN) reader
          res).holds ⌝ ⦄ := by
  exact partial_of_total (ok_triple_of (decoders_agree_post_of _ (core.Array.Insts.CoreCmpPartialEqArray.Lawful (N := LEN) _ core.U8.Insts.CoreCmpPartialEqU8.Lawful) (ArrayU8.agree LEN).1
    allocioreadReadInst allocioreadReadInstLawful reader))

theorem ArrayU8LEN.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.functional_correctness (LEN : Std.Usize) («prefix» : Slice Std.U8) (rest : Slice Std.U8)
    (bytes : Slice Std.U8) (other_rest : Slice Std.U8) (other : Slice Std.U8) :
  (spec.io.DecodersAgree.bytes_prefix_only.pre
      (ArrayU8LEN.Insts.Tls_codecSpecIoDecodersAgree LEN).DeserializeInst (ArrayU8LEN.Insts.Tls_codecSpecIoDecodersAgree LEN).DeserializeBytesInst
      (ArrayU8LEN.Insts.Tls_codecSpecIoDecodersAgree LEN).corecmpPartialEqInst (ArrayU8LEN.Insts.Tls_codecSpecIoDecodersAgree LEN) «prefix» rest
      bytes other_rest other).holds →
    ⦃ ⌜ True ⌝ ⦄
    (ArrayU8LEN.Insts.Tls_codecSpecIoDecodersAgree LEN).bytes_prefix_only «prefix» rest bytes other_rest other
    ⦃ ⇓? res =>
      ⌜ (spec.io.DecodersAgree.bytes_prefix_only.post
          (ArrayU8LEN.Insts.Tls_codecSpecIoDecodersAgree LEN).DeserializeInst
          (ArrayU8LEN.Insts.Tls_codecSpecIoDecodersAgree LEN).DeserializeBytesInst
          (ArrayU8LEN.Insts.Tls_codecSpecIoDecodersAgree LEN).corecmpPartialEqInst (ArrayU8LEN.Insts.Tls_codecSpecIoDecodersAgree LEN) «prefix»
          rest bytes other_rest other res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (ok_triple_of (bytes_prefix_only_post_of _ (ArrayU8.agree LEN).1 (core.Array.Insts.CoreCmpPartialEqArray.Lawful (N := LEN) _ core.U8.Insts.CoreCmpPartialEqU8.Lawful) (ArrayU8.agree LEN).2
    «prefix» rest bytes other_rest other hpre))

theorem quic_vec.VLBytes.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.functional_correctness {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (reader : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => spec.io.DecodersAgree.decoders_agree.default quic_vec.VLBytes allocioreadReadInst) allocioreadReadInst reader
    ⦃ ⇓? res =>
      ⌜ (spec.io.DecodersAgree.decoders_agree.post allocioreadReadInst
          quic_vec.VLBytes.Insts.Tls_codecSpecIoDecodersAgree.DeserializeInst
          quic_vec.VLBytes.Insts.Tls_codecSpecIoDecodersAgree.DeserializeBytesInst
          quic_vec.VLBytes.Insts.Tls_codecSpecIoDecodersAgree.corecmpPartialEqInst quic_vec.VLBytes.Insts.Tls_codecSpecIoDecodersAgree reader
          res).holds ⌝ ⦄ := by
  exact partial_of_total (ok_triple_of (decoders_agree_post_of _ VLBytes.partialEq_lawful VLBytes.agree.1
    allocioreadReadInst allocioreadReadInstLawful reader))

theorem quic_vec.VLBytes.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.functional_correctness («prefix» : Slice Std.U8) (rest : Slice Std.U8)
    (bytes : Slice Std.U8) (other_rest : Slice Std.U8) (other : Slice Std.U8) :
  (spec.io.DecodersAgree.bytes_prefix_only.pre
      quic_vec.VLBytes.Insts.Tls_codecSpecIoDecodersAgree.DeserializeInst quic_vec.VLBytes.Insts.Tls_codecSpecIoDecodersAgree.DeserializeBytesInst
      quic_vec.VLBytes.Insts.Tls_codecSpecIoDecodersAgree.corecmpPartialEqInst quic_vec.VLBytes.Insts.Tls_codecSpecIoDecodersAgree «prefix» rest
      bytes other_rest other).holds →
    ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLBytes.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only «prefix» rest bytes other_rest other
    ⦃ ⇓? res =>
      ⌜ (spec.io.DecodersAgree.bytes_prefix_only.post
          quic_vec.VLBytes.Insts.Tls_codecSpecIoDecodersAgree.DeserializeInst
          quic_vec.VLBytes.Insts.Tls_codecSpecIoDecodersAgree.DeserializeBytesInst
          quic_vec.VLBytes.Insts.Tls_codecSpecIoDecodersAgree.corecmpPartialEqInst quic_vec.VLBytes.Insts.Tls_codecSpecIoDecodersAgree «prefix»
          rest bytes other_rest other res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (ok_triple_of (bytes_prefix_only_post_of _ VLBytes.agree.1 VLBytes.partialEq_lawful VLBytes.agree.2
    «prefix» rest bytes other_rest other hpre))

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.functional_correctness {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (reader : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => spec.io.DecodersAgree.decoders_agree.default quic_vec.secret_bytes.SecretVLBytes allocioreadReadInst) allocioreadReadInst reader
    ⦃ ⇓? res =>
      ⌜ (spec.io.DecodersAgree.decoders_agree.post allocioreadReadInst
          quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSpecIoDecodersAgree.DeserializeInst
          quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSpecIoDecodersAgree.DeserializeBytesInst
          quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSpecIoDecodersAgree.corecmpPartialEqInst quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSpecIoDecodersAgree reader
          res).holds ⌝ ⦄ := by
  exact partial_of_total (ok_triple_of (decoders_agree_post_of _ VLBytes.partialEq_lawful SecretVLBytes.agree.1
    allocioreadReadInst allocioreadReadInstLawful reader))

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.functional_correctness («prefix» : Slice Std.U8) (rest : Slice Std.U8)
    (bytes : Slice Std.U8) (other_rest : Slice Std.U8) (other : Slice Std.U8) :
  (spec.io.DecodersAgree.bytes_prefix_only.pre
      quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSpecIoDecodersAgree.DeserializeInst quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSpecIoDecodersAgree.DeserializeBytesInst
      quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSpecIoDecodersAgree.corecmpPartialEqInst quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSpecIoDecodersAgree «prefix» rest
      bytes other_rest other).holds →
    ⦃ ⌜ True ⌝ ⦄
    quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only «prefix» rest bytes other_rest other
    ⦃ ⇓? res =>
      ⌜ (spec.io.DecodersAgree.bytes_prefix_only.post
          quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSpecIoDecodersAgree.DeserializeInst
          quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSpecIoDecodersAgree.DeserializeBytesInst
          quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSpecIoDecodersAgree.corecmpPartialEqInst quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSpecIoDecodersAgree «prefix»
          rest bytes other_rest other res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (ok_triple_of (bytes_prefix_only_post_of _ SecretVLBytes.agree.1 VLBytes.partialEq_lawful SecretVLBytes.agree.2
    «prefix» rest bytes other_rest other hpre))

theorem alloc.vec.Vec.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.functional_correctness {T : Type _} (DecodersAgreeInst : spec.io.DecodersAgree T)
  (DecodersAgreeInstLawful : spec.io.DecodersAgree.Lawful T DecodersAgreeInst) {R : Type} (allocioreadReadInst : alloc.io.read.Read R)
    (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R
      allocioreadReadInst) (reader : R) :
  ⦃ ⌜ True ⌝ ⦄
    (fun {R : Type} (allocioreadReadInst : alloc.io.read.Read R) => spec.io.DecodersAgree.decoders_agree.default (alloc.vec.Vec T) allocioreadReadInst) allocioreadReadInst reader
    ⦃ ⇓? res =>
      ⌜ (spec.io.DecodersAgree.decoders_agree.post allocioreadReadInst
          (alloc.vec.Vec.Insts.Tls_codecSpecIoDecodersAgree DecodersAgreeInst).DeserializeInst
          (alloc.vec.Vec.Insts.Tls_codecSpecIoDecodersAgree DecodersAgreeInst).DeserializeBytesInst
          (alloc.vec.Vec.Insts.Tls_codecSpecIoDecodersAgree DecodersAgreeInst).corecmpPartialEqInst (alloc.vec.Vec.Insts.Tls_codecSpecIoDecodersAgree DecodersAgreeInst) reader
          res).holds ⌝ ⦄ := by
  exact partial_of_total (ok_triple_of (decoders_agree_post_of _ (alloc.vec.Vec.Insts.CoreCmpPartialEqVec.Lawful _ DecodersAgreeInstLawful.corecmpPartialEqInstLawful) (Vec.agree DecodersAgreeInstLawful.DeserializeInstLawful DecodersAgreeInstLawful.DeserializeBytesInstLawful DecodersAgreeInstLawful.agree DecodersAgreeInstLawful.bindep).1
    allocioreadReadInst allocioreadReadInstLawful reader))

theorem alloc.vec.Vec.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.functional_correctness {T : Type _} (DecodersAgreeInst : spec.io.DecodersAgree T)
  (DecodersAgreeInstLawful : spec.io.DecodersAgree.Lawful T DecodersAgreeInst) («prefix» : Slice Std.U8) (rest : Slice Std.U8)
    (bytes : Slice Std.U8) (other_rest : Slice Std.U8) (other : Slice Std.U8) :
  (spec.io.DecodersAgree.bytes_prefix_only.pre
      (alloc.vec.Vec.Insts.Tls_codecSpecIoDecodersAgree DecodersAgreeInst).DeserializeInst (alloc.vec.Vec.Insts.Tls_codecSpecIoDecodersAgree DecodersAgreeInst).DeserializeBytesInst
      (alloc.vec.Vec.Insts.Tls_codecSpecIoDecodersAgree DecodersAgreeInst).corecmpPartialEqInst (alloc.vec.Vec.Insts.Tls_codecSpecIoDecodersAgree DecodersAgreeInst) «prefix» rest
      bytes other_rest other).holds →
    ⦃ ⌜ True ⌝ ⦄
    (alloc.vec.Vec.Insts.Tls_codecSpecIoDecodersAgree DecodersAgreeInst).bytes_prefix_only «prefix» rest bytes other_rest other
    ⦃ ⇓? res =>
      ⌜ (spec.io.DecodersAgree.bytes_prefix_only.post
          (alloc.vec.Vec.Insts.Tls_codecSpecIoDecodersAgree DecodersAgreeInst).DeserializeInst
          (alloc.vec.Vec.Insts.Tls_codecSpecIoDecodersAgree DecodersAgreeInst).DeserializeBytesInst
          (alloc.vec.Vec.Insts.Tls_codecSpecIoDecodersAgree DecodersAgreeInst).corecmpPartialEqInst (alloc.vec.Vec.Insts.Tls_codecSpecIoDecodersAgree DecodersAgreeInst) «prefix»
          rest bytes other_rest other res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (ok_triple_of (bytes_prefix_only_post_of _ (Vec.agree DecodersAgreeInstLawful.DeserializeInstLawful DecodersAgreeInstLawful.DeserializeBytesInstLawful DecodersAgreeInstLawful.agree DecodersAgreeInstLawful.bindep).1 (alloc.vec.Vec.Insts.CoreCmpPartialEqVec.Lawful _ DecodersAgreeInstLawful.corecmpPartialEqInstLawful) (Vec.agree DecodersAgreeInstLawful.DeserializeInstLawful DecodersAgreeInstLawful.DeserializeBytesInstLawful DecodersAgreeInstLawful.agree DecodersAgreeInstLawful.bindep).2
    «prefix» rest bytes other_rest other hpre))

/-! ### spec.io.RoundTripMixed -/

theorem U8.Insts.Tls_codecSpecIoRoundTripMixed.round_trip_mixed_spec.functional_correctness (self_ : Std.U8) (rest : Slice Std.U8)
    (whole : Slice Std.U8) :
  (spec.io.RoundTripMixed.round_trip_mixed.pre
      U8.Insts.Tls_codecSpecIoRoundTripMixed.RoundTripStdInst U8.Insts.Tls_codecSpecIoRoundTripMixed.DecodersAgreeInst
      U8.Insts.Tls_codecSpecIoRoundTripMixed self_ rest whole).holds →
    ⦃ ⌜ True ⌝ ⦄
    U8.Insts.Tls_codecSpecIoRoundTripMixed.round_trip_mixed self_ rest whole
    ⦃ ⇓? res =>
      ⌜ (spec.io.RoundTripMixed.round_trip_mixed.post
          U8.Insts.Tls_codecSpecIoRoundTripMixed.RoundTripStdInst
          U8.Insts.Tls_codecSpecIoRoundTripMixed.DecodersAgreeInst U8.Insts.Tls_codecSpecIoRoundTripMixed self_ rest
          whole res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (ok_triple_of (round_trip_mixed_post_of _
    U8.Insts.Tls_codecSpecIoRoundTripMixed.DecodersAgreeInst _ core.U8.Insts.CoreCmpPartialEqU8.Lawful U8.encode_decodes
    U8.agree.1 self_ rest whole hpre))

theorem quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripMixed.round_trip_mixed_spec.functional_correctness (self_ : quic_vec.VLBytes) (rest : Slice Std.U8)
    (whole : Slice Std.U8) :
  (spec.io.RoundTripMixed.round_trip_mixed.pre
      quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripMixed.RoundTripStdInst quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripMixed.DecodersAgreeInst
      quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripMixed self_ rest whole).holds →
    ⦃ ⌜ True ⌝ ⦄
    quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripMixed.round_trip_mixed self_ rest whole
    ⦃ ⇓? res =>
      ⌜ (spec.io.RoundTripMixed.round_trip_mixed.post
          quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripMixed.RoundTripStdInst
          quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripMixed.DecodersAgreeInst quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripMixed self_ rest
          whole res).holds ⌝ ⦄ := by
  intro hpre
  exact partial_of_total (ok_triple_of (round_trip_mixed_post_of _
    quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripMixed.DecodersAgreeInst _ VLBytes.partialEq_lawful VLBytes.encode_decodes
    VLBytes.agree.1 self_ rest whole hpre))

end tls_codec

end
