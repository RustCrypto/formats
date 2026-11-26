/- The generated proof obligations, discharged from their panic-freedom and
functional-correctness halves.

Layout as in hax's `examples/barrett` (lean comparator ready): this file restates each
obligation of `Extraction/ProofObligations.lean` under the same name (checked by
`scripts/check_statements.py`), with the header
copied verbatim, so it is the "solution" for that "challenge" file. It must therefore
not import `Extraction/ProofObligations.lean` (the names would clash).

Nothing to prove here: each `X.spec.proof` follows from `X.spec.panic_freedom` and
`X.spec.functional_correctness`; each per-impl `I.Lawful` is a structure instance whose
method fields follow from `I.m_spec.panic_freedom` / `.functional_correctness`, and whose
parent fields (`SizeInstLawful`) come from the parent impl's `Lawful` theorem (or from a
`…InstLawful` hypothesis).
-/
import Aeneas
import CoreModels
import Hax
import TlsCodec.Extraction
import TlsCodec.Verification.PanicFreedom
import TlsCodec.Verification.FunctionalCorrectness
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
set_option maxHeartbeats 1000000
set_option maxRecDepth 2048
set_option mvcgen.warning false

/-- Total correctness = termination without exception (`⇓ _ => True`) plus partial
correctness (`⇓?`). Holds in any `WPMonad`, by conjunctivity of `wp`. -/
private theorem triple_of_panic_freedom_of_functional_correctness
    {m : Type _ → Type _} {ps : PostShape} [Monad m] [WPMonad m ps] {α : Type _}
    {x : m α} {P : Assertion ps} {Q : α → Assertion ps}
    (hpf : ⦃ P ⦄ x ⦃ ⇓ _ => ⌜ True ⌝ ⦄) (hfc : ⦃ P ⦄ x ⦃ ⇓? r => Q r ⦄) :
    ⦃ P ⦄ x ⦃ ⇓ r => Q r ⦄ :=
  Triple.of_entails_right _
    (Triple.of_entails_left _ (Triple.and x hpf hfc) (SPred.and_intro .rfl .rfl))
    (PostCond.entails.mk (fun _ => SPred.and_elim_r) (ExceptConds.and_elim_left _ _))

/-- A post that always holds: panic freedom alone gives the total triple. -/
private theorem triple_of_panic_freedom_of_post_holds
    {α : Type _} {x : RustM α} {Q : α → Prop}
    (hpf : ⦃ ⌜ True ⌝ ⦄ x ⦃ ⇓ _ => ⌜ True ⌝ ⦄) (hQ : ∀ r, Q r) :
    ⦃ ⌜ True ⌝ ⦄ x ⦃ ⇓ r => ⌜ Q r ⌝ ⦄ :=
  Triple.of_entails_right _ hpf
    (PostCond.entails.mk (fun r => SPred.pure_mono (fun _ => hQ r)) (ExceptConds.entails.refl _))

/-- Close `pre₁ → … → ⦃ P ⦄ f args ⦃ ⇓ r => Q r ⦄` (an unfolded `X.spec`, or a `Lawful`
method field) from the panic-freedom and functional-correctness lemmas of the same shape. -/
macro "pf_fc_combine " pf:ident fc:ident : tactic =>
  `(tactic| (intros
             exact triple_of_panic_freedom_of_functional_correctness
               (by apply $pf <;> assumption) (by apply $fc <;> assumption)))

/-- Close a `Lawful` method field whose post is `⌜ True ⌝` from its panic-freedom lemma. -/
macro "pf_only_combine " pf:ident : tactic =>
  `(tactic| (intros; apply $pf <;> assumption))

/-- Close a `Lawful` method field whose post `post` is `ok true` from its panic-freedom
lemma. -/
macro "pf_post_true_combine " pf:ident post:ident : tactic =>
  `(tactic| (intros
             exact triple_of_panic_freedom_of_post_holds (by apply $pf <;> assumption)
               (fun _ => by unfold $post; mvcgen)))

/-- A `…Lawful` hypothesis, a parent projection of one (any depth), or the core
instance's `Lawful` theorem. -/
syntax "lawful_hyp_aux" : tactic
macro "lawful_hyp" : tactic => `(tactic| first | assumption | lawful_hyp_aux)

macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.Serialize.Lawful.SizeInstLawful ‹_›)
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.Deserialize.Lawful.SizeInstLawful ‹_›)
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.DeserializeBytes.Lawful.SizeInstLawful ‹_›)
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.SerializeBytes.Lawful.SizeInstLawful ‹_›)
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.spec.RoundTrip.Lawful.SerializeBytesInstLawful ‹_›)
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.SerializeBytes.Lawful.SizeInstLawful (tls_codec.spec.RoundTrip.Lawful.SerializeBytesInstLawful ‹_›))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.spec.RoundTrip.Lawful.DeserializeBytesInstLawful ‹_›)
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.DeserializeBytes.Lawful.SizeInstLawful (tls_codec.spec.RoundTrip.Lawful.DeserializeBytesInstLawful ‹_›))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.spec.RoundTrip.Lawful.corecmpPartialEqInstLawful ‹_›)
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.spec.NonEmpty.Lawful.RoundTripInstLawful ‹_›)
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.spec.RoundTrip.Lawful.SerializeBytesInstLawful (tls_codec.spec.NonEmpty.Lawful.RoundTripInstLawful ‹_›))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.SerializeBytes.Lawful.SizeInstLawful (tls_codec.spec.RoundTrip.Lawful.SerializeBytesInstLawful (tls_codec.spec.NonEmpty.Lawful.RoundTripInstLawful ‹_›)))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.spec.RoundTrip.Lawful.DeserializeBytesInstLawful (tls_codec.spec.NonEmpty.Lawful.RoundTripInstLawful ‹_›))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.DeserializeBytes.Lawful.SizeInstLawful (tls_codec.spec.RoundTrip.Lawful.DeserializeBytesInstLawful (tls_codec.spec.NonEmpty.Lawful.RoundTripInstLawful ‹_›)))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.spec.RoundTrip.Lawful.corecmpPartialEqInstLawful (tls_codec.spec.NonEmpty.Lawful.RoundTripInstLawful ‹_›))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.spec.io.RoundTripStd.Lawful.SerializeInstLawful ‹_›)
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.Serialize.Lawful.SizeInstLawful (tls_codec.spec.io.RoundTripStd.Lawful.SerializeInstLawful ‹_›))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.spec.io.RoundTripStd.Lawful.DeserializeInstLawful ‹_›)
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.Deserialize.Lawful.SizeInstLawful (tls_codec.spec.io.RoundTripStd.Lawful.DeserializeInstLawful ‹_›))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.spec.io.RoundTripStd.Lawful.corecmpPartialEqInstLawful ‹_›)
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.spec.io.NonEmptyStd.Lawful.RoundTripStdInstLawful ‹_›)
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.spec.io.RoundTripStd.Lawful.SerializeInstLawful (tls_codec.spec.io.NonEmptyStd.Lawful.RoundTripStdInstLawful ‹_›))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.Serialize.Lawful.SizeInstLawful (tls_codec.spec.io.RoundTripStd.Lawful.SerializeInstLawful (tls_codec.spec.io.NonEmptyStd.Lawful.RoundTripStdInstLawful ‹_›)))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.spec.io.RoundTripStd.Lawful.DeserializeInstLawful (tls_codec.spec.io.NonEmptyStd.Lawful.RoundTripStdInstLawful ‹_›))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.Deserialize.Lawful.SizeInstLawful (tls_codec.spec.io.RoundTripStd.Lawful.DeserializeInstLawful (tls_codec.spec.io.NonEmptyStd.Lawful.RoundTripStdInstLawful ‹_›)))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.spec.io.RoundTripStd.Lawful.corecmpPartialEqInstLawful (tls_codec.spec.io.NonEmptyStd.Lawful.RoundTripStdInstLawful ‹_›))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.spec.io.SameBytes.Lawful.SerializeInstLawful ‹_›)
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.Serialize.Lawful.SizeInstLawful (tls_codec.spec.io.SameBytes.Lawful.SerializeInstLawful ‹_›))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.spec.io.SameBytes.Lawful.SerializeBytesInstLawful ‹_›)
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.SerializeBytes.Lawful.SizeInstLawful (tls_codec.spec.io.SameBytes.Lawful.SerializeBytesInstLawful ‹_›))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.spec.io.DecodersAgree.Lawful.DeserializeInstLawful ‹_›)
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.Deserialize.Lawful.SizeInstLawful (tls_codec.spec.io.DecodersAgree.Lawful.DeserializeInstLawful ‹_›))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.spec.io.DecodersAgree.Lawful.DeserializeBytesInstLawful ‹_›)
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.DeserializeBytes.Lawful.SizeInstLawful (tls_codec.spec.io.DecodersAgree.Lawful.DeserializeBytesInstLawful ‹_›))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.spec.io.DecodersAgree.Lawful.corecmpPartialEqInstLawful ‹_›)
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.spec.io.RoundTripMixed.Lawful.RoundTripStdInstLawful ‹_›)
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.spec.io.RoundTripStd.Lawful.SerializeInstLawful (tls_codec.spec.io.RoundTripMixed.Lawful.RoundTripStdInstLawful ‹_›))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.Serialize.Lawful.SizeInstLawful (tls_codec.spec.io.RoundTripStd.Lawful.SerializeInstLawful (tls_codec.spec.io.RoundTripMixed.Lawful.RoundTripStdInstLawful ‹_›)))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.spec.io.RoundTripStd.Lawful.DeserializeInstLawful (tls_codec.spec.io.RoundTripMixed.Lawful.RoundTripStdInstLawful ‹_›))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.Deserialize.Lawful.SizeInstLawful (tls_codec.spec.io.RoundTripStd.Lawful.DeserializeInstLawful (tls_codec.spec.io.RoundTripMixed.Lawful.RoundTripStdInstLawful ‹_›)))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.spec.io.RoundTripStd.Lawful.corecmpPartialEqInstLawful (tls_codec.spec.io.RoundTripMixed.Lawful.RoundTripStdInstLawful ‹_›))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.spec.io.RoundTripMixed.Lawful.DecodersAgreeInstLawful ‹_›)
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.spec.io.DecodersAgree.Lawful.DeserializeInstLawful (tls_codec.spec.io.RoundTripMixed.Lawful.DecodersAgreeInstLawful ‹_›))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.Deserialize.Lawful.SizeInstLawful (tls_codec.spec.io.DecodersAgree.Lawful.DeserializeInstLawful (tls_codec.spec.io.RoundTripMixed.Lawful.DecodersAgreeInstLawful ‹_›)))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.spec.io.DecodersAgree.Lawful.DeserializeBytesInstLawful (tls_codec.spec.io.RoundTripMixed.Lawful.DecodersAgreeInstLawful ‹_›))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.DeserializeBytes.Lawful.SizeInstLawful (tls_codec.spec.io.DecodersAgree.Lawful.DeserializeBytesInstLawful (tls_codec.spec.io.RoundTripMixed.Lawful.DecodersAgreeInstLawful ‹_›)))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| exact tls_codec.spec.io.DecodersAgree.Lawful.corecmpPartialEqInstLawful (tls_codec.spec.io.RoundTripMixed.Lawful.DecodersAgreeInstLawful ‹_›))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| (apply alloc.string.String.Insts.CoreCmpPartialEqString.Lawful <;> lawful_hyp))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| (apply alloc.vec.Vec.Insts.CoreCmpPartialEqVec.Lawful <;> lawful_hyp))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| (apply core.Array.Insts.CoreCmpPartialEqArray.Lawful <;> lawful_hyp))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| (apply core.U16.Insts.CoreCmpPartialEqU16.Lawful <;> lawful_hyp))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| (apply core.U32.Insts.CoreCmpPartialEqU32.Lawful <;> lawful_hyp))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| (apply core.U64.Insts.CoreCmpPartialEqU64.Lawful <;> lawful_hyp))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| (apply core.U8.Insts.CoreCmpPartialEqU8.Lawful <;> lawful_hyp))
macro_rules | `(tactic| lawful_hyp_aux) => `(tactic| (apply core.option.Option.Insts.CoreCmpPartialEqOption.Lawful <;> lawful_hyp))

/-- A parent field: the parent impl's `Lawful` theorem, its `…Lawful` arguments from the
hypotheses. -/
macro "lawful_parent " t:ident : tactic =>
  `(tactic| first | (apply $t <;> lawful_hyp) | lawful_hyp)

noncomputable section

namespace tls_codec

/-! ## 1a. Function specs: monomorphic

Function specs without trait-instance arguments. Grouped by source area. -/

/-! ### Length arithmetic (lib.rs) -/

theorem checked_capacity.spec.proof (len : Std.Usize) :
  checked_capacity.spec len
  := by
  unfold checked_capacity.spec
  pf_fc_combine checked_capacity.spec.panic_freedom checked_capacity.spec.functional_correctness

theorem checked_alloc_len.spec.proof (a : Std.Usize) (b : Std.Usize) :
  checked_alloc_len.spec a b
  := by
  unfold checked_alloc_len.spec
  pf_fc_combine checked_alloc_len.spec.panic_freedom checked_alloc_len.spec.functional_correctness

/-! ### quic_vec (VLBytes, ContentLength, Vec/Slice/Str/String) -/

theorem quic_vec.tls_serialize_bytes_len.spec.proof (bytes : Slice Std.U8) :
  quic_vec.tls_serialize_bytes_len.spec bytes
  := by
  unfold quic_vec.tls_serialize_bytes_len.spec
  pf_fc_combine quic_vec.tls_serialize_bytes_len.spec.panic_freedom quic_vec.tls_serialize_bytes_len.spec.functional_correctness

theorem quic_vec.ContentLength.new.spec.proof (value : varint.TlsVarInt) :
  quic_vec.ContentLength.new.spec value
  := by
  unfold quic_vec.ContentLength.new.spec
  pf_fc_combine quic_vec.ContentLength.new.spec.panic_freedom quic_vec.ContentLength.new.spec.functional_correctness

theorem quic_vec.ContentLength.from_usize.spec.proof (value : Std.Usize) :
  quic_vec.ContentLength.from_usize.spec value
  := by
  unfold quic_vec.ContentLength.from_usize.spec
  pf_fc_combine quic_vec.ContentLength.from_usize.spec.panic_freedom quic_vec.ContentLength.from_usize.spec.functional_correctness

theorem
  quic_vec.VLBytes.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec.proof
  (self : quic_vec.VLBytes) :
  quic_vec.VLBytes.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec self
  := by
  unfold quic_vec.VLBytes.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec
  pf_fc_combine quic_vec.VLBytes.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec.panic_freedom quic_vec.VLBytes.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec.functional_correctness

theorem quic_vec.VLBytes.as_slice.spec.proof (self : quic_vec.VLBytes) :
  quic_vec.VLBytes.as_slice.spec self
  := by
  unfold quic_vec.VLBytes.as_slice.spec
  pf_fc_combine quic_vec.VLBytes.as_slice.spec.panic_freedom quic_vec.VLBytes.as_slice.spec.functional_correctness

theorem quic_vec.VLBytes.push.spec.proof
  (self : quic_vec.VLBytes) (value : Std.U8) :
  quic_vec.VLBytes.push.spec self value
  := by
  unfold quic_vec.VLBytes.push.spec
  pf_fc_combine quic_vec.VLBytes.push.spec.panic_freedom quic_vec.VLBytes.push.spec.functional_correctness

theorem quic_vec.VLBytes.pop.spec.proof (self : quic_vec.VLBytes) :
  quic_vec.VLBytes.pop.spec self
  := by
  unfold quic_vec.VLBytes.pop.spec
  pf_fc_combine quic_vec.VLBytes.pop.spec.panic_freedom quic_vec.VLBytes.pop.spec.functional_correctness

theorem quic_vec.VLByteVec.as_slice.spec.proof (self : quic_vec.VLByteVec) :
  quic_vec.VLByteVec.as_slice.spec self
  := by
  unfold quic_vec.VLByteVec.as_slice.spec
  pf_fc_combine quic_vec.VLByteVec.as_slice.spec.panic_freedom quic_vec.VLByteVec.as_slice.spec.functional_correctness

theorem quic_vec.VLByteVec.push.spec.proof
  (self : quic_vec.VLByteVec) (value : Std.U8) :
  quic_vec.VLByteVec.push.spec self value
  := by
  unfold quic_vec.VLByteVec.push.spec
  pf_fc_combine quic_vec.VLByteVec.push.spec.panic_freedom quic_vec.VLByteVec.push.spec.functional_correctness

theorem quic_vec.VLByteVec.pop.spec.proof (self : quic_vec.VLByteVec) :
  quic_vec.VLByteVec.pop.spec self
  := by
  unfold quic_vec.VLByteVec.pop.spec
  pf_fc_combine quic_vec.VLByteVec.pop.spec.panic_freedom quic_vec.VLByteVec.pop.spec.functional_correctness

theorem quic_vec.VLByteSlice.as_slice.spec.proof
  (self : quic_vec.VLByteSlice) : quic_vec.VLByteSlice.as_slice.spec self
  := by
  unfold quic_vec.VLByteSlice.as_slice.spec
  pf_fc_combine quic_vec.VLByteSlice.as_slice.spec.panic_freedom quic_vec.VLByteSlice.as_slice.spec.functional_correctness

theorem
  quic_vec.VLByteSlice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec.proof
  (self : quic_vec.VLByteSlice) :
  quic_vec.VLByteSlice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec
    self
  := by
  unfold quic_vec.VLByteSlice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec
  pf_fc_combine quic_vec.VLByteSlice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec.panic_freedom quic_vec.VLByteSlice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec.functional_correctness

theorem
  alloc.string.String.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.proof
  (bytes : Slice Std.U8) :
  alloc.string.String.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec
    bytes
  := by
  unfold alloc.string.String.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec
  pf_fc_combine alloc.string.String.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.panic_freedom alloc.string.String.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.functional_correctness

theorem quic_vec.secret_bytes.SecretVLBytes.as_slice.spec.proof
  (self : quic_vec.secret_bytes.SecretVLBytes) :
  quic_vec.secret_bytes.SecretVLBytes.as_slice.spec self
  := by
  unfold quic_vec.secret_bytes.SecretVLBytes.as_slice.spec
  pf_fc_combine quic_vec.secret_bytes.SecretVLBytes.as_slice.spec.panic_freedom quic_vec.secret_bytes.SecretVLBytes.as_slice.spec.functional_correctness

theorem quic_vec.secret_bytes.SecretVLBytes.push.spec.proof
  (self : quic_vec.secret_bytes.SecretVLBytes) (value : Std.U8) :
  quic_vec.secret_bytes.SecretVLBytes.push.spec self value
  := by
  unfold quic_vec.secret_bytes.SecretVLBytes.push.spec
  pf_fc_combine quic_vec.secret_bytes.SecretVLBytes.push.spec.panic_freedom quic_vec.secret_bytes.SecretVLBytes.push.spec.functional_correctness

theorem quic_vec.secret_bytes.SecretVLBytes.pop.spec.proof
  (self : quic_vec.secret_bytes.SecretVLBytes) :
  quic_vec.secret_bytes.SecretVLBytes.pop.spec self
  := by
  unfold quic_vec.secret_bytes.SecretVLBytes.pop.spec
  pf_fc_combine quic_vec.secret_bytes.SecretVLBytes.pop.spec.panic_freedom quic_vec.secret_bytes.SecretVLBytes.pop.spec.functional_correctness

theorem quic_vec.secret_byte_vec.SecretVLByteVec.as_slice.spec.proof
  (self : quic_vec.secret_byte_vec.SecretVLByteVec) :
  quic_vec.secret_byte_vec.SecretVLByteVec.as_slice.spec self
  := by
  unfold quic_vec.secret_byte_vec.SecretVLByteVec.as_slice.spec
  pf_fc_combine quic_vec.secret_byte_vec.SecretVLByteVec.as_slice.spec.panic_freedom quic_vec.secret_byte_vec.SecretVLByteVec.as_slice.spec.functional_correctness

theorem quic_vec.secret_byte_vec.SecretVLByteVec.push.spec.proof
  (self : quic_vec.secret_byte_vec.SecretVLByteVec) (value : Std.U8) :
  quic_vec.secret_byte_vec.SecretVLByteVec.push.spec self value
  := by
  unfold quic_vec.secret_byte_vec.SecretVLByteVec.push.spec
  pf_fc_combine quic_vec.secret_byte_vec.SecretVLByteVec.push.spec.panic_freedom quic_vec.secret_byte_vec.SecretVLByteVec.push.spec.functional_correctness

theorem quic_vec.secret_byte_vec.SecretVLByteVec.pop.spec.proof
  (self : quic_vec.secret_byte_vec.SecretVLByteVec) :
  quic_vec.secret_byte_vec.SecretVLByteVec.pop.spec self
  := by
  unfold quic_vec.secret_byte_vec.SecretVLByteVec.pop.spec
  pf_fc_combine quic_vec.secret_byte_vec.SecretVLByteVec.pop.spec.panic_freedom quic_vec.secret_byte_vec.SecretVLByteVec.pop.spec.functional_correctness

/-! ### Round-trip lemmas (spec.rs) -/

theorem spec.u8_encode_decode.spec.proof (value : Std.U8) :
  spec.u8_encode_decode.spec value
  := by
  unfold spec.u8_encode_decode.spec
  pf_fc_combine spec.u8_encode_decode.spec.panic_freedom spec.u8_encode_decode.spec.functional_correctness

theorem spec.u8_decode_encode.spec.proof (bytes : Slice Std.U8) :
  spec.u8_decode_encode.spec bytes
  := by
  unfold spec.u8_decode_encode.spec
  pf_fc_combine spec.u8_decode_encode.spec.panic_freedom spec.u8_decode_encode.spec.functional_correctness

theorem spec.u16_encode_decode.spec.proof (value : Std.U16) :
  spec.u16_encode_decode.spec value
  := by
  unfold spec.u16_encode_decode.spec
  pf_fc_combine spec.u16_encode_decode.spec.panic_freedom spec.u16_encode_decode.spec.functional_correctness

theorem spec.u16_decode_encode.spec.proof (bytes : Slice Std.U8) :
  spec.u16_decode_encode.spec bytes
  := by
  unfold spec.u16_decode_encode.spec
  pf_fc_combine spec.u16_decode_encode.spec.panic_freedom spec.u16_decode_encode.spec.functional_correctness

theorem spec.u32_encode_decode.spec.proof (value : Std.U32) :
  spec.u32_encode_decode.spec value
  := by
  unfold spec.u32_encode_decode.spec
  pf_fc_combine spec.u32_encode_decode.spec.panic_freedom spec.u32_encode_decode.spec.functional_correctness

theorem spec.u32_decode_encode.spec.proof (bytes : Slice Std.U8) :
  spec.u32_decode_encode.spec bytes
  := by
  unfold spec.u32_decode_encode.spec
  pf_fc_combine spec.u32_decode_encode.spec.panic_freedom spec.u32_decode_encode.spec.functional_correctness

theorem spec.u64_encode_decode.spec.proof (value : Std.U64) :
  spec.u64_encode_decode.spec value
  := by
  unfold spec.u64_encode_decode.spec
  pf_fc_combine spec.u64_encode_decode.spec.panic_freedom spec.u64_encode_decode.spec.functional_correctness

theorem spec.u64_decode_encode.spec.proof (bytes : Slice Std.U8) :
  spec.u64_decode_encode.spec bytes
  := by
  unfold spec.u64_decode_encode.spec
  pf_fc_combine spec.u64_decode_encode.spec.panic_freedom spec.u64_decode_encode.spec.functional_correctness

theorem spec.u24_encode_decode.spec.proof (value : U24) :
  spec.u24_encode_decode.spec value
  := by
  unfold spec.u24_encode_decode.spec
  pf_fc_combine spec.u24_encode_decode.spec.panic_freedom spec.u24_encode_decode.spec.functional_correctness

theorem spec.u24_decode_encode.spec.proof (bytes : Slice Std.U8) :
  spec.u24_decode_encode.spec bytes
  := by
  unfold spec.u24_decode_encode.spec
  pf_fc_combine spec.u24_decode_encode.spec.panic_freedom spec.u24_decode_encode.spec.functional_correctness

theorem spec.array4_encode_decode.spec.proof (value : Array Std.U8 4#usize) :
  spec.array4_encode_decode.spec value
  := by
  unfold spec.array4_encode_decode.spec
  pf_fc_combine spec.array4_encode_decode.spec.panic_freedom spec.array4_encode_decode.spec.functional_correctness

theorem spec.array4_decode_encode.spec.proof (bytes : Slice Std.U8) :
  spec.array4_decode_encode.spec bytes
  := by
  unfold spec.array4_decode_encode.spec
  pf_fc_combine spec.array4_decode_encode.spec.panic_freedom spec.array4_decode_encode.spec.functional_correctness

theorem spec.option_u16_encode_decode.spec.proof
  (value : core.option.Option Std.U16) :
  spec.option_u16_encode_decode.spec value
  := by
  unfold spec.option_u16_encode_decode.spec
  pf_fc_combine spec.option_u16_encode_decode.spec.panic_freedom spec.option_u16_encode_decode.spec.functional_correctness

theorem spec.option_u16_decode_encode.spec.proof (bytes : Slice Std.U8) :
  spec.option_u16_decode_encode.spec bytes
  := by
  unfold spec.option_u16_decode_encode.spec
  pf_fc_combine spec.option_u16_decode_encode.spec.panic_freedom spec.option_u16_decode_encode.spec.functional_correctness

theorem spec.varint_encode_decode.spec.proof (value : varint.TlsVarInt) :
  spec.varint_encode_decode.spec value
  := by
  unfold spec.varint_encode_decode.spec
  pf_fc_combine spec.varint_encode_decode.spec.panic_freedom spec.varint_encode_decode.spec.functional_correctness

theorem spec.varint_decode_encode.spec.proof (bytes : Slice Std.U8) :
  spec.varint_decode_encode.spec bytes
  := by
  unfold spec.varint_decode_encode.spec
  pf_fc_combine spec.varint_decode_encode.spec.panic_freedom spec.varint_decode_encode.spec.functional_correctness

theorem spec.vlbytes_encode_decode.spec.proof (value : quic_vec.VLBytes) :
  spec.vlbytes_encode_decode.spec value
  := by
  unfold spec.vlbytes_encode_decode.spec
  pf_fc_combine spec.vlbytes_encode_decode.spec.panic_freedom spec.vlbytes_encode_decode.spec.functional_correctness

theorem spec.vlbytes_decode_encode.spec.proof (bytes : Slice Std.U8) :
  spec.vlbytes_decode_encode.spec bytes
  := by
  unfold spec.vlbytes_decode_encode.spec
  pf_fc_combine spec.vlbytes_decode_encode.spec.panic_freedom spec.vlbytes_decode_encode.spec.functional_correctness

theorem spec.byte_vec_u8_encode_decode.spec.proof
  (value : tls_vec.TlsByteVecU8) : spec.byte_vec_u8_encode_decode.spec value
  := by
  unfold spec.byte_vec_u8_encode_decode.spec
  pf_fc_combine spec.byte_vec_u8_encode_decode.spec.panic_freedom spec.byte_vec_u8_encode_decode.spec.functional_correctness

theorem spec.byte_vec_u8_decode_encode.spec.proof (bytes : Slice Std.U8) :
  spec.byte_vec_u8_decode_encode.spec bytes
  := by
  unfold spec.byte_vec_u8_decode_encode.spec
  pf_fc_combine spec.byte_vec_u8_decode_encode.spec.panic_freedom spec.byte_vec_u8_decode_encode.spec.functional_correctness

theorem spec.byte_vec_u16_encode_decode.spec.proof
  (value : tls_vec.TlsByteVecU16) : spec.byte_vec_u16_encode_decode.spec value
  := by
  unfold spec.byte_vec_u16_encode_decode.spec
  pf_fc_combine spec.byte_vec_u16_encode_decode.spec.panic_freedom spec.byte_vec_u16_encode_decode.spec.functional_correctness

theorem spec.byte_vec_u16_decode_encode.spec.proof (bytes : Slice Std.U8) :
  spec.byte_vec_u16_decode_encode.spec bytes
  := by
  unfold spec.byte_vec_u16_decode_encode.spec
  pf_fc_combine spec.byte_vec_u16_decode_encode.spec.panic_freedom spec.byte_vec_u16_decode_encode.spec.functional_correctness

theorem spec.byte_vec_u24_encode_decode.spec.proof
  (value : tls_vec.TlsByteVecU24) : spec.byte_vec_u24_encode_decode.spec value
  := by
  unfold spec.byte_vec_u24_encode_decode.spec
  pf_fc_combine spec.byte_vec_u24_encode_decode.spec.panic_freedom spec.byte_vec_u24_encode_decode.spec.functional_correctness

theorem spec.byte_vec_u24_decode_encode.spec.proof (bytes : Slice Std.U8) :
  spec.byte_vec_u24_decode_encode.spec bytes
  := by
  unfold spec.byte_vec_u24_decode_encode.spec
  pf_fc_combine spec.byte_vec_u24_decode_encode.spec.panic_freedom spec.byte_vec_u24_decode_encode.spec.functional_correctness

theorem spec.byte_vec_u32_encode_decode.spec.proof
  (value : tls_vec.TlsByteVecU32) : spec.byte_vec_u32_encode_decode.spec value
  := by
  unfold spec.byte_vec_u32_encode_decode.spec
  pf_fc_combine spec.byte_vec_u32_encode_decode.spec.panic_freedom spec.byte_vec_u32_encode_decode.spec.functional_correctness

theorem spec.byte_vec_u32_decode_encode.spec.proof (bytes : Slice Std.U8) :
  spec.byte_vec_u32_decode_encode.spec bytes
  := by
  unfold spec.byte_vec_u32_decode_encode.spec
  pf_fc_combine spec.byte_vec_u32_decode_encode.spec.panic_freedom spec.byte_vec_u32_decode_encode.spec.functional_correctness

theorem spec.vec_u16_encode_decode.spec.proof (value : alloc.vec.Vec Std.U16) :
  spec.vec_u16_encode_decode.spec value
  := by
  unfold spec.vec_u16_encode_decode.spec
  pf_fc_combine spec.vec_u16_encode_decode.spec.panic_freedom spec.vec_u16_encode_decode.spec.functional_correctness

theorem spec.vec_u16_decode_encode.spec.proof (bytes : Slice Std.U8) :
  spec.vec_u16_decode_encode.spec bytes
  := by
  unfold spec.vec_u16_decode_encode.spec
  pf_fc_combine spec.vec_u16_decode_encode.spec.panic_freedom spec.vec_u16_decode_encode.spec.functional_correctness

theorem spec.string_encode_decode.spec.proof (value : alloc.string.String) :
  spec.string_encode_decode.spec value
  := by
  unfold spec.string_encode_decode.spec
  pf_fc_combine spec.string_encode_decode.spec.panic_freedom spec.string_encode_decode.spec.functional_correctness

theorem spec.string_decode_encode.spec.proof (bytes : Slice Std.U8) :
  spec.string_decode_encode.spec bytes
  := by
  unfold spec.string_decode_encode.spec
  pf_fc_combine spec.string_decode_encode.spec.panic_freedom spec.string_decode_encode.spec.functional_correctness

/-! ### varint -/

theorem varint.check_min_len.spec.proof (_value : Std.U64) (_len : Std.Usize) :
  varint.check_min_len.spec _value _len
  := by
  unfold varint.check_min_len.spec
  pf_fc_combine varint.check_min_len.spec.panic_freedom varint.check_min_len.spec.functional_correctness

theorem varint.calculate_value.spec.proof (byte : Std.U8) :
  varint.calculate_value.spec byte
  := by
  unfold varint.calculate_value.spec
  pf_fc_combine varint.calculate_value.spec.panic_freedom varint.calculate_value.spec.functional_correctness

theorem
  varint.TlsVarInt.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec.proof
  (self : varint.TlsVarInt) :
  varint.TlsVarInt.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec self
  := by
  unfold varint.TlsVarInt.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec
  pf_fc_combine varint.TlsVarInt.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec.panic_freedom varint.TlsVarInt.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec.functional_correctness

theorem
  varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.proof
  (bytes : Slice Std.U8) :
  varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec
    bytes
  := by
  unfold varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec
  pf_fc_combine varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.panic_freedom varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.functional_correctness

theorem varint.TlsVarInt.try_new.spec.proof (value : Std.U64) :
  varint.TlsVarInt.try_new.spec value
  := by
  unfold varint.TlsVarInt.try_new.spec
  pf_fc_combine varint.TlsVarInt.try_new.spec.panic_freedom varint.TlsVarInt.try_new.spec.functional_correctness

theorem varint.TlsVarInt.value.spec.proof (self : varint.TlsVarInt) :
  varint.TlsVarInt.value.spec self
  := by
  unfold varint.TlsVarInt.value.spec
  pf_fc_combine varint.TlsVarInt.value.spec.panic_freedom varint.TlsVarInt.value.spec.functional_correctness

theorem varint.TlsVarInt.bytes_len.spec.proof (self : varint.TlsVarInt) :
  varint.TlsVarInt.bytes_len.spec self
  := by
  unfold varint.TlsVarInt.bytes_len.spec
  pf_fc_combine varint.TlsVarInt.bytes_len.spec.panic_freedom varint.TlsVarInt.bytes_len.spec.functional_correctness

theorem varint.TlsVarInt.write_bytes.spec.proof
  (self : varint.TlsVarInt) (buf : Slice Std.U8) :
  varint.TlsVarInt.write_bytes.spec self buf
  := by
  unfold varint.TlsVarInt.write_bytes.spec
  pf_fc_combine varint.TlsVarInt.write_bytes.spec.panic_freedom varint.TlsVarInt.write_bytes.spec.functional_correctness

theorem varint.TlsVarInt.Insts.CoreConvertTryFromU64Error.try_from.spec.proof
  (value : Std.U64) :
  varint.TlsVarInt.Insts.CoreConvertTryFromU64Error.try_from.spec value
  := by
  unfold varint.TlsVarInt.Insts.CoreConvertTryFromU64Error.try_from.spec
  pf_fc_combine varint.TlsVarInt.Insts.CoreConvertTryFromU64Error.try_from.spec.panic_freedom varint.TlsVarInt.Insts.CoreConvertTryFromU64Error.try_from.spec.functional_correctness

theorem U64.Insts.CoreConvertFromTlsVarInt.from.spec.proof
  (value : varint.TlsVarInt) :
  U64.Insts.CoreConvertFromTlsVarInt.from.spec value
  := by
  unfold U64.Insts.CoreConvertFromTlsVarInt.from.spec
  pf_fc_combine U64.Insts.CoreConvertFromTlsVarInt.from.spec.panic_freedom U64.Insts.CoreConvertFromTlsVarInt.from.spec.functional_correctness

/-! ### U24 (lib.rs) -/

theorem U24.from_be_bytes.spec.proof (bytes : Array Std.U8 3#usize) :
  U24.from_be_bytes.spec bytes
  := by
  unfold U24.from_be_bytes.spec
  pf_fc_combine U24.from_be_bytes.spec.panic_freedom U24.from_be_bytes.spec.functional_correctness

theorem U24.to_be_bytes.spec.proof (self : U24) : U24.to_be_bytes.spec self
  := by
  unfold U24.to_be_bytes.spec
  pf_fc_combine U24.to_be_bytes.spec.panic_freedom U24.to_be_bytes.spec.functional_correctness

theorem Usize.Insts.CoreConvertFromU24.from.spec.proof (value : U24) :
  Usize.Insts.CoreConvertFromU24.from.spec value
  := by
  unfold Usize.Insts.CoreConvertFromU24.from.spec
  pf_fc_combine Usize.Insts.CoreConvertFromU24.from.spec.panic_freedom Usize.Insts.CoreConvertFromU24.from.spec.functional_correctness

theorem U24.Insts.CoreConvertTryFromUsizeU24OverflowError.try_from.spec.proof
  (value : Std.Usize) :
  U24.Insts.CoreConvertTryFromUsizeU24OverflowError.try_from.spec value
  := by
  unfold U24.Insts.CoreConvertTryFromUsizeU24OverflowError.try_from.spec
  pf_fc_combine U24.Insts.CoreConvertTryFromUsizeU24OverflowError.try_from.spec.panic_freedom U24.Insts.CoreConvertTryFromUsizeU24OverflowError.try_from.spec.functional_correctness

/-! ### Arrays (arrays.rs) -/

theorem
  ArrayU8LEN.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.proof
  (LEN : Std.Usize) (bytes : Slice Std.U8) :
  ArrayU8LEN.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec LEN
    bytes
  := by
  unfold ArrayU8LEN.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec
  pf_fc_combine ArrayU8LEN.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.panic_freedom ArrayU8LEN.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.functional_correctness

/-! ### Integer primitives (primitives.rs) -/

theorem U8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.proof
  (bytes : Slice Std.U8) :
  U8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec bytes
  := by
  unfold U8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec
  pf_fc_combine U8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.panic_freedom U8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.functional_correctness

theorem U16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.proof
  (bytes : Slice Std.U8) :
  U16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec bytes
  := by
  unfold U16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec
  pf_fc_combine U16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.panic_freedom U16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.functional_correctness

theorem U24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.proof
  (bytes : Slice Std.U8) :
  U24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec bytes
  := by
  unfold U24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec
  pf_fc_combine U24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.panic_freedom U24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.functional_correctness

theorem U32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.proof
  (bytes : Slice Std.U8) :
  U32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec bytes
  := by
  unfold U32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec
  pf_fc_combine U32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.panic_freedom U32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.functional_correctness

theorem U64.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.proof
  (bytes : Slice Std.U8) :
  U64.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec bytes
  := by
  unfold U64.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec
  pf_fc_combine U64.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.panic_freedom U64.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.functional_correctness

/-! ### tls_vec: TlsVecU* -/

theorem tls_vec.TlsVecU8.new.spec.proof {T : Type _} (vec : alloc.vec.Vec T) :
  tls_vec.TlsVecU8.new.spec vec
  := by
  unfold tls_vec.TlsVecU8.new.spec
  pf_fc_combine tls_vec.TlsVecU8.new.spec.panic_freedom tls_vec.TlsVecU8.new.spec.functional_correctness

theorem tls_vec.TlsVecU8.len.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU8 T) : tls_vec.TlsVecU8.len.spec self
  := by
  unfold tls_vec.TlsVecU8.len.spec
  pf_fc_combine tls_vec.TlsVecU8.len.spec.panic_freedom tls_vec.TlsVecU8.len.spec.functional_correctness

theorem tls_vec.TlsVecU8.is_empty.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU8 T) :
  tls_vec.TlsVecU8.is_empty.spec self
  := by
  unfold tls_vec.TlsVecU8.is_empty.spec
  pf_fc_combine tls_vec.TlsVecU8.is_empty.spec.panic_freedom tls_vec.TlsVecU8.is_empty.spec.functional_correctness

theorem tls_vec.TlsVecU8.into_vec.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU8 T) :
  tls_vec.TlsVecU8.into_vec.spec self
  := by
  unfold tls_vec.TlsVecU8.into_vec.spec
  pf_fc_combine tls_vec.TlsVecU8.into_vec.spec.panic_freedom tls_vec.TlsVecU8.into_vec.spec.functional_correctness

theorem tls_vec.TlsVecU8.push.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU8 T) (value : T) :
  tls_vec.TlsVecU8.push.spec self value
  := by
  unfold tls_vec.TlsVecU8.push.spec
  pf_fc_combine tls_vec.TlsVecU8.push.spec.panic_freedom tls_vec.TlsVecU8.push.spec.functional_correctness

theorem tls_vec.TlsVecU8.pop.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU8 T) : tls_vec.TlsVecU8.pop.spec self
  := by
  unfold tls_vec.TlsVecU8.pop.spec
  pf_fc_combine tls_vec.TlsVecU8.pop.spec.panic_freedom tls_vec.TlsVecU8.pop.spec.functional_correctness

theorem tls_vec.TlsVecU8.remove.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU8 T) (index : Std.Usize) :
  tls_vec.TlsVecU8.remove.spec self index
  := by
  unfold tls_vec.TlsVecU8.remove.spec
  pf_fc_combine tls_vec.TlsVecU8.remove.spec.panic_freedom tls_vec.TlsVecU8.remove.spec.functional_correctness

theorem tls_vec.TlsVecU8.get.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU8 T) (index : Std.Usize) :
  tls_vec.TlsVecU8.get.spec self index
  := by
  unfold tls_vec.TlsVecU8.get.spec
  pf_fc_combine tls_vec.TlsVecU8.get.spec.panic_freedom tls_vec.TlsVecU8.get.spec.functional_correctness

theorem tls_vec.TlsVecU8.len_len.spec.proof (T : Type _) :
  tls_vec.TlsVecU8.len_len.spec T
  := by
  unfold tls_vec.TlsVecU8.len_len.spec
  pf_fc_combine tls_vec.TlsVecU8.len_len.spec.panic_freedom tls_vec.TlsVecU8.len_len.spec.functional_correctness

theorem tls_vec.TlsVecU8.Insts.CoreOpsIndexIndexUsizeT.index.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU8 T) (i : Std.Usize) :
  tls_vec.TlsVecU8.Insts.CoreOpsIndexIndexUsizeT.index.spec self i
  := by
  unfold tls_vec.TlsVecU8.Insts.CoreOpsIndexIndexUsizeT.index.spec
  pf_fc_combine tls_vec.TlsVecU8.Insts.CoreOpsIndexIndexUsizeT.index.spec.panic_freedom tls_vec.TlsVecU8.Insts.CoreOpsIndexIndexUsizeT.index.spec.functional_correctness

theorem tls_vec.TlsVecU8.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU8 T) (i : Std.Usize) :
  tls_vec.TlsVecU8.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec self i
  := by
  unfold tls_vec.TlsVecU8.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec
  pf_fc_combine tls_vec.TlsVecU8.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.panic_freedom tls_vec.TlsVecU8.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.functional_correctness

theorem tls_vec.TlsVecU16.new.spec.proof {T : Type _} (vec : alloc.vec.Vec T) :
  tls_vec.TlsVecU16.new.spec vec
  := by
  unfold tls_vec.TlsVecU16.new.spec
  pf_fc_combine tls_vec.TlsVecU16.new.spec.panic_freedom tls_vec.TlsVecU16.new.spec.functional_correctness

theorem tls_vec.TlsVecU16.len.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU16 T) : tls_vec.TlsVecU16.len.spec self
  := by
  unfold tls_vec.TlsVecU16.len.spec
  pf_fc_combine tls_vec.TlsVecU16.len.spec.panic_freedom tls_vec.TlsVecU16.len.spec.functional_correctness

theorem tls_vec.TlsVecU16.is_empty.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU16 T) :
  tls_vec.TlsVecU16.is_empty.spec self
  := by
  unfold tls_vec.TlsVecU16.is_empty.spec
  pf_fc_combine tls_vec.TlsVecU16.is_empty.spec.panic_freedom tls_vec.TlsVecU16.is_empty.spec.functional_correctness

theorem tls_vec.TlsVecU16.into_vec.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU16 T) :
  tls_vec.TlsVecU16.into_vec.spec self
  := by
  unfold tls_vec.TlsVecU16.into_vec.spec
  pf_fc_combine tls_vec.TlsVecU16.into_vec.spec.panic_freedom tls_vec.TlsVecU16.into_vec.spec.functional_correctness

theorem tls_vec.TlsVecU16.push.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU16 T) (value : T) :
  tls_vec.TlsVecU16.push.spec self value
  := by
  unfold tls_vec.TlsVecU16.push.spec
  pf_fc_combine tls_vec.TlsVecU16.push.spec.panic_freedom tls_vec.TlsVecU16.push.spec.functional_correctness

theorem tls_vec.TlsVecU16.pop.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU16 T) : tls_vec.TlsVecU16.pop.spec self
  := by
  unfold tls_vec.TlsVecU16.pop.spec
  pf_fc_combine tls_vec.TlsVecU16.pop.spec.panic_freedom tls_vec.TlsVecU16.pop.spec.functional_correctness

theorem tls_vec.TlsVecU16.remove.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU16 T) (index : Std.Usize) :
  tls_vec.TlsVecU16.remove.spec self index
  := by
  unfold tls_vec.TlsVecU16.remove.spec
  pf_fc_combine tls_vec.TlsVecU16.remove.spec.panic_freedom tls_vec.TlsVecU16.remove.spec.functional_correctness

theorem tls_vec.TlsVecU16.get.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU16 T) (index : Std.Usize) :
  tls_vec.TlsVecU16.get.spec self index
  := by
  unfold tls_vec.TlsVecU16.get.spec
  pf_fc_combine tls_vec.TlsVecU16.get.spec.panic_freedom tls_vec.TlsVecU16.get.spec.functional_correctness

theorem tls_vec.TlsVecU16.len_len.spec.proof (T : Type _) :
  tls_vec.TlsVecU16.len_len.spec T
  := by
  unfold tls_vec.TlsVecU16.len_len.spec
  pf_fc_combine tls_vec.TlsVecU16.len_len.spec.panic_freedom tls_vec.TlsVecU16.len_len.spec.functional_correctness

theorem tls_vec.TlsVecU16.Insts.CoreOpsIndexIndexUsizeT.index.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU16 T) (i : Std.Usize) :
  tls_vec.TlsVecU16.Insts.CoreOpsIndexIndexUsizeT.index.spec self i
  := by
  unfold tls_vec.TlsVecU16.Insts.CoreOpsIndexIndexUsizeT.index.spec
  pf_fc_combine tls_vec.TlsVecU16.Insts.CoreOpsIndexIndexUsizeT.index.spec.panic_freedom tls_vec.TlsVecU16.Insts.CoreOpsIndexIndexUsizeT.index.spec.functional_correctness

theorem tls_vec.TlsVecU16.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU16 T) (i : Std.Usize) :
  tls_vec.TlsVecU16.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec self i
  := by
  unfold tls_vec.TlsVecU16.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec
  pf_fc_combine tls_vec.TlsVecU16.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.panic_freedom tls_vec.TlsVecU16.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.functional_correctness

theorem tls_vec.TlsVecU24.new.spec.proof {T : Type _} (vec : alloc.vec.Vec T) :
  tls_vec.TlsVecU24.new.spec vec
  := by
  unfold tls_vec.TlsVecU24.new.spec
  pf_fc_combine tls_vec.TlsVecU24.new.spec.panic_freedom tls_vec.TlsVecU24.new.spec.functional_correctness

theorem tls_vec.TlsVecU24.len.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU24 T) : tls_vec.TlsVecU24.len.spec self
  := by
  unfold tls_vec.TlsVecU24.len.spec
  pf_fc_combine tls_vec.TlsVecU24.len.spec.panic_freedom tls_vec.TlsVecU24.len.spec.functional_correctness

theorem tls_vec.TlsVecU24.is_empty.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU24 T) :
  tls_vec.TlsVecU24.is_empty.spec self
  := by
  unfold tls_vec.TlsVecU24.is_empty.spec
  pf_fc_combine tls_vec.TlsVecU24.is_empty.spec.panic_freedom tls_vec.TlsVecU24.is_empty.spec.functional_correctness

theorem tls_vec.TlsVecU24.into_vec.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU24 T) :
  tls_vec.TlsVecU24.into_vec.spec self
  := by
  unfold tls_vec.TlsVecU24.into_vec.spec
  pf_fc_combine tls_vec.TlsVecU24.into_vec.spec.panic_freedom tls_vec.TlsVecU24.into_vec.spec.functional_correctness

theorem tls_vec.TlsVecU24.push.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU24 T) (value : T) :
  tls_vec.TlsVecU24.push.spec self value
  := by
  unfold tls_vec.TlsVecU24.push.spec
  pf_fc_combine tls_vec.TlsVecU24.push.spec.panic_freedom tls_vec.TlsVecU24.push.spec.functional_correctness

theorem tls_vec.TlsVecU24.pop.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU24 T) : tls_vec.TlsVecU24.pop.spec self
  := by
  unfold tls_vec.TlsVecU24.pop.spec
  pf_fc_combine tls_vec.TlsVecU24.pop.spec.panic_freedom tls_vec.TlsVecU24.pop.spec.functional_correctness

theorem tls_vec.TlsVecU24.remove.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU24 T) (index : Std.Usize) :
  tls_vec.TlsVecU24.remove.spec self index
  := by
  unfold tls_vec.TlsVecU24.remove.spec
  pf_fc_combine tls_vec.TlsVecU24.remove.spec.panic_freedom tls_vec.TlsVecU24.remove.spec.functional_correctness

theorem tls_vec.TlsVecU24.get.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU24 T) (index : Std.Usize) :
  tls_vec.TlsVecU24.get.spec self index
  := by
  unfold tls_vec.TlsVecU24.get.spec
  pf_fc_combine tls_vec.TlsVecU24.get.spec.panic_freedom tls_vec.TlsVecU24.get.spec.functional_correctness

theorem tls_vec.TlsVecU24.len_len.spec.proof (T : Type _) :
  tls_vec.TlsVecU24.len_len.spec T
  := by
  unfold tls_vec.TlsVecU24.len_len.spec
  pf_fc_combine tls_vec.TlsVecU24.len_len.spec.panic_freedom tls_vec.TlsVecU24.len_len.spec.functional_correctness

theorem tls_vec.TlsVecU24.Insts.CoreOpsIndexIndexUsizeT.index.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU24 T) (i : Std.Usize) :
  tls_vec.TlsVecU24.Insts.CoreOpsIndexIndexUsizeT.index.spec self i
  := by
  unfold tls_vec.TlsVecU24.Insts.CoreOpsIndexIndexUsizeT.index.spec
  pf_fc_combine tls_vec.TlsVecU24.Insts.CoreOpsIndexIndexUsizeT.index.spec.panic_freedom tls_vec.TlsVecU24.Insts.CoreOpsIndexIndexUsizeT.index.spec.functional_correctness

theorem tls_vec.TlsVecU24.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU24 T) (i : Std.Usize) :
  tls_vec.TlsVecU24.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec self i
  := by
  unfold tls_vec.TlsVecU24.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec
  pf_fc_combine tls_vec.TlsVecU24.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.panic_freedom tls_vec.TlsVecU24.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.functional_correctness

theorem tls_vec.TlsVecU32.new.spec.proof {T : Type _} (vec : alloc.vec.Vec T) :
  tls_vec.TlsVecU32.new.spec vec
  := by
  unfold tls_vec.TlsVecU32.new.spec
  pf_fc_combine tls_vec.TlsVecU32.new.spec.panic_freedom tls_vec.TlsVecU32.new.spec.functional_correctness

theorem tls_vec.TlsVecU32.len.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU32 T) : tls_vec.TlsVecU32.len.spec self
  := by
  unfold tls_vec.TlsVecU32.len.spec
  pf_fc_combine tls_vec.TlsVecU32.len.spec.panic_freedom tls_vec.TlsVecU32.len.spec.functional_correctness

theorem tls_vec.TlsVecU32.is_empty.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU32 T) :
  tls_vec.TlsVecU32.is_empty.spec self
  := by
  unfold tls_vec.TlsVecU32.is_empty.spec
  pf_fc_combine tls_vec.TlsVecU32.is_empty.spec.panic_freedom tls_vec.TlsVecU32.is_empty.spec.functional_correctness

theorem tls_vec.TlsVecU32.into_vec.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU32 T) :
  tls_vec.TlsVecU32.into_vec.spec self
  := by
  unfold tls_vec.TlsVecU32.into_vec.spec
  pf_fc_combine tls_vec.TlsVecU32.into_vec.spec.panic_freedom tls_vec.TlsVecU32.into_vec.spec.functional_correctness

theorem tls_vec.TlsVecU32.push.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU32 T) (value : T) :
  tls_vec.TlsVecU32.push.spec self value
  := by
  unfold tls_vec.TlsVecU32.push.spec
  pf_fc_combine tls_vec.TlsVecU32.push.spec.panic_freedom tls_vec.TlsVecU32.push.spec.functional_correctness

theorem tls_vec.TlsVecU32.pop.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU32 T) : tls_vec.TlsVecU32.pop.spec self
  := by
  unfold tls_vec.TlsVecU32.pop.spec
  pf_fc_combine tls_vec.TlsVecU32.pop.spec.panic_freedom tls_vec.TlsVecU32.pop.spec.functional_correctness

theorem tls_vec.TlsVecU32.remove.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU32 T) (index : Std.Usize) :
  tls_vec.TlsVecU32.remove.spec self index
  := by
  unfold tls_vec.TlsVecU32.remove.spec
  pf_fc_combine tls_vec.TlsVecU32.remove.spec.panic_freedom tls_vec.TlsVecU32.remove.spec.functional_correctness

theorem tls_vec.TlsVecU32.get.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU32 T) (index : Std.Usize) :
  tls_vec.TlsVecU32.get.spec self index
  := by
  unfold tls_vec.TlsVecU32.get.spec
  pf_fc_combine tls_vec.TlsVecU32.get.spec.panic_freedom tls_vec.TlsVecU32.get.spec.functional_correctness

theorem tls_vec.TlsVecU32.len_len.spec.proof (T : Type _) :
  tls_vec.TlsVecU32.len_len.spec T
  := by
  unfold tls_vec.TlsVecU32.len_len.spec
  pf_fc_combine tls_vec.TlsVecU32.len_len.spec.panic_freedom tls_vec.TlsVecU32.len_len.spec.functional_correctness

theorem tls_vec.TlsVecU32.Insts.CoreOpsIndexIndexUsizeT.index.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU32 T) (i : Std.Usize) :
  tls_vec.TlsVecU32.Insts.CoreOpsIndexIndexUsizeT.index.spec self i
  := by
  unfold tls_vec.TlsVecU32.Insts.CoreOpsIndexIndexUsizeT.index.spec
  pf_fc_combine tls_vec.TlsVecU32.Insts.CoreOpsIndexIndexUsizeT.index.spec.panic_freedom tls_vec.TlsVecU32.Insts.CoreOpsIndexIndexUsizeT.index.spec.functional_correctness

theorem tls_vec.TlsVecU32.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.proof
  {T : Type _} (self : tls_vec.TlsVecU32 T) (i : Std.Usize) :
  tls_vec.TlsVecU32.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec self i
  := by
  unfold tls_vec.TlsVecU32.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec
  pf_fc_combine tls_vec.TlsVecU32.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.panic_freedom tls_vec.TlsVecU32.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.functional_correctness

/-! ### tls_vec: TlsByteVecU* -/

theorem tls_vec.TlsByteVecU8.new.spec.proof (vec : alloc.vec.Vec Std.U8) :
  tls_vec.TlsByteVecU8.new.spec vec
  := by
  unfold tls_vec.TlsByteVecU8.new.spec
  pf_fc_combine tls_vec.TlsByteVecU8.new.spec.panic_freedom tls_vec.TlsByteVecU8.new.spec.functional_correctness

theorem tls_vec.TlsByteVecU8.len.spec.proof (self : tls_vec.TlsByteVecU8) :
  tls_vec.TlsByteVecU8.len.spec self
  := by
  unfold tls_vec.TlsByteVecU8.len.spec
  pf_fc_combine tls_vec.TlsByteVecU8.len.spec.panic_freedom tls_vec.TlsByteVecU8.len.spec.functional_correctness

theorem tls_vec.TlsByteVecU8.is_empty.spec.proof
  (self : tls_vec.TlsByteVecU8) : tls_vec.TlsByteVecU8.is_empty.spec self
  := by
  unfold tls_vec.TlsByteVecU8.is_empty.spec
  pf_fc_combine tls_vec.TlsByteVecU8.is_empty.spec.panic_freedom tls_vec.TlsByteVecU8.is_empty.spec.functional_correctness

theorem tls_vec.TlsByteVecU8.into_vec.spec.proof
  (self : tls_vec.TlsByteVecU8) : tls_vec.TlsByteVecU8.into_vec.spec self
  := by
  unfold tls_vec.TlsByteVecU8.into_vec.spec
  pf_fc_combine tls_vec.TlsByteVecU8.into_vec.spec.panic_freedom tls_vec.TlsByteVecU8.into_vec.spec.functional_correctness

theorem tls_vec.TlsByteVecU8.push.spec.proof
  (self : tls_vec.TlsByteVecU8) (value : Std.U8) :
  tls_vec.TlsByteVecU8.push.spec self value
  := by
  unfold tls_vec.TlsByteVecU8.push.spec
  pf_fc_combine tls_vec.TlsByteVecU8.push.spec.panic_freedom tls_vec.TlsByteVecU8.push.spec.functional_correctness

theorem tls_vec.TlsByteVecU8.pop.spec.proof (self : tls_vec.TlsByteVecU8) :
  tls_vec.TlsByteVecU8.pop.spec self
  := by
  unfold tls_vec.TlsByteVecU8.pop.spec
  pf_fc_combine tls_vec.TlsByteVecU8.pop.spec.panic_freedom tls_vec.TlsByteVecU8.pop.spec.functional_correctness

theorem tls_vec.TlsByteVecU8.remove.spec.proof
  (self : tls_vec.TlsByteVecU8) (index : Std.Usize) :
  tls_vec.TlsByteVecU8.remove.spec self index
  := by
  unfold tls_vec.TlsByteVecU8.remove.spec
  pf_fc_combine tls_vec.TlsByteVecU8.remove.spec.panic_freedom tls_vec.TlsByteVecU8.remove.spec.functional_correctness

theorem tls_vec.TlsByteVecU8.get.spec.proof
  (self : tls_vec.TlsByteVecU8) (index : Std.Usize) :
  tls_vec.TlsByteVecU8.get.spec self index
  := by
  unfold tls_vec.TlsByteVecU8.get.spec
  pf_fc_combine tls_vec.TlsByteVecU8.get.spec.panic_freedom tls_vec.TlsByteVecU8.get.spec.functional_correctness

theorem tls_vec.TlsByteVecU8.len_len.spec.proof :
  tls_vec.TlsByteVecU8.len_len.spec
  := by
  unfold tls_vec.TlsByteVecU8.len_len.spec
  pf_fc_combine tls_vec.TlsByteVecU8.len_len.spec.panic_freedom tls_vec.TlsByteVecU8.len_len.spec.functional_correctness

theorem tls_vec.TlsByteVecU8.Insts.CoreOpsIndexIndexUsizeU8.index.spec.proof
  (self : tls_vec.TlsByteVecU8) (i : Std.Usize) :
  tls_vec.TlsByteVecU8.Insts.CoreOpsIndexIndexUsizeU8.index.spec self i
  := by
  unfold tls_vec.TlsByteVecU8.Insts.CoreOpsIndexIndexUsizeU8.index.spec
  pf_fc_combine tls_vec.TlsByteVecU8.Insts.CoreOpsIndexIndexUsizeU8.index.spec.panic_freedom tls_vec.TlsByteVecU8.Insts.CoreOpsIndexIndexUsizeU8.index.spec.functional_correctness

theorem
  tls_vec.TlsByteVecU8.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.spec.proof
  (self : tls_vec.TlsByteVecU8) (i : Std.Usize) :
  tls_vec.TlsByteVecU8.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.spec self i
  := by
  unfold tls_vec.TlsByteVecU8.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.spec
  pf_fc_combine tls_vec.TlsByteVecU8.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.spec.panic_freedom tls_vec.TlsByteVecU8.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.spec.functional_correctness

theorem tls_vec.TlsByteVecU8.assert_written_bytes.spec.proof
  (self : tls_vec.TlsByteVecU8) (tls_serialized_len : Std.Usize)
  (written : Std.Usize) :
  tls_vec.TlsByteVecU8.assert_written_bytes.spec self tls_serialized_len
    written
  := by
  unfold tls_vec.TlsByteVecU8.assert_written_bytes.spec
  pf_fc_combine tls_vec.TlsByteVecU8.assert_written_bytes.spec.panic_freedom tls_vec.TlsByteVecU8.assert_written_bytes.spec.functional_correctness

theorem tls_vec.TlsByteVecU8.serialize_bytes_bytes.spec.proof
  (self : tls_vec.TlsByteVecU8) :
  tls_vec.TlsByteVecU8.serialize_bytes_bytes.spec self
  := by
  unfold tls_vec.TlsByteVecU8.serialize_bytes_bytes.spec
  pf_fc_combine tls_vec.TlsByteVecU8.serialize_bytes_bytes.spec.panic_freedom tls_vec.TlsByteVecU8.serialize_bytes_bytes.spec.functional_correctness

theorem tls_vec.TlsByteVecU8.tls_serialized_byte_length.spec.proof
  (self : tls_vec.TlsByteVecU8) :
  tls_vec.TlsByteVecU8.tls_serialized_byte_length.spec self
  := by
  unfold tls_vec.TlsByteVecU8.tls_serialized_byte_length.spec
  pf_fc_combine tls_vec.TlsByteVecU8.tls_serialized_byte_length.spec.panic_freedom tls_vec.TlsByteVecU8.tls_serialized_byte_length.spec.functional_correctness

theorem tls_vec.TlsByteVecU8.deserialize_bytes_bytes.spec.proof
  (bytes : Slice Std.U8) :
  tls_vec.TlsByteVecU8.deserialize_bytes_bytes.spec bytes
  := by
  unfold tls_vec.TlsByteVecU8.deserialize_bytes_bytes.spec
  pf_fc_combine tls_vec.TlsByteVecU8.deserialize_bytes_bytes.spec.panic_freedom tls_vec.TlsByteVecU8.deserialize_bytes_bytes.spec.functional_correctness

theorem tls_vec.TlsByteVecU16.new.spec.proof (vec : alloc.vec.Vec Std.U8) :
  tls_vec.TlsByteVecU16.new.spec vec
  := by
  unfold tls_vec.TlsByteVecU16.new.spec
  pf_fc_combine tls_vec.TlsByteVecU16.new.spec.panic_freedom tls_vec.TlsByteVecU16.new.spec.functional_correctness

theorem tls_vec.TlsByteVecU16.len.spec.proof (self : tls_vec.TlsByteVecU16) :
  tls_vec.TlsByteVecU16.len.spec self
  := by
  unfold tls_vec.TlsByteVecU16.len.spec
  pf_fc_combine tls_vec.TlsByteVecU16.len.spec.panic_freedom tls_vec.TlsByteVecU16.len.spec.functional_correctness

theorem tls_vec.TlsByteVecU16.is_empty.spec.proof
  (self : tls_vec.TlsByteVecU16) : tls_vec.TlsByteVecU16.is_empty.spec self
  := by
  unfold tls_vec.TlsByteVecU16.is_empty.spec
  pf_fc_combine tls_vec.TlsByteVecU16.is_empty.spec.panic_freedom tls_vec.TlsByteVecU16.is_empty.spec.functional_correctness

theorem tls_vec.TlsByteVecU16.into_vec.spec.proof
  (self : tls_vec.TlsByteVecU16) : tls_vec.TlsByteVecU16.into_vec.spec self
  := by
  unfold tls_vec.TlsByteVecU16.into_vec.spec
  pf_fc_combine tls_vec.TlsByteVecU16.into_vec.spec.panic_freedom tls_vec.TlsByteVecU16.into_vec.spec.functional_correctness

theorem tls_vec.TlsByteVecU16.push.spec.proof
  (self : tls_vec.TlsByteVecU16) (value : Std.U8) :
  tls_vec.TlsByteVecU16.push.spec self value
  := by
  unfold tls_vec.TlsByteVecU16.push.spec
  pf_fc_combine tls_vec.TlsByteVecU16.push.spec.panic_freedom tls_vec.TlsByteVecU16.push.spec.functional_correctness

theorem tls_vec.TlsByteVecU16.pop.spec.proof (self : tls_vec.TlsByteVecU16) :
  tls_vec.TlsByteVecU16.pop.spec self
  := by
  unfold tls_vec.TlsByteVecU16.pop.spec
  pf_fc_combine tls_vec.TlsByteVecU16.pop.spec.panic_freedom tls_vec.TlsByteVecU16.pop.spec.functional_correctness

theorem tls_vec.TlsByteVecU16.remove.spec.proof
  (self : tls_vec.TlsByteVecU16) (index : Std.Usize) :
  tls_vec.TlsByteVecU16.remove.spec self index
  := by
  unfold tls_vec.TlsByteVecU16.remove.spec
  pf_fc_combine tls_vec.TlsByteVecU16.remove.spec.panic_freedom tls_vec.TlsByteVecU16.remove.spec.functional_correctness

theorem tls_vec.TlsByteVecU16.get.spec.proof
  (self : tls_vec.TlsByteVecU16) (index : Std.Usize) :
  tls_vec.TlsByteVecU16.get.spec self index
  := by
  unfold tls_vec.TlsByteVecU16.get.spec
  pf_fc_combine tls_vec.TlsByteVecU16.get.spec.panic_freedom tls_vec.TlsByteVecU16.get.spec.functional_correctness

theorem tls_vec.TlsByteVecU16.len_len.spec.proof :
  tls_vec.TlsByteVecU16.len_len.spec
  := by
  unfold tls_vec.TlsByteVecU16.len_len.spec
  pf_fc_combine tls_vec.TlsByteVecU16.len_len.spec.panic_freedom tls_vec.TlsByteVecU16.len_len.spec.functional_correctness

theorem tls_vec.TlsByteVecU16.Insts.CoreOpsIndexIndexUsizeU8.index.spec.proof
  (self : tls_vec.TlsByteVecU16) (i : Std.Usize) :
  tls_vec.TlsByteVecU16.Insts.CoreOpsIndexIndexUsizeU8.index.spec self i
  := by
  unfold tls_vec.TlsByteVecU16.Insts.CoreOpsIndexIndexUsizeU8.index.spec
  pf_fc_combine tls_vec.TlsByteVecU16.Insts.CoreOpsIndexIndexUsizeU8.index.spec.panic_freedom tls_vec.TlsByteVecU16.Insts.CoreOpsIndexIndexUsizeU8.index.spec.functional_correctness

theorem
  tls_vec.TlsByteVecU16.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.spec.proof
  (self : tls_vec.TlsByteVecU16) (i : Std.Usize) :
  tls_vec.TlsByteVecU16.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.spec self i
  := by
  unfold tls_vec.TlsByteVecU16.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.spec
  pf_fc_combine tls_vec.TlsByteVecU16.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.spec.panic_freedom tls_vec.TlsByteVecU16.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.spec.functional_correctness

theorem tls_vec.TlsByteVecU16.assert_written_bytes.spec.proof
  (self : tls_vec.TlsByteVecU16) (tls_serialized_len : Std.Usize)
  (written : Std.Usize) :
  tls_vec.TlsByteVecU16.assert_written_bytes.spec self tls_serialized_len
    written
  := by
  unfold tls_vec.TlsByteVecU16.assert_written_bytes.spec
  pf_fc_combine tls_vec.TlsByteVecU16.assert_written_bytes.spec.panic_freedom tls_vec.TlsByteVecU16.assert_written_bytes.spec.functional_correctness

theorem tls_vec.TlsByteVecU16.serialize_bytes_bytes.spec.proof
  (self : tls_vec.TlsByteVecU16) :
  tls_vec.TlsByteVecU16.serialize_bytes_bytes.spec self
  := by
  unfold tls_vec.TlsByteVecU16.serialize_bytes_bytes.spec
  pf_fc_combine tls_vec.TlsByteVecU16.serialize_bytes_bytes.spec.panic_freedom tls_vec.TlsByteVecU16.serialize_bytes_bytes.spec.functional_correctness

theorem tls_vec.TlsByteVecU16.tls_serialized_byte_length.spec.proof
  (self : tls_vec.TlsByteVecU16) :
  tls_vec.TlsByteVecU16.tls_serialized_byte_length.spec self
  := by
  unfold tls_vec.TlsByteVecU16.tls_serialized_byte_length.spec
  pf_fc_combine tls_vec.TlsByteVecU16.tls_serialized_byte_length.spec.panic_freedom tls_vec.TlsByteVecU16.tls_serialized_byte_length.spec.functional_correctness

theorem tls_vec.TlsByteVecU16.deserialize_bytes_bytes.spec.proof
  (bytes : Slice Std.U8) :
  tls_vec.TlsByteVecU16.deserialize_bytes_bytes.spec bytes
  := by
  unfold tls_vec.TlsByteVecU16.deserialize_bytes_bytes.spec
  pf_fc_combine tls_vec.TlsByteVecU16.deserialize_bytes_bytes.spec.panic_freedom tls_vec.TlsByteVecU16.deserialize_bytes_bytes.spec.functional_correctness

theorem tls_vec.TlsByteVecU24.new.spec.proof (vec : alloc.vec.Vec Std.U8) :
  tls_vec.TlsByteVecU24.new.spec vec
  := by
  unfold tls_vec.TlsByteVecU24.new.spec
  pf_fc_combine tls_vec.TlsByteVecU24.new.spec.panic_freedom tls_vec.TlsByteVecU24.new.spec.functional_correctness

theorem tls_vec.TlsByteVecU24.len.spec.proof (self : tls_vec.TlsByteVecU24) :
  tls_vec.TlsByteVecU24.len.spec self
  := by
  unfold tls_vec.TlsByteVecU24.len.spec
  pf_fc_combine tls_vec.TlsByteVecU24.len.spec.panic_freedom tls_vec.TlsByteVecU24.len.spec.functional_correctness

theorem tls_vec.TlsByteVecU24.is_empty.spec.proof
  (self : tls_vec.TlsByteVecU24) : tls_vec.TlsByteVecU24.is_empty.spec self
  := by
  unfold tls_vec.TlsByteVecU24.is_empty.spec
  pf_fc_combine tls_vec.TlsByteVecU24.is_empty.spec.panic_freedom tls_vec.TlsByteVecU24.is_empty.spec.functional_correctness

theorem tls_vec.TlsByteVecU24.into_vec.spec.proof
  (self : tls_vec.TlsByteVecU24) : tls_vec.TlsByteVecU24.into_vec.spec self
  := by
  unfold tls_vec.TlsByteVecU24.into_vec.spec
  pf_fc_combine tls_vec.TlsByteVecU24.into_vec.spec.panic_freedom tls_vec.TlsByteVecU24.into_vec.spec.functional_correctness

theorem tls_vec.TlsByteVecU24.push.spec.proof
  (self : tls_vec.TlsByteVecU24) (value : Std.U8) :
  tls_vec.TlsByteVecU24.push.spec self value
  := by
  unfold tls_vec.TlsByteVecU24.push.spec
  pf_fc_combine tls_vec.TlsByteVecU24.push.spec.panic_freedom tls_vec.TlsByteVecU24.push.spec.functional_correctness

theorem tls_vec.TlsByteVecU24.pop.spec.proof (self : tls_vec.TlsByteVecU24) :
  tls_vec.TlsByteVecU24.pop.spec self
  := by
  unfold tls_vec.TlsByteVecU24.pop.spec
  pf_fc_combine tls_vec.TlsByteVecU24.pop.spec.panic_freedom tls_vec.TlsByteVecU24.pop.spec.functional_correctness

theorem tls_vec.TlsByteVecU24.remove.spec.proof
  (self : tls_vec.TlsByteVecU24) (index : Std.Usize) :
  tls_vec.TlsByteVecU24.remove.spec self index
  := by
  unfold tls_vec.TlsByteVecU24.remove.spec
  pf_fc_combine tls_vec.TlsByteVecU24.remove.spec.panic_freedom tls_vec.TlsByteVecU24.remove.spec.functional_correctness

theorem tls_vec.TlsByteVecU24.get.spec.proof
  (self : tls_vec.TlsByteVecU24) (index : Std.Usize) :
  tls_vec.TlsByteVecU24.get.spec self index
  := by
  unfold tls_vec.TlsByteVecU24.get.spec
  pf_fc_combine tls_vec.TlsByteVecU24.get.spec.panic_freedom tls_vec.TlsByteVecU24.get.spec.functional_correctness

theorem tls_vec.TlsByteVecU24.len_len.spec.proof :
  tls_vec.TlsByteVecU24.len_len.spec
  := by
  unfold tls_vec.TlsByteVecU24.len_len.spec
  pf_fc_combine tls_vec.TlsByteVecU24.len_len.spec.panic_freedom tls_vec.TlsByteVecU24.len_len.spec.functional_correctness

theorem tls_vec.TlsByteVecU24.Insts.CoreOpsIndexIndexUsizeU8.index.spec.proof
  (self : tls_vec.TlsByteVecU24) (i : Std.Usize) :
  tls_vec.TlsByteVecU24.Insts.CoreOpsIndexIndexUsizeU8.index.spec self i
  := by
  unfold tls_vec.TlsByteVecU24.Insts.CoreOpsIndexIndexUsizeU8.index.spec
  pf_fc_combine tls_vec.TlsByteVecU24.Insts.CoreOpsIndexIndexUsizeU8.index.spec.panic_freedom tls_vec.TlsByteVecU24.Insts.CoreOpsIndexIndexUsizeU8.index.spec.functional_correctness

theorem
  tls_vec.TlsByteVecU24.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.spec.proof
  (self : tls_vec.TlsByteVecU24) (i : Std.Usize) :
  tls_vec.TlsByteVecU24.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.spec self i
  := by
  unfold tls_vec.TlsByteVecU24.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.spec
  pf_fc_combine tls_vec.TlsByteVecU24.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.spec.panic_freedom tls_vec.TlsByteVecU24.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.spec.functional_correctness

theorem tls_vec.TlsByteVecU24.assert_written_bytes.spec.proof
  (self : tls_vec.TlsByteVecU24) (tls_serialized_len : Std.Usize)
  (written : Std.Usize) :
  tls_vec.TlsByteVecU24.assert_written_bytes.spec self tls_serialized_len
    written
  := by
  unfold tls_vec.TlsByteVecU24.assert_written_bytes.spec
  pf_fc_combine tls_vec.TlsByteVecU24.assert_written_bytes.spec.panic_freedom tls_vec.TlsByteVecU24.assert_written_bytes.spec.functional_correctness

theorem tls_vec.TlsByteVecU24.serialize_bytes_bytes.spec.proof
  (self : tls_vec.TlsByteVecU24) :
  tls_vec.TlsByteVecU24.serialize_bytes_bytes.spec self
  := by
  unfold tls_vec.TlsByteVecU24.serialize_bytes_bytes.spec
  pf_fc_combine tls_vec.TlsByteVecU24.serialize_bytes_bytes.spec.panic_freedom tls_vec.TlsByteVecU24.serialize_bytes_bytes.spec.functional_correctness

theorem tls_vec.TlsByteVecU24.tls_serialized_byte_length.spec.proof
  (self : tls_vec.TlsByteVecU24) :
  tls_vec.TlsByteVecU24.tls_serialized_byte_length.spec self
  := by
  unfold tls_vec.TlsByteVecU24.tls_serialized_byte_length.spec
  pf_fc_combine tls_vec.TlsByteVecU24.tls_serialized_byte_length.spec.panic_freedom tls_vec.TlsByteVecU24.tls_serialized_byte_length.spec.functional_correctness

theorem tls_vec.TlsByteVecU24.deserialize_bytes_bytes.spec.proof
  (bytes : Slice Std.U8) :
  tls_vec.TlsByteVecU24.deserialize_bytes_bytes.spec bytes
  := by
  unfold tls_vec.TlsByteVecU24.deserialize_bytes_bytes.spec
  pf_fc_combine tls_vec.TlsByteVecU24.deserialize_bytes_bytes.spec.panic_freedom tls_vec.TlsByteVecU24.deserialize_bytes_bytes.spec.functional_correctness

theorem tls_vec.TlsByteVecU32.new.spec.proof (vec : alloc.vec.Vec Std.U8) :
  tls_vec.TlsByteVecU32.new.spec vec
  := by
  unfold tls_vec.TlsByteVecU32.new.spec
  pf_fc_combine tls_vec.TlsByteVecU32.new.spec.panic_freedom tls_vec.TlsByteVecU32.new.spec.functional_correctness

theorem tls_vec.TlsByteVecU32.len.spec.proof (self : tls_vec.TlsByteVecU32) :
  tls_vec.TlsByteVecU32.len.spec self
  := by
  unfold tls_vec.TlsByteVecU32.len.spec
  pf_fc_combine tls_vec.TlsByteVecU32.len.spec.panic_freedom tls_vec.TlsByteVecU32.len.spec.functional_correctness

theorem tls_vec.TlsByteVecU32.is_empty.spec.proof
  (self : tls_vec.TlsByteVecU32) : tls_vec.TlsByteVecU32.is_empty.spec self
  := by
  unfold tls_vec.TlsByteVecU32.is_empty.spec
  pf_fc_combine tls_vec.TlsByteVecU32.is_empty.spec.panic_freedom tls_vec.TlsByteVecU32.is_empty.spec.functional_correctness

theorem tls_vec.TlsByteVecU32.into_vec.spec.proof
  (self : tls_vec.TlsByteVecU32) : tls_vec.TlsByteVecU32.into_vec.spec self
  := by
  unfold tls_vec.TlsByteVecU32.into_vec.spec
  pf_fc_combine tls_vec.TlsByteVecU32.into_vec.spec.panic_freedom tls_vec.TlsByteVecU32.into_vec.spec.functional_correctness

theorem tls_vec.TlsByteVecU32.push.spec.proof
  (self : tls_vec.TlsByteVecU32) (value : Std.U8) :
  tls_vec.TlsByteVecU32.push.spec self value
  := by
  unfold tls_vec.TlsByteVecU32.push.spec
  pf_fc_combine tls_vec.TlsByteVecU32.push.spec.panic_freedom tls_vec.TlsByteVecU32.push.spec.functional_correctness

theorem tls_vec.TlsByteVecU32.pop.spec.proof (self : tls_vec.TlsByteVecU32) :
  tls_vec.TlsByteVecU32.pop.spec self
  := by
  unfold tls_vec.TlsByteVecU32.pop.spec
  pf_fc_combine tls_vec.TlsByteVecU32.pop.spec.panic_freedom tls_vec.TlsByteVecU32.pop.spec.functional_correctness

theorem tls_vec.TlsByteVecU32.remove.spec.proof
  (self : tls_vec.TlsByteVecU32) (index : Std.Usize) :
  tls_vec.TlsByteVecU32.remove.spec self index
  := by
  unfold tls_vec.TlsByteVecU32.remove.spec
  pf_fc_combine tls_vec.TlsByteVecU32.remove.spec.panic_freedom tls_vec.TlsByteVecU32.remove.spec.functional_correctness

theorem tls_vec.TlsByteVecU32.get.spec.proof
  (self : tls_vec.TlsByteVecU32) (index : Std.Usize) :
  tls_vec.TlsByteVecU32.get.spec self index
  := by
  unfold tls_vec.TlsByteVecU32.get.spec
  pf_fc_combine tls_vec.TlsByteVecU32.get.spec.panic_freedom tls_vec.TlsByteVecU32.get.spec.functional_correctness

theorem tls_vec.TlsByteVecU32.len_len.spec.proof :
  tls_vec.TlsByteVecU32.len_len.spec
  := by
  unfold tls_vec.TlsByteVecU32.len_len.spec
  pf_fc_combine tls_vec.TlsByteVecU32.len_len.spec.panic_freedom tls_vec.TlsByteVecU32.len_len.spec.functional_correctness

theorem tls_vec.TlsByteVecU32.Insts.CoreOpsIndexIndexUsizeU8.index.spec.proof
  (self : tls_vec.TlsByteVecU32) (i : Std.Usize) :
  tls_vec.TlsByteVecU32.Insts.CoreOpsIndexIndexUsizeU8.index.spec self i
  := by
  unfold tls_vec.TlsByteVecU32.Insts.CoreOpsIndexIndexUsizeU8.index.spec
  pf_fc_combine tls_vec.TlsByteVecU32.Insts.CoreOpsIndexIndexUsizeU8.index.spec.panic_freedom tls_vec.TlsByteVecU32.Insts.CoreOpsIndexIndexUsizeU8.index.spec.functional_correctness

theorem
  tls_vec.TlsByteVecU32.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.spec.proof
  (self : tls_vec.TlsByteVecU32) (i : Std.Usize) :
  tls_vec.TlsByteVecU32.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.spec self i
  := by
  unfold tls_vec.TlsByteVecU32.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.spec
  pf_fc_combine tls_vec.TlsByteVecU32.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.spec.panic_freedom tls_vec.TlsByteVecU32.Insts.CoreOpsIndexIndexMutUsizeU8.index_mut.spec.functional_correctness

theorem tls_vec.TlsByteVecU32.assert_written_bytes.spec.proof
  (self : tls_vec.TlsByteVecU32) (tls_serialized_len : Std.Usize)
  (written : Std.Usize) :
  tls_vec.TlsByteVecU32.assert_written_bytes.spec self tls_serialized_len
    written
  := by
  unfold tls_vec.TlsByteVecU32.assert_written_bytes.spec
  pf_fc_combine tls_vec.TlsByteVecU32.assert_written_bytes.spec.panic_freedom tls_vec.TlsByteVecU32.assert_written_bytes.spec.functional_correctness

theorem tls_vec.TlsByteVecU32.serialize_bytes_bytes.spec.proof
  (self : tls_vec.TlsByteVecU32) :
  tls_vec.TlsByteVecU32.serialize_bytes_bytes.spec self
  := by
  unfold tls_vec.TlsByteVecU32.serialize_bytes_bytes.spec
  pf_fc_combine tls_vec.TlsByteVecU32.serialize_bytes_bytes.spec.panic_freedom tls_vec.TlsByteVecU32.serialize_bytes_bytes.spec.functional_correctness

theorem tls_vec.TlsByteVecU32.tls_serialized_byte_length.spec.proof
  (self : tls_vec.TlsByteVecU32) :
  tls_vec.TlsByteVecU32.tls_serialized_byte_length.spec self
  := by
  unfold tls_vec.TlsByteVecU32.tls_serialized_byte_length.spec
  pf_fc_combine tls_vec.TlsByteVecU32.tls_serialized_byte_length.spec.panic_freedom tls_vec.TlsByteVecU32.tls_serialized_byte_length.spec.functional_correctness

theorem tls_vec.TlsByteVecU32.deserialize_bytes_bytes.spec.proof
  (bytes : Slice Std.U8) :
  tls_vec.TlsByteVecU32.deserialize_bytes_bytes.spec bytes
  := by
  unfold tls_vec.TlsByteVecU32.deserialize_bytes_bytes.spec
  pf_fc_combine tls_vec.TlsByteVecU32.deserialize_bytes_bytes.spec.panic_freedom tls_vec.TlsByteVecU32.deserialize_bytes_bytes.spec.functional_correctness

/-! ### tls_vec: TlsByteSliceU* -/

theorem tls_vec.TlsByteSliceU8.as_slice.spec.proof
  (self : tls_vec.TlsByteSliceU8) : tls_vec.TlsByteSliceU8.as_slice.spec self
  := by
  unfold tls_vec.TlsByteSliceU8.as_slice.spec
  pf_fc_combine tls_vec.TlsByteSliceU8.as_slice.spec.panic_freedom tls_vec.TlsByteSliceU8.as_slice.spec.functional_correctness

theorem tls_vec.TlsByteSliceU8.assert_written_bytes.spec.proof
  (self : tls_vec.TlsByteSliceU8) (tls_serialized_len : Std.Usize)
  (written : Std.Usize) :
  tls_vec.TlsByteSliceU8.assert_written_bytes.spec self tls_serialized_len
    written
  := by
  unfold tls_vec.TlsByteSliceU8.assert_written_bytes.spec
  pf_fc_combine tls_vec.TlsByteSliceU8.assert_written_bytes.spec.panic_freedom tls_vec.TlsByteSliceU8.assert_written_bytes.spec.functional_correctness

theorem tls_vec.TlsByteSliceU8.tls_serialized_byte_length.spec.proof
  (self : tls_vec.TlsByteSliceU8) :
  tls_vec.TlsByteSliceU8.tls_serialized_byte_length.spec self
  := by
  unfold tls_vec.TlsByteSliceU8.tls_serialized_byte_length.spec
  pf_fc_combine tls_vec.TlsByteSliceU8.tls_serialized_byte_length.spec.panic_freedom tls_vec.TlsByteSliceU8.tls_serialized_byte_length.spec.functional_correctness

theorem tls_vec.TlsByteSliceU16.as_slice.spec.proof
  (self : tls_vec.TlsByteSliceU16) : tls_vec.TlsByteSliceU16.as_slice.spec self
  := by
  unfold tls_vec.TlsByteSliceU16.as_slice.spec
  pf_fc_combine tls_vec.TlsByteSliceU16.as_slice.spec.panic_freedom tls_vec.TlsByteSliceU16.as_slice.spec.functional_correctness

theorem tls_vec.TlsByteSliceU16.assert_written_bytes.spec.proof
  (self : tls_vec.TlsByteSliceU16) (tls_serialized_len : Std.Usize)
  (written : Std.Usize) :
  tls_vec.TlsByteSliceU16.assert_written_bytes.spec self tls_serialized_len
    written
  := by
  unfold tls_vec.TlsByteSliceU16.assert_written_bytes.spec
  pf_fc_combine tls_vec.TlsByteSliceU16.assert_written_bytes.spec.panic_freedom tls_vec.TlsByteSliceU16.assert_written_bytes.spec.functional_correctness

theorem tls_vec.TlsByteSliceU16.tls_serialized_byte_length.spec.proof
  (self : tls_vec.TlsByteSliceU16) :
  tls_vec.TlsByteSliceU16.tls_serialized_byte_length.spec self
  := by
  unfold tls_vec.TlsByteSliceU16.tls_serialized_byte_length.spec
  pf_fc_combine tls_vec.TlsByteSliceU16.tls_serialized_byte_length.spec.panic_freedom tls_vec.TlsByteSliceU16.tls_serialized_byte_length.spec.functional_correctness

theorem tls_vec.TlsByteSliceU24.as_slice.spec.proof
  (self : tls_vec.TlsByteSliceU24) : tls_vec.TlsByteSliceU24.as_slice.spec self
  := by
  unfold tls_vec.TlsByteSliceU24.as_slice.spec
  pf_fc_combine tls_vec.TlsByteSliceU24.as_slice.spec.panic_freedom tls_vec.TlsByteSliceU24.as_slice.spec.functional_correctness

theorem tls_vec.TlsByteSliceU24.assert_written_bytes.spec.proof
  (self : tls_vec.TlsByteSliceU24) (tls_serialized_len : Std.Usize)
  (written : Std.Usize) :
  tls_vec.TlsByteSliceU24.assert_written_bytes.spec self tls_serialized_len
    written
  := by
  unfold tls_vec.TlsByteSliceU24.assert_written_bytes.spec
  pf_fc_combine tls_vec.TlsByteSliceU24.assert_written_bytes.spec.panic_freedom tls_vec.TlsByteSliceU24.assert_written_bytes.spec.functional_correctness

theorem tls_vec.TlsByteSliceU24.tls_serialized_byte_length.spec.proof
  (self : tls_vec.TlsByteSliceU24) :
  tls_vec.TlsByteSliceU24.tls_serialized_byte_length.spec self
  := by
  unfold tls_vec.TlsByteSliceU24.tls_serialized_byte_length.spec
  pf_fc_combine tls_vec.TlsByteSliceU24.tls_serialized_byte_length.spec.panic_freedom tls_vec.TlsByteSliceU24.tls_serialized_byte_length.spec.functional_correctness

theorem tls_vec.TlsByteSliceU32.as_slice.spec.proof
  (self : tls_vec.TlsByteSliceU32) : tls_vec.TlsByteSliceU32.as_slice.spec self
  := by
  unfold tls_vec.TlsByteSliceU32.as_slice.spec
  pf_fc_combine tls_vec.TlsByteSliceU32.as_slice.spec.panic_freedom tls_vec.TlsByteSliceU32.as_slice.spec.functional_correctness

theorem tls_vec.TlsByteSliceU32.assert_written_bytes.spec.proof
  (self : tls_vec.TlsByteSliceU32) (tls_serialized_len : Std.Usize)
  (written : Std.Usize) :
  tls_vec.TlsByteSliceU32.assert_written_bytes.spec self tls_serialized_len
    written
  := by
  unfold tls_vec.TlsByteSliceU32.assert_written_bytes.spec
  pf_fc_combine tls_vec.TlsByteSliceU32.assert_written_bytes.spec.panic_freedom tls_vec.TlsByteSliceU32.assert_written_bytes.spec.functional_correctness

theorem tls_vec.TlsByteSliceU32.tls_serialized_byte_length.spec.proof
  (self : tls_vec.TlsByteSliceU32) :
  tls_vec.TlsByteSliceU32.tls_serialized_byte_length.spec self
  := by
  unfold tls_vec.TlsByteSliceU32.tls_serialized_byte_length.spec
  pf_fc_combine tls_vec.TlsByteSliceU32.tls_serialized_byte_length.spec.panic_freedom tls_vec.TlsByteSliceU32.tls_serialized_byte_length.spec.functional_correctness

/-! ### tls_vec: TlsSliceU* -/

theorem tls_vec.TlsSliceU8.as_slice.spec.proof
  {T : Type _} (self : tls_vec.TlsSliceU8 T) :
  tls_vec.TlsSliceU8.as_slice.spec self
  := by
  unfold tls_vec.TlsSliceU8.as_slice.spec
  pf_fc_combine tls_vec.TlsSliceU8.as_slice.spec.panic_freedom tls_vec.TlsSliceU8.as_slice.spec.functional_correctness

theorem tls_vec.TlsSliceU16.as_slice.spec.proof
  {T : Type _} (self : tls_vec.TlsSliceU16 T) :
  tls_vec.TlsSliceU16.as_slice.spec self
  := by
  unfold tls_vec.TlsSliceU16.as_slice.spec
  pf_fc_combine tls_vec.TlsSliceU16.as_slice.spec.panic_freedom tls_vec.TlsSliceU16.as_slice.spec.functional_correctness

theorem tls_vec.TlsSliceU24.as_slice.spec.proof
  {T : Type _} (self : tls_vec.TlsSliceU24 T) :
  tls_vec.TlsSliceU24.as_slice.spec self
  := by
  unfold tls_vec.TlsSliceU24.as_slice.spec
  pf_fc_combine tls_vec.TlsSliceU24.as_slice.spec.panic_freedom tls_vec.TlsSliceU24.as_slice.spec.functional_correctness

theorem tls_vec.TlsSliceU32.as_slice.spec.proof
  {T : Type _} (self : tls_vec.TlsSliceU32 T) :
  tls_vec.TlsSliceU32.as_slice.spec self
  := by
  unfold tls_vec.TlsSliceU32.as_slice.spec
  pf_fc_combine tls_vec.TlsSliceU32.as_slice.spec.panic_freedom tls_vec.TlsSliceU32.as_slice.spec.functional_correctness


/-! ## 1b. Function specs: generic

Function specs over trait instances. Since the trait-level specs, the instance arguments come with `…InstLawful` hypotheses (the trait contracts), usable through `TInstLawful.m_spec` (e.g. as an `mvcgen` spec). -/

/-! ### Option / tuples / PhantomData / Box (primitives.rs) -/

theorem
  core.option.Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec.proof
  {T : Type _} (SerializeBytesInst : SerializeBytes T)
  (self : core.option.Option T)
  (SerializeBytesInstLawful : SerializeBytes.Lawful T SerializeBytesInst) :
  core.option.Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec
    SerializeBytesInst self SerializeBytesInstLawful
  := by
  unfold core.option.Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec
  pf_fc_combine core.option.Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec.panic_freedom core.option.Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes.spec.functional_correctness

theorem
  core.option.Option.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.proof
  {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (bytes : Slice Std.U8)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  :
  core.option.Option.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec
    DeserializeBytesInst bytes DeserializeBytesInstLawful
  := by
  unfold core.option.Option.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec
  pf_fc_combine core.option.Option.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.panic_freedom core.option.Option.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes.spec.functional_correctness

/-! ### tls_vec: TlsVecU* -/

theorem tls_vec.TlsVecU8.from_slice.spec.proof
  {T : Type _} (corecloneCloneInst : core.clone.Clone T) (slice : Slice T)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  tls_vec.TlsVecU8.from_slice.spec corecloneCloneInst slice
    corecloneCloneInstLawful
  := by
  unfold tls_vec.TlsVecU8.from_slice.spec
  pf_fc_combine tls_vec.TlsVecU8.from_slice.spec.panic_freedom tls_vec.TlsVecU8.from_slice.spec.functional_correctness

theorem tls_vec.TlsVecU8.assert_written_bytes.spec.proof
  {T : Type _} (SerializeInst : Serialize T) (self : tls_vec.TlsVecU8 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  tls_vec.TlsVecU8.assert_written_bytes.spec SerializeInst self
    tls_serialized_len written SerializeInstLawful
  := by
  unfold tls_vec.TlsVecU8.assert_written_bytes.spec
  pf_fc_combine tls_vec.TlsVecU8.assert_written_bytes.spec.panic_freedom tls_vec.TlsVecU8.assert_written_bytes.spec.functional_correctness

theorem tls_vec.TlsVecU8.tls_serialized_length.spec.proof
  {T : Type _} (SizeInst : Size T) (self : tls_vec.TlsVecU8 T)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  tls_vec.TlsVecU8.tls_serialized_length.spec SizeInst self SizeInstLawful
  := by
  unfold tls_vec.TlsVecU8.tls_serialized_length.spec
  pf_fc_combine tls_vec.TlsVecU8.tls_serialized_length.spec.panic_freedom tls_vec.TlsVecU8.tls_serialized_length.spec.functional_correctness

theorem tls_vec.TlsVecU8.deserialize_bytes.spec.proof
  {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (bytes : Slice Std.U8)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  :
  tls_vec.TlsVecU8.deserialize_bytes.spec DeserializeBytesInst bytes
    DeserializeBytesInstLawful
  := by
  unfold tls_vec.TlsVecU8.deserialize_bytes.spec
  pf_fc_combine tls_vec.TlsVecU8.deserialize_bytes.spec.panic_freedom tls_vec.TlsVecU8.deserialize_bytes.spec.functional_correctness

theorem tls_vec.TlsVecU16.from_slice.spec.proof
  {T : Type _} (corecloneCloneInst : core.clone.Clone T) (slice : Slice T)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  tls_vec.TlsVecU16.from_slice.spec corecloneCloneInst slice
    corecloneCloneInstLawful
  := by
  unfold tls_vec.TlsVecU16.from_slice.spec
  pf_fc_combine tls_vec.TlsVecU16.from_slice.spec.panic_freedom tls_vec.TlsVecU16.from_slice.spec.functional_correctness

theorem tls_vec.TlsVecU16.assert_written_bytes.spec.proof
  {T : Type _} (SerializeInst : Serialize T) (self : tls_vec.TlsVecU16 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  tls_vec.TlsVecU16.assert_written_bytes.spec SerializeInst self
    tls_serialized_len written SerializeInstLawful
  := by
  unfold tls_vec.TlsVecU16.assert_written_bytes.spec
  pf_fc_combine tls_vec.TlsVecU16.assert_written_bytes.spec.panic_freedom tls_vec.TlsVecU16.assert_written_bytes.spec.functional_correctness

theorem tls_vec.TlsVecU16.tls_serialized_length.spec.proof
  {T : Type _} (SizeInst : Size T) (self : tls_vec.TlsVecU16 T)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  tls_vec.TlsVecU16.tls_serialized_length.spec SizeInst self SizeInstLawful
  := by
  unfold tls_vec.TlsVecU16.tls_serialized_length.spec
  pf_fc_combine tls_vec.TlsVecU16.tls_serialized_length.spec.panic_freedom tls_vec.TlsVecU16.tls_serialized_length.spec.functional_correctness

theorem tls_vec.TlsVecU16.deserialize_bytes.spec.proof
  {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (bytes : Slice Std.U8)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  :
  tls_vec.TlsVecU16.deserialize_bytes.spec DeserializeBytesInst bytes
    DeserializeBytesInstLawful
  := by
  unfold tls_vec.TlsVecU16.deserialize_bytes.spec
  pf_fc_combine tls_vec.TlsVecU16.deserialize_bytes.spec.panic_freedom tls_vec.TlsVecU16.deserialize_bytes.spec.functional_correctness

theorem tls_vec.TlsVecU24.from_slice.spec.proof
  {T : Type _} (corecloneCloneInst : core.clone.Clone T) (slice : Slice T)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  tls_vec.TlsVecU24.from_slice.spec corecloneCloneInst slice
    corecloneCloneInstLawful
  := by
  unfold tls_vec.TlsVecU24.from_slice.spec
  pf_fc_combine tls_vec.TlsVecU24.from_slice.spec.panic_freedom tls_vec.TlsVecU24.from_slice.spec.functional_correctness

theorem tls_vec.TlsVecU24.assert_written_bytes.spec.proof
  {T : Type _} (SerializeInst : Serialize T) (self : tls_vec.TlsVecU24 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  tls_vec.TlsVecU24.assert_written_bytes.spec SerializeInst self
    tls_serialized_len written SerializeInstLawful
  := by
  unfold tls_vec.TlsVecU24.assert_written_bytes.spec
  pf_fc_combine tls_vec.TlsVecU24.assert_written_bytes.spec.panic_freedom tls_vec.TlsVecU24.assert_written_bytes.spec.functional_correctness

theorem tls_vec.TlsVecU24.tls_serialized_length.spec.proof
  {T : Type _} (SizeInst : Size T) (self : tls_vec.TlsVecU24 T)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  tls_vec.TlsVecU24.tls_serialized_length.spec SizeInst self SizeInstLawful
  := by
  unfold tls_vec.TlsVecU24.tls_serialized_length.spec
  pf_fc_combine tls_vec.TlsVecU24.tls_serialized_length.spec.panic_freedom tls_vec.TlsVecU24.tls_serialized_length.spec.functional_correctness

theorem tls_vec.TlsVecU24.deserialize_bytes.spec.proof
  {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (bytes : Slice Std.U8)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  :
  tls_vec.TlsVecU24.deserialize_bytes.spec DeserializeBytesInst bytes
    DeserializeBytesInstLawful
  := by
  unfold tls_vec.TlsVecU24.deserialize_bytes.spec
  pf_fc_combine tls_vec.TlsVecU24.deserialize_bytes.spec.panic_freedom tls_vec.TlsVecU24.deserialize_bytes.spec.functional_correctness

theorem tls_vec.TlsVecU32.from_slice.spec.proof
  {T : Type _} (corecloneCloneInst : core.clone.Clone T) (slice : Slice T)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  tls_vec.TlsVecU32.from_slice.spec corecloneCloneInst slice
    corecloneCloneInstLawful
  := by
  unfold tls_vec.TlsVecU32.from_slice.spec
  pf_fc_combine tls_vec.TlsVecU32.from_slice.spec.panic_freedom tls_vec.TlsVecU32.from_slice.spec.functional_correctness

theorem tls_vec.TlsVecU32.assert_written_bytes.spec.proof
  {T : Type _} (SerializeInst : Serialize T) (self : tls_vec.TlsVecU32 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  tls_vec.TlsVecU32.assert_written_bytes.spec SerializeInst self
    tls_serialized_len written SerializeInstLawful
  := by
  unfold tls_vec.TlsVecU32.assert_written_bytes.spec
  pf_fc_combine tls_vec.TlsVecU32.assert_written_bytes.spec.panic_freedom tls_vec.TlsVecU32.assert_written_bytes.spec.functional_correctness

theorem tls_vec.TlsVecU32.tls_serialized_length.spec.proof
  {T : Type _} (SizeInst : Size T) (self : tls_vec.TlsVecU32 T)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  tls_vec.TlsVecU32.tls_serialized_length.spec SizeInst self SizeInstLawful
  := by
  unfold tls_vec.TlsVecU32.tls_serialized_length.spec
  pf_fc_combine tls_vec.TlsVecU32.tls_serialized_length.spec.panic_freedom tls_vec.TlsVecU32.tls_serialized_length.spec.functional_correctness

theorem tls_vec.TlsVecU32.deserialize_bytes.spec.proof
  {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (bytes : Slice Std.U8)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  :
  tls_vec.TlsVecU32.deserialize_bytes.spec DeserializeBytesInst bytes
    DeserializeBytesInstLawful
  := by
  unfold tls_vec.TlsVecU32.deserialize_bytes.spec
  pf_fc_combine tls_vec.TlsVecU32.deserialize_bytes.spec.panic_freedom tls_vec.TlsVecU32.deserialize_bytes.spec.functional_correctness

/-! ### tls_vec: TlsByteVecU* -/

theorem tls_vec.TlsByteVecU8.from_slice.spec.proof
  (corecloneCloneU8Inst : core.clone.Clone Std.U8) (slice : Slice Std.U8)
  (corecloneCloneU8InstLawful : core.clone.Clone.Lawful Std.U8
    corecloneCloneU8Inst) :
  tls_vec.TlsByteVecU8.from_slice.spec corecloneCloneU8Inst slice
    corecloneCloneU8InstLawful
  := by
  unfold tls_vec.TlsByteVecU8.from_slice.spec
  pf_fc_combine tls_vec.TlsByteVecU8.from_slice.spec.panic_freedom tls_vec.TlsByteVecU8.from_slice.spec.functional_correctness

theorem tls_vec.TlsByteVecU16.from_slice.spec.proof
  (corecloneCloneU8Inst : core.clone.Clone Std.U8) (slice : Slice Std.U8)
  (corecloneCloneU8InstLawful : core.clone.Clone.Lawful Std.U8
    corecloneCloneU8Inst) :
  tls_vec.TlsByteVecU16.from_slice.spec corecloneCloneU8Inst slice
    corecloneCloneU8InstLawful
  := by
  unfold tls_vec.TlsByteVecU16.from_slice.spec
  pf_fc_combine tls_vec.TlsByteVecU16.from_slice.spec.panic_freedom tls_vec.TlsByteVecU16.from_slice.spec.functional_correctness

theorem tls_vec.TlsByteVecU24.from_slice.spec.proof
  (corecloneCloneU8Inst : core.clone.Clone Std.U8) (slice : Slice Std.U8)
  (corecloneCloneU8InstLawful : core.clone.Clone.Lawful Std.U8
    corecloneCloneU8Inst) :
  tls_vec.TlsByteVecU24.from_slice.spec corecloneCloneU8Inst slice
    corecloneCloneU8InstLawful
  := by
  unfold tls_vec.TlsByteVecU24.from_slice.spec
  pf_fc_combine tls_vec.TlsByteVecU24.from_slice.spec.panic_freedom tls_vec.TlsByteVecU24.from_slice.spec.functional_correctness

theorem tls_vec.TlsByteVecU32.from_slice.spec.proof
  (corecloneCloneU8Inst : core.clone.Clone Std.U8) (slice : Slice Std.U8)
  (corecloneCloneU8InstLawful : core.clone.Clone.Lawful Std.U8
    corecloneCloneU8Inst) :
  tls_vec.TlsByteVecU32.from_slice.spec corecloneCloneU8Inst slice
    corecloneCloneU8InstLawful
  := by
  unfold tls_vec.TlsByteVecU32.from_slice.spec
  pf_fc_combine tls_vec.TlsByteVecU32.from_slice.spec.panic_freedom tls_vec.TlsByteVecU32.from_slice.spec.functional_correctness

/-! ### tls_vec: SecretTlsVecU* -/

theorem tls_vec.SecretTlsVecU8.new.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (vec : alloc.vec.Vec T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU8.new.spec zeroizeZeroizeInst vec
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU8.new.spec
  pf_fc_combine tls_vec.SecretTlsVecU8.new.spec.panic_freedom tls_vec.SecretTlsVecU8.new.spec.functional_correctness

theorem tls_vec.SecretTlsVecU8.from_slice.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecloneCloneInst :
  core.clone.Clone T) (slice : Slice T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  tls_vec.SecretTlsVecU8.from_slice.spec zeroizeZeroizeInst corecloneCloneInst
    slice zeroizeZeroizeInstLawful corecloneCloneInstLawful
  := by
  unfold tls_vec.SecretTlsVecU8.from_slice.spec
  pf_fc_combine tls_vec.SecretTlsVecU8.from_slice.spec.panic_freedom tls_vec.SecretTlsVecU8.from_slice.spec.functional_correctness

theorem tls_vec.SecretTlsVecU8.len.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU8 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU8.len.spec zeroizeZeroizeInst self
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU8.len.spec
  pf_fc_combine tls_vec.SecretTlsVecU8.len.spec.panic_freedom tls_vec.SecretTlsVecU8.len.spec.functional_correctness

theorem tls_vec.SecretTlsVecU8.is_empty.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU8 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU8.is_empty.spec zeroizeZeroizeInst self
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU8.is_empty.spec
  pf_fc_combine tls_vec.SecretTlsVecU8.is_empty.spec.panic_freedom tls_vec.SecretTlsVecU8.is_empty.spec.functional_correctness

theorem tls_vec.SecretTlsVecU8.into_vec.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU8 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU8.into_vec.spec zeroizeZeroizeInst self
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU8.into_vec.spec
  pf_fc_combine tls_vec.SecretTlsVecU8.into_vec.spec.panic_freedom tls_vec.SecretTlsVecU8.into_vec.spec.functional_correctness

theorem tls_vec.SecretTlsVecU8.push.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU8 T) (value : T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU8.push.spec zeroizeZeroizeInst self value
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU8.push.spec
  pf_fc_combine tls_vec.SecretTlsVecU8.push.spec.panic_freedom tls_vec.SecretTlsVecU8.push.spec.functional_correctness

theorem tls_vec.SecretTlsVecU8.pop.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU8 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU8.pop.spec zeroizeZeroizeInst self
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU8.pop.spec
  pf_fc_combine tls_vec.SecretTlsVecU8.pop.spec.panic_freedom tls_vec.SecretTlsVecU8.pop.spec.functional_correctness

theorem tls_vec.SecretTlsVecU8.remove.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU8 T) (index : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU8.remove.spec zeroizeZeroizeInst self index
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU8.remove.spec
  pf_fc_combine tls_vec.SecretTlsVecU8.remove.spec.panic_freedom tls_vec.SecretTlsVecU8.remove.spec.functional_correctness

theorem tls_vec.SecretTlsVecU8.get.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU8 T) (index : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU8.get.spec zeroizeZeroizeInst self index
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU8.get.spec
  pf_fc_combine tls_vec.SecretTlsVecU8.get.spec.panic_freedom tls_vec.SecretTlsVecU8.get.spec.functional_correctness

theorem tls_vec.SecretTlsVecU8.len_len.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU8.len_len.spec zeroizeZeroizeInst
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU8.len_len.spec
  pf_fc_combine tls_vec.SecretTlsVecU8.len_len.spec.panic_freedom tls_vec.SecretTlsVecU8.len_len.spec.functional_correctness

theorem tls_vec.SecretTlsVecU8.Insts.CoreOpsIndexIndexUsizeT.index.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU8 T) (i : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU8.Insts.CoreOpsIndexIndexUsizeT.index.spec
    zeroizeZeroizeInst self i zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU8.Insts.CoreOpsIndexIndexUsizeT.index.spec
  pf_fc_combine tls_vec.SecretTlsVecU8.Insts.CoreOpsIndexIndexUsizeT.index.spec.panic_freedom tls_vec.SecretTlsVecU8.Insts.CoreOpsIndexIndexUsizeT.index.spec.functional_correctness

theorem
  tls_vec.SecretTlsVecU8.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU8 T) (i : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU8.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec
    zeroizeZeroizeInst self i zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU8.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec
  pf_fc_combine tls_vec.SecretTlsVecU8.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.panic_freedom tls_vec.SecretTlsVecU8.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.functional_correctness

theorem tls_vec.SecretTlsVecU8.assert_written_bytes.spec.proof
  {T : Type _} (SerializeInst : Serialize T) (zeroizeZeroizeInst :
  zeroize.Zeroize T) (self : tls_vec.SecretTlsVecU8 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU8.assert_written_bytes.spec SerializeInst
    zeroizeZeroizeInst self tls_serialized_len written SerializeInstLawful
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU8.assert_written_bytes.spec
  pf_fc_combine tls_vec.SecretTlsVecU8.assert_written_bytes.spec.panic_freedom tls_vec.SecretTlsVecU8.assert_written_bytes.spec.functional_correctness

theorem tls_vec.SecretTlsVecU8.tls_serialized_length.spec.proof
  {T : Type _} (SizeInst : Size T) (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU8 T) (SizeInstLawful : Size.Lawful T SizeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU8.tls_serialized_length.spec SizeInst zeroizeZeroizeInst
    self SizeInstLawful zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU8.tls_serialized_length.spec
  pf_fc_combine tls_vec.SecretTlsVecU8.tls_serialized_length.spec.panic_freedom tls_vec.SecretTlsVecU8.tls_serialized_length.spec.functional_correctness

theorem tls_vec.SecretTlsVecU8.deserialize_bytes.spec.proof
  {T : Type _} (DeserializeBytesInst : DeserializeBytes T) (zeroizeZeroizeInst
  : zeroize.Zeroize T) (bytes : Slice Std.U8)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU8.deserialize_bytes.spec DeserializeBytesInst
    zeroizeZeroizeInst bytes DeserializeBytesInstLawful
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU8.deserialize_bytes.spec
  pf_fc_combine tls_vec.SecretTlsVecU8.deserialize_bytes.spec.panic_freedom tls_vec.SecretTlsVecU8.deserialize_bytes.spec.functional_correctness

theorem tls_vec.SecretTlsVecU16.new.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (vec : alloc.vec.Vec T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU16.new.spec zeroizeZeroizeInst vec
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU16.new.spec
  pf_fc_combine tls_vec.SecretTlsVecU16.new.spec.panic_freedom tls_vec.SecretTlsVecU16.new.spec.functional_correctness

theorem tls_vec.SecretTlsVecU16.from_slice.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecloneCloneInst :
  core.clone.Clone T) (slice : Slice T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  tls_vec.SecretTlsVecU16.from_slice.spec zeroizeZeroizeInst corecloneCloneInst
    slice zeroizeZeroizeInstLawful corecloneCloneInstLawful
  := by
  unfold tls_vec.SecretTlsVecU16.from_slice.spec
  pf_fc_combine tls_vec.SecretTlsVecU16.from_slice.spec.panic_freedom tls_vec.SecretTlsVecU16.from_slice.spec.functional_correctness

theorem tls_vec.SecretTlsVecU16.len.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU16 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU16.len.spec zeroizeZeroizeInst self
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU16.len.spec
  pf_fc_combine tls_vec.SecretTlsVecU16.len.spec.panic_freedom tls_vec.SecretTlsVecU16.len.spec.functional_correctness

theorem tls_vec.SecretTlsVecU16.is_empty.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU16 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU16.is_empty.spec zeroizeZeroizeInst self
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU16.is_empty.spec
  pf_fc_combine tls_vec.SecretTlsVecU16.is_empty.spec.panic_freedom tls_vec.SecretTlsVecU16.is_empty.spec.functional_correctness

theorem tls_vec.SecretTlsVecU16.into_vec.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU16 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU16.into_vec.spec zeroizeZeroizeInst self
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU16.into_vec.spec
  pf_fc_combine tls_vec.SecretTlsVecU16.into_vec.spec.panic_freedom tls_vec.SecretTlsVecU16.into_vec.spec.functional_correctness

theorem tls_vec.SecretTlsVecU16.push.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU16 T) (value : T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU16.push.spec zeroizeZeroizeInst self value
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU16.push.spec
  pf_fc_combine tls_vec.SecretTlsVecU16.push.spec.panic_freedom tls_vec.SecretTlsVecU16.push.spec.functional_correctness

theorem tls_vec.SecretTlsVecU16.pop.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU16 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU16.pop.spec zeroizeZeroizeInst self
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU16.pop.spec
  pf_fc_combine tls_vec.SecretTlsVecU16.pop.spec.panic_freedom tls_vec.SecretTlsVecU16.pop.spec.functional_correctness

theorem tls_vec.SecretTlsVecU16.remove.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU16 T) (index : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU16.remove.spec zeroizeZeroizeInst self index
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU16.remove.spec
  pf_fc_combine tls_vec.SecretTlsVecU16.remove.spec.panic_freedom tls_vec.SecretTlsVecU16.remove.spec.functional_correctness

theorem tls_vec.SecretTlsVecU16.get.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU16 T) (index : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU16.get.spec zeroizeZeroizeInst self index
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU16.get.spec
  pf_fc_combine tls_vec.SecretTlsVecU16.get.spec.panic_freedom tls_vec.SecretTlsVecU16.get.spec.functional_correctness

theorem tls_vec.SecretTlsVecU16.len_len.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU16.len_len.spec zeroizeZeroizeInst
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU16.len_len.spec
  pf_fc_combine tls_vec.SecretTlsVecU16.len_len.spec.panic_freedom tls_vec.SecretTlsVecU16.len_len.spec.functional_correctness

theorem tls_vec.SecretTlsVecU16.Insts.CoreOpsIndexIndexUsizeT.index.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU16 T) (i : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU16.Insts.CoreOpsIndexIndexUsizeT.index.spec
    zeroizeZeroizeInst self i zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU16.Insts.CoreOpsIndexIndexUsizeT.index.spec
  pf_fc_combine tls_vec.SecretTlsVecU16.Insts.CoreOpsIndexIndexUsizeT.index.spec.panic_freedom tls_vec.SecretTlsVecU16.Insts.CoreOpsIndexIndexUsizeT.index.spec.functional_correctness

theorem
  tls_vec.SecretTlsVecU16.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU16 T) (i : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU16.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec
    zeroizeZeroizeInst self i zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU16.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec
  pf_fc_combine tls_vec.SecretTlsVecU16.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.panic_freedom tls_vec.SecretTlsVecU16.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.functional_correctness

theorem tls_vec.SecretTlsVecU16.assert_written_bytes.spec.proof
  {T : Type _} (SerializeInst : Serialize T) (zeroizeZeroizeInst :
  zeroize.Zeroize T) (self : tls_vec.SecretTlsVecU16 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU16.assert_written_bytes.spec SerializeInst
    zeroizeZeroizeInst self tls_serialized_len written SerializeInstLawful
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU16.assert_written_bytes.spec
  pf_fc_combine tls_vec.SecretTlsVecU16.assert_written_bytes.spec.panic_freedom tls_vec.SecretTlsVecU16.assert_written_bytes.spec.functional_correctness

theorem tls_vec.SecretTlsVecU16.tls_serialized_length.spec.proof
  {T : Type _} (SizeInst : Size T) (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU16 T) (SizeInstLawful : Size.Lawful T SizeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU16.tls_serialized_length.spec SizeInst
    zeroizeZeroizeInst self SizeInstLawful zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU16.tls_serialized_length.spec
  pf_fc_combine tls_vec.SecretTlsVecU16.tls_serialized_length.spec.panic_freedom tls_vec.SecretTlsVecU16.tls_serialized_length.spec.functional_correctness

theorem tls_vec.SecretTlsVecU16.deserialize_bytes.spec.proof
  {T : Type _} (DeserializeBytesInst : DeserializeBytes T) (zeroizeZeroizeInst
  : zeroize.Zeroize T) (bytes : Slice Std.U8)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU16.deserialize_bytes.spec DeserializeBytesInst
    zeroizeZeroizeInst bytes DeserializeBytesInstLawful
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU16.deserialize_bytes.spec
  pf_fc_combine tls_vec.SecretTlsVecU16.deserialize_bytes.spec.panic_freedom tls_vec.SecretTlsVecU16.deserialize_bytes.spec.functional_correctness

theorem tls_vec.SecretTlsVecU24.new.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (vec : alloc.vec.Vec T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU24.new.spec zeroizeZeroizeInst vec
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU24.new.spec
  pf_fc_combine tls_vec.SecretTlsVecU24.new.spec.panic_freedom tls_vec.SecretTlsVecU24.new.spec.functional_correctness

theorem tls_vec.SecretTlsVecU24.from_slice.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecloneCloneInst :
  core.clone.Clone T) (slice : Slice T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  tls_vec.SecretTlsVecU24.from_slice.spec zeroizeZeroizeInst corecloneCloneInst
    slice zeroizeZeroizeInstLawful corecloneCloneInstLawful
  := by
  unfold tls_vec.SecretTlsVecU24.from_slice.spec
  pf_fc_combine tls_vec.SecretTlsVecU24.from_slice.spec.panic_freedom tls_vec.SecretTlsVecU24.from_slice.spec.functional_correctness

theorem tls_vec.SecretTlsVecU24.len.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU24 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU24.len.spec zeroizeZeroizeInst self
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU24.len.spec
  pf_fc_combine tls_vec.SecretTlsVecU24.len.spec.panic_freedom tls_vec.SecretTlsVecU24.len.spec.functional_correctness

theorem tls_vec.SecretTlsVecU24.is_empty.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU24 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU24.is_empty.spec zeroizeZeroizeInst self
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU24.is_empty.spec
  pf_fc_combine tls_vec.SecretTlsVecU24.is_empty.spec.panic_freedom tls_vec.SecretTlsVecU24.is_empty.spec.functional_correctness

theorem tls_vec.SecretTlsVecU24.into_vec.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU24 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU24.into_vec.spec zeroizeZeroizeInst self
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU24.into_vec.spec
  pf_fc_combine tls_vec.SecretTlsVecU24.into_vec.spec.panic_freedom tls_vec.SecretTlsVecU24.into_vec.spec.functional_correctness

theorem tls_vec.SecretTlsVecU24.push.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU24 T) (value : T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU24.push.spec zeroizeZeroizeInst self value
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU24.push.spec
  pf_fc_combine tls_vec.SecretTlsVecU24.push.spec.panic_freedom tls_vec.SecretTlsVecU24.push.spec.functional_correctness

theorem tls_vec.SecretTlsVecU24.pop.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU24 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU24.pop.spec zeroizeZeroizeInst self
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU24.pop.spec
  pf_fc_combine tls_vec.SecretTlsVecU24.pop.spec.panic_freedom tls_vec.SecretTlsVecU24.pop.spec.functional_correctness

theorem tls_vec.SecretTlsVecU24.remove.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU24 T) (index : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU24.remove.spec zeroizeZeroizeInst self index
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU24.remove.spec
  pf_fc_combine tls_vec.SecretTlsVecU24.remove.spec.panic_freedom tls_vec.SecretTlsVecU24.remove.spec.functional_correctness

theorem tls_vec.SecretTlsVecU24.get.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU24 T) (index : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU24.get.spec zeroizeZeroizeInst self index
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU24.get.spec
  pf_fc_combine tls_vec.SecretTlsVecU24.get.spec.panic_freedom tls_vec.SecretTlsVecU24.get.spec.functional_correctness

theorem tls_vec.SecretTlsVecU24.len_len.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU24.len_len.spec zeroizeZeroizeInst
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU24.len_len.spec
  pf_fc_combine tls_vec.SecretTlsVecU24.len_len.spec.panic_freedom tls_vec.SecretTlsVecU24.len_len.spec.functional_correctness

theorem tls_vec.SecretTlsVecU24.Insts.CoreOpsIndexIndexUsizeT.index.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU24 T) (i : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU24.Insts.CoreOpsIndexIndexUsizeT.index.spec
    zeroizeZeroizeInst self i zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU24.Insts.CoreOpsIndexIndexUsizeT.index.spec
  pf_fc_combine tls_vec.SecretTlsVecU24.Insts.CoreOpsIndexIndexUsizeT.index.spec.panic_freedom tls_vec.SecretTlsVecU24.Insts.CoreOpsIndexIndexUsizeT.index.spec.functional_correctness

theorem
  tls_vec.SecretTlsVecU24.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU24 T) (i : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU24.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec
    zeroizeZeroizeInst self i zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU24.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec
  pf_fc_combine tls_vec.SecretTlsVecU24.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.panic_freedom tls_vec.SecretTlsVecU24.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.functional_correctness

theorem tls_vec.SecretTlsVecU24.assert_written_bytes.spec.proof
  {T : Type _} (SerializeInst : Serialize T) (zeroizeZeroizeInst :
  zeroize.Zeroize T) (self : tls_vec.SecretTlsVecU24 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU24.assert_written_bytes.spec SerializeInst
    zeroizeZeroizeInst self tls_serialized_len written SerializeInstLawful
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU24.assert_written_bytes.spec
  pf_fc_combine tls_vec.SecretTlsVecU24.assert_written_bytes.spec.panic_freedom tls_vec.SecretTlsVecU24.assert_written_bytes.spec.functional_correctness

theorem tls_vec.SecretTlsVecU24.tls_serialized_length.spec.proof
  {T : Type _} (SizeInst : Size T) (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU24 T) (SizeInstLawful : Size.Lawful T SizeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU24.tls_serialized_length.spec SizeInst
    zeroizeZeroizeInst self SizeInstLawful zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU24.tls_serialized_length.spec
  pf_fc_combine tls_vec.SecretTlsVecU24.tls_serialized_length.spec.panic_freedom tls_vec.SecretTlsVecU24.tls_serialized_length.spec.functional_correctness

theorem tls_vec.SecretTlsVecU24.deserialize_bytes.spec.proof
  {T : Type _} (DeserializeBytesInst : DeserializeBytes T) (zeroizeZeroizeInst
  : zeroize.Zeroize T) (bytes : Slice Std.U8)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU24.deserialize_bytes.spec DeserializeBytesInst
    zeroizeZeroizeInst bytes DeserializeBytesInstLawful
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU24.deserialize_bytes.spec
  pf_fc_combine tls_vec.SecretTlsVecU24.deserialize_bytes.spec.panic_freedom tls_vec.SecretTlsVecU24.deserialize_bytes.spec.functional_correctness

theorem tls_vec.SecretTlsVecU32.new.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (vec : alloc.vec.Vec T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU32.new.spec zeroizeZeroizeInst vec
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU32.new.spec
  pf_fc_combine tls_vec.SecretTlsVecU32.new.spec.panic_freedom tls_vec.SecretTlsVecU32.new.spec.functional_correctness

theorem tls_vec.SecretTlsVecU32.from_slice.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecloneCloneInst :
  core.clone.Clone T) (slice : Slice T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  tls_vec.SecretTlsVecU32.from_slice.spec zeroizeZeroizeInst corecloneCloneInst
    slice zeroizeZeroizeInstLawful corecloneCloneInstLawful
  := by
  unfold tls_vec.SecretTlsVecU32.from_slice.spec
  pf_fc_combine tls_vec.SecretTlsVecU32.from_slice.spec.panic_freedom tls_vec.SecretTlsVecU32.from_slice.spec.functional_correctness

theorem tls_vec.SecretTlsVecU32.len.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU32 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU32.len.spec zeroizeZeroizeInst self
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU32.len.spec
  pf_fc_combine tls_vec.SecretTlsVecU32.len.spec.panic_freedom tls_vec.SecretTlsVecU32.len.spec.functional_correctness

theorem tls_vec.SecretTlsVecU32.is_empty.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU32 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU32.is_empty.spec zeroizeZeroizeInst self
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU32.is_empty.spec
  pf_fc_combine tls_vec.SecretTlsVecU32.is_empty.spec.panic_freedom tls_vec.SecretTlsVecU32.is_empty.spec.functional_correctness

theorem tls_vec.SecretTlsVecU32.into_vec.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU32 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU32.into_vec.spec zeroizeZeroizeInst self
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU32.into_vec.spec
  pf_fc_combine tls_vec.SecretTlsVecU32.into_vec.spec.panic_freedom tls_vec.SecretTlsVecU32.into_vec.spec.functional_correctness

theorem tls_vec.SecretTlsVecU32.push.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU32 T) (value : T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU32.push.spec zeroizeZeroizeInst self value
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU32.push.spec
  pf_fc_combine tls_vec.SecretTlsVecU32.push.spec.panic_freedom tls_vec.SecretTlsVecU32.push.spec.functional_correctness

theorem tls_vec.SecretTlsVecU32.pop.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU32 T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU32.pop.spec zeroizeZeroizeInst self
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU32.pop.spec
  pf_fc_combine tls_vec.SecretTlsVecU32.pop.spec.panic_freedom tls_vec.SecretTlsVecU32.pop.spec.functional_correctness

theorem tls_vec.SecretTlsVecU32.remove.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU32 T) (index : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU32.remove.spec zeroizeZeroizeInst self index
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU32.remove.spec
  pf_fc_combine tls_vec.SecretTlsVecU32.remove.spec.panic_freedom tls_vec.SecretTlsVecU32.remove.spec.functional_correctness

theorem tls_vec.SecretTlsVecU32.get.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU32 T) (index : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU32.get.spec zeroizeZeroizeInst self index
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU32.get.spec
  pf_fc_combine tls_vec.SecretTlsVecU32.get.spec.panic_freedom tls_vec.SecretTlsVecU32.get.spec.functional_correctness

theorem tls_vec.SecretTlsVecU32.len_len.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU32.len_len.spec zeroizeZeroizeInst
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU32.len_len.spec
  pf_fc_combine tls_vec.SecretTlsVecU32.len_len.spec.panic_freedom tls_vec.SecretTlsVecU32.len_len.spec.functional_correctness

theorem tls_vec.SecretTlsVecU32.Insts.CoreOpsIndexIndexUsizeT.index.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU32 T) (i : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU32.Insts.CoreOpsIndexIndexUsizeT.index.spec
    zeroizeZeroizeInst self i zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU32.Insts.CoreOpsIndexIndexUsizeT.index.spec
  pf_fc_combine tls_vec.SecretTlsVecU32.Insts.CoreOpsIndexIndexUsizeT.index.spec.panic_freedom tls_vec.SecretTlsVecU32.Insts.CoreOpsIndexIndexUsizeT.index.spec.functional_correctness

theorem
  tls_vec.SecretTlsVecU32.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.proof
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU32 T) (i : Std.Usize)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU32.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec
    zeroizeZeroizeInst self i zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU32.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec
  pf_fc_combine tls_vec.SecretTlsVecU32.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.panic_freedom tls_vec.SecretTlsVecU32.Insts.CoreOpsIndexIndexMutUsizeT.index_mut.spec.functional_correctness

theorem tls_vec.SecretTlsVecU32.assert_written_bytes.spec.proof
  {T : Type _} (SerializeInst : Serialize T) (zeroizeZeroizeInst :
  zeroize.Zeroize T) (self : tls_vec.SecretTlsVecU32 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU32.assert_written_bytes.spec SerializeInst
    zeroizeZeroizeInst self tls_serialized_len written SerializeInstLawful
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU32.assert_written_bytes.spec
  pf_fc_combine tls_vec.SecretTlsVecU32.assert_written_bytes.spec.panic_freedom tls_vec.SecretTlsVecU32.assert_written_bytes.spec.functional_correctness

theorem tls_vec.SecretTlsVecU32.tls_serialized_length.spec.proof
  {T : Type _} (SizeInst : Size T) (zeroizeZeroizeInst : zeroize.Zeroize T)
  (self : tls_vec.SecretTlsVecU32 T) (SizeInstLawful : Size.Lawful T SizeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU32.tls_serialized_length.spec SizeInst
    zeroizeZeroizeInst self SizeInstLawful zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU32.tls_serialized_length.spec
  pf_fc_combine tls_vec.SecretTlsVecU32.tls_serialized_length.spec.panic_freedom tls_vec.SecretTlsVecU32.tls_serialized_length.spec.functional_correctness

theorem tls_vec.SecretTlsVecU32.deserialize_bytes.spec.proof
  {T : Type _} (DeserializeBytesInst : DeserializeBytes T) (zeroizeZeroizeInst
  : zeroize.Zeroize T) (bytes : Slice Std.U8)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  tls_vec.SecretTlsVecU32.deserialize_bytes.spec DeserializeBytesInst
    zeroizeZeroizeInst bytes DeserializeBytesInstLawful
    zeroizeZeroizeInstLawful
  := by
  unfold tls_vec.SecretTlsVecU32.deserialize_bytes.spec
  pf_fc_combine tls_vec.SecretTlsVecU32.deserialize_bytes.spec.panic_freedom tls_vec.SecretTlsVecU32.deserialize_bytes.spec.functional_correctness

/-! ### tls_vec: TlsSliceU* -/

theorem tls_vec.TlsSliceU8.tls_serialized_length.spec.proof
  {T : Type _} (SizeInst : Size T) (self : tls_vec.TlsSliceU8 T)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  tls_vec.TlsSliceU8.tls_serialized_length.spec SizeInst self SizeInstLawful
  := by
  unfold tls_vec.TlsSliceU8.tls_serialized_length.spec
  pf_fc_combine tls_vec.TlsSliceU8.tls_serialized_length.spec.panic_freedom tls_vec.TlsSliceU8.tls_serialized_length.spec.functional_correctness

theorem tls_vec.TlsSliceU8.assert_written_bytes.spec.proof
  {T : Type _} (SerializeInst : Serialize T) (self : tls_vec.TlsSliceU8 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  tls_vec.TlsSliceU8.assert_written_bytes.spec SerializeInst self
    tls_serialized_len written SerializeInstLawful
  := by
  unfold tls_vec.TlsSliceU8.assert_written_bytes.spec
  pf_fc_combine tls_vec.TlsSliceU8.assert_written_bytes.spec.panic_freedom tls_vec.TlsSliceU8.assert_written_bytes.spec.functional_correctness

theorem tls_vec.TlsSliceU16.tls_serialized_length.spec.proof
  {T : Type _} (SizeInst : Size T) (self : tls_vec.TlsSliceU16 T)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  tls_vec.TlsSliceU16.tls_serialized_length.spec SizeInst self SizeInstLawful
  := by
  unfold tls_vec.TlsSliceU16.tls_serialized_length.spec
  pf_fc_combine tls_vec.TlsSliceU16.tls_serialized_length.spec.panic_freedom tls_vec.TlsSliceU16.tls_serialized_length.spec.functional_correctness

theorem tls_vec.TlsSliceU16.assert_written_bytes.spec.proof
  {T : Type _} (SerializeInst : Serialize T) (self : tls_vec.TlsSliceU16 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  tls_vec.TlsSliceU16.assert_written_bytes.spec SerializeInst self
    tls_serialized_len written SerializeInstLawful
  := by
  unfold tls_vec.TlsSliceU16.assert_written_bytes.spec
  pf_fc_combine tls_vec.TlsSliceU16.assert_written_bytes.spec.panic_freedom tls_vec.TlsSliceU16.assert_written_bytes.spec.functional_correctness

theorem tls_vec.TlsSliceU24.tls_serialized_length.spec.proof
  {T : Type _} (SizeInst : Size T) (self : tls_vec.TlsSliceU24 T)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  tls_vec.TlsSliceU24.tls_serialized_length.spec SizeInst self SizeInstLawful
  := by
  unfold tls_vec.TlsSliceU24.tls_serialized_length.spec
  pf_fc_combine tls_vec.TlsSliceU24.tls_serialized_length.spec.panic_freedom tls_vec.TlsSliceU24.tls_serialized_length.spec.functional_correctness

theorem tls_vec.TlsSliceU24.assert_written_bytes.spec.proof
  {T : Type _} (SerializeInst : Serialize T) (self : tls_vec.TlsSliceU24 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  tls_vec.TlsSliceU24.assert_written_bytes.spec SerializeInst self
    tls_serialized_len written SerializeInstLawful
  := by
  unfold tls_vec.TlsSliceU24.assert_written_bytes.spec
  pf_fc_combine tls_vec.TlsSliceU24.assert_written_bytes.spec.panic_freedom tls_vec.TlsSliceU24.assert_written_bytes.spec.functional_correctness

theorem tls_vec.TlsSliceU32.tls_serialized_length.spec.proof
  {T : Type _} (SizeInst : Size T) (self : tls_vec.TlsSliceU32 T)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  tls_vec.TlsSliceU32.tls_serialized_length.spec SizeInst self SizeInstLawful
  := by
  unfold tls_vec.TlsSliceU32.tls_serialized_length.spec
  pf_fc_combine tls_vec.TlsSliceU32.tls_serialized_length.spec.panic_freedom tls_vec.TlsSliceU32.tls_serialized_length.spec.functional_correctness

theorem tls_vec.TlsSliceU32.assert_written_bytes.spec.proof
  {T : Type _} (SerializeInst : Serialize T) (self : tls_vec.TlsSliceU32 T)
  (tls_serialized_len : Std.Usize) (written : Std.Usize)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  tls_vec.TlsSliceU32.assert_written_bytes.spec SerializeInst self
    tls_serialized_len written SerializeInstLawful
  := by
  unfold tls_vec.TlsSliceU32.assert_written_bytes.spec
  pf_fc_combine tls_vec.TlsSliceU32.assert_written_bytes.spec.panic_freedom tls_vec.TlsSliceU32.assert_written_bytes.spec.functional_correctness


/-! ## 2b. Per-impl `Lawful`: `Size`

`Size.tls_serialized_len_spec` (post `true`): panic freedom only. -/

/-! ### Arrays (arrays.rs) -/

theorem ArrayU8LEN.Insts.Tls_codecSize.Lawful (LEN : Std.Usize) :
  Size.Lawful (Array Std.U8 LEN) (ArrayU8LEN.Insts.Tls_codecSize LEN)
  := {
  tls_serialized_len_spec := by pf_post_true_combine ArrayU8LEN.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

/-! ### Option / tuples / PhantomData / Box (primitives.rs) -/

theorem core.option.Option.Insts.Tls_codecSize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  Size.Lawful (core.option.Option T) (core.option.Option.Insts.Tls_codecSize
    SizeInst)
  := {
  tls_serialized_len_spec := by pf_post_true_combine core.option.Option.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Shared0Option.Insts.Tls_codecSize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  Size.Lawful (core.option.Option T) (Shared0Option.Insts.Tls_codecSize
    SizeInst)
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0Option.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Pair.Insts.Tls_codecSize.Lawful
  {T : Type _} {U : Type _} (SizeInst : Size T) (SizeInst1 : Size U)
  (SizeInstLawful : Size.Lawful T SizeInst)
  (SizeInst1Lawful : Size.Lawful U SizeInst1) :
  Size.Lawful (T × U) (Pair.Insts.Tls_codecSize SizeInst SizeInst1)
  := {
  tls_serialized_len_spec := by pf_post_true_combine Pair.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem TupleTUV.Insts.Tls_codecSize.Lawful
  {T : Type _} {U : Type _} {V : Type _} (SizeInst : Size T) (SizeInst1 : Size
  U) (SizeInst2 : Size V) (SizeInstLawful : Size.Lawful T SizeInst)
  (SizeInst1Lawful : Size.Lawful U SizeInst1)
  (SizeInst2Lawful : Size.Lawful V SizeInst2) :
  Size.Lawful (T × U × V) (TupleTUV.Insts.Tls_codecSize SizeInst SizeInst1
    SizeInst2)
  := {
  tls_serialized_len_spec := by pf_post_true_combine TupleTUV.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Tuple.Insts.Tls_codecSize.Lawful :
  Size.Lawful Unit Tuple.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine Tuple.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem core.marker.PhantomData.Insts.Tls_codecSize.Lawful (T : Type _) :
  Size.Lawful (core.marker.PhantomData T)
    (core.marker.PhantomData.Insts.Tls_codecSize T)
  := {
  tls_serialized_len_spec := by pf_post_true_combine core.marker.PhantomData.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Box.Insts.Tls_codecSize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  Size.Lawful T (Box.Insts.Tls_codecSize SizeInst)
  := {
  tls_serialized_len_spec := by pf_post_true_combine Box.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

/-! ### Integer primitives (primitives.rs) -/

theorem U8.Insts.Tls_codecSize.Lawful :
  Size.Lawful Std.U8 U8.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine U8.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Shared0U8.Insts.Tls_codecSize.Lawful :
  Size.Lawful Std.U8 Shared0U8.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0U8.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem U16.Insts.Tls_codecSize.Lawful :
  Size.Lawful Std.U16 U16.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine U16.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Shared0U16.Insts.Tls_codecSize.Lawful :
  Size.Lawful Std.U16 Shared0U16.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0U16.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem U24.Insts.Tls_codecSize.Lawful :
  Size.Lawful U24 U24.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine U24.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Shared0U24.Insts.Tls_codecSize.Lawful :
  Size.Lawful U24 Shared0U24.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0U24.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem U32.Insts.Tls_codecSize.Lawful :
  Size.Lawful Std.U32 U32.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine U32.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Shared0U32.Insts.Tls_codecSize.Lawful :
  Size.Lawful Std.U32 Shared0U32.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0U32.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem U64.Insts.Tls_codecSize.Lawful :
  Size.Lawful Std.U64 U64.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine U64.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Shared0U64.Insts.Tls_codecSize.Lawful :
  Size.Lawful Std.U64 Shared0U64.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0U64.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

/-! ### quic_vec (VLBytes, ContentLength, Vec/Slice/Str/String) -/

theorem quic_vec.ContentLength.Insts.Tls_codecSize.Lawful :
  Size.Lawful quic_vec.ContentLength quic_vec.ContentLength.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine quic_vec.ContentLength.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem alloc.vec.Vec.Insts.Tls_codecSize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  Size.Lawful (alloc.vec.Vec T) (alloc.vec.Vec.Insts.Tls_codecSize SizeInst)
  := {
  tls_serialized_len_spec := by pf_post_true_combine alloc.vec.Vec.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Shared0Vec.Insts.Tls_codecSize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  Size.Lawful (alloc.vec.Vec T) (Shared0Vec.Insts.Tls_codecSize SizeInst)
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0Vec.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem quic_vec.VLBytes.Insts.Tls_codecSize.Lawful :
  Size.Lawful quic_vec.VLBytes quic_vec.VLBytes.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine quic_vec.VLBytes.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Shared0VLBytes.Insts.Tls_codecSize.Lawful :
  Size.Lawful quic_vec.VLBytes Shared0VLBytes.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0VLBytes.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Shared0Slice.Insts.Tls_codecSize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  Size.Lawful (Slice T) (Shared0Slice.Insts.Tls_codecSize SizeInst)
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0Slice.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem quic_vec.VLByteVec.Insts.Tls_codecSize.Lawful :
  Size.Lawful quic_vec.VLByteVec quic_vec.VLByteVec.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine quic_vec.VLByteVec.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Shared0VLByteVec.Insts.Tls_codecSize.Lawful :
  Size.Lawful quic_vec.VLByteVec Shared0VLByteVec.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0VLByteVec.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Shared0VLByteSlice.Insts.Tls_codecSize.Lawful :
  Size.Lawful quic_vec.VLByteSlice Shared0VLByteSlice.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0VLByteSlice.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem quic_vec.VLByteSlice.Insts.Tls_codecSize.Lawful :
  Size.Lawful quic_vec.VLByteSlice quic_vec.VLByteSlice.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine quic_vec.VLByteSlice.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSize.Lawful :
  Size.Lawful quic_vec.secret_bytes.SecretVLBytes
    quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecSize.Lawful :
  Size.Lawful quic_vec.secret_byte_vec.SecretVLByteVec
    quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem alloc.string.String.Insts.Tls_codecSize.Lawful :
  Size.Lawful alloc.string.String alloc.string.String.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine alloc.string.String.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Str.Insts.Tls_codecSize.Lawful :
  Size.Lawful Str Str.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine Str.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Shared0Str.Insts.Tls_codecSize.Lawful :
  Size.Lawful Str Shared0Str.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0Str.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

/-! ### varint -/

theorem varint.TlsVarInt.Insts.Tls_codecSize.Lawful :
  Size.Lawful varint.TlsVarInt varint.TlsVarInt.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine varint.TlsVarInt.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

/-! ### tls_vec: TlsByteVecU* -/

theorem tls_vec.TlsByteVecU8.Insts.Tls_codecSize.Lawful :
  Size.Lawful tls_vec.TlsByteVecU8 tls_vec.TlsByteVecU8.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine tls_vec.TlsByteVecU8.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem tls_vec.TlsByteVecU16.Insts.Tls_codecSize.Lawful :
  Size.Lawful tls_vec.TlsByteVecU16 tls_vec.TlsByteVecU16.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine tls_vec.TlsByteVecU16.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem tls_vec.TlsByteVecU24.Insts.Tls_codecSize.Lawful :
  Size.Lawful tls_vec.TlsByteVecU24 tls_vec.TlsByteVecU24.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine tls_vec.TlsByteVecU24.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem tls_vec.TlsByteVecU32.Insts.Tls_codecSize.Lawful :
  Size.Lawful tls_vec.TlsByteVecU32 tls_vec.TlsByteVecU32.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine tls_vec.TlsByteVecU32.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Shared0TlsByteVecU8.Insts.Tls_codecSize.Lawful :
  Size.Lawful tls_vec.TlsByteVecU8 Shared0TlsByteVecU8.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0TlsByteVecU8.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Shared0TlsByteVecU16.Insts.Tls_codecSize.Lawful :
  Size.Lawful tls_vec.TlsByteVecU16 Shared0TlsByteVecU16.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0TlsByteVecU16.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Shared0TlsByteVecU24.Insts.Tls_codecSize.Lawful :
  Size.Lawful tls_vec.TlsByteVecU24 Shared0TlsByteVecU24.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0TlsByteVecU24.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Shared0TlsByteVecU32.Insts.Tls_codecSize.Lawful :
  Size.Lawful tls_vec.TlsByteVecU32 Shared0TlsByteVecU32.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0TlsByteVecU32.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

/-! ### tls_vec: TlsVecU* -/

theorem tls_vec.TlsVecU8.Insts.Tls_codecSize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  Size.Lawful (tls_vec.TlsVecU8 T) (tls_vec.TlsVecU8.Insts.Tls_codecSize
    SizeInst)
  := {
  tls_serialized_len_spec := by pf_post_true_combine tls_vec.TlsVecU8.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Shared0TlsVecU8.Insts.Tls_codecSize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  Size.Lawful (tls_vec.TlsVecU8 T) (Shared0TlsVecU8.Insts.Tls_codecSize
    SizeInst)
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0TlsVecU8.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem tls_vec.TlsVecU16.Insts.Tls_codecSize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  Size.Lawful (tls_vec.TlsVecU16 T) (tls_vec.TlsVecU16.Insts.Tls_codecSize
    SizeInst)
  := {
  tls_serialized_len_spec := by pf_post_true_combine tls_vec.TlsVecU16.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Shared0TlsVecU16.Insts.Tls_codecSize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  Size.Lawful (tls_vec.TlsVecU16 T) (Shared0TlsVecU16.Insts.Tls_codecSize
    SizeInst)
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0TlsVecU16.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem tls_vec.TlsVecU24.Insts.Tls_codecSize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  Size.Lawful (tls_vec.TlsVecU24 T) (tls_vec.TlsVecU24.Insts.Tls_codecSize
    SizeInst)
  := {
  tls_serialized_len_spec := by pf_post_true_combine tls_vec.TlsVecU24.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Shared0TlsVecU24.Insts.Tls_codecSize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  Size.Lawful (tls_vec.TlsVecU24 T) (Shared0TlsVecU24.Insts.Tls_codecSize
    SizeInst)
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0TlsVecU24.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem tls_vec.TlsVecU32.Insts.Tls_codecSize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  Size.Lawful (tls_vec.TlsVecU32 T) (tls_vec.TlsVecU32.Insts.Tls_codecSize
    SizeInst)
  := {
  tls_serialized_len_spec := by pf_post_true_combine tls_vec.TlsVecU32.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Shared0TlsVecU32.Insts.Tls_codecSize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  Size.Lawful (tls_vec.TlsVecU32 T) (Shared0TlsVecU32.Insts.Tls_codecSize
    SizeInst)
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0TlsVecU32.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

/-! ### tls_vec: SecretTlsVecU* -/

theorem tls_vec.SecretTlsVecU8.Insts.Tls_codecSize.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SizeInst : Size T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  Size.Lawful (tls_vec.SecretTlsVecU8 T)
    (tls_vec.SecretTlsVecU8.Insts.Tls_codecSize zeroizeZeroizeInst SizeInst)
  := {
  tls_serialized_len_spec := by pf_post_true_combine tls_vec.SecretTlsVecU8.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Shared0SecretTlsVecU8.Insts.Tls_codecSize.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SizeInst : Size T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  Size.Lawful (tls_vec.SecretTlsVecU8 T)
    (Shared0SecretTlsVecU8.Insts.Tls_codecSize zeroizeZeroizeInst SizeInst)
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0SecretTlsVecU8.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem tls_vec.SecretTlsVecU16.Insts.Tls_codecSize.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SizeInst : Size T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  Size.Lawful (tls_vec.SecretTlsVecU16 T)
    (tls_vec.SecretTlsVecU16.Insts.Tls_codecSize zeroizeZeroizeInst SizeInst)
  := {
  tls_serialized_len_spec := by pf_post_true_combine tls_vec.SecretTlsVecU16.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Shared0SecretTlsVecU16.Insts.Tls_codecSize.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SizeInst : Size T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  Size.Lawful (tls_vec.SecretTlsVecU16 T)
    (Shared0SecretTlsVecU16.Insts.Tls_codecSize zeroizeZeroizeInst SizeInst)
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0SecretTlsVecU16.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem tls_vec.SecretTlsVecU24.Insts.Tls_codecSize.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SizeInst : Size T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  Size.Lawful (tls_vec.SecretTlsVecU24 T)
    (tls_vec.SecretTlsVecU24.Insts.Tls_codecSize zeroizeZeroizeInst SizeInst)
  := {
  tls_serialized_len_spec := by pf_post_true_combine tls_vec.SecretTlsVecU24.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Shared0SecretTlsVecU24.Insts.Tls_codecSize.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SizeInst : Size T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  Size.Lawful (tls_vec.SecretTlsVecU24 T)
    (Shared0SecretTlsVecU24.Insts.Tls_codecSize zeroizeZeroizeInst SizeInst)
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0SecretTlsVecU24.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem tls_vec.SecretTlsVecU32.Insts.Tls_codecSize.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SizeInst : Size T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  Size.Lawful (tls_vec.SecretTlsVecU32 T)
    (tls_vec.SecretTlsVecU32.Insts.Tls_codecSize zeroizeZeroizeInst SizeInst)
  := {
  tls_serialized_len_spec := by pf_post_true_combine tls_vec.SecretTlsVecU32.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Shared0SecretTlsVecU32.Insts.Tls_codecSize.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SizeInst : Size T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SizeInstLawful : Size.Lawful T SizeInst) :
  Size.Lawful (tls_vec.SecretTlsVecU32 T)
    (Shared0SecretTlsVecU32.Insts.Tls_codecSize zeroizeZeroizeInst SizeInst)
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0SecretTlsVecU32.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

/-! ### tls_vec: TlsByteSliceU* -/

theorem Shared0TlsByteSliceU8.Insts.Tls_codecSize.Lawful :
  Size.Lawful tls_vec.TlsByteSliceU8 Shared0TlsByteSliceU8.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0TlsByteSliceU8.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem tls_vec.TlsByteSliceU8.Insts.Tls_codecSize.Lawful :
  Size.Lawful tls_vec.TlsByteSliceU8 tls_vec.TlsByteSliceU8.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine tls_vec.TlsByteSliceU8.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Shared0TlsByteSliceU16.Insts.Tls_codecSize.Lawful :
  Size.Lawful tls_vec.TlsByteSliceU16
    Shared0TlsByteSliceU16.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0TlsByteSliceU16.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem tls_vec.TlsByteSliceU16.Insts.Tls_codecSize.Lawful :
  Size.Lawful tls_vec.TlsByteSliceU16
    tls_vec.TlsByteSliceU16.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine tls_vec.TlsByteSliceU16.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Shared0TlsByteSliceU24.Insts.Tls_codecSize.Lawful :
  Size.Lawful tls_vec.TlsByteSliceU24
    Shared0TlsByteSliceU24.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0TlsByteSliceU24.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem tls_vec.TlsByteSliceU24.Insts.Tls_codecSize.Lawful :
  Size.Lawful tls_vec.TlsByteSliceU24
    tls_vec.TlsByteSliceU24.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine tls_vec.TlsByteSliceU24.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Shared0TlsByteSliceU32.Insts.Tls_codecSize.Lawful :
  Size.Lawful tls_vec.TlsByteSliceU32
    Shared0TlsByteSliceU32.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0TlsByteSliceU32.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem tls_vec.TlsByteSliceU32.Insts.Tls_codecSize.Lawful :
  Size.Lawful tls_vec.TlsByteSliceU32
    tls_vec.TlsByteSliceU32.Insts.Tls_codecSize
  := {
  tls_serialized_len_spec := by pf_post_true_combine tls_vec.TlsByteSliceU32.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

/-! ### tls_vec: TlsSliceU* -/

theorem Shared0TlsSliceU8.Insts.Tls_codecSize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  Size.Lawful (tls_vec.TlsSliceU8 T) (Shared0TlsSliceU8.Insts.Tls_codecSize
    SizeInst)
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0TlsSliceU8.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem tls_vec.TlsSliceU8.Insts.Tls_codecSize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  Size.Lawful (tls_vec.TlsSliceU8 T) (tls_vec.TlsSliceU8.Insts.Tls_codecSize
    SizeInst)
  := {
  tls_serialized_len_spec := by pf_post_true_combine tls_vec.TlsSliceU8.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Shared0TlsSliceU16.Insts.Tls_codecSize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  Size.Lawful (tls_vec.TlsSliceU16 T) (Shared0TlsSliceU16.Insts.Tls_codecSize
    SizeInst)
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0TlsSliceU16.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem tls_vec.TlsSliceU16.Insts.Tls_codecSize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  Size.Lawful (tls_vec.TlsSliceU16 T) (tls_vec.TlsSliceU16.Insts.Tls_codecSize
    SizeInst)
  := {
  tls_serialized_len_spec := by pf_post_true_combine tls_vec.TlsSliceU16.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Shared0TlsSliceU24.Insts.Tls_codecSize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  Size.Lawful (tls_vec.TlsSliceU24 T) (Shared0TlsSliceU24.Insts.Tls_codecSize
    SizeInst)
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0TlsSliceU24.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem tls_vec.TlsSliceU24.Insts.Tls_codecSize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  Size.Lawful (tls_vec.TlsSliceU24 T) (tls_vec.TlsSliceU24.Insts.Tls_codecSize
    SizeInst)
  := {
  tls_serialized_len_spec := by pf_post_true_combine tls_vec.TlsSliceU24.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem Shared0TlsSliceU32.Insts.Tls_codecSize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  Size.Lawful (tls_vec.TlsSliceU32 T) (Shared0TlsSliceU32.Insts.Tls_codecSize
    SizeInst)
  := {
  tls_serialized_len_spec := by pf_post_true_combine Shared0TlsSliceU32.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}

theorem tls_vec.TlsSliceU32.Insts.Tls_codecSize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  Size.Lawful (tls_vec.TlsSliceU32 T) (tls_vec.TlsSliceU32.Insts.Tls_codecSize
    SizeInst)
  := {
  tls_serialized_len_spec := by pf_post_true_combine tls_vec.TlsSliceU32.Insts.Tls_codecSize.tls_serialized_len_spec.panic_freedom Size.tls_serialized_len.post
}


/-! ## 2a. Per-impl `Lawful`: `SerializeBytes` / `DeserializeBytes`

Method fields of the crate's codec traits, one PF and one FC theorem per field. -/

/-! ### Arrays (arrays.rs) -/

theorem ArrayU8LEN.Insts.Tls_codecDeserializeBytes.Lawful (LEN : Std.Usize) :
  DeserializeBytes.Lawful (Array Std.U8 LEN)
    (ArrayU8LEN.Insts.Tls_codecDeserializeBytes LEN)
  := {
  SizeInstLawful := by lawful_parent ArrayU8LEN.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine ArrayU8LEN.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom ArrayU8LEN.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine ArrayU8LEN.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom ArrayU8LEN.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

theorem ArrayU8LEN.Insts.Tls_codecSerializeBytes.Lawful (LEN : Std.Usize) :
  SerializeBytes.Lawful (Array Std.U8 LEN)
    (ArrayU8LEN.Insts.Tls_codecSerializeBytes LEN)
  := {
  SizeInstLawful := by lawful_parent ArrayU8LEN.Insts.Tls_codecSize.Lawful
  tls_serialize_bytes_spec := by pf_fc_combine ArrayU8LEN.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom ArrayU8LEN.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
}

/-! ### Option / tuples / PhantomData / Box (primitives.rs) -/

theorem core.option.Option.Insts.Tls_codecSerializeBytes.Lawful
  {T : Type _} (SerializeBytesInst : SerializeBytes T)
  (SerializeBytesInstLawful : SerializeBytes.Lawful T SerializeBytesInst) :
  SerializeBytes.Lawful (core.option.Option T)
    (core.option.Option.Insts.Tls_codecSerializeBytes SerializeBytesInst)
  := {
  SizeInstLawful := by lawful_parent core.option.Option.Insts.Tls_codecSize.Lawful
  tls_serialize_bytes_spec := by pf_fc_combine core.option.Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom core.option.Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
}

theorem Shared0Option.Insts.Tls_codecSerializeBytes.Lawful
  {T : Type _} (SerializeBytesInst : SerializeBytes T)
  (SerializeBytesInstLawful : SerializeBytes.Lawful T SerializeBytesInst) :
  SerializeBytes.Lawful (core.option.Option T)
    (Shared0Option.Insts.Tls_codecSerializeBytes SerializeBytesInst)
  := {
  SizeInstLawful := by lawful_parent Shared0Option.Insts.Tls_codecSize.Lawful
  tls_serialize_bytes_spec := by pf_fc_combine Shared0Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom Shared0Option.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
}

theorem core.option.Option.Insts.Tls_codecDeserializeBytes.Lawful
  {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  :
  DeserializeBytes.Lawful (core.option.Option T)
    (core.option.Option.Insts.Tls_codecDeserializeBytes DeserializeBytesInst)
  := {
  SizeInstLawful := by lawful_parent core.option.Option.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine core.option.Option.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom core.option.Option.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine core.option.Option.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom core.option.Option.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

theorem Pair.Insts.Tls_codecDeserializeBytes.Lawful
  {T : Type _} {U : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInst1 : DeserializeBytes U)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  (DeserializeBytesInst1Lawful : DeserializeBytes.Lawful U
    DeserializeBytesInst1) :
  DeserializeBytes.Lawful (T × U) (Pair.Insts.Tls_codecDeserializeBytes
    DeserializeBytesInst DeserializeBytesInst1)
  := {
  SizeInstLawful := by lawful_parent Pair.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine Pair.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom Pair.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine Pair.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom Pair.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

theorem TupleTUV.Insts.Tls_codecDeserializeBytes.Lawful
  {T : Type _} {U : Type _} {V : Type _} (DeserializeBytesInst :
  DeserializeBytes T) (DeserializeBytesInst1 : DeserializeBytes U)
  (DeserializeBytesInst2 : DeserializeBytes V)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  (DeserializeBytesInst1Lawful : DeserializeBytes.Lawful U
    DeserializeBytesInst1)
  (DeserializeBytesInst2Lawful : DeserializeBytes.Lawful V
    DeserializeBytesInst2) :
  DeserializeBytes.Lawful (T × U × V)
    (TupleTUV.Insts.Tls_codecDeserializeBytes DeserializeBytesInst
    DeserializeBytesInst1 DeserializeBytesInst2)
  := {
  SizeInstLawful := by lawful_parent TupleTUV.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine TupleTUV.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom TupleTUV.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine TupleTUV.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom TupleTUV.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

theorem Tuple.Insts.Tls_codecDeserializeBytes.Lawful :
  DeserializeBytes.Lawful Unit Tuple.Insts.Tls_codecDeserializeBytes
  := {
  SizeInstLawful := by lawful_parent Tuple.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine Tuple.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom Tuple.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine Tuple.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom Tuple.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

theorem core.marker.PhantomData.Insts.Tls_codecDeserializeBytes.Lawful
  (T : Type _) :
  DeserializeBytes.Lawful (core.marker.PhantomData T)
    (core.marker.PhantomData.Insts.Tls_codecDeserializeBytes T)
  := {
  SizeInstLawful := by lawful_parent core.marker.PhantomData.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine core.marker.PhantomData.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom core.marker.PhantomData.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine core.marker.PhantomData.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom core.marker.PhantomData.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

theorem core.marker.PhantomData.Insts.Tls_codecSerializeBytes.Lawful
  (T : Type _) :
  SerializeBytes.Lawful (core.marker.PhantomData T)
    (core.marker.PhantomData.Insts.Tls_codecSerializeBytes T)
  := {
  SizeInstLawful := by lawful_parent core.marker.PhantomData.Insts.Tls_codecSize.Lawful
  tls_serialize_bytes_spec := by pf_fc_combine core.marker.PhantomData.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom core.marker.PhantomData.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
}

theorem Box.Insts.Tls_codecSerializeBytes.Lawful
  {T : Type _} (SerializeBytesInst : SerializeBytes T)
  (SerializeBytesInstLawful : SerializeBytes.Lawful T SerializeBytesInst) :
  SerializeBytes.Lawful T (Box.Insts.Tls_codecSerializeBytes
    SerializeBytesInst)
  := {
  SizeInstLawful := by lawful_parent Box.Insts.Tls_codecSize.Lawful
  tls_serialize_bytes_spec := by pf_fc_combine Box.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom Box.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
}

theorem Box.Insts.Tls_codecDeserializeBytes.Lawful
  {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  :
  DeserializeBytes.Lawful T (Box.Insts.Tls_codecDeserializeBytes
    DeserializeBytesInst)
  := {
  SizeInstLawful := by lawful_parent Box.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine Box.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom Box.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine Box.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom Box.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

/-! ### Integer primitives (primitives.rs) -/

theorem U8.Insts.Tls_codecDeserializeBytes.Lawful :
  DeserializeBytes.Lawful Std.U8 U8.Insts.Tls_codecDeserializeBytes
  := {
  SizeInstLawful := by lawful_parent U8.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine U8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom U8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine U8.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom U8.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

theorem Shared0U8.Insts.Tls_codecSerializeBytes.Lawful :
  SerializeBytes.Lawful Std.U8 Shared0U8.Insts.Tls_codecSerializeBytes
  := {
  SizeInstLawful := by lawful_parent Shared0U8.Insts.Tls_codecSize.Lawful
  tls_serialize_bytes_spec := by pf_fc_combine Shared0U8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom Shared0U8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
}

theorem U8.Insts.Tls_codecSerializeBytes.Lawful :
  SerializeBytes.Lawful Std.U8 U8.Insts.Tls_codecSerializeBytes
  := {
  SizeInstLawful := by lawful_parent U8.Insts.Tls_codecSize.Lawful
  tls_serialize_bytes_spec := by pf_fc_combine U8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom U8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
}

theorem U16.Insts.Tls_codecDeserializeBytes.Lawful :
  DeserializeBytes.Lawful Std.U16 U16.Insts.Tls_codecDeserializeBytes
  := {
  SizeInstLawful := by lawful_parent U16.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine U16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom U16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine U16.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom U16.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

theorem Shared0U16.Insts.Tls_codecSerializeBytes.Lawful :
  SerializeBytes.Lawful Std.U16 Shared0U16.Insts.Tls_codecSerializeBytes
  := {
  SizeInstLawful := by lawful_parent Shared0U16.Insts.Tls_codecSize.Lawful
  tls_serialize_bytes_spec := by pf_fc_combine Shared0U16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom Shared0U16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
}

theorem U16.Insts.Tls_codecSerializeBytes.Lawful :
  SerializeBytes.Lawful Std.U16 U16.Insts.Tls_codecSerializeBytes
  := {
  SizeInstLawful := by lawful_parent U16.Insts.Tls_codecSize.Lawful
  tls_serialize_bytes_spec := by pf_fc_combine U16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom U16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
}

theorem U24.Insts.Tls_codecDeserializeBytes.Lawful :
  DeserializeBytes.Lawful U24 U24.Insts.Tls_codecDeserializeBytes
  := {
  SizeInstLawful := by lawful_parent U24.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine U24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom U24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine U24.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom U24.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

theorem Shared0U24.Insts.Tls_codecSerializeBytes.Lawful :
  SerializeBytes.Lawful U24 Shared0U24.Insts.Tls_codecSerializeBytes
  := {
  SizeInstLawful := by lawful_parent Shared0U24.Insts.Tls_codecSize.Lawful
  tls_serialize_bytes_spec := by pf_fc_combine Shared0U24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom Shared0U24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
}

theorem U24.Insts.Tls_codecSerializeBytes.Lawful :
  SerializeBytes.Lawful U24 U24.Insts.Tls_codecSerializeBytes
  := {
  SizeInstLawful := by lawful_parent U24.Insts.Tls_codecSize.Lawful
  tls_serialize_bytes_spec := by pf_fc_combine U24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom U24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
}

theorem U32.Insts.Tls_codecDeserializeBytes.Lawful :
  DeserializeBytes.Lawful Std.U32 U32.Insts.Tls_codecDeserializeBytes
  := {
  SizeInstLawful := by lawful_parent U32.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine U32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom U32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine U32.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom U32.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

theorem Shared0U32.Insts.Tls_codecSerializeBytes.Lawful :
  SerializeBytes.Lawful Std.U32 Shared0U32.Insts.Tls_codecSerializeBytes
  := {
  SizeInstLawful := by lawful_parent Shared0U32.Insts.Tls_codecSize.Lawful
  tls_serialize_bytes_spec := by pf_fc_combine Shared0U32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom Shared0U32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
}

theorem U32.Insts.Tls_codecSerializeBytes.Lawful :
  SerializeBytes.Lawful Std.U32 U32.Insts.Tls_codecSerializeBytes
  := {
  SizeInstLawful := by lawful_parent U32.Insts.Tls_codecSize.Lawful
  tls_serialize_bytes_spec := by pf_fc_combine U32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom U32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
}

theorem U64.Insts.Tls_codecDeserializeBytes.Lawful :
  DeserializeBytes.Lawful Std.U64 U64.Insts.Tls_codecDeserializeBytes
  := {
  SizeInstLawful := by lawful_parent U64.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine U64.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom U64.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine U64.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom U64.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

theorem Shared0U64.Insts.Tls_codecSerializeBytes.Lawful :
  SerializeBytes.Lawful Std.U64 Shared0U64.Insts.Tls_codecSerializeBytes
  := {
  SizeInstLawful := by lawful_parent Shared0U64.Insts.Tls_codecSize.Lawful
  tls_serialize_bytes_spec := by pf_fc_combine Shared0U64.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom Shared0U64.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
}

theorem U64.Insts.Tls_codecSerializeBytes.Lawful :
  SerializeBytes.Lawful Std.U64 U64.Insts.Tls_codecSerializeBytes
  := {
  SizeInstLawful := by lawful_parent U64.Insts.Tls_codecSize.Lawful
  tls_serialize_bytes_spec := by pf_fc_combine U64.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom U64.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
}

/-! ### quic_vec (VLBytes, ContentLength, Vec/Slice/Str/String) -/

theorem quic_vec.ContentLength.Insts.Tls_codecDeserializeBytes.Lawful :
  DeserializeBytes.Lawful quic_vec.ContentLength
    quic_vec.ContentLength.Insts.Tls_codecDeserializeBytes
  := {
  SizeInstLawful := by lawful_parent quic_vec.ContentLength.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine quic_vec.ContentLength.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom quic_vec.ContentLength.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine quic_vec.ContentLength.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom quic_vec.ContentLength.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

theorem alloc.vec.Vec.Insts.Tls_codecDeserializeBytes.Lawful
  {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  :
  DeserializeBytes.Lawful (alloc.vec.Vec T)
    (alloc.vec.Vec.Insts.Tls_codecDeserializeBytes DeserializeBytesInst)
  := {
  SizeInstLawful := by lawful_parent alloc.vec.Vec.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine alloc.vec.Vec.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom alloc.vec.Vec.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine alloc.vec.Vec.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom alloc.vec.Vec.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

theorem quic_vec.VLBytes.Insts.Tls_codecSerializeBytes.Lawful :
  SerializeBytes.Lawful quic_vec.VLBytes
    quic_vec.VLBytes.Insts.Tls_codecSerializeBytes
  := {
  SizeInstLawful := by lawful_parent quic_vec.VLBytes.Insts.Tls_codecSize.Lawful
  tls_serialize_bytes_spec := by pf_fc_combine quic_vec.VLBytes.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom quic_vec.VLBytes.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
}

theorem Shared0VLBytes.Insts.Tls_codecSerializeBytes.Lawful :
  SerializeBytes.Lawful quic_vec.VLBytes
    Shared0VLBytes.Insts.Tls_codecSerializeBytes
  := {
  SizeInstLawful := by lawful_parent Shared0VLBytes.Insts.Tls_codecSize.Lawful
  tls_serialize_bytes_spec := by pf_fc_combine Shared0VLBytes.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom Shared0VLBytes.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
}

theorem Shared0Slice.Insts.Tls_codecSerializeBytes.Lawful
  {T : Type _} (SerializeBytesInst : SerializeBytes T)
  (SerializeBytesInstLawful : SerializeBytes.Lawful T SerializeBytesInst) :
  SerializeBytes.Lawful (Slice T) (Shared0Slice.Insts.Tls_codecSerializeBytes
    SerializeBytesInst)
  := {
  SizeInstLawful := by lawful_parent Shared0Slice.Insts.Tls_codecSize.Lawful
  tls_serialize_bytes_spec := by pf_fc_combine Shared0Slice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom Shared0Slice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
}

theorem Shared0Vec.Insts.Tls_codecSerializeBytes.Lawful
  {T : Type _} (SerializeBytesInst : SerializeBytes T)
  (SerializeBytesInstLawful : SerializeBytes.Lawful T SerializeBytesInst) :
  SerializeBytes.Lawful (alloc.vec.Vec T)
    (Shared0Vec.Insts.Tls_codecSerializeBytes SerializeBytesInst)
  := {
  SizeInstLawful := by lawful_parent Shared0Vec.Insts.Tls_codecSize.Lawful
  tls_serialize_bytes_spec := by pf_fc_combine Shared0Vec.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom Shared0Vec.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
}

theorem alloc.vec.Vec.Insts.Tls_codecSerializeBytes.Lawful
  {T : Type _} (SerializeBytesInst : SerializeBytes T)
  (SerializeBytesInstLawful : SerializeBytes.Lawful T SerializeBytesInst) :
  SerializeBytes.Lawful (alloc.vec.Vec T)
    (alloc.vec.Vec.Insts.Tls_codecSerializeBytes SerializeBytesInst)
  := {
  SizeInstLawful := by lawful_parent alloc.vec.Vec.Insts.Tls_codecSize.Lawful
  tls_serialize_bytes_spec := by pf_fc_combine alloc.vec.Vec.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom alloc.vec.Vec.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
}

theorem quic_vec.VLBytes.Insts.Tls_codecDeserializeBytes.Lawful :
  DeserializeBytes.Lawful quic_vec.VLBytes
    quic_vec.VLBytes.Insts.Tls_codecDeserializeBytes
  := {
  SizeInstLawful := by lawful_parent quic_vec.VLBytes.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine quic_vec.VLBytes.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom quic_vec.VLBytes.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine quic_vec.VLBytes.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom quic_vec.VLBytes.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

theorem quic_vec.VLByteVec.Insts.Tls_codecDeserializeBytes.Lawful :
  DeserializeBytes.Lawful quic_vec.VLByteVec
    quic_vec.VLByteVec.Insts.Tls_codecDeserializeBytes
  := {
  SizeInstLawful := by lawful_parent quic_vec.VLByteVec.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine quic_vec.VLByteVec.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom quic_vec.VLByteVec.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine quic_vec.VLByteVec.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom quic_vec.VLByteVec.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

theorem quic_vec.ContentLength.Insts.Tls_codecSerializeBytes.Lawful :
  SerializeBytes.Lawful quic_vec.ContentLength
    quic_vec.ContentLength.Insts.Tls_codecSerializeBytes
  := {
  SizeInstLawful := by lawful_parent quic_vec.ContentLength.Insts.Tls_codecSize.Lawful
  tls_serialize_bytes_spec := by pf_fc_combine quic_vec.ContentLength.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom quic_vec.ContentLength.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
}

theorem quic_vec.VLByteSlice.Insts.Tls_codecSerializeBytes.Lawful :
  SerializeBytes.Lawful quic_vec.VLByteSlice
    quic_vec.VLByteSlice.Insts.Tls_codecSerializeBytes
  := {
  SizeInstLawful := by lawful_parent quic_vec.VLByteSlice.Insts.Tls_codecSize.Lawful
  tls_serialize_bytes_spec := by pf_fc_combine quic_vec.VLByteSlice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom quic_vec.VLByteSlice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
}

theorem
  quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserializeBytes.Lawful :
  DeserializeBytes.Lawful quic_vec.secret_bytes.SecretVLBytes
    quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserializeBytes
  := {
  SizeInstLawful := by lawful_parent quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

theorem
  quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserializeBytes.Lawful :
  DeserializeBytes.Lawful quic_vec.secret_byte_vec.SecretVLByteVec
    quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserializeBytes
  := {
  SizeInstLawful := by lawful_parent quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

theorem alloc.string.String.Insts.Tls_codecDeserializeBytes.Lawful :
  DeserializeBytes.Lawful alloc.string.String
    alloc.string.String.Insts.Tls_codecDeserializeBytes
  := {
  SizeInstLawful := by lawful_parent alloc.string.String.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine alloc.string.String.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom alloc.string.String.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine alloc.string.String.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom alloc.string.String.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

theorem alloc.string.String.Insts.Tls_codecSerializeBytes.Lawful :
  SerializeBytes.Lawful alloc.string.String
    alloc.string.String.Insts.Tls_codecSerializeBytes
  := {
  SizeInstLawful := by lawful_parent alloc.string.String.Insts.Tls_codecSize.Lawful
  tls_serialize_bytes_spec := by pf_fc_combine alloc.string.String.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom alloc.string.String.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
}

theorem Str.Insts.Tls_codecSerializeBytes.Lawful :
  SerializeBytes.Lawful Str Str.Insts.Tls_codecSerializeBytes
  := {
  SizeInstLawful := by lawful_parent Str.Insts.Tls_codecSize.Lawful
  tls_serialize_bytes_spec := by pf_fc_combine Str.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom Str.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
}

theorem Shared0Str.Insts.Tls_codecSerializeBytes.Lawful :
  SerializeBytes.Lawful Str Shared0Str.Insts.Tls_codecSerializeBytes
  := {
  SizeInstLawful := by lawful_parent Shared0Str.Insts.Tls_codecSize.Lawful
  tls_serialize_bytes_spec := by pf_fc_combine Shared0Str.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom Shared0Str.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
}

/-! ### varint -/

theorem varint.TlsVarInt.Insts.Tls_codecSerializeBytes.Lawful :
  SerializeBytes.Lawful varint.TlsVarInt
    varint.TlsVarInt.Insts.Tls_codecSerializeBytes
  := {
  SizeInstLawful := by lawful_parent varint.TlsVarInt.Insts.Tls_codecSize.Lawful
  tls_serialize_bytes_spec := by pf_fc_combine varint.TlsVarInt.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom varint.TlsVarInt.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
}

theorem varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.Lawful :
  DeserializeBytes.Lawful varint.TlsVarInt
    varint.TlsVarInt.Insts.Tls_codecDeserializeBytes
  := {
  SizeInstLawful := by lawful_parent varint.TlsVarInt.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

/-! ### tls_vec: TlsByteVecU* -/

theorem tls_vec.TlsByteVecU8.Insts.Tls_codecSerializeBytes.Lawful :
  SerializeBytes.Lawful tls_vec.TlsByteVecU8
    tls_vec.TlsByteVecU8.Insts.Tls_codecSerializeBytes
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsByteVecU8.Insts.Tls_codecSize.Lawful
  tls_serialize_bytes_spec := by pf_fc_combine tls_vec.TlsByteVecU8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom tls_vec.TlsByteVecU8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
}

theorem tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes.Lawful :
  DeserializeBytes.Lawful tls_vec.TlsByteVecU8
    tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsByteVecU8.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

theorem tls_vec.TlsByteVecU16.Insts.Tls_codecSerializeBytes.Lawful :
  SerializeBytes.Lawful tls_vec.TlsByteVecU16
    tls_vec.TlsByteVecU16.Insts.Tls_codecSerializeBytes
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsByteVecU16.Insts.Tls_codecSize.Lawful
  tls_serialize_bytes_spec := by pf_fc_combine tls_vec.TlsByteVecU16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom tls_vec.TlsByteVecU16.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
}

theorem tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes.Lawful :
  DeserializeBytes.Lawful tls_vec.TlsByteVecU16
    tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsByteVecU16.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

theorem tls_vec.TlsByteVecU24.Insts.Tls_codecSerializeBytes.Lawful :
  SerializeBytes.Lawful tls_vec.TlsByteVecU24
    tls_vec.TlsByteVecU24.Insts.Tls_codecSerializeBytes
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsByteVecU24.Insts.Tls_codecSize.Lawful
  tls_serialize_bytes_spec := by pf_fc_combine tls_vec.TlsByteVecU24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom tls_vec.TlsByteVecU24.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
}

theorem tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes.Lawful :
  DeserializeBytes.Lawful tls_vec.TlsByteVecU24
    tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsByteVecU24.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

theorem tls_vec.TlsByteVecU32.Insts.Tls_codecSerializeBytes.Lawful :
  SerializeBytes.Lawful tls_vec.TlsByteVecU32
    tls_vec.TlsByteVecU32.Insts.Tls_codecSerializeBytes
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsByteVecU32.Insts.Tls_codecSize.Lawful
  tls_serialize_bytes_spec := by pf_fc_combine tls_vec.TlsByteVecU32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.panic_freedom tls_vec.TlsByteVecU32.Insts.Tls_codecSerializeBytes.tls_serialize_bytes_spec.functional_correctness
}

theorem tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes.Lawful :
  DeserializeBytes.Lawful tls_vec.TlsByteVecU32
    tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsByteVecU32.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

/-! ### tls_vec: TlsVecU* -/

theorem tls_vec.TlsVecU8.Insts.Tls_codecDeserializeBytes.Lawful
  {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  :
  DeserializeBytes.Lawful (tls_vec.TlsVecU8 T)
    (tls_vec.TlsVecU8.Insts.Tls_codecDeserializeBytes DeserializeBytesInst)
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsVecU8.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine tls_vec.TlsVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom tls_vec.TlsVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine tls_vec.TlsVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom tls_vec.TlsVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

theorem tls_vec.TlsVecU16.Insts.Tls_codecDeserializeBytes.Lawful
  {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  :
  DeserializeBytes.Lawful (tls_vec.TlsVecU16 T)
    (tls_vec.TlsVecU16.Insts.Tls_codecDeserializeBytes DeserializeBytesInst)
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsVecU16.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine tls_vec.TlsVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom tls_vec.TlsVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine tls_vec.TlsVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom tls_vec.TlsVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

theorem tls_vec.TlsVecU24.Insts.Tls_codecDeserializeBytes.Lawful
  {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  :
  DeserializeBytes.Lawful (tls_vec.TlsVecU24 T)
    (tls_vec.TlsVecU24.Insts.Tls_codecDeserializeBytes DeserializeBytesInst)
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsVecU24.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine tls_vec.TlsVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom tls_vec.TlsVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine tls_vec.TlsVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom tls_vec.TlsVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

theorem tls_vec.TlsVecU32.Insts.Tls_codecDeserializeBytes.Lawful
  {T : Type _} (DeserializeBytesInst : DeserializeBytes T)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  :
  DeserializeBytes.Lawful (tls_vec.TlsVecU32 T)
    (tls_vec.TlsVecU32.Insts.Tls_codecDeserializeBytes DeserializeBytesInst)
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsVecU32.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine tls_vec.TlsVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom tls_vec.TlsVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine tls_vec.TlsVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom tls_vec.TlsVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

/-! ### tls_vec: SecretTlsVecU* -/

theorem tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserializeBytes.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeBytesInst :
  DeserializeBytes T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  :
  DeserializeBytes.Lawful (tls_vec.SecretTlsVecU8 T)
    (tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst
    DeserializeBytesInst)
  := {
  SizeInstLawful := by lawful_parent tls_vec.SecretTlsVecU8.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

theorem tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserializeBytes.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeBytesInst :
  DeserializeBytes T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  :
  DeserializeBytes.Lawful (tls_vec.SecretTlsVecU16 T)
    (tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst
    DeserializeBytesInst)
  := {
  SizeInstLawful := by lawful_parent tls_vec.SecretTlsVecU16.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

theorem tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserializeBytes.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeBytesInst :
  DeserializeBytes T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  :
  DeserializeBytes.Lawful (tls_vec.SecretTlsVecU24 T)
    (tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst
    DeserializeBytesInst)
  := {
  SizeInstLawful := by lawful_parent tls_vec.SecretTlsVecU24.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}

theorem tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserializeBytes.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeBytesInst :
  DeserializeBytes T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeBytesInstLawful : DeserializeBytes.Lawful T DeserializeBytesInst)
  :
  DeserializeBytes.Lawful (tls_vec.SecretTlsVecU32 T)
    (tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserializeBytes zeroizeZeroizeInst
    DeserializeBytesInst)
  := {
  SizeInstLawful := by lawful_parent tls_vec.SecretTlsVecU32.Insts.Tls_codecSize.Lawful
  tls_deserialize_bytes_spec := by pf_fc_combine tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.panic_freedom tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_bytes_spec.functional_correctness
  tls_deserialize_exact_bytes_spec := by pf_fc_combine tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.panic_freedom tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserializeBytes.tls_deserialize_exact_bytes_spec.functional_correctness
}


/-! ## 2c. Per-impl `Lawful`: `Serialize` / `Deserialize` (`std` path)

Method fields of the `std` codec traits, one PF and one FC theorem per field; the `Size` parent from the `Size` impl's `Lawful` theorem (or a `…InstLawful` hypothesis). -/

/-! ### Arrays (arrays.rs) -/

theorem ArrayU8LEN.Insts.Tls_codecSerialize.Lawful (LEN : Std.Usize) :
  Serialize.Lawful (Array Std.U8 LEN) (ArrayU8LEN.Insts.Tls_codecSerialize LEN)
  := {
  SizeInstLawful := by lawful_parent ArrayU8LEN.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine ArrayU8LEN.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom ArrayU8LEN.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine ArrayU8LEN.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom ArrayU8LEN.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem ArrayU8LEN.Insts.Tls_codecDeserialize.Lawful (LEN : Std.Usize) :
  Deserialize.Lawful (Array Std.U8 LEN) (ArrayU8LEN.Insts.Tls_codecDeserialize
    LEN)
  := {
  SizeInstLawful := by lawful_parent ArrayU8LEN.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine ArrayU8LEN.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom ArrayU8LEN.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine ArrayU8LEN.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom ArrayU8LEN.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

/-! ### Option / tuples / PhantomData / Box (primitives.rs) -/

theorem core.option.Option.Insts.Tls_codecSerialize.Lawful
  {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  Serialize.Lawful (core.option.Option T)
    (core.option.Option.Insts.Tls_codecSerialize SerializeInst)
  := {
  SizeInstLawful := by lawful_parent core.option.Option.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine core.option.Option.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom core.option.Option.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine core.option.Option.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom core.option.Option.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Shared0Option.Insts.Tls_codecSerialize.Lawful
  {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  Serialize.Lawful (core.option.Option T)
    (Shared0Option.Insts.Tls_codecSerialize SerializeInst)
  := {
  SizeInstLawful := by lawful_parent Shared0Option.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0Option.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0Option.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0Option.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0Option.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem core.option.Option.Insts.Tls_codecDeserialize.Lawful
  {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) :
  Deserialize.Lawful (core.option.Option T)
    (core.option.Option.Insts.Tls_codecDeserialize DeserializeInst)
  := {
  SizeInstLawful := by lawful_parent core.option.Option.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine core.option.Option.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom core.option.Option.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine core.option.Option.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom core.option.Option.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

theorem Pair.Insts.Tls_codecDeserialize.Lawful
  {T : Type _} {U : Type _} (DeserializeInst : Deserialize T) (DeserializeInst1
  : Deserialize U)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst)
  (DeserializeInst1Lawful : Deserialize.Lawful U DeserializeInst1) :
  Deserialize.Lawful (T × U) (Pair.Insts.Tls_codecDeserialize DeserializeInst
    DeserializeInst1)
  := {
  SizeInstLawful := by lawful_parent Pair.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine Pair.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom Pair.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine Pair.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom Pair.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

theorem Pair.Insts.Tls_codecSerialize.Lawful
  {T : Type _} {U : Type _} (SerializeInst : Serialize T) (SerializeInst1 :
  Serialize U) (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (SerializeInst1Lawful : Serialize.Lawful U SerializeInst1) :
  Serialize.Lawful (T × U) (Pair.Insts.Tls_codecSerialize SerializeInst
    SerializeInst1)
  := {
  SizeInstLawful := by lawful_parent Pair.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Pair.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Pair.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Pair.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Pair.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem TupleTUV.Insts.Tls_codecDeserialize.Lawful
  {T : Type _} {U : Type _} {V : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInst1 : Deserialize U) (DeserializeInst2 : Deserialize V)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst)
  (DeserializeInst1Lawful : Deserialize.Lawful U DeserializeInst1)
  (DeserializeInst2Lawful : Deserialize.Lawful V DeserializeInst2) :
  Deserialize.Lawful (T × U × V) (TupleTUV.Insts.Tls_codecDeserialize
    DeserializeInst DeserializeInst1 DeserializeInst2)
  := {
  SizeInstLawful := by lawful_parent TupleTUV.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine TupleTUV.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom TupleTUV.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine TupleTUV.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom TupleTUV.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

theorem TupleTUV.Insts.Tls_codecSerialize.Lawful
  {T : Type _} {U : Type _} {V : Type _} (SerializeInst : Serialize T)
  (SerializeInst1 : Serialize U) (SerializeInst2 : Serialize V)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (SerializeInst1Lawful : Serialize.Lawful U SerializeInst1)
  (SerializeInst2Lawful : Serialize.Lawful V SerializeInst2) :
  Serialize.Lawful (T × U × V) (TupleTUV.Insts.Tls_codecSerialize
    SerializeInst SerializeInst1 SerializeInst2)
  := {
  SizeInstLawful := by lawful_parent TupleTUV.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine TupleTUV.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom TupleTUV.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine TupleTUV.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom TupleTUV.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Tuple.Insts.Tls_codecDeserialize.Lawful :
  Deserialize.Lawful Unit Tuple.Insts.Tls_codecDeserialize
  := {
  SizeInstLawful := by lawful_parent Tuple.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine Tuple.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom Tuple.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine Tuple.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom Tuple.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

theorem Tuple.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful Unit Tuple.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent Tuple.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Tuple.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Tuple.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Tuple.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Tuple.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem core.marker.PhantomData.Insts.Tls_codecDeserialize.Lawful
  (T : Type _) :
  Deserialize.Lawful (core.marker.PhantomData T)
    (core.marker.PhantomData.Insts.Tls_codecDeserialize T)
  := {
  SizeInstLawful := by lawful_parent core.marker.PhantomData.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine core.marker.PhantomData.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom core.marker.PhantomData.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine core.marker.PhantomData.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom core.marker.PhantomData.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

theorem core.marker.PhantomData.Insts.Tls_codecSerialize.Lawful (T : Type _) :
  Serialize.Lawful (core.marker.PhantomData T)
    (core.marker.PhantomData.Insts.Tls_codecSerialize T)
  := {
  SizeInstLawful := by lawful_parent core.marker.PhantomData.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine core.marker.PhantomData.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom core.marker.PhantomData.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine core.marker.PhantomData.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom core.marker.PhantomData.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Box.Insts.Tls_codecSerialize.Lawful
  {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  Serialize.Lawful T (Box.Insts.Tls_codecSerialize SerializeInst)
  := {
  SizeInstLawful := by lawful_parent Box.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Box.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Box.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Box.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Box.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Box.Insts.Tls_codecDeserialize.Lawful
  {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) :
  Deserialize.Lawful T (Box.Insts.Tls_codecDeserialize DeserializeInst)
  := {
  SizeInstLawful := by lawful_parent Box.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine Box.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom Box.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine Box.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom Box.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

/-! ### Integer primitives (primitives.rs) -/

theorem U8.Insts.Tls_codecDeserialize.Lawful :
  Deserialize.Lawful Std.U8 U8.Insts.Tls_codecDeserialize
  := {
  SizeInstLawful := by lawful_parent U8.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine U8.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom U8.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine U8.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom U8.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

theorem U8.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful Std.U8 U8.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent U8.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine U8.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom U8.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine U8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom U8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Shared0U8.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful Std.U8 Shared0U8.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent Shared0U8.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0U8.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0U8.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0U8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0U8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem U16.Insts.Tls_codecDeserialize.Lawful :
  Deserialize.Lawful Std.U16 U16.Insts.Tls_codecDeserialize
  := {
  SizeInstLawful := by lawful_parent U16.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine U16.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom U16.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine U16.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom U16.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

theorem U16.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful Std.U16 U16.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent U16.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine U16.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom U16.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine U16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom U16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Shared0U16.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful Std.U16 Shared0U16.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent Shared0U16.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0U16.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0U16.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0U16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0U16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem U24.Insts.Tls_codecDeserialize.Lawful :
  Deserialize.Lawful U24 U24.Insts.Tls_codecDeserialize
  := {
  SizeInstLawful := by lawful_parent U24.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine U24.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom U24.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine U24.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom U24.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

theorem U24.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful U24 U24.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent U24.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine U24.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom U24.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine U24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom U24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Shared0U24.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful U24 Shared0U24.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent Shared0U24.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0U24.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0U24.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0U24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0U24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem U32.Insts.Tls_codecDeserialize.Lawful :
  Deserialize.Lawful Std.U32 U32.Insts.Tls_codecDeserialize
  := {
  SizeInstLawful := by lawful_parent U32.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine U32.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom U32.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine U32.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom U32.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

theorem U32.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful Std.U32 U32.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent U32.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine U32.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom U32.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine U32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom U32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Shared0U32.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful Std.U32 Shared0U32.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent Shared0U32.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0U32.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0U32.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0U32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0U32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem U64.Insts.Tls_codecDeserialize.Lawful :
  Deserialize.Lawful Std.U64 U64.Insts.Tls_codecDeserialize
  := {
  SizeInstLawful := by lawful_parent U64.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine U64.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom U64.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine U64.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom U64.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

theorem U64.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful Std.U64 U64.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent U64.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine U64.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom U64.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine U64.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom U64.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Shared0U64.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful Std.U64 Shared0U64.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent Shared0U64.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0U64.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0U64.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0U64.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0U64.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

/-! ### quic_vec (VLBytes, ContentLength, Vec/Slice/Str/String) -/

theorem quic_vec.ContentLength.Insts.Tls_codecDeserialize.Lawful :
  Deserialize.Lawful quic_vec.ContentLength
    quic_vec.ContentLength.Insts.Tls_codecDeserialize
  := {
  SizeInstLawful := by lawful_parent quic_vec.ContentLength.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine quic_vec.ContentLength.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom quic_vec.ContentLength.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine quic_vec.ContentLength.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom quic_vec.ContentLength.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

theorem quic_vec.ContentLength.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful quic_vec.ContentLength
    quic_vec.ContentLength.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent quic_vec.ContentLength.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine quic_vec.ContentLength.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom quic_vec.ContentLength.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine quic_vec.ContentLength.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom quic_vec.ContentLength.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem alloc.vec.Vec.Insts.Tls_codecDeserialize.Lawful
  {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) :
  Deserialize.Lawful (alloc.vec.Vec T)
    (alloc.vec.Vec.Insts.Tls_codecDeserialize DeserializeInst)
  := {
  SizeInstLawful := by lawful_parent alloc.vec.Vec.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine alloc.vec.Vec.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom alloc.vec.Vec.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine alloc.vec.Vec.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom alloc.vec.Vec.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

theorem alloc.vec.Vec.Insts.Tls_codecSerialize.Lawful
  {T : Type _} (SerializeInst : Serialize T) (corefmtDebugInst : core.fmt.Debug
  T) (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (corefmtDebugInstLawful : core.fmt.Debug.Lawful T corefmtDebugInst) :
  Serialize.Lawful (alloc.vec.Vec T) (alloc.vec.Vec.Insts.Tls_codecSerialize
    SerializeInst corefmtDebugInst)
  := {
  SizeInstLawful := by lawful_parent alloc.vec.Vec.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine alloc.vec.Vec.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom alloc.vec.Vec.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine alloc.vec.Vec.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom alloc.vec.Vec.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Shared0Slice.Insts.Tls_codecSerialize.Lawful
  {T : Type _} (SerializeInst : Serialize T) (corefmtDebugInst : core.fmt.Debug
  T) (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (corefmtDebugInstLawful : core.fmt.Debug.Lawful T corefmtDebugInst) :
  Serialize.Lawful (Slice T) (Shared0Slice.Insts.Tls_codecSerialize
    SerializeInst corefmtDebugInst)
  := {
  SizeInstLawful := by lawful_parent Shared0Slice.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0Slice.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0Slice.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0Slice.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0Slice.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem quic_vec.VLBytes.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful quic_vec.VLBytes quic_vec.VLBytes.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent quic_vec.VLBytes.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine quic_vec.VLBytes.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom quic_vec.VLBytes.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine quic_vec.VLBytes.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom quic_vec.VLBytes.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Shared0VLBytes.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful quic_vec.VLBytes Shared0VLBytes.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent Shared0VLBytes.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0VLBytes.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0VLBytes.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0VLBytes.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0VLBytes.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem quic_vec.VLBytes.Insts.Tls_codecDeserialize.Lawful :
  Deserialize.Lawful quic_vec.VLBytes
    quic_vec.VLBytes.Insts.Tls_codecDeserialize
  := {
  SizeInstLawful := by lawful_parent quic_vec.VLBytes.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine quic_vec.VLBytes.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom quic_vec.VLBytes.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine quic_vec.VLBytes.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom quic_vec.VLBytes.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

theorem quic_vec.VLByteVec.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful quic_vec.VLByteVec
    quic_vec.VLByteVec.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent quic_vec.VLByteVec.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine quic_vec.VLByteVec.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom quic_vec.VLByteVec.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine quic_vec.VLByteVec.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom quic_vec.VLByteVec.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Shared0VLByteVec.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful quic_vec.VLByteVec Shared0VLByteVec.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent Shared0VLByteVec.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0VLByteVec.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0VLByteVec.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0VLByteVec.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0VLByteVec.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem quic_vec.VLByteVec.Insts.Tls_codecDeserialize.Lawful :
  Deserialize.Lawful quic_vec.VLByteVec
    quic_vec.VLByteVec.Insts.Tls_codecDeserialize
  := {
  SizeInstLawful := by lawful_parent quic_vec.VLByteVec.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine quic_vec.VLByteVec.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom quic_vec.VLByteVec.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine quic_vec.VLByteVec.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom quic_vec.VLByteVec.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

theorem Shared0VLByteSlice.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful quic_vec.VLByteSlice
    Shared0VLByteSlice.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent Shared0VLByteSlice.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0VLByteSlice.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0VLByteSlice.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0VLByteSlice.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0VLByteSlice.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem quic_vec.VLByteSlice.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful quic_vec.VLByteSlice
    quic_vec.VLByteSlice.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent quic_vec.VLByteSlice.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine quic_vec.VLByteSlice.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom quic_vec.VLByteSlice.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine quic_vec.VLByteSlice.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom quic_vec.VLByteSlice.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful quic_vec.secret_bytes.SecretVLBytes
    quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserialize.Lawful :
  Deserialize.Lawful quic_vec.secret_bytes.SecretVLBytes
    quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserialize
  := {
  SizeInstLawful := by lawful_parent quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

theorem
  quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful quic_vec.secret_byte_vec.SecretVLByteVec
    quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem
  quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserialize.Lawful :
  Deserialize.Lawful quic_vec.secret_byte_vec.SecretVLByteVec
    quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserialize
  := {
  SizeInstLawful := by lawful_parent quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom quic_vec.secret_byte_vec.SecretVLByteVec.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

theorem alloc.string.String.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful alloc.string.String
    alloc.string.String.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent alloc.string.String.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine alloc.string.String.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom alloc.string.String.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine alloc.string.String.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom alloc.string.String.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Str.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful Str Str.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent Str.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Str.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Str.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Str.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Str.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Shared0Str.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful Str Shared0Str.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent Shared0Str.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0Str.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0Str.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0Str.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0Str.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem alloc.string.String.Insts.Tls_codecDeserialize.Lawful :
  Deserialize.Lawful alloc.string.String
    alloc.string.String.Insts.Tls_codecDeserialize
  := {
  SizeInstLawful := by lawful_parent alloc.string.String.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine alloc.string.String.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom alloc.string.String.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine alloc.string.String.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom alloc.string.String.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

/-! ### tls_vec: TlsVecU* -/

theorem tls_vec.TlsVecU8.Insts.Tls_codecSerialize.Lawful
  {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  Serialize.Lawful (tls_vec.TlsVecU8 T)
    (tls_vec.TlsVecU8.Insts.Tls_codecSerialize SerializeInst)
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsVecU8.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine tls_vec.TlsVecU8.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom tls_vec.TlsVecU8.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine tls_vec.TlsVecU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom tls_vec.TlsVecU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Shared0TlsVecU8.Insts.Tls_codecSerialize.Lawful
  {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  Serialize.Lawful (tls_vec.TlsVecU8 T)
    (Shared0TlsVecU8.Insts.Tls_codecSerialize SerializeInst)
  := {
  SizeInstLawful := by lawful_parent Shared0TlsVecU8.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0TlsVecU8.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0TlsVecU8.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0TlsVecU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0TlsVecU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem tls_vec.TlsVecU8.Insts.Tls_codecDeserialize.Lawful
  {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) :
  Deserialize.Lawful (tls_vec.TlsVecU8 T)
    (tls_vec.TlsVecU8.Insts.Tls_codecDeserialize DeserializeInst)
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsVecU8.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine tls_vec.TlsVecU8.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom tls_vec.TlsVecU8.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine tls_vec.TlsVecU8.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom tls_vec.TlsVecU8.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

theorem tls_vec.TlsVecU16.Insts.Tls_codecSerialize.Lawful
  {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  Serialize.Lawful (tls_vec.TlsVecU16 T)
    (tls_vec.TlsVecU16.Insts.Tls_codecSerialize SerializeInst)
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsVecU16.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine tls_vec.TlsVecU16.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom tls_vec.TlsVecU16.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine tls_vec.TlsVecU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom tls_vec.TlsVecU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Shared0TlsVecU16.Insts.Tls_codecSerialize.Lawful
  {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  Serialize.Lawful (tls_vec.TlsVecU16 T)
    (Shared0TlsVecU16.Insts.Tls_codecSerialize SerializeInst)
  := {
  SizeInstLawful := by lawful_parent Shared0TlsVecU16.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0TlsVecU16.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0TlsVecU16.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0TlsVecU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0TlsVecU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem tls_vec.TlsVecU16.Insts.Tls_codecDeserialize.Lawful
  {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) :
  Deserialize.Lawful (tls_vec.TlsVecU16 T)
    (tls_vec.TlsVecU16.Insts.Tls_codecDeserialize DeserializeInst)
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsVecU16.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine tls_vec.TlsVecU16.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom tls_vec.TlsVecU16.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine tls_vec.TlsVecU16.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom tls_vec.TlsVecU16.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

theorem tls_vec.TlsVecU24.Insts.Tls_codecSerialize.Lawful
  {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  Serialize.Lawful (tls_vec.TlsVecU24 T)
    (tls_vec.TlsVecU24.Insts.Tls_codecSerialize SerializeInst)
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsVecU24.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine tls_vec.TlsVecU24.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom tls_vec.TlsVecU24.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine tls_vec.TlsVecU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom tls_vec.TlsVecU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Shared0TlsVecU24.Insts.Tls_codecSerialize.Lawful
  {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  Serialize.Lawful (tls_vec.TlsVecU24 T)
    (Shared0TlsVecU24.Insts.Tls_codecSerialize SerializeInst)
  := {
  SizeInstLawful := by lawful_parent Shared0TlsVecU24.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0TlsVecU24.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0TlsVecU24.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0TlsVecU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0TlsVecU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem tls_vec.TlsVecU24.Insts.Tls_codecDeserialize.Lawful
  {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) :
  Deserialize.Lawful (tls_vec.TlsVecU24 T)
    (tls_vec.TlsVecU24.Insts.Tls_codecDeserialize DeserializeInst)
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsVecU24.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine tls_vec.TlsVecU24.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom tls_vec.TlsVecU24.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine tls_vec.TlsVecU24.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom tls_vec.TlsVecU24.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

theorem tls_vec.TlsVecU32.Insts.Tls_codecSerialize.Lawful
  {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  Serialize.Lawful (tls_vec.TlsVecU32 T)
    (tls_vec.TlsVecU32.Insts.Tls_codecSerialize SerializeInst)
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsVecU32.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine tls_vec.TlsVecU32.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom tls_vec.TlsVecU32.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine tls_vec.TlsVecU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom tls_vec.TlsVecU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Shared0TlsVecU32.Insts.Tls_codecSerialize.Lawful
  {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  Serialize.Lawful (tls_vec.TlsVecU32 T)
    (Shared0TlsVecU32.Insts.Tls_codecSerialize SerializeInst)
  := {
  SizeInstLawful := by lawful_parent Shared0TlsVecU32.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0TlsVecU32.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0TlsVecU32.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0TlsVecU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0TlsVecU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem tls_vec.TlsVecU32.Insts.Tls_codecDeserialize.Lawful
  {T : Type _} (DeserializeInst : Deserialize T)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) :
  Deserialize.Lawful (tls_vec.TlsVecU32 T)
    (tls_vec.TlsVecU32.Insts.Tls_codecDeserialize DeserializeInst)
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsVecU32.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine tls_vec.TlsVecU32.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom tls_vec.TlsVecU32.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine tls_vec.TlsVecU32.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom tls_vec.TlsVecU32.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

/-! ### tls_vec: TlsByteVecU* -/

theorem tls_vec.TlsByteVecU8.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful tls_vec.TlsByteVecU8
    tls_vec.TlsByteVecU8.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsByteVecU8.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine tls_vec.TlsByteVecU8.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom tls_vec.TlsByteVecU8.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine tls_vec.TlsByteVecU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom tls_vec.TlsByteVecU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Shared0TlsByteVecU8.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful tls_vec.TlsByteVecU8
    Shared0TlsByteVecU8.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent Shared0TlsByteVecU8.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0TlsByteVecU8.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0TlsByteVecU8.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0TlsByteVecU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0TlsByteVecU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem tls_vec.TlsByteVecU8.Insts.Tls_codecDeserialize.Lawful :
  Deserialize.Lawful tls_vec.TlsByteVecU8
    tls_vec.TlsByteVecU8.Insts.Tls_codecDeserialize
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsByteVecU8.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine tls_vec.TlsByteVecU8.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom tls_vec.TlsByteVecU8.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine tls_vec.TlsByteVecU8.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom tls_vec.TlsByteVecU8.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

theorem tls_vec.TlsByteVecU16.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful tls_vec.TlsByteVecU16
    tls_vec.TlsByteVecU16.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsByteVecU16.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine tls_vec.TlsByteVecU16.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom tls_vec.TlsByteVecU16.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine tls_vec.TlsByteVecU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom tls_vec.TlsByteVecU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Shared0TlsByteVecU16.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful tls_vec.TlsByteVecU16
    Shared0TlsByteVecU16.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent Shared0TlsByteVecU16.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0TlsByteVecU16.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0TlsByteVecU16.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0TlsByteVecU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0TlsByteVecU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem tls_vec.TlsByteVecU16.Insts.Tls_codecDeserialize.Lawful :
  Deserialize.Lawful tls_vec.TlsByteVecU16
    tls_vec.TlsByteVecU16.Insts.Tls_codecDeserialize
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsByteVecU16.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine tls_vec.TlsByteVecU16.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom tls_vec.TlsByteVecU16.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine tls_vec.TlsByteVecU16.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom tls_vec.TlsByteVecU16.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

theorem tls_vec.TlsByteVecU24.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful tls_vec.TlsByteVecU24
    tls_vec.TlsByteVecU24.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsByteVecU24.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine tls_vec.TlsByteVecU24.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom tls_vec.TlsByteVecU24.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine tls_vec.TlsByteVecU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom tls_vec.TlsByteVecU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Shared0TlsByteVecU24.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful tls_vec.TlsByteVecU24
    Shared0TlsByteVecU24.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent Shared0TlsByteVecU24.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0TlsByteVecU24.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0TlsByteVecU24.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0TlsByteVecU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0TlsByteVecU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem tls_vec.TlsByteVecU24.Insts.Tls_codecDeserialize.Lawful :
  Deserialize.Lawful tls_vec.TlsByteVecU24
    tls_vec.TlsByteVecU24.Insts.Tls_codecDeserialize
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsByteVecU24.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine tls_vec.TlsByteVecU24.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom tls_vec.TlsByteVecU24.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine tls_vec.TlsByteVecU24.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom tls_vec.TlsByteVecU24.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

theorem tls_vec.TlsByteVecU32.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful tls_vec.TlsByteVecU32
    tls_vec.TlsByteVecU32.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsByteVecU32.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine tls_vec.TlsByteVecU32.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom tls_vec.TlsByteVecU32.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine tls_vec.TlsByteVecU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom tls_vec.TlsByteVecU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Shared0TlsByteVecU32.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful tls_vec.TlsByteVecU32
    Shared0TlsByteVecU32.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent Shared0TlsByteVecU32.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0TlsByteVecU32.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0TlsByteVecU32.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0TlsByteVecU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0TlsByteVecU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem tls_vec.TlsByteVecU32.Insts.Tls_codecDeserialize.Lawful :
  Deserialize.Lawful tls_vec.TlsByteVecU32
    tls_vec.TlsByteVecU32.Insts.Tls_codecDeserialize
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsByteVecU32.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine tls_vec.TlsByteVecU32.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom tls_vec.TlsByteVecU32.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine tls_vec.TlsByteVecU32.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom tls_vec.TlsByteVecU32.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

/-! ### tls_vec: SecretTlsVecU* -/

theorem tls_vec.SecretTlsVecU8.Insts.Tls_codecSerialize.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  Serialize.Lawful (tls_vec.SecretTlsVecU8 T)
    (tls_vec.SecretTlsVecU8.Insts.Tls_codecSerialize zeroizeZeroizeInst
    SerializeInst)
  := {
  SizeInstLawful := by lawful_parent tls_vec.SecretTlsVecU8.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine tls_vec.SecretTlsVecU8.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom tls_vec.SecretTlsVecU8.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine tls_vec.SecretTlsVecU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom tls_vec.SecretTlsVecU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Shared0SecretTlsVecU8.Insts.Tls_codecSerialize.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  Serialize.Lawful (tls_vec.SecretTlsVecU8 T)
    (Shared0SecretTlsVecU8.Insts.Tls_codecSerialize zeroizeZeroizeInst
    SerializeInst)
  := {
  SizeInstLawful := by lawful_parent Shared0SecretTlsVecU8.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0SecretTlsVecU8.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0SecretTlsVecU8.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0SecretTlsVecU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0SecretTlsVecU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserialize.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeInst :
  Deserialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) :
  Deserialize.Lawful (tls_vec.SecretTlsVecU8 T)
    (tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserialize zeroizeZeroizeInst
    DeserializeInst)
  := {
  SizeInstLawful := by lawful_parent tls_vec.SecretTlsVecU8.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom tls_vec.SecretTlsVecU8.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

theorem tls_vec.SecretTlsVecU16.Insts.Tls_codecSerialize.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  Serialize.Lawful (tls_vec.SecretTlsVecU16 T)
    (tls_vec.SecretTlsVecU16.Insts.Tls_codecSerialize zeroizeZeroizeInst
    SerializeInst)
  := {
  SizeInstLawful := by lawful_parent tls_vec.SecretTlsVecU16.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine tls_vec.SecretTlsVecU16.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom tls_vec.SecretTlsVecU16.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine tls_vec.SecretTlsVecU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom tls_vec.SecretTlsVecU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Shared0SecretTlsVecU16.Insts.Tls_codecSerialize.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  Serialize.Lawful (tls_vec.SecretTlsVecU16 T)
    (Shared0SecretTlsVecU16.Insts.Tls_codecSerialize zeroizeZeroizeInst
    SerializeInst)
  := {
  SizeInstLawful := by lawful_parent Shared0SecretTlsVecU16.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0SecretTlsVecU16.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0SecretTlsVecU16.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0SecretTlsVecU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0SecretTlsVecU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserialize.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeInst :
  Deserialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) :
  Deserialize.Lawful (tls_vec.SecretTlsVecU16 T)
    (tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserialize zeroizeZeroizeInst
    DeserializeInst)
  := {
  SizeInstLawful := by lawful_parent tls_vec.SecretTlsVecU16.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom tls_vec.SecretTlsVecU16.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

theorem tls_vec.SecretTlsVecU24.Insts.Tls_codecSerialize.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  Serialize.Lawful (tls_vec.SecretTlsVecU24 T)
    (tls_vec.SecretTlsVecU24.Insts.Tls_codecSerialize zeroizeZeroizeInst
    SerializeInst)
  := {
  SizeInstLawful := by lawful_parent tls_vec.SecretTlsVecU24.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine tls_vec.SecretTlsVecU24.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom tls_vec.SecretTlsVecU24.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine tls_vec.SecretTlsVecU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom tls_vec.SecretTlsVecU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Shared0SecretTlsVecU24.Insts.Tls_codecSerialize.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  Serialize.Lawful (tls_vec.SecretTlsVecU24 T)
    (Shared0SecretTlsVecU24.Insts.Tls_codecSerialize zeroizeZeroizeInst
    SerializeInst)
  := {
  SizeInstLawful := by lawful_parent Shared0SecretTlsVecU24.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0SecretTlsVecU24.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0SecretTlsVecU24.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0SecretTlsVecU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0SecretTlsVecU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserialize.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeInst :
  Deserialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) :
  Deserialize.Lawful (tls_vec.SecretTlsVecU24 T)
    (tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserialize zeroizeZeroizeInst
    DeserializeInst)
  := {
  SizeInstLawful := by lawful_parent tls_vec.SecretTlsVecU24.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom tls_vec.SecretTlsVecU24.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

theorem tls_vec.SecretTlsVecU32.Insts.Tls_codecSerialize.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  Serialize.Lawful (tls_vec.SecretTlsVecU32 T)
    (tls_vec.SecretTlsVecU32.Insts.Tls_codecSerialize zeroizeZeroizeInst
    SerializeInst)
  := {
  SizeInstLawful := by lawful_parent tls_vec.SecretTlsVecU32.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine tls_vec.SecretTlsVecU32.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom tls_vec.SecretTlsVecU32.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine tls_vec.SecretTlsVecU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom tls_vec.SecretTlsVecU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Shared0SecretTlsVecU32.Insts.Tls_codecSerialize.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (SerializeInst :
  Serialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  Serialize.Lawful (tls_vec.SecretTlsVecU32 T)
    (Shared0SecretTlsVecU32.Insts.Tls_codecSerialize zeroizeZeroizeInst
    SerializeInst)
  := {
  SizeInstLawful := by lawful_parent Shared0SecretTlsVecU32.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0SecretTlsVecU32.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0SecretTlsVecU32.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0SecretTlsVecU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0SecretTlsVecU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserialize.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (DeserializeInst :
  Deserialize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (DeserializeInstLawful : Deserialize.Lawful T DeserializeInst) :
  Deserialize.Lawful (tls_vec.SecretTlsVecU32 T)
    (tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserialize zeroizeZeroizeInst
    DeserializeInst)
  := {
  SizeInstLawful := by lawful_parent tls_vec.SecretTlsVecU32.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom tls_vec.SecretTlsVecU32.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

/-! ### tls_vec: TlsByteSliceU* -/

theorem Shared0TlsByteSliceU8.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful tls_vec.TlsByteSliceU8
    Shared0TlsByteSliceU8.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent Shared0TlsByteSliceU8.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0TlsByteSliceU8.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0TlsByteSliceU8.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0TlsByteSliceU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0TlsByteSliceU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem tls_vec.TlsByteSliceU8.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful tls_vec.TlsByteSliceU8
    tls_vec.TlsByteSliceU8.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsByteSliceU8.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine tls_vec.TlsByteSliceU8.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom tls_vec.TlsByteSliceU8.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine tls_vec.TlsByteSliceU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom tls_vec.TlsByteSliceU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Shared0TlsByteSliceU16.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful tls_vec.TlsByteSliceU16
    Shared0TlsByteSliceU16.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent Shared0TlsByteSliceU16.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0TlsByteSliceU16.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0TlsByteSliceU16.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0TlsByteSliceU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0TlsByteSliceU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem tls_vec.TlsByteSliceU16.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful tls_vec.TlsByteSliceU16
    tls_vec.TlsByteSliceU16.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsByteSliceU16.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine tls_vec.TlsByteSliceU16.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom tls_vec.TlsByteSliceU16.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine tls_vec.TlsByteSliceU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom tls_vec.TlsByteSliceU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Shared0TlsByteSliceU24.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful tls_vec.TlsByteSliceU24
    Shared0TlsByteSliceU24.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent Shared0TlsByteSliceU24.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0TlsByteSliceU24.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0TlsByteSliceU24.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0TlsByteSliceU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0TlsByteSliceU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem tls_vec.TlsByteSliceU24.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful tls_vec.TlsByteSliceU24
    tls_vec.TlsByteSliceU24.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsByteSliceU24.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine tls_vec.TlsByteSliceU24.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom tls_vec.TlsByteSliceU24.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine tls_vec.TlsByteSliceU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom tls_vec.TlsByteSliceU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Shared0TlsByteSliceU32.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful tls_vec.TlsByteSliceU32
    Shared0TlsByteSliceU32.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent Shared0TlsByteSliceU32.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0TlsByteSliceU32.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0TlsByteSliceU32.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0TlsByteSliceU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0TlsByteSliceU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem tls_vec.TlsByteSliceU32.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful tls_vec.TlsByteSliceU32
    tls_vec.TlsByteSliceU32.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsByteSliceU32.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine tls_vec.TlsByteSliceU32.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom tls_vec.TlsByteSliceU32.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine tls_vec.TlsByteSliceU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom tls_vec.TlsByteSliceU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

/-! ### tls_vec: TlsSliceU* -/

theorem Shared0TlsSliceU8.Insts.Tls_codecSerialize.Lawful
  {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  Serialize.Lawful (tls_vec.TlsSliceU8 T)
    (Shared0TlsSliceU8.Insts.Tls_codecSerialize SerializeInst)
  := {
  SizeInstLawful := by lawful_parent Shared0TlsSliceU8.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0TlsSliceU8.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0TlsSliceU8.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0TlsSliceU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0TlsSliceU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem tls_vec.TlsSliceU8.Insts.Tls_codecSerialize.Lawful
  {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  Serialize.Lawful (tls_vec.TlsSliceU8 T)
    (tls_vec.TlsSliceU8.Insts.Tls_codecSerialize SerializeInst)
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsSliceU8.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine tls_vec.TlsSliceU8.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom tls_vec.TlsSliceU8.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine tls_vec.TlsSliceU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom tls_vec.TlsSliceU8.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Shared0TlsSliceU16.Insts.Tls_codecSerialize.Lawful
  {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  Serialize.Lawful (tls_vec.TlsSliceU16 T)
    (Shared0TlsSliceU16.Insts.Tls_codecSerialize SerializeInst)
  := {
  SizeInstLawful := by lawful_parent Shared0TlsSliceU16.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0TlsSliceU16.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0TlsSliceU16.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0TlsSliceU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0TlsSliceU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem tls_vec.TlsSliceU16.Insts.Tls_codecSerialize.Lawful
  {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  Serialize.Lawful (tls_vec.TlsSliceU16 T)
    (tls_vec.TlsSliceU16.Insts.Tls_codecSerialize SerializeInst)
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsSliceU16.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine tls_vec.TlsSliceU16.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom tls_vec.TlsSliceU16.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine tls_vec.TlsSliceU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom tls_vec.TlsSliceU16.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Shared0TlsSliceU24.Insts.Tls_codecSerialize.Lawful
  {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  Serialize.Lawful (tls_vec.TlsSliceU24 T)
    (Shared0TlsSliceU24.Insts.Tls_codecSerialize SerializeInst)
  := {
  SizeInstLawful := by lawful_parent Shared0TlsSliceU24.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0TlsSliceU24.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0TlsSliceU24.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0TlsSliceU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0TlsSliceU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem tls_vec.TlsSliceU24.Insts.Tls_codecSerialize.Lawful
  {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  Serialize.Lawful (tls_vec.TlsSliceU24 T)
    (tls_vec.TlsSliceU24.Insts.Tls_codecSerialize SerializeInst)
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsSliceU24.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine tls_vec.TlsSliceU24.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom tls_vec.TlsSliceU24.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine tls_vec.TlsSliceU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom tls_vec.TlsSliceU24.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem Shared0TlsSliceU32.Insts.Tls_codecSerialize.Lawful
  {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  Serialize.Lawful (tls_vec.TlsSliceU32 T)
    (Shared0TlsSliceU32.Insts.Tls_codecSerialize SerializeInst)
  := {
  SizeInstLawful := by lawful_parent Shared0TlsSliceU32.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine Shared0TlsSliceU32.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom Shared0TlsSliceU32.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine Shared0TlsSliceU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom Shared0TlsSliceU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

theorem tls_vec.TlsSliceU32.Insts.Tls_codecSerialize.Lawful
  {T : Type _} (SerializeInst : Serialize T)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst) :
  Serialize.Lawful (tls_vec.TlsSliceU32 T)
    (tls_vec.TlsSliceU32.Insts.Tls_codecSerialize SerializeInst)
  := {
  SizeInstLawful := by lawful_parent tls_vec.TlsSliceU32.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine tls_vec.TlsSliceU32.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom tls_vec.TlsSliceU32.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine tls_vec.TlsSliceU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom tls_vec.TlsSliceU32.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}

/-! ### varint -/

theorem varint.TlsVarInt.Insts.Tls_codecDeserialize.Lawful :
  Deserialize.Lawful varint.TlsVarInt
    varint.TlsVarInt.Insts.Tls_codecDeserialize
  := {
  SizeInstLawful := by lawful_parent varint.TlsVarInt.Insts.Tls_codecSize.Lawful
  tls_deserialize_spec := by pf_fc_combine varint.TlsVarInt.Insts.Tls_codecDeserialize.tls_deserialize_spec.panic_freedom varint.TlsVarInt.Insts.Tls_codecDeserialize.tls_deserialize_spec.functional_correctness
  tls_deserialize_exact_spec := by pf_fc_combine varint.TlsVarInt.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.panic_freedom varint.TlsVarInt.Insts.Tls_codecDeserialize.tls_deserialize_exact_spec.functional_correctness
}

theorem varint.TlsVarInt.Insts.Tls_codecSerialize.Lawful :
  Serialize.Lawful varint.TlsVarInt varint.TlsVarInt.Insts.Tls_codecSerialize
  := {
  SizeInstLawful := by lawful_parent varint.TlsVarInt.Insts.Tls_codecSize.Lawful
  tls_serialize_spec := by pf_fc_combine varint.TlsVarInt.Insts.Tls_codecSerialize.tls_serialize_spec.panic_freedom varint.TlsVarInt.Insts.Tls_codecSerialize.tls_serialize_spec.functional_correctness
  tls_serialize_detached_spec := by pf_fc_combine varint.TlsVarInt.Insts.Tls_codecSerialize.tls_serialize_detached_spec.panic_freedom varint.TlsVarInt.Insts.Tls_codecSerialize.tls_serialize_detached_spec.functional_correctness
}


/-! ## 2d. Per-impl `Lawful`: core / third-party traits

Structures of `Assumptions/MissingCoreModels.lean`: no-failure fields (`Clone`, `PartialEq`, `From`, `TryFrom`, `Default`, `Borrow`, `AsRef`) and `Eq.eq_spec` (`eq` decides `=`); the other core traits have no field. -/

/-! ### core.ops.function.FnOnce -/

theorem write_all.closure.Insts.CoreOpsFunctionFnOnceTupleErrorError.Lawful
  {W : Type _} (coreiowriteWriteInst : core.io.write.Write W)
  (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
    coreiowriteWriteInst) :
  core.ops.function.FnOnce.Lawful (write_all.closure W) core.io.error.Error
    Error (write_all.closure.Insts.CoreOpsFunctionFnOnceTupleErrorError
    coreiowriteWriteInst)
  := ⟨⟩

theorem
  arrays.DeserializeBytesArrayU8LEN.tls_deserialize_bytes.closure.Insts.CoreOpsFunctionFnOnceTupleTryFromSliceErrorError.Lawful
  (LEN : Std.Usize) :
  core.ops.function.FnOnce.Lawful
    (arrays.DeserializeBytesArrayU8LEN.tls_deserialize_bytes.closure LEN)
    core.array.TryFromSliceError Error
    (arrays.DeserializeBytesArrayU8LEN.tls_deserialize_bytes.closure.Insts.CoreOpsFunctionFnOnceTupleTryFromSliceErrorError
    LEN)
  := ⟨⟩

theorem
  primitives.SerializeOption.tls_serialize.closure.Insts.CoreOpsFunctionFnOnceTupleUsizeUsize.Lawful
  {T : Type _} {W : Type _} (SerializeInst : Serialize T) (coreiowriteWriteInst
  : core.io.write.Write W)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
    coreiowriteWriteInst) :
  core.ops.function.FnOnce.Lawful
    (primitives.SerializeOption.tls_serialize.closure T W) Std.Usize Std.Usize
    (primitives.SerializeOption.tls_serialize.closure.Insts.CoreOpsFunctionFnOnceTupleUsizeUsize
    SerializeInst coreiowriteWriteInst)
  := ⟨⟩

theorem
  primitives.DeserializeBytesU8.tls_deserialize_bytes.closure.Insts.CoreOpsFunctionFnOnceTupleTryFromSliceErrorError.Lawful :
  core.ops.function.FnOnce.Lawful
    primitives.DeserializeBytesU8.tls_deserialize_bytes.closure
    core.array.TryFromSliceError Error
    primitives.DeserializeBytesU8.tls_deserialize_bytes.closure.Insts.CoreOpsFunctionFnOnceTupleTryFromSliceErrorError
  := ⟨⟩

theorem
  primitives.DeserializeBytesU16.tls_deserialize_bytes.closure.Insts.CoreOpsFunctionFnOnceTupleTryFromSliceErrorError.Lawful :
  core.ops.function.FnOnce.Lawful
    primitives.DeserializeBytesU16.tls_deserialize_bytes.closure
    core.array.TryFromSliceError Error
    primitives.DeserializeBytesU16.tls_deserialize_bytes.closure.Insts.CoreOpsFunctionFnOnceTupleTryFromSliceErrorError
  := ⟨⟩

theorem
  primitives.DeserializeBytesU24.tls_deserialize_bytes.closure.Insts.CoreOpsFunctionFnOnceTupleTryFromSliceErrorError.Lawful :
  core.ops.function.FnOnce.Lawful
    primitives.DeserializeBytesU24.tls_deserialize_bytes.closure
    core.array.TryFromSliceError Error
    primitives.DeserializeBytesU24.tls_deserialize_bytes.closure.Insts.CoreOpsFunctionFnOnceTupleTryFromSliceErrorError
  := ⟨⟩

theorem
  primitives.DeserializeBytesU32.tls_deserialize_bytes.closure.Insts.CoreOpsFunctionFnOnceTupleTryFromSliceErrorError.Lawful :
  core.ops.function.FnOnce.Lawful
    primitives.DeserializeBytesU32.tls_deserialize_bytes.closure
    core.array.TryFromSliceError Error
    primitives.DeserializeBytesU32.tls_deserialize_bytes.closure.Insts.CoreOpsFunctionFnOnceTupleTryFromSliceErrorError
  := ⟨⟩

theorem
  primitives.DeserializeBytesU64.tls_deserialize_bytes.closure.Insts.CoreOpsFunctionFnOnceTupleTryFromSliceErrorError.Lawful :
  core.ops.function.FnOnce.Lawful
    primitives.DeserializeBytesU64.tls_deserialize_bytes.closure
    core.array.TryFromSliceError Error
    primitives.DeserializeBytesU64.tls_deserialize_bytes.closure.Insts.CoreOpsFunctionFnOnceTupleTryFromSliceErrorError
  := ⟨⟩

theorem
  primitives.SerializePair.tls_serialize.closure.Insts.CoreOpsFunctionFnOnceTupleUsizeUsize.Lawful
  {T : Type _} {U : Type _} {W : Type _} (SerializeInst : Serialize T)
  (SerializeInst1 : Serialize U) (coreiowriteWriteInst : core.io.write.Write W)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (SerializeInst1Lawful : Serialize.Lawful U SerializeInst1)
  (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
    coreiowriteWriteInst) :
  core.ops.function.FnOnce.Lawful
    (primitives.SerializePair.tls_serialize.closure T U W) Std.Usize Std.Usize
    (primitives.SerializePair.tls_serialize.closure.Insts.CoreOpsFunctionFnOnceTupleUsizeUsize
    SerializeInst SerializeInst1 coreiowriteWriteInst)
  := ⟨⟩

theorem
  primitives.SerializeTupleTUV.tls_serialize.closure.Insts.CoreOpsFunctionFnOnceTupleUsizeUsize.Lawful
  {T : Type _} {U : Type _} {V : Type _} {W : Type _} (SerializeInst :
  Serialize T) (SerializeInst1 : Serialize U) (SerializeInst2 : Serialize V)
  (coreiowriteWriteInst : core.io.write.Write W)
  (SerializeInstLawful : Serialize.Lawful T SerializeInst)
  (SerializeInst1Lawful : Serialize.Lawful U SerializeInst1)
  (SerializeInst2Lawful : Serialize.Lawful V SerializeInst2)
  (coreiowriteWriteInstLawful : core.io.write.Write.Lawful W
    coreiowriteWriteInst) :
  core.ops.function.FnOnce.Lawful
    (primitives.SerializeTupleTUV.tls_serialize.closure T U V W) Std.Usize
    Std.Usize
    (primitives.SerializeTupleTUV.tls_serialize.closure.Insts.CoreOpsFunctionFnOnceTupleUsizeUsize
    SerializeInst SerializeInst1 SerializeInst2 coreiowriteWriteInst)
  := ⟨⟩

theorem
  varint.DeserializeBytesTlsVarInt.tls_deserialize_bytes.closure.Insts.CoreOpsFunctionFnOnceTupleTryFromIntErrorError.Lawful :
  core.ops.function.FnOnce.Lawful
    varint.DeserializeBytesTlsVarInt.tls_deserialize_bytes.closure
    core.num.error.TryFromIntError Error
    varint.DeserializeBytesTlsVarInt.tls_deserialize_bytes.closure.Insts.CoreOpsFunctionFnOnceTupleTryFromIntErrorError
  := ⟨⟩

theorem
  quic_vec.SizeShared0Slice.tls_serialized_len.closure_1.Insts.CoreOpsFunctionFnOnceTupleContentLengthUsize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  core.ops.function.FnOnce.Lawful
    (quic_vec.SizeShared0Slice.tls_serialized_len.closure_1 T)
    quic_vec.ContentLength Std.Usize
    (quic_vec.SizeShared0Slice.tls_serialized_len.closure_1.Insts.CoreOpsFunctionFnOnceTupleContentLengthUsize
    SizeInst)
  := ⟨⟩

theorem
  quic_vec.SizeShared0Slice.tls_serialized_len.closure.Insts.CoreOpsFunctionFnOncePairUsizeShared2TUsize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  core.ops.function.FnOnce.Lawful
    (quic_vec.SizeShared0Slice.tls_serialized_len.closure T) (Std.Usize × T)
    Std.Usize
    (quic_vec.SizeShared0Slice.tls_serialized_len.closure.Insts.CoreOpsFunctionFnOncePairUsizeShared2TUsize
    SizeInst)
  := ⟨⟩

theorem
  quic_vec.tls_serialize_bytes_len.closure.Insts.CoreOpsFunctionFnOnceTupleContentLengthUsize.Lawful :
  core.ops.function.FnOnce.Lawful quic_vec.tls_serialize_bytes_len.closure
    quic_vec.ContentLength Std.Usize
    quic_vec.tls_serialize_bytes_len.closure.Insts.CoreOpsFunctionFnOnceTupleContentLengthUsize
  := ⟨⟩

theorem
  varint.DeserializeTlsVarInt.tls_deserialize.closure.Insts.CoreOpsFunctionFnOnceTupleTryFromIntErrorError.Lawful
  {R : Type _} (allocioreadReadInst : alloc.io.read.Read R)
  (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R allocioreadReadInst)
  :
  core.ops.function.FnOnce.Lawful
    (varint.DeserializeTlsVarInt.tls_deserialize.closure R)
    core.num.error.TryFromIntError Error
    (varint.DeserializeTlsVarInt.tls_deserialize.closure.Insts.CoreOpsFunctionFnOnceTupleTryFromIntErrorError
    allocioreadReadInst)
  := ⟨⟩

theorem
  string.DeserializeBytesString.tls_deserialize_bytes.closure.Insts.CoreOpsFunctionFnOnceTupleFromUtf8ErrorError.Lawful :
  core.ops.function.FnOnce.Lawful
    string.DeserializeBytesString.tls_deserialize_bytes.closure
    alloc.string.FromUtf8Error Error
    string.DeserializeBytesString.tls_deserialize_bytes.closure.Insts.CoreOpsFunctionFnOnceTupleFromUtf8ErrorError
  := ⟨⟩

theorem
  string.std_only.DeserializeString.tls_deserialize.closure.Insts.CoreOpsFunctionFnOnceTupleFromUtf8ErrorError.Lawful
  {R : Type _} (allocioreadReadInst : alloc.io.read.Read R)
  (allocioreadReadInstLawful : alloc.io.read.Read.Lawful R allocioreadReadInst)
  :
  core.ops.function.FnOnce.Lawful
    (string.std_only.DeserializeString.tls_deserialize.closure R)
    alloc.string.FromUtf8Error Error
    (string.std_only.DeserializeString.tls_deserialize.closure.Insts.CoreOpsFunctionFnOnceTupleFromUtf8ErrorError
    allocioreadReadInst)
  := ⟨⟩

theorem
  tls_vec.TlsVecU8.tls_serialized_length.closure.Insts.CoreOpsFunctionFnOncePairUsizeShared0TUsize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  core.ops.function.FnOnce.Lawful
    (tls_vec.TlsVecU8.tls_serialized_length.closure T) (Std.Usize × T)
    Std.Usize
    (tls_vec.TlsVecU8.tls_serialized_length.closure.Insts.CoreOpsFunctionFnOncePairUsizeShared0TUsize
    SizeInst)
  := ⟨⟩

theorem
  tls_vec.TlsVecU16.tls_serialized_length.closure.Insts.CoreOpsFunctionFnOncePairUsizeShared0TUsize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  core.ops.function.FnOnce.Lawful
    (tls_vec.TlsVecU16.tls_serialized_length.closure T) (Std.Usize × T)
    Std.Usize
    (tls_vec.TlsVecU16.tls_serialized_length.closure.Insts.CoreOpsFunctionFnOncePairUsizeShared0TUsize
    SizeInst)
  := ⟨⟩

theorem
  tls_vec.TlsVecU24.tls_serialized_length.closure.Insts.CoreOpsFunctionFnOncePairUsizeShared0TUsize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  core.ops.function.FnOnce.Lawful
    (tls_vec.TlsVecU24.tls_serialized_length.closure T) (Std.Usize × T)
    Std.Usize
    (tls_vec.TlsVecU24.tls_serialized_length.closure.Insts.CoreOpsFunctionFnOncePairUsizeShared0TUsize
    SizeInst)
  := ⟨⟩

theorem
  tls_vec.TlsVecU32.tls_serialized_length.closure.Insts.CoreOpsFunctionFnOncePairUsizeShared0TUsize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  core.ops.function.FnOnce.Lawful
    (tls_vec.TlsVecU32.tls_serialized_length.closure T) (Std.Usize × T)
    Std.Usize
    (tls_vec.TlsVecU32.tls_serialized_length.closure.Insts.CoreOpsFunctionFnOncePairUsizeShared0TUsize
    SizeInst)
  := ⟨⟩

theorem
  tls_vec.SecretTlsVecU8.tls_serialized_length.closure.Insts.CoreOpsFunctionFnOncePairUsizeShared0TUsize.Lawful
  {T : Type _} (SizeInst : Size T) (zeroizeZeroizeInst : zeroize.Zeroize T)
  (SizeInstLawful : Size.Lawful T SizeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.ops.function.FnOnce.Lawful
    (tls_vec.SecretTlsVecU8.tls_serialized_length.closure T) (Std.Usize × T)
    Std.Usize
    (tls_vec.SecretTlsVecU8.tls_serialized_length.closure.Insts.CoreOpsFunctionFnOncePairUsizeShared0TUsize
    SizeInst zeroizeZeroizeInst)
  := ⟨⟩

theorem
  tls_vec.SecretTlsVecU16.tls_serialized_length.closure.Insts.CoreOpsFunctionFnOncePairUsizeShared0TUsize.Lawful
  {T : Type _} (SizeInst : Size T) (zeroizeZeroizeInst : zeroize.Zeroize T)
  (SizeInstLawful : Size.Lawful T SizeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.ops.function.FnOnce.Lawful
    (tls_vec.SecretTlsVecU16.tls_serialized_length.closure T) (Std.Usize × T)
    Std.Usize
    (tls_vec.SecretTlsVecU16.tls_serialized_length.closure.Insts.CoreOpsFunctionFnOncePairUsizeShared0TUsize
    SizeInst zeroizeZeroizeInst)
  := ⟨⟩

theorem
  tls_vec.SecretTlsVecU24.tls_serialized_length.closure.Insts.CoreOpsFunctionFnOncePairUsizeShared0TUsize.Lawful
  {T : Type _} (SizeInst : Size T) (zeroizeZeroizeInst : zeroize.Zeroize T)
  (SizeInstLawful : Size.Lawful T SizeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.ops.function.FnOnce.Lawful
    (tls_vec.SecretTlsVecU24.tls_serialized_length.closure T) (Std.Usize × T)
    Std.Usize
    (tls_vec.SecretTlsVecU24.tls_serialized_length.closure.Insts.CoreOpsFunctionFnOncePairUsizeShared0TUsize
    SizeInst zeroizeZeroizeInst)
  := ⟨⟩

theorem
  tls_vec.SecretTlsVecU32.tls_serialized_length.closure.Insts.CoreOpsFunctionFnOncePairUsizeShared0TUsize.Lawful
  {T : Type _} (SizeInst : Size T) (zeroizeZeroizeInst : zeroize.Zeroize T)
  (SizeInstLawful : Size.Lawful T SizeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.ops.function.FnOnce.Lawful
    (tls_vec.SecretTlsVecU32.tls_serialized_length.closure T) (Std.Usize × T)
    Std.Usize
    (tls_vec.SecretTlsVecU32.tls_serialized_length.closure.Insts.CoreOpsFunctionFnOncePairUsizeShared0TUsize
    SizeInst zeroizeZeroizeInst)
  := ⟨⟩

theorem
  tls_vec.TlsSliceU8.tls_serialized_length.closure.Insts.CoreOpsFunctionFnOncePairUsizeShared1TUsize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  core.ops.function.FnOnce.Lawful
    (tls_vec.TlsSliceU8.tls_serialized_length.closure T) (Std.Usize × T)
    Std.Usize
    (tls_vec.TlsSliceU8.tls_serialized_length.closure.Insts.CoreOpsFunctionFnOncePairUsizeShared1TUsize
    SizeInst)
  := ⟨⟩

theorem
  tls_vec.TlsSliceU16.tls_serialized_length.closure.Insts.CoreOpsFunctionFnOncePairUsizeShared1TUsize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  core.ops.function.FnOnce.Lawful
    (tls_vec.TlsSliceU16.tls_serialized_length.closure T) (Std.Usize × T)
    Std.Usize
    (tls_vec.TlsSliceU16.tls_serialized_length.closure.Insts.CoreOpsFunctionFnOncePairUsizeShared1TUsize
    SizeInst)
  := ⟨⟩

theorem
  tls_vec.TlsSliceU24.tls_serialized_length.closure.Insts.CoreOpsFunctionFnOncePairUsizeShared1TUsize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  core.ops.function.FnOnce.Lawful
    (tls_vec.TlsSliceU24.tls_serialized_length.closure T) (Std.Usize × T)
    Std.Usize
    (tls_vec.TlsSliceU24.tls_serialized_length.closure.Insts.CoreOpsFunctionFnOncePairUsizeShared1TUsize
    SizeInst)
  := ⟨⟩

theorem
  tls_vec.TlsSliceU32.tls_serialized_length.closure.Insts.CoreOpsFunctionFnOncePairUsizeShared1TUsize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  core.ops.function.FnOnce.Lawful
    (tls_vec.TlsSliceU32.tls_serialized_length.closure T) (Std.Usize × T)
    Std.Usize
    (tls_vec.TlsSliceU32.tls_serialized_length.closure.Insts.CoreOpsFunctionFnOncePairUsizeShared1TUsize
    SizeInst)
  := ⟨⟩

/-! ### core.convert.From -/

theorem Error.Insts.CoreConvertFromError.Lawful :
  core.convert.From.Lawful Error core.io.error.Error
    Error.Insts.CoreConvertFromError
  := {
  from_spec := by pf_only_combine Error.Insts.CoreConvertFromError.from_spec.panic_freedom
}

theorem Usize.Insts.CoreConvertFromU24.Lawful :
  core.convert.From.Lawful Std.Usize U24 Usize.Insts.CoreConvertFromU24
  := {
  from_spec := by pf_only_combine Usize.Insts.CoreConvertFromU24.from_spec.panic_freedom
}

theorem Error.Insts.CoreConvertFromTryFromSliceError.Lawful :
  core.convert.From.Lawful Error core.array.TryFromSliceError
    Error.Insts.CoreConvertFromTryFromSliceError
  := {
  from_spec := by pf_only_combine Error.Insts.CoreConvertFromTryFromSliceError.from_spec.panic_freedom
}

theorem Error.Insts.CoreConvertFromTryFromIntError.Lawful :
  core.convert.From.Lawful Error core.num.error.TryFromIntError
    Error.Insts.CoreConvertFromTryFromIntError
  := {
  from_spec := by pf_only_combine Error.Insts.CoreConvertFromTryFromIntError.from_spec.panic_freedom
}

theorem quic_vec.VLBytes.Insts.CoreConvertFromVecU8.Lawful :
  core.convert.From.Lawful quic_vec.VLBytes (alloc.vec.Vec Std.U8)
    quic_vec.VLBytes.Insts.CoreConvertFromVecU8
  := {
  from_spec := by pf_only_combine quic_vec.VLBytes.Insts.CoreConvertFromVecU8.from_spec.panic_freedom
}

theorem quic_vec.VLBytes.Insts.CoreConvertFromShared0SliceU8.Lawful :
  core.convert.From.Lawful quic_vec.VLBytes (Slice Std.U8)
    quic_vec.VLBytes.Insts.CoreConvertFromShared0SliceU8
  := {
  from_spec := by pf_only_combine quic_vec.VLBytes.Insts.CoreConvertFromShared0SliceU8.from_spec.panic_freedom
}

theorem quic_vec.VLBytes.Insts.CoreConvertFromShared0ArrayU8N.Lawful
  (N : Std.Usize) :
  core.convert.From.Lawful quic_vec.VLBytes (Array Std.U8 N)
    (quic_vec.VLBytes.Insts.CoreConvertFromShared0ArrayU8N N)
  := {
  from_spec := by pf_only_combine quic_vec.VLBytes.Insts.CoreConvertFromShared0ArrayU8N.from_spec.panic_freedom
}

theorem alloc.vec.VecU8.Insts.CoreConvertFromVLBytes.Lawful :
  core.convert.From.Lawful (alloc.vec.Vec Std.U8) quic_vec.VLBytes
    alloc.vec.VecU8.Insts.CoreConvertFromVLBytes
  := {
  from_spec := by pf_only_combine alloc.vec.VecU8.Insts.CoreConvertFromVLBytes.from_spec.panic_freedom
}

theorem quic_vec.VLByteVec.Insts.CoreConvertFromVecU8.Lawful :
  core.convert.From.Lawful quic_vec.VLByteVec (alloc.vec.Vec Std.U8)
    quic_vec.VLByteVec.Insts.CoreConvertFromVecU8
  := {
  from_spec := by pf_only_combine quic_vec.VLByteVec.Insts.CoreConvertFromVecU8.from_spec.panic_freedom
}

theorem quic_vec.VLByteVec.Insts.CoreConvertFromShared0SliceU8.Lawful :
  core.convert.From.Lawful quic_vec.VLByteVec (Slice Std.U8)
    quic_vec.VLByteVec.Insts.CoreConvertFromShared0SliceU8
  := {
  from_spec := by pf_only_combine quic_vec.VLByteVec.Insts.CoreConvertFromShared0SliceU8.from_spec.panic_freedom
}

theorem quic_vec.VLByteVec.Insts.CoreConvertFromShared0ArrayU8N.Lawful
  (N : Std.Usize) :
  core.convert.From.Lawful quic_vec.VLByteVec (Array Std.U8 N)
    (quic_vec.VLByteVec.Insts.CoreConvertFromShared0ArrayU8N N)
  := {
  from_spec := by pf_only_combine quic_vec.VLByteVec.Insts.CoreConvertFromShared0ArrayU8N.from_spec.panic_freedom
}

theorem alloc.vec.VecU8.Insts.CoreConvertFromVLByteVec.Lawful :
  core.convert.From.Lawful (alloc.vec.Vec Std.U8) quic_vec.VLByteVec
    alloc.vec.VecU8.Insts.CoreConvertFromVLByteVec
  := {
  from_spec := by pf_only_combine alloc.vec.VecU8.Insts.CoreConvertFromVLByteVec.from_spec.panic_freedom
}

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.CoreConvertFromVecU8.Lawful :
  core.convert.From.Lawful quic_vec.secret_bytes.SecretVLBytes (alloc.vec.Vec
    Std.U8) quic_vec.secret_bytes.SecretVLBytes.Insts.CoreConvertFromVecU8
  := {
  from_spec := by pf_only_combine quic_vec.secret_bytes.SecretVLBytes.Insts.CoreConvertFromVecU8.from_spec.panic_freedom
}

theorem
  quic_vec.secret_bytes.SecretVLBytes.Insts.CoreConvertFromShared0SliceU8.Lawful :
  core.convert.From.Lawful quic_vec.secret_bytes.SecretVLBytes (Slice Std.U8)
    quic_vec.secret_bytes.SecretVLBytes.Insts.CoreConvertFromShared0SliceU8
  := {
  from_spec := by pf_only_combine quic_vec.secret_bytes.SecretVLBytes.Insts.CoreConvertFromShared0SliceU8.from_spec.panic_freedom
}

theorem
  quic_vec.secret_bytes.SecretVLBytes.Insts.CoreConvertFromShared0ArrayU8N.Lawful
  (N : Std.Usize) :
  core.convert.From.Lawful quic_vec.secret_bytes.SecretVLBytes (Array Std.U8 N)
    (quic_vec.secret_bytes.SecretVLBytes.Insts.CoreConvertFromShared0ArrayU8N
    N)
  := {
  from_spec := by pf_only_combine quic_vec.secret_bytes.SecretVLBytes.Insts.CoreConvertFromShared0ArrayU8N.from_spec.panic_freedom
}

theorem
  quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreConvertFromVecU8.Lawful :
  core.convert.From.Lawful quic_vec.secret_byte_vec.SecretVLByteVec
    (alloc.vec.Vec Std.U8)
    quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreConvertFromVecU8
  := {
  from_spec := by pf_only_combine quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreConvertFromVecU8.from_spec.panic_freedom
}

theorem
  quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreConvertFromShared0SliceU8.Lawful :
  core.convert.From.Lawful quic_vec.secret_byte_vec.SecretVLByteVec (Slice
    Std.U8)
    quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreConvertFromShared0SliceU8
  := {
  from_spec := by pf_only_combine quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreConvertFromShared0SliceU8.from_spec.panic_freedom
}

theorem
  quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreConvertFromShared0ArrayU8N.Lawful
  (N : Std.Usize) :
  core.convert.From.Lawful quic_vec.secret_byte_vec.SecretVLByteVec (Array
    Std.U8 N)
    (quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreConvertFromShared0ArrayU8N
    N)
  := {
  from_spec := by pf_only_combine quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreConvertFromShared0ArrayU8N.from_spec.panic_freedom
}

theorem tls_vec.TlsVecU8.Insts.CoreConvertFromVec.Lawful (T : Type _) :
  core.convert.From.Lawful (tls_vec.TlsVecU8 T) (alloc.vec.Vec T)
    (tls_vec.TlsVecU8.Insts.CoreConvertFromVec T)
  := {
  from_spec := by pf_only_combine tls_vec.TlsVecU8.Insts.CoreConvertFromVec.from_spec.panic_freedom
}

theorem tls_vec.TlsVecU8.Insts.CoreConvertFromShared0Slice.Lawful
  {T : Type _} (corecloneCloneInst : core.clone.Clone T)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  core.convert.From.Lawful (tls_vec.TlsVecU8 T) (Slice T)
    (tls_vec.TlsVecU8.Insts.CoreConvertFromShared0Slice corecloneCloneInst)
  := {
  from_spec := by pf_only_combine tls_vec.TlsVecU8.Insts.CoreConvertFromShared0Slice.from_spec.panic_freedom
}

theorem alloc.vec.Vec.Insts.CoreConvertFromTlsVecU8.Lawful (T : Type _) :
  core.convert.From.Lawful (alloc.vec.Vec T) (tls_vec.TlsVecU8 T)
    (alloc.vec.Vec.Insts.CoreConvertFromTlsVecU8 T)
  := {
  from_spec := by pf_only_combine alloc.vec.Vec.Insts.CoreConvertFromTlsVecU8.from_spec.panic_freedom
}

theorem tls_vec.TlsVecU16.Insts.CoreConvertFromVec.Lawful (T : Type _) :
  core.convert.From.Lawful (tls_vec.TlsVecU16 T) (alloc.vec.Vec T)
    (tls_vec.TlsVecU16.Insts.CoreConvertFromVec T)
  := {
  from_spec := by pf_only_combine tls_vec.TlsVecU16.Insts.CoreConvertFromVec.from_spec.panic_freedom
}

theorem tls_vec.TlsVecU16.Insts.CoreConvertFromShared0Slice.Lawful
  {T : Type _} (corecloneCloneInst : core.clone.Clone T)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  core.convert.From.Lawful (tls_vec.TlsVecU16 T) (Slice T)
    (tls_vec.TlsVecU16.Insts.CoreConvertFromShared0Slice corecloneCloneInst)
  := {
  from_spec := by pf_only_combine tls_vec.TlsVecU16.Insts.CoreConvertFromShared0Slice.from_spec.panic_freedom
}

theorem alloc.vec.Vec.Insts.CoreConvertFromTlsVecU16.Lawful (T : Type _) :
  core.convert.From.Lawful (alloc.vec.Vec T) (tls_vec.TlsVecU16 T)
    (alloc.vec.Vec.Insts.CoreConvertFromTlsVecU16 T)
  := {
  from_spec := by pf_only_combine alloc.vec.Vec.Insts.CoreConvertFromTlsVecU16.from_spec.panic_freedom
}

theorem tls_vec.TlsVecU24.Insts.CoreConvertFromVec.Lawful (T : Type _) :
  core.convert.From.Lawful (tls_vec.TlsVecU24 T) (alloc.vec.Vec T)
    (tls_vec.TlsVecU24.Insts.CoreConvertFromVec T)
  := {
  from_spec := by pf_only_combine tls_vec.TlsVecU24.Insts.CoreConvertFromVec.from_spec.panic_freedom
}

theorem tls_vec.TlsVecU24.Insts.CoreConvertFromShared0Slice.Lawful
  {T : Type _} (corecloneCloneInst : core.clone.Clone T)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  core.convert.From.Lawful (tls_vec.TlsVecU24 T) (Slice T)
    (tls_vec.TlsVecU24.Insts.CoreConvertFromShared0Slice corecloneCloneInst)
  := {
  from_spec := by pf_only_combine tls_vec.TlsVecU24.Insts.CoreConvertFromShared0Slice.from_spec.panic_freedom
}

theorem alloc.vec.Vec.Insts.CoreConvertFromTlsVecU24.Lawful (T : Type _) :
  core.convert.From.Lawful (alloc.vec.Vec T) (tls_vec.TlsVecU24 T)
    (alloc.vec.Vec.Insts.CoreConvertFromTlsVecU24 T)
  := {
  from_spec := by pf_only_combine alloc.vec.Vec.Insts.CoreConvertFromTlsVecU24.from_spec.panic_freedom
}

theorem tls_vec.TlsVecU32.Insts.CoreConvertFromVec.Lawful (T : Type _) :
  core.convert.From.Lawful (tls_vec.TlsVecU32 T) (alloc.vec.Vec T)
    (tls_vec.TlsVecU32.Insts.CoreConvertFromVec T)
  := {
  from_spec := by pf_only_combine tls_vec.TlsVecU32.Insts.CoreConvertFromVec.from_spec.panic_freedom
}

theorem tls_vec.TlsVecU32.Insts.CoreConvertFromShared0Slice.Lawful
  {T : Type _} (corecloneCloneInst : core.clone.Clone T)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  core.convert.From.Lawful (tls_vec.TlsVecU32 T) (Slice T)
    (tls_vec.TlsVecU32.Insts.CoreConvertFromShared0Slice corecloneCloneInst)
  := {
  from_spec := by pf_only_combine tls_vec.TlsVecU32.Insts.CoreConvertFromShared0Slice.from_spec.panic_freedom
}

theorem alloc.vec.Vec.Insts.CoreConvertFromTlsVecU32.Lawful (T : Type _) :
  core.convert.From.Lawful (alloc.vec.Vec T) (tls_vec.TlsVecU32 T)
    (alloc.vec.Vec.Insts.CoreConvertFromTlsVecU32 T)
  := {
  from_spec := by pf_only_combine alloc.vec.Vec.Insts.CoreConvertFromTlsVecU32.from_spec.panic_freedom
}

theorem tls_vec.TlsByteVecU8.Insts.CoreConvertFromVecU8.Lawful :
  core.convert.From.Lawful tls_vec.TlsByteVecU8 (alloc.vec.Vec Std.U8)
    tls_vec.TlsByteVecU8.Insts.CoreConvertFromVecU8
  := {
  from_spec := by pf_only_combine tls_vec.TlsByteVecU8.Insts.CoreConvertFromVecU8.from_spec.panic_freedom
}

theorem tls_vec.TlsByteVecU8.Insts.CoreConvertFromShared0SliceU8.Lawful :
  core.convert.From.Lawful tls_vec.TlsByteVecU8 (Slice Std.U8)
    tls_vec.TlsByteVecU8.Insts.CoreConvertFromShared0SliceU8
  := {
  from_spec := by pf_only_combine tls_vec.TlsByteVecU8.Insts.CoreConvertFromShared0SliceU8.from_spec.panic_freedom
}

theorem alloc.vec.VecU8.Insts.CoreConvertFromTlsByteVecU8.Lawful :
  core.convert.From.Lawful (alloc.vec.Vec Std.U8) tls_vec.TlsByteVecU8
    alloc.vec.VecU8.Insts.CoreConvertFromTlsByteVecU8
  := {
  from_spec := by pf_only_combine alloc.vec.VecU8.Insts.CoreConvertFromTlsByteVecU8.from_spec.panic_freedom
}

theorem tls_vec.TlsByteVecU16.Insts.CoreConvertFromVecU8.Lawful :
  core.convert.From.Lawful tls_vec.TlsByteVecU16 (alloc.vec.Vec Std.U8)
    tls_vec.TlsByteVecU16.Insts.CoreConvertFromVecU8
  := {
  from_spec := by pf_only_combine tls_vec.TlsByteVecU16.Insts.CoreConvertFromVecU8.from_spec.panic_freedom
}

theorem tls_vec.TlsByteVecU16.Insts.CoreConvertFromShared0SliceU8.Lawful :
  core.convert.From.Lawful tls_vec.TlsByteVecU16 (Slice Std.U8)
    tls_vec.TlsByteVecU16.Insts.CoreConvertFromShared0SliceU8
  := {
  from_spec := by pf_only_combine tls_vec.TlsByteVecU16.Insts.CoreConvertFromShared0SliceU8.from_spec.panic_freedom
}

theorem alloc.vec.VecU8.Insts.CoreConvertFromTlsByteVecU16.Lawful :
  core.convert.From.Lawful (alloc.vec.Vec Std.U8) tls_vec.TlsByteVecU16
    alloc.vec.VecU8.Insts.CoreConvertFromTlsByteVecU16
  := {
  from_spec := by pf_only_combine alloc.vec.VecU8.Insts.CoreConvertFromTlsByteVecU16.from_spec.panic_freedom
}

theorem tls_vec.TlsByteVecU24.Insts.CoreConvertFromVecU8.Lawful :
  core.convert.From.Lawful tls_vec.TlsByteVecU24 (alloc.vec.Vec Std.U8)
    tls_vec.TlsByteVecU24.Insts.CoreConvertFromVecU8
  := {
  from_spec := by pf_only_combine tls_vec.TlsByteVecU24.Insts.CoreConvertFromVecU8.from_spec.panic_freedom
}

theorem tls_vec.TlsByteVecU24.Insts.CoreConvertFromShared0SliceU8.Lawful :
  core.convert.From.Lawful tls_vec.TlsByteVecU24 (Slice Std.U8)
    tls_vec.TlsByteVecU24.Insts.CoreConvertFromShared0SliceU8
  := {
  from_spec := by pf_only_combine tls_vec.TlsByteVecU24.Insts.CoreConvertFromShared0SliceU8.from_spec.panic_freedom
}

theorem alloc.vec.VecU8.Insts.CoreConvertFromTlsByteVecU24.Lawful :
  core.convert.From.Lawful (alloc.vec.Vec Std.U8) tls_vec.TlsByteVecU24
    alloc.vec.VecU8.Insts.CoreConvertFromTlsByteVecU24
  := {
  from_spec := by pf_only_combine alloc.vec.VecU8.Insts.CoreConvertFromTlsByteVecU24.from_spec.panic_freedom
}

theorem tls_vec.TlsByteVecU32.Insts.CoreConvertFromVecU8.Lawful :
  core.convert.From.Lawful tls_vec.TlsByteVecU32 (alloc.vec.Vec Std.U8)
    tls_vec.TlsByteVecU32.Insts.CoreConvertFromVecU8
  := {
  from_spec := by pf_only_combine tls_vec.TlsByteVecU32.Insts.CoreConvertFromVecU8.from_spec.panic_freedom
}

theorem tls_vec.TlsByteVecU32.Insts.CoreConvertFromShared0SliceU8.Lawful :
  core.convert.From.Lawful tls_vec.TlsByteVecU32 (Slice Std.U8)
    tls_vec.TlsByteVecU32.Insts.CoreConvertFromShared0SliceU8
  := {
  from_spec := by pf_only_combine tls_vec.TlsByteVecU32.Insts.CoreConvertFromShared0SliceU8.from_spec.panic_freedom
}

theorem alloc.vec.VecU8.Insts.CoreConvertFromTlsByteVecU32.Lawful :
  core.convert.From.Lawful (alloc.vec.Vec Std.U8) tls_vec.TlsByteVecU32
    alloc.vec.VecU8.Insts.CoreConvertFromTlsByteVecU32
  := {
  from_spec := by pf_only_combine alloc.vec.VecU8.Insts.CoreConvertFromTlsByteVecU32.from_spec.panic_freedom
}

theorem tls_vec.SecretTlsVecU8.Insts.CoreConvertFromVec.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.convert.From.Lawful (tls_vec.SecretTlsVecU8 T) (alloc.vec.Vec T)
    (tls_vec.SecretTlsVecU8.Insts.CoreConvertFromVec zeroizeZeroizeInst)
  := {
  from_spec := by pf_only_combine tls_vec.SecretTlsVecU8.Insts.CoreConvertFromVec.from_spec.panic_freedom
}

theorem tls_vec.SecretTlsVecU8.Insts.CoreConvertFromShared0Slice.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecloneCloneInst :
  core.clone.Clone T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  core.convert.From.Lawful (tls_vec.SecretTlsVecU8 T) (Slice T)
    (tls_vec.SecretTlsVecU8.Insts.CoreConvertFromShared0Slice
    zeroizeZeroizeInst corecloneCloneInst)
  := {
  from_spec := by pf_only_combine tls_vec.SecretTlsVecU8.Insts.CoreConvertFromShared0Slice.from_spec.panic_freedom
}

theorem alloc.vec.Vec.Insts.CoreConvertFromSecretTlsVecU8.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.convert.From.Lawful (alloc.vec.Vec T) (tls_vec.SecretTlsVecU8 T)
    (alloc.vec.Vec.Insts.CoreConvertFromSecretTlsVecU8 zeroizeZeroizeInst)
  := {
  from_spec := by pf_only_combine alloc.vec.Vec.Insts.CoreConvertFromSecretTlsVecU8.from_spec.panic_freedom
}

theorem tls_vec.SecretTlsVecU16.Insts.CoreConvertFromVec.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.convert.From.Lawful (tls_vec.SecretTlsVecU16 T) (alloc.vec.Vec T)
    (tls_vec.SecretTlsVecU16.Insts.CoreConvertFromVec zeroizeZeroizeInst)
  := {
  from_spec := by pf_only_combine tls_vec.SecretTlsVecU16.Insts.CoreConvertFromVec.from_spec.panic_freedom
}

theorem tls_vec.SecretTlsVecU16.Insts.CoreConvertFromShared0Slice.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecloneCloneInst :
  core.clone.Clone T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  core.convert.From.Lawful (tls_vec.SecretTlsVecU16 T) (Slice T)
    (tls_vec.SecretTlsVecU16.Insts.CoreConvertFromShared0Slice
    zeroizeZeroizeInst corecloneCloneInst)
  := {
  from_spec := by pf_only_combine tls_vec.SecretTlsVecU16.Insts.CoreConvertFromShared0Slice.from_spec.panic_freedom
}

theorem alloc.vec.Vec.Insts.CoreConvertFromSecretTlsVecU16.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.convert.From.Lawful (alloc.vec.Vec T) (tls_vec.SecretTlsVecU16 T)
    (alloc.vec.Vec.Insts.CoreConvertFromSecretTlsVecU16 zeroizeZeroizeInst)
  := {
  from_spec := by pf_only_combine alloc.vec.Vec.Insts.CoreConvertFromSecretTlsVecU16.from_spec.panic_freedom
}

theorem tls_vec.SecretTlsVecU24.Insts.CoreConvertFromVec.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.convert.From.Lawful (tls_vec.SecretTlsVecU24 T) (alloc.vec.Vec T)
    (tls_vec.SecretTlsVecU24.Insts.CoreConvertFromVec zeroizeZeroizeInst)
  := {
  from_spec := by pf_only_combine tls_vec.SecretTlsVecU24.Insts.CoreConvertFromVec.from_spec.panic_freedom
}

theorem tls_vec.SecretTlsVecU24.Insts.CoreConvertFromShared0Slice.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecloneCloneInst :
  core.clone.Clone T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  core.convert.From.Lawful (tls_vec.SecretTlsVecU24 T) (Slice T)
    (tls_vec.SecretTlsVecU24.Insts.CoreConvertFromShared0Slice
    zeroizeZeroizeInst corecloneCloneInst)
  := {
  from_spec := by pf_only_combine tls_vec.SecretTlsVecU24.Insts.CoreConvertFromShared0Slice.from_spec.panic_freedom
}

theorem alloc.vec.Vec.Insts.CoreConvertFromSecretTlsVecU24.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.convert.From.Lawful (alloc.vec.Vec T) (tls_vec.SecretTlsVecU24 T)
    (alloc.vec.Vec.Insts.CoreConvertFromSecretTlsVecU24 zeroizeZeroizeInst)
  := {
  from_spec := by pf_only_combine alloc.vec.Vec.Insts.CoreConvertFromSecretTlsVecU24.from_spec.panic_freedom
}

theorem tls_vec.SecretTlsVecU32.Insts.CoreConvertFromVec.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.convert.From.Lawful (tls_vec.SecretTlsVecU32 T) (alloc.vec.Vec T)
    (tls_vec.SecretTlsVecU32.Insts.CoreConvertFromVec zeroizeZeroizeInst)
  := {
  from_spec := by pf_only_combine tls_vec.SecretTlsVecU32.Insts.CoreConvertFromVec.from_spec.panic_freedom
}

theorem tls_vec.SecretTlsVecU32.Insts.CoreConvertFromShared0Slice.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecloneCloneInst :
  core.clone.Clone T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  core.convert.From.Lawful (tls_vec.SecretTlsVecU32 T) (Slice T)
    (tls_vec.SecretTlsVecU32.Insts.CoreConvertFromShared0Slice
    zeroizeZeroizeInst corecloneCloneInst)
  := {
  from_spec := by pf_only_combine tls_vec.SecretTlsVecU32.Insts.CoreConvertFromShared0Slice.from_spec.panic_freedom
}

theorem alloc.vec.Vec.Insts.CoreConvertFromSecretTlsVecU32.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.convert.From.Lawful (alloc.vec.Vec T) (tls_vec.SecretTlsVecU32 T)
    (alloc.vec.Vec.Insts.CoreConvertFromSecretTlsVecU32 zeroizeZeroizeInst)
  := {
  from_spec := by pf_only_combine alloc.vec.Vec.Insts.CoreConvertFromSecretTlsVecU32.from_spec.panic_freedom
}

theorem Error.Insts.CoreConvertFromNever.Lawful :
  core.convert.From.Lawful Error Never Error.Insts.CoreConvertFromNever
  := {
  from_spec := by pf_only_combine Error.Insts.CoreConvertFromNever.from_spec.panic_freedom
}

theorem U64.Insts.CoreConvertFromTlsVarInt.Lawful :
  core.convert.From.Lawful Std.U64 varint.TlsVarInt
    U64.Insts.CoreConvertFromTlsVarInt
  := {
  from_spec := by pf_only_combine U64.Insts.CoreConvertFromTlsVarInt.from_spec.panic_freedom
}

/-! ### core.cmp.PartialEq -/

theorem Error.Insts.CoreCmpPartialEqError.Lawful :
  core.cmp.PartialEq.Lawful Error Error Error.Insts.CoreCmpPartialEqError
  := {
  eq_spec := by pf_fc_combine Error.Insts.CoreCmpPartialEqError.eq_spec.panic_freedom Error.Insts.CoreCmpPartialEqError.eq_spec.functional_correctness
  ne_spec := by pf_only_combine Error.Insts.CoreCmpPartialEqError.ne_spec.panic_freedom
}

theorem U24.Insts.CoreCmpPartialEqU24.Lawful :
  core.cmp.PartialEq.Lawful U24 U24 U24.Insts.CoreCmpPartialEqU24
  := {
  eq_spec := by pf_fc_combine U24.Insts.CoreCmpPartialEqU24.eq_spec.panic_freedom U24.Insts.CoreCmpPartialEqU24.eq_spec.functional_correctness
  ne_spec := by pf_only_combine U24.Insts.CoreCmpPartialEqU24.ne_spec.panic_freedom
}

theorem U24OverflowError.Insts.CoreCmpPartialEqU24OverflowError.Lawful :
  core.cmp.PartialEq.Lawful U24OverflowError U24OverflowError
    U24OverflowError.Insts.CoreCmpPartialEqU24OverflowError
  := {
  eq_spec := by pf_fc_combine U24OverflowError.Insts.CoreCmpPartialEqU24OverflowError.eq_spec.panic_freedom U24OverflowError.Insts.CoreCmpPartialEqU24OverflowError.eq_spec.functional_correctness
  ne_spec := by pf_only_combine U24OverflowError.Insts.CoreCmpPartialEqU24OverflowError.ne_spec.panic_freedom
}

theorem quic_vec.VLBytes.Insts.CoreCmpPartialEqVLBytes.Lawful :
  core.cmp.PartialEq.Lawful quic_vec.VLBytes quic_vec.VLBytes
    quic_vec.VLBytes.Insts.CoreCmpPartialEqVLBytes
  := {
  eq_spec := by pf_fc_combine quic_vec.VLBytes.Insts.CoreCmpPartialEqVLBytes.eq_spec.panic_freedom quic_vec.VLBytes.Insts.CoreCmpPartialEqVLBytes.eq_spec.functional_correctness
  ne_spec := by pf_only_combine quic_vec.VLBytes.Insts.CoreCmpPartialEqVLBytes.ne_spec.panic_freedom
}

theorem quic_vec.VLByteVec.Insts.CoreCmpPartialEqVLByteVec.Lawful :
  core.cmp.PartialEq.Lawful quic_vec.VLByteVec quic_vec.VLByteVec
    quic_vec.VLByteVec.Insts.CoreCmpPartialEqVLByteVec
  := {
  eq_spec := by pf_fc_combine quic_vec.VLByteVec.Insts.CoreCmpPartialEqVLByteVec.eq_spec.panic_freedom quic_vec.VLByteVec.Insts.CoreCmpPartialEqVLByteVec.eq_spec.functional_correctness
  ne_spec := by pf_only_combine quic_vec.VLByteVec.Insts.CoreCmpPartialEqVLByteVec.ne_spec.panic_freedom
}

theorem
  quic_vec.secret_bytes.SecretVLBytes.Insts.CoreCmpPartialEqSecretVLBytes.Lawful :
  core.cmp.PartialEq.Lawful quic_vec.secret_bytes.SecretVLBytes
    quic_vec.secret_bytes.SecretVLBytes
    quic_vec.secret_bytes.SecretVLBytes.Insts.CoreCmpPartialEqSecretVLBytes
  := {
  eq_spec := by pf_fc_combine quic_vec.secret_bytes.SecretVLBytes.Insts.CoreCmpPartialEqSecretVLBytes.eq_spec.panic_freedom quic_vec.secret_bytes.SecretVLBytes.Insts.CoreCmpPartialEqSecretVLBytes.eq_spec.functional_correctness
  ne_spec := by pf_only_combine quic_vec.secret_bytes.SecretVLBytes.Insts.CoreCmpPartialEqSecretVLBytes.ne_spec.panic_freedom
}

theorem
  quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreCmpPartialEqSecretVLByteVec.Lawful :
  core.cmp.PartialEq.Lawful quic_vec.secret_byte_vec.SecretVLByteVec
    quic_vec.secret_byte_vec.SecretVLByteVec
    quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreCmpPartialEqSecretVLByteVec
  := {
  eq_spec := by pf_fc_combine quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreCmpPartialEqSecretVLByteVec.eq_spec.panic_freedom quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreCmpPartialEqSecretVLByteVec.eq_spec.functional_correctness
  ne_spec := by pf_only_combine quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreCmpPartialEqSecretVLByteVec.ne_spec.panic_freedom
}

theorem varint.TlsVarInt.Insts.CoreCmpPartialEqTlsVarInt.Lawful :
  core.cmp.PartialEq.Lawful varint.TlsVarInt varint.TlsVarInt
    varint.TlsVarInt.Insts.CoreCmpPartialEqTlsVarInt
  := {
  eq_spec := by pf_fc_combine varint.TlsVarInt.Insts.CoreCmpPartialEqTlsVarInt.eq_spec.panic_freedom varint.TlsVarInt.Insts.CoreCmpPartialEqTlsVarInt.eq_spec.functional_correctness
  ne_spec := by pf_only_combine varint.TlsVarInt.Insts.CoreCmpPartialEqTlsVarInt.ne_spec.panic_freedom
}

theorem tls_vec.TlsByteVecU8.Insts.CoreCmpPartialEqTlsByteVecU8.Lawful :
  core.cmp.PartialEq.Lawful tls_vec.TlsByteVecU8 tls_vec.TlsByteVecU8
    tls_vec.TlsByteVecU8.Insts.CoreCmpPartialEqTlsByteVecU8
  := {
  eq_spec := by pf_fc_combine tls_vec.TlsByteVecU8.Insts.CoreCmpPartialEqTlsByteVecU8.eq_spec.panic_freedom tls_vec.TlsByteVecU8.Insts.CoreCmpPartialEqTlsByteVecU8.eq_spec.functional_correctness
  ne_spec := by pf_only_combine tls_vec.TlsByteVecU8.Insts.CoreCmpPartialEqTlsByteVecU8.ne_spec.panic_freedom
}

theorem tls_vec.TlsByteVecU16.Insts.CoreCmpPartialEqTlsByteVecU16.Lawful :
  core.cmp.PartialEq.Lawful tls_vec.TlsByteVecU16 tls_vec.TlsByteVecU16
    tls_vec.TlsByteVecU16.Insts.CoreCmpPartialEqTlsByteVecU16
  := {
  eq_spec := by pf_fc_combine tls_vec.TlsByteVecU16.Insts.CoreCmpPartialEqTlsByteVecU16.eq_spec.panic_freedom tls_vec.TlsByteVecU16.Insts.CoreCmpPartialEqTlsByteVecU16.eq_spec.functional_correctness
  ne_spec := by pf_only_combine tls_vec.TlsByteVecU16.Insts.CoreCmpPartialEqTlsByteVecU16.ne_spec.panic_freedom
}

theorem tls_vec.TlsByteVecU24.Insts.CoreCmpPartialEqTlsByteVecU24.Lawful :
  core.cmp.PartialEq.Lawful tls_vec.TlsByteVecU24 tls_vec.TlsByteVecU24
    tls_vec.TlsByteVecU24.Insts.CoreCmpPartialEqTlsByteVecU24
  := {
  eq_spec := by pf_fc_combine tls_vec.TlsByteVecU24.Insts.CoreCmpPartialEqTlsByteVecU24.eq_spec.panic_freedom tls_vec.TlsByteVecU24.Insts.CoreCmpPartialEqTlsByteVecU24.eq_spec.functional_correctness
  ne_spec := by pf_only_combine tls_vec.TlsByteVecU24.Insts.CoreCmpPartialEqTlsByteVecU24.ne_spec.panic_freedom
}

theorem tls_vec.TlsByteVecU32.Insts.CoreCmpPartialEqTlsByteVecU32.Lawful :
  core.cmp.PartialEq.Lawful tls_vec.TlsByteVecU32 tls_vec.TlsByteVecU32
    tls_vec.TlsByteVecU32.Insts.CoreCmpPartialEqTlsByteVecU32
  := {
  eq_spec := by pf_fc_combine tls_vec.TlsByteVecU32.Insts.CoreCmpPartialEqTlsByteVecU32.eq_spec.panic_freedom tls_vec.TlsByteVecU32.Insts.CoreCmpPartialEqTlsByteVecU32.eq_spec.functional_correctness
  ne_spec := by pf_only_combine tls_vec.TlsByteVecU32.Insts.CoreCmpPartialEqTlsByteVecU32.ne_spec.panic_freedom
}

theorem tls_vec.TlsVecU8.Insts.CoreCmpPartialEqTlsVecU8.Lawful
  {T : Type _} (corecmpPartialEqInst : core.cmp.PartialEq T T)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) :
  core.cmp.PartialEq.Lawful (tls_vec.TlsVecU8 T) (tls_vec.TlsVecU8 T)
    (tls_vec.TlsVecU8.Insts.CoreCmpPartialEqTlsVecU8 corecmpPartialEqInst)
  := {
  eq_spec := by pf_fc_combine tls_vec.TlsVecU8.Insts.CoreCmpPartialEqTlsVecU8.eq_spec.panic_freedom tls_vec.TlsVecU8.Insts.CoreCmpPartialEqTlsVecU8.eq_spec.functional_correctness
  ne_spec := by pf_only_combine tls_vec.TlsVecU8.Insts.CoreCmpPartialEqTlsVecU8.ne_spec.panic_freedom
}

theorem tls_vec.TlsVecU16.Insts.CoreCmpPartialEqTlsVecU16.Lawful
  {T : Type _} (corecmpPartialEqInst : core.cmp.PartialEq T T)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) :
  core.cmp.PartialEq.Lawful (tls_vec.TlsVecU16 T) (tls_vec.TlsVecU16 T)
    (tls_vec.TlsVecU16.Insts.CoreCmpPartialEqTlsVecU16 corecmpPartialEqInst)
  := {
  eq_spec := by pf_fc_combine tls_vec.TlsVecU16.Insts.CoreCmpPartialEqTlsVecU16.eq_spec.panic_freedom tls_vec.TlsVecU16.Insts.CoreCmpPartialEqTlsVecU16.eq_spec.functional_correctness
  ne_spec := by pf_only_combine tls_vec.TlsVecU16.Insts.CoreCmpPartialEqTlsVecU16.ne_spec.panic_freedom
}

theorem tls_vec.TlsVecU24.Insts.CoreCmpPartialEqTlsVecU24.Lawful
  {T : Type _} (corecmpPartialEqInst : core.cmp.PartialEq T T)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) :
  core.cmp.PartialEq.Lawful (tls_vec.TlsVecU24 T) (tls_vec.TlsVecU24 T)
    (tls_vec.TlsVecU24.Insts.CoreCmpPartialEqTlsVecU24 corecmpPartialEqInst)
  := {
  eq_spec := by pf_fc_combine tls_vec.TlsVecU24.Insts.CoreCmpPartialEqTlsVecU24.eq_spec.panic_freedom tls_vec.TlsVecU24.Insts.CoreCmpPartialEqTlsVecU24.eq_spec.functional_correctness
  ne_spec := by pf_only_combine tls_vec.TlsVecU24.Insts.CoreCmpPartialEqTlsVecU24.ne_spec.panic_freedom
}

theorem tls_vec.TlsVecU32.Insts.CoreCmpPartialEqTlsVecU32.Lawful
  {T : Type _} (corecmpPartialEqInst : core.cmp.PartialEq T T)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) :
  core.cmp.PartialEq.Lawful (tls_vec.TlsVecU32 T) (tls_vec.TlsVecU32 T)
    (tls_vec.TlsVecU32.Insts.CoreCmpPartialEqTlsVecU32 corecmpPartialEqInst)
  := {
  eq_spec := by pf_fc_combine tls_vec.TlsVecU32.Insts.CoreCmpPartialEqTlsVecU32.eq_spec.panic_freedom tls_vec.TlsVecU32.Insts.CoreCmpPartialEqTlsVecU32.eq_spec.functional_correctness
  ne_spec := by pf_only_combine tls_vec.TlsVecU32.Insts.CoreCmpPartialEqTlsVecU32.ne_spec.panic_freedom
}

theorem tls_vec.SecretTlsVecU8.Insts.CoreCmpPartialEqSecretTlsVecU8.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecmpPartialEqInst :
  core.cmp.PartialEq T T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) :
  core.cmp.PartialEq.Lawful (tls_vec.SecretTlsVecU8 T) (tls_vec.SecretTlsVecU8
    T) (tls_vec.SecretTlsVecU8.Insts.CoreCmpPartialEqSecretTlsVecU8
    zeroizeZeroizeInst corecmpPartialEqInst)
  := {
  eq_spec := by pf_fc_combine tls_vec.SecretTlsVecU8.Insts.CoreCmpPartialEqSecretTlsVecU8.eq_spec.panic_freedom tls_vec.SecretTlsVecU8.Insts.CoreCmpPartialEqSecretTlsVecU8.eq_spec.functional_correctness
  ne_spec := by pf_only_combine tls_vec.SecretTlsVecU8.Insts.CoreCmpPartialEqSecretTlsVecU8.ne_spec.panic_freedom
}

theorem tls_vec.SecretTlsVecU16.Insts.CoreCmpPartialEqSecretTlsVecU16.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecmpPartialEqInst :
  core.cmp.PartialEq T T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) :
  core.cmp.PartialEq.Lawful (tls_vec.SecretTlsVecU16 T)
    (tls_vec.SecretTlsVecU16 T)
    (tls_vec.SecretTlsVecU16.Insts.CoreCmpPartialEqSecretTlsVecU16
    zeroizeZeroizeInst corecmpPartialEqInst)
  := {
  eq_spec := by pf_fc_combine tls_vec.SecretTlsVecU16.Insts.CoreCmpPartialEqSecretTlsVecU16.eq_spec.panic_freedom tls_vec.SecretTlsVecU16.Insts.CoreCmpPartialEqSecretTlsVecU16.eq_spec.functional_correctness
  ne_spec := by pf_only_combine tls_vec.SecretTlsVecU16.Insts.CoreCmpPartialEqSecretTlsVecU16.ne_spec.panic_freedom
}

theorem tls_vec.SecretTlsVecU24.Insts.CoreCmpPartialEqSecretTlsVecU24.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecmpPartialEqInst :
  core.cmp.PartialEq T T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) :
  core.cmp.PartialEq.Lawful (tls_vec.SecretTlsVecU24 T)
    (tls_vec.SecretTlsVecU24 T)
    (tls_vec.SecretTlsVecU24.Insts.CoreCmpPartialEqSecretTlsVecU24
    zeroizeZeroizeInst corecmpPartialEqInst)
  := {
  eq_spec := by pf_fc_combine tls_vec.SecretTlsVecU24.Insts.CoreCmpPartialEqSecretTlsVecU24.eq_spec.panic_freedom tls_vec.SecretTlsVecU24.Insts.CoreCmpPartialEqSecretTlsVecU24.eq_spec.functional_correctness
  ne_spec := by pf_only_combine tls_vec.SecretTlsVecU24.Insts.CoreCmpPartialEqSecretTlsVecU24.ne_spec.panic_freedom
}

theorem tls_vec.SecretTlsVecU32.Insts.CoreCmpPartialEqSecretTlsVecU32.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecmpPartialEqInst :
  core.cmp.PartialEq T T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecmpPartialEqInstLawful : core.cmp.PartialEq.Lawful T T
    corecmpPartialEqInst) :
  core.cmp.PartialEq.Lawful (tls_vec.SecretTlsVecU32 T)
    (tls_vec.SecretTlsVecU32 T)
    (tls_vec.SecretTlsVecU32.Insts.CoreCmpPartialEqSecretTlsVecU32
    zeroizeZeroizeInst corecmpPartialEqInst)
  := {
  eq_spec := by pf_fc_combine tls_vec.SecretTlsVecU32.Insts.CoreCmpPartialEqSecretTlsVecU32.eq_spec.panic_freedom tls_vec.SecretTlsVecU32.Insts.CoreCmpPartialEqSecretTlsVecU32.eq_spec.functional_correctness
  ne_spec := by pf_only_combine tls_vec.SecretTlsVecU32.Insts.CoreCmpPartialEqSecretTlsVecU32.ne_spec.panic_freedom
}

/-! ### core.fmt.Debug -/

theorem Error.Insts.CoreFmtDebug.Lawful :
  core.fmt.Debug.Lawful Error Error.Insts.CoreFmtDebug
  := ⟨⟩

theorem U24.Insts.CoreFmtDebug.Lawful :
  core.fmt.Debug.Lawful U24 U24.Insts.CoreFmtDebug
  := ⟨⟩

theorem U24OverflowError.Insts.CoreFmtDebug.Lawful :
  core.fmt.Debug.Lawful U24OverflowError U24OverflowError.Insts.CoreFmtDebug
  := ⟨⟩

theorem quic_vec.VLBytes.Insts.CoreFmtDebug.Lawful :
  core.fmt.Debug.Lawful quic_vec.VLBytes quic_vec.VLBytes.Insts.CoreFmtDebug
  := ⟨⟩

theorem quic_vec.VLByteVec.Insts.CoreFmtDebug.Lawful :
  core.fmt.Debug.Lawful quic_vec.VLByteVec
    quic_vec.VLByteVec.Insts.CoreFmtDebug
  := ⟨⟩

theorem quic_vec.VLByteSlice.Insts.CoreFmtDebug.Lawful :
  core.fmt.Debug.Lawful quic_vec.VLByteSlice
    quic_vec.VLByteSlice.Insts.CoreFmtDebug
  := ⟨⟩

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.CoreFmtDebug.Lawful :
  core.fmt.Debug.Lawful quic_vec.secret_bytes.SecretVLBytes
    quic_vec.secret_bytes.SecretVLBytes.Insts.CoreFmtDebug
  := ⟨⟩

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreFmtDebug.Lawful :
  core.fmt.Debug.Lawful quic_vec.secret_byte_vec.SecretVLByteVec
    quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreFmtDebug
  := ⟨⟩

theorem tls_vec.TlsVecU8.Insts.CoreFmtDebug.Lawful
  {T : Type _} (corefmtDebugInst : core.fmt.Debug T)
  (corefmtDebugInstLawful : core.fmt.Debug.Lawful T corefmtDebugInst) :
  core.fmt.Debug.Lawful (tls_vec.TlsVecU8 T)
    (tls_vec.TlsVecU8.Insts.CoreFmtDebug corefmtDebugInst)
  := ⟨⟩

theorem tls_vec.TlsVecU16.Insts.CoreFmtDebug.Lawful
  {T : Type _} (corefmtDebugInst : core.fmt.Debug T)
  (corefmtDebugInstLawful : core.fmt.Debug.Lawful T corefmtDebugInst) :
  core.fmt.Debug.Lawful (tls_vec.TlsVecU16 T)
    (tls_vec.TlsVecU16.Insts.CoreFmtDebug corefmtDebugInst)
  := ⟨⟩

theorem tls_vec.TlsVecU24.Insts.CoreFmtDebug.Lawful
  {T : Type _} (corefmtDebugInst : core.fmt.Debug T)
  (corefmtDebugInstLawful : core.fmt.Debug.Lawful T corefmtDebugInst) :
  core.fmt.Debug.Lawful (tls_vec.TlsVecU24 T)
    (tls_vec.TlsVecU24.Insts.CoreFmtDebug corefmtDebugInst)
  := ⟨⟩

theorem tls_vec.TlsVecU32.Insts.CoreFmtDebug.Lawful
  {T : Type _} (corefmtDebugInst : core.fmt.Debug T)
  (corefmtDebugInstLawful : core.fmt.Debug.Lawful T corefmtDebugInst) :
  core.fmt.Debug.Lawful (tls_vec.TlsVecU32 T)
    (tls_vec.TlsVecU32.Insts.CoreFmtDebug corefmtDebugInst)
  := ⟨⟩

theorem tls_vec.TlsByteVecU8.Insts.CoreFmtDebug.Lawful :
  core.fmt.Debug.Lawful tls_vec.TlsByteVecU8
    tls_vec.TlsByteVecU8.Insts.CoreFmtDebug
  := ⟨⟩

theorem tls_vec.TlsByteVecU16.Insts.CoreFmtDebug.Lawful :
  core.fmt.Debug.Lawful tls_vec.TlsByteVecU16
    tls_vec.TlsByteVecU16.Insts.CoreFmtDebug
  := ⟨⟩

theorem tls_vec.TlsByteVecU24.Insts.CoreFmtDebug.Lawful :
  core.fmt.Debug.Lawful tls_vec.TlsByteVecU24
    tls_vec.TlsByteVecU24.Insts.CoreFmtDebug
  := ⟨⟩

theorem tls_vec.TlsByteVecU32.Insts.CoreFmtDebug.Lawful :
  core.fmt.Debug.Lawful tls_vec.TlsByteVecU32
    tls_vec.TlsByteVecU32.Insts.CoreFmtDebug
  := ⟨⟩

theorem tls_vec.SecretTlsVecU8.Insts.CoreFmtDebug.Lawful
  {T : Type _} (corefmtDebugInst : core.fmt.Debug T) (zeroizeZeroizeInst :
  zeroize.Zeroize T)
  (corefmtDebugInstLawful : core.fmt.Debug.Lawful T corefmtDebugInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.fmt.Debug.Lawful (tls_vec.SecretTlsVecU8 T)
    (tls_vec.SecretTlsVecU8.Insts.CoreFmtDebug corefmtDebugInst
    zeroizeZeroizeInst)
  := ⟨⟩

theorem tls_vec.SecretTlsVecU16.Insts.CoreFmtDebug.Lawful
  {T : Type _} (corefmtDebugInst : core.fmt.Debug T) (zeroizeZeroizeInst :
  zeroize.Zeroize T)
  (corefmtDebugInstLawful : core.fmt.Debug.Lawful T corefmtDebugInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.fmt.Debug.Lawful (tls_vec.SecretTlsVecU16 T)
    (tls_vec.SecretTlsVecU16.Insts.CoreFmtDebug corefmtDebugInst
    zeroizeZeroizeInst)
  := ⟨⟩

theorem tls_vec.SecretTlsVecU24.Insts.CoreFmtDebug.Lawful
  {T : Type _} (corefmtDebugInst : core.fmt.Debug T) (zeroizeZeroizeInst :
  zeroize.Zeroize T)
  (corefmtDebugInstLawful : core.fmt.Debug.Lawful T corefmtDebugInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.fmt.Debug.Lawful (tls_vec.SecretTlsVecU24 T)
    (tls_vec.SecretTlsVecU24.Insts.CoreFmtDebug corefmtDebugInst
    zeroizeZeroizeInst)
  := ⟨⟩

theorem tls_vec.SecretTlsVecU32.Insts.CoreFmtDebug.Lawful
  {T : Type _} (corefmtDebugInst : core.fmt.Debug T) (zeroizeZeroizeInst :
  zeroize.Zeroize T)
  (corefmtDebugInstLawful : core.fmt.Debug.Lawful T corefmtDebugInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.fmt.Debug.Lawful (tls_vec.SecretTlsVecU32 T)
    (tls_vec.SecretTlsVecU32.Insts.CoreFmtDebug corefmtDebugInst
    zeroizeZeroizeInst)
  := ⟨⟩

theorem varint.TlsVarInt.Insts.CoreFmtDebug.Lawful :
  core.fmt.Debug.Lawful varint.TlsVarInt varint.TlsVarInt.Insts.CoreFmtDebug
  := ⟨⟩

/-! ### core.cmp.Eq -/

theorem Error.Insts.CoreCmpEq.Lawful :
  core.cmp.Eq.Lawful Error Error.Insts.CoreCmpEq
  := {
  eq_spec := by pf_fc_combine Error.Insts.CoreCmpEq.eq_spec.panic_freedom Error.Insts.CoreCmpEq.eq_spec.functional_correctness
}

theorem U24.Insts.CoreCmpEq.Lawful : core.cmp.Eq.Lawful U24 U24.Insts.CoreCmpEq
  := {
  eq_spec := by pf_fc_combine U24.Insts.CoreCmpEq.eq_spec.panic_freedom U24.Insts.CoreCmpEq.eq_spec.functional_correctness
}

theorem U24OverflowError.Insts.CoreCmpEq.Lawful :
  core.cmp.Eq.Lawful U24OverflowError U24OverflowError.Insts.CoreCmpEq
  := {
  eq_spec := by pf_fc_combine U24OverflowError.Insts.CoreCmpEq.eq_spec.panic_freedom U24OverflowError.Insts.CoreCmpEq.eq_spec.functional_correctness
}

theorem quic_vec.VLBytes.Insts.CoreCmpEq.Lawful :
  core.cmp.Eq.Lawful quic_vec.VLBytes quic_vec.VLBytes.Insts.CoreCmpEq
  := {
  eq_spec := by pf_fc_combine quic_vec.VLBytes.Insts.CoreCmpEq.eq_spec.panic_freedom quic_vec.VLBytes.Insts.CoreCmpEq.eq_spec.functional_correctness
}

theorem quic_vec.VLByteVec.Insts.CoreCmpEq.Lawful :
  core.cmp.Eq.Lawful quic_vec.VLByteVec quic_vec.VLByteVec.Insts.CoreCmpEq
  := {
  eq_spec := by pf_fc_combine quic_vec.VLByteVec.Insts.CoreCmpEq.eq_spec.panic_freedom quic_vec.VLByteVec.Insts.CoreCmpEq.eq_spec.functional_correctness
}

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.CoreCmpEq.Lawful :
  core.cmp.Eq.Lawful quic_vec.secret_bytes.SecretVLBytes
    quic_vec.secret_bytes.SecretVLBytes.Insts.CoreCmpEq
  := {
  eq_spec := by pf_fc_combine quic_vec.secret_bytes.SecretVLBytes.Insts.CoreCmpEq.eq_spec.panic_freedom quic_vec.secret_bytes.SecretVLBytes.Insts.CoreCmpEq.eq_spec.functional_correctness
}

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreCmpEq.Lawful :
  core.cmp.Eq.Lawful quic_vec.secret_byte_vec.SecretVLByteVec
    quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreCmpEq
  := {
  eq_spec := by pf_fc_combine quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreCmpEq.eq_spec.panic_freedom quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreCmpEq.eq_spec.functional_correctness
}

theorem tls_vec.TlsVecU8.Insts.CoreCmpEq.Lawful
  {T : Type _} (corecmpEqInst : core.cmp.Eq T)
  (corecmpEqInstLawful : core.cmp.Eq.Lawful T corecmpEqInst) :
  core.cmp.Eq.Lawful (tls_vec.TlsVecU8 T) (tls_vec.TlsVecU8.Insts.CoreCmpEq
    corecmpEqInst)
  := {
  eq_spec := by pf_fc_combine tls_vec.TlsVecU8.Insts.CoreCmpEq.eq_spec.panic_freedom tls_vec.TlsVecU8.Insts.CoreCmpEq.eq_spec.functional_correctness
}

theorem tls_vec.TlsVecU16.Insts.CoreCmpEq.Lawful
  {T : Type _} (corecmpEqInst : core.cmp.Eq T)
  (corecmpEqInstLawful : core.cmp.Eq.Lawful T corecmpEqInst) :
  core.cmp.Eq.Lawful (tls_vec.TlsVecU16 T) (tls_vec.TlsVecU16.Insts.CoreCmpEq
    corecmpEqInst)
  := {
  eq_spec := by pf_fc_combine tls_vec.TlsVecU16.Insts.CoreCmpEq.eq_spec.panic_freedom tls_vec.TlsVecU16.Insts.CoreCmpEq.eq_spec.functional_correctness
}

theorem tls_vec.TlsVecU24.Insts.CoreCmpEq.Lawful
  {T : Type _} (corecmpEqInst : core.cmp.Eq T)
  (corecmpEqInstLawful : core.cmp.Eq.Lawful T corecmpEqInst) :
  core.cmp.Eq.Lawful (tls_vec.TlsVecU24 T) (tls_vec.TlsVecU24.Insts.CoreCmpEq
    corecmpEqInst)
  := {
  eq_spec := by pf_fc_combine tls_vec.TlsVecU24.Insts.CoreCmpEq.eq_spec.panic_freedom tls_vec.TlsVecU24.Insts.CoreCmpEq.eq_spec.functional_correctness
}

theorem tls_vec.TlsVecU32.Insts.CoreCmpEq.Lawful
  {T : Type _} (corecmpEqInst : core.cmp.Eq T)
  (corecmpEqInstLawful : core.cmp.Eq.Lawful T corecmpEqInst) :
  core.cmp.Eq.Lawful (tls_vec.TlsVecU32 T) (tls_vec.TlsVecU32.Insts.CoreCmpEq
    corecmpEqInst)
  := {
  eq_spec := by pf_fc_combine tls_vec.TlsVecU32.Insts.CoreCmpEq.eq_spec.panic_freedom tls_vec.TlsVecU32.Insts.CoreCmpEq.eq_spec.functional_correctness
}

theorem tls_vec.TlsByteVecU8.Insts.CoreCmpEq.Lawful :
  core.cmp.Eq.Lawful tls_vec.TlsByteVecU8 tls_vec.TlsByteVecU8.Insts.CoreCmpEq
  := {
  eq_spec := by pf_fc_combine tls_vec.TlsByteVecU8.Insts.CoreCmpEq.eq_spec.panic_freedom tls_vec.TlsByteVecU8.Insts.CoreCmpEq.eq_spec.functional_correctness
}

theorem tls_vec.TlsByteVecU16.Insts.CoreCmpEq.Lawful :
  core.cmp.Eq.Lawful tls_vec.TlsByteVecU16
    tls_vec.TlsByteVecU16.Insts.CoreCmpEq
  := {
  eq_spec := by pf_fc_combine tls_vec.TlsByteVecU16.Insts.CoreCmpEq.eq_spec.panic_freedom tls_vec.TlsByteVecU16.Insts.CoreCmpEq.eq_spec.functional_correctness
}

theorem tls_vec.TlsByteVecU24.Insts.CoreCmpEq.Lawful :
  core.cmp.Eq.Lawful tls_vec.TlsByteVecU24
    tls_vec.TlsByteVecU24.Insts.CoreCmpEq
  := {
  eq_spec := by pf_fc_combine tls_vec.TlsByteVecU24.Insts.CoreCmpEq.eq_spec.panic_freedom tls_vec.TlsByteVecU24.Insts.CoreCmpEq.eq_spec.functional_correctness
}

theorem tls_vec.TlsByteVecU32.Insts.CoreCmpEq.Lawful :
  core.cmp.Eq.Lawful tls_vec.TlsByteVecU32
    tls_vec.TlsByteVecU32.Insts.CoreCmpEq
  := {
  eq_spec := by pf_fc_combine tls_vec.TlsByteVecU32.Insts.CoreCmpEq.eq_spec.panic_freedom tls_vec.TlsByteVecU32.Insts.CoreCmpEq.eq_spec.functional_correctness
}

theorem tls_vec.SecretTlsVecU8.Insts.CoreCmpEq.Lawful
  {T : Type _} (corecmpEqInst : core.cmp.Eq T) (zeroizeZeroizeInst :
  zeroize.Zeroize T) (corecmpEqInstLawful : core.cmp.Eq.Lawful T corecmpEqInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.cmp.Eq.Lawful (tls_vec.SecretTlsVecU8 T)
    (tls_vec.SecretTlsVecU8.Insts.CoreCmpEq corecmpEqInst zeroizeZeroizeInst)
  := {
  eq_spec := by pf_fc_combine tls_vec.SecretTlsVecU8.Insts.CoreCmpEq.eq_spec.panic_freedom tls_vec.SecretTlsVecU8.Insts.CoreCmpEq.eq_spec.functional_correctness
}

theorem tls_vec.SecretTlsVecU16.Insts.CoreCmpEq.Lawful
  {T : Type _} (corecmpEqInst : core.cmp.Eq T) (zeroizeZeroizeInst :
  zeroize.Zeroize T) (corecmpEqInstLawful : core.cmp.Eq.Lawful T corecmpEqInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.cmp.Eq.Lawful (tls_vec.SecretTlsVecU16 T)
    (tls_vec.SecretTlsVecU16.Insts.CoreCmpEq corecmpEqInst zeroizeZeroizeInst)
  := {
  eq_spec := by pf_fc_combine tls_vec.SecretTlsVecU16.Insts.CoreCmpEq.eq_spec.panic_freedom tls_vec.SecretTlsVecU16.Insts.CoreCmpEq.eq_spec.functional_correctness
}

theorem tls_vec.SecretTlsVecU24.Insts.CoreCmpEq.Lawful
  {T : Type _} (corecmpEqInst : core.cmp.Eq T) (zeroizeZeroizeInst :
  zeroize.Zeroize T) (corecmpEqInstLawful : core.cmp.Eq.Lawful T corecmpEqInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.cmp.Eq.Lawful (tls_vec.SecretTlsVecU24 T)
    (tls_vec.SecretTlsVecU24.Insts.CoreCmpEq corecmpEqInst zeroizeZeroizeInst)
  := {
  eq_spec := by pf_fc_combine tls_vec.SecretTlsVecU24.Insts.CoreCmpEq.eq_spec.panic_freedom tls_vec.SecretTlsVecU24.Insts.CoreCmpEq.eq_spec.functional_correctness
}

theorem tls_vec.SecretTlsVecU32.Insts.CoreCmpEq.Lawful
  {T : Type _} (corecmpEqInst : core.cmp.Eq T) (zeroizeZeroizeInst :
  zeroize.Zeroize T) (corecmpEqInstLawful : core.cmp.Eq.Lawful T corecmpEqInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.cmp.Eq.Lawful (tls_vec.SecretTlsVecU32 T)
    (tls_vec.SecretTlsVecU32.Insts.CoreCmpEq corecmpEqInst zeroizeZeroizeInst)
  := {
  eq_spec := by pf_fc_combine tls_vec.SecretTlsVecU32.Insts.CoreCmpEq.eq_spec.panic_freedom tls_vec.SecretTlsVecU32.Insts.CoreCmpEq.eq_spec.functional_correctness
}

theorem varint.TlsVarInt.Insts.CoreCmpEq.Lawful :
  core.cmp.Eq.Lawful varint.TlsVarInt varint.TlsVarInt.Insts.CoreCmpEq
  := {
  eq_spec := by pf_fc_combine varint.TlsVarInt.Insts.CoreCmpEq.eq_spec.panic_freedom varint.TlsVarInt.Insts.CoreCmpEq.eq_spec.functional_correctness
}

/-! ### core.marker.StructuralPartialEq -/

theorem Error.Insts.CoreMarkerStructuralPartialEq.Lawful :
  core.marker.StructuralPartialEq.Lawful Error
    Error.Insts.CoreMarkerStructuralPartialEq
  := ⟨⟩

theorem U24.Insts.CoreMarkerStructuralPartialEq.Lawful :
  core.marker.StructuralPartialEq.Lawful U24
    U24.Insts.CoreMarkerStructuralPartialEq
  := ⟨⟩

theorem U24OverflowError.Insts.CoreMarkerStructuralPartialEq.Lawful :
  core.marker.StructuralPartialEq.Lawful U24OverflowError
    U24OverflowError.Insts.CoreMarkerStructuralPartialEq
  := ⟨⟩

theorem quic_vec.VLBytes.Insts.CoreMarkerStructuralPartialEq.Lawful :
  core.marker.StructuralPartialEq.Lawful quic_vec.VLBytes
    quic_vec.VLBytes.Insts.CoreMarkerStructuralPartialEq
  := ⟨⟩

theorem quic_vec.VLByteVec.Insts.CoreMarkerStructuralPartialEq.Lawful :
  core.marker.StructuralPartialEq.Lawful quic_vec.VLByteVec
    quic_vec.VLByteVec.Insts.CoreMarkerStructuralPartialEq
  := ⟨⟩

theorem
  quic_vec.secret_bytes.SecretVLBytes.Insts.CoreMarkerStructuralPartialEq.Lawful :
  core.marker.StructuralPartialEq.Lawful quic_vec.secret_bytes.SecretVLBytes
    quic_vec.secret_bytes.SecretVLBytes.Insts.CoreMarkerStructuralPartialEq
  := ⟨⟩

theorem
  quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreMarkerStructuralPartialEq.Lawful :
  core.marker.StructuralPartialEq.Lawful
    quic_vec.secret_byte_vec.SecretVLByteVec
    quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreMarkerStructuralPartialEq
  := ⟨⟩

theorem varint.TlsVarInt.Insts.CoreMarkerStructuralPartialEq.Lawful :
  core.marker.StructuralPartialEq.Lawful varint.TlsVarInt
    varint.TlsVarInt.Insts.CoreMarkerStructuralPartialEq
  := ⟨⟩

/-! ### core.clone.Clone -/

theorem Error.Insts.CoreCloneClone.Lawful :
  core.clone.Clone.Lawful Error Error.Insts.CoreCloneClone
  := {
  clone_spec := by pf_only_combine Error.Insts.CoreCloneClone.clone_spec.panic_freedom
}

theorem U24.Insts.CoreCloneClone.Lawful :
  core.clone.Clone.Lawful U24 U24.Insts.CoreCloneClone
  := {
  clone_spec := by pf_only_combine U24.Insts.CoreCloneClone.clone_spec.panic_freedom
}

theorem U24OverflowError.Insts.CoreCloneClone.Lawful :
  core.clone.Clone.Lawful U24OverflowError
    U24OverflowError.Insts.CoreCloneClone
  := {
  clone_spec := by pf_only_combine U24OverflowError.Insts.CoreCloneClone.clone_spec.panic_freedom
}

theorem quic_vec.VLBytes.Insts.CoreCloneClone.Lawful :
  core.clone.Clone.Lawful quic_vec.VLBytes
    quic_vec.VLBytes.Insts.CoreCloneClone
  := {
  clone_spec := by pf_only_combine quic_vec.VLBytes.Insts.CoreCloneClone.clone_spec.panic_freedom
}

theorem quic_vec.VLByteVec.Insts.CoreCloneClone.Lawful :
  core.clone.Clone.Lawful quic_vec.VLByteVec
    quic_vec.VLByteVec.Insts.CoreCloneClone
  := {
  clone_spec := by pf_only_combine quic_vec.VLByteVec.Insts.CoreCloneClone.clone_spec.panic_freedom
}

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.CoreCloneClone.Lawful :
  core.clone.Clone.Lawful quic_vec.secret_bytes.SecretVLBytes
    quic_vec.secret_bytes.SecretVLBytes.Insts.CoreCloneClone
  := {
  clone_spec := by pf_only_combine quic_vec.secret_bytes.SecretVLBytes.Insts.CoreCloneClone.clone_spec.panic_freedom
}

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreCloneClone.Lawful :
  core.clone.Clone.Lawful quic_vec.secret_byte_vec.SecretVLByteVec
    quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreCloneClone
  := {
  clone_spec := by pf_only_combine quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreCloneClone.clone_spec.panic_freedom
}

theorem tls_vec.TlsVecU8.Insts.CoreCloneClone.Lawful
  {T : Type _} (corecloneCloneInst : core.clone.Clone T)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  core.clone.Clone.Lawful (tls_vec.TlsVecU8 T)
    (tls_vec.TlsVecU8.Insts.CoreCloneClone corecloneCloneInst)
  := {
  clone_spec := by pf_only_combine tls_vec.TlsVecU8.Insts.CoreCloneClone.clone_spec.panic_freedom
}

theorem tls_vec.TlsVecU16.Insts.CoreCloneClone.Lawful
  {T : Type _} (corecloneCloneInst : core.clone.Clone T)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  core.clone.Clone.Lawful (tls_vec.TlsVecU16 T)
    (tls_vec.TlsVecU16.Insts.CoreCloneClone corecloneCloneInst)
  := {
  clone_spec := by pf_only_combine tls_vec.TlsVecU16.Insts.CoreCloneClone.clone_spec.panic_freedom
}

theorem tls_vec.TlsVecU24.Insts.CoreCloneClone.Lawful
  {T : Type _} (corecloneCloneInst : core.clone.Clone T)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  core.clone.Clone.Lawful (tls_vec.TlsVecU24 T)
    (tls_vec.TlsVecU24.Insts.CoreCloneClone corecloneCloneInst)
  := {
  clone_spec := by pf_only_combine tls_vec.TlsVecU24.Insts.CoreCloneClone.clone_spec.panic_freedom
}

theorem tls_vec.TlsVecU32.Insts.CoreCloneClone.Lawful
  {T : Type _} (corecloneCloneInst : core.clone.Clone T)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  core.clone.Clone.Lawful (tls_vec.TlsVecU32 T)
    (tls_vec.TlsVecU32.Insts.CoreCloneClone corecloneCloneInst)
  := {
  clone_spec := by pf_only_combine tls_vec.TlsVecU32.Insts.CoreCloneClone.clone_spec.panic_freedom
}

theorem tls_vec.TlsByteVecU8.Insts.CoreCloneClone.Lawful :
  core.clone.Clone.Lawful tls_vec.TlsByteVecU8
    tls_vec.TlsByteVecU8.Insts.CoreCloneClone
  := {
  clone_spec := by pf_only_combine tls_vec.TlsByteVecU8.Insts.CoreCloneClone.clone_spec.panic_freedom
}

theorem tls_vec.TlsByteVecU16.Insts.CoreCloneClone.Lawful :
  core.clone.Clone.Lawful tls_vec.TlsByteVecU16
    tls_vec.TlsByteVecU16.Insts.CoreCloneClone
  := {
  clone_spec := by pf_only_combine tls_vec.TlsByteVecU16.Insts.CoreCloneClone.clone_spec.panic_freedom
}

theorem tls_vec.TlsByteVecU24.Insts.CoreCloneClone.Lawful :
  core.clone.Clone.Lawful tls_vec.TlsByteVecU24
    tls_vec.TlsByteVecU24.Insts.CoreCloneClone
  := {
  clone_spec := by pf_only_combine tls_vec.TlsByteVecU24.Insts.CoreCloneClone.clone_spec.panic_freedom
}

theorem tls_vec.TlsByteVecU32.Insts.CoreCloneClone.Lawful :
  core.clone.Clone.Lawful tls_vec.TlsByteVecU32
    tls_vec.TlsByteVecU32.Insts.CoreCloneClone
  := {
  clone_spec := by pf_only_combine tls_vec.TlsByteVecU32.Insts.CoreCloneClone.clone_spec.panic_freedom
}

theorem tls_vec.SecretTlsVecU8.Insts.CoreCloneClone.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecloneCloneInst :
  core.clone.Clone T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  core.clone.Clone.Lawful (tls_vec.SecretTlsVecU8 T)
    (tls_vec.SecretTlsVecU8.Insts.CoreCloneClone zeroizeZeroizeInst
    corecloneCloneInst)
  := {
  clone_spec := by pf_only_combine tls_vec.SecretTlsVecU8.Insts.CoreCloneClone.clone_spec.panic_freedom
}

theorem tls_vec.SecretTlsVecU16.Insts.CoreCloneClone.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecloneCloneInst :
  core.clone.Clone T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  core.clone.Clone.Lawful (tls_vec.SecretTlsVecU16 T)
    (tls_vec.SecretTlsVecU16.Insts.CoreCloneClone zeroizeZeroizeInst
    corecloneCloneInst)
  := {
  clone_spec := by pf_only_combine tls_vec.SecretTlsVecU16.Insts.CoreCloneClone.clone_spec.panic_freedom
}

theorem tls_vec.SecretTlsVecU24.Insts.CoreCloneClone.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecloneCloneInst :
  core.clone.Clone T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  core.clone.Clone.Lawful (tls_vec.SecretTlsVecU24 T)
    (tls_vec.SecretTlsVecU24.Insts.CoreCloneClone zeroizeZeroizeInst
    corecloneCloneInst)
  := {
  clone_spec := by pf_only_combine tls_vec.SecretTlsVecU24.Insts.CoreCloneClone.clone_spec.panic_freedom
}

theorem tls_vec.SecretTlsVecU32.Insts.CoreCloneClone.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corecloneCloneInst :
  core.clone.Clone T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corecloneCloneInstLawful : core.clone.Clone.Lawful T corecloneCloneInst) :
  core.clone.Clone.Lawful (tls_vec.SecretTlsVecU32 T)
    (tls_vec.SecretTlsVecU32.Insts.CoreCloneClone zeroizeZeroizeInst
    corecloneCloneInst)
  := {
  clone_spec := by pf_only_combine tls_vec.SecretTlsVecU32.Insts.CoreCloneClone.clone_spec.panic_freedom
}

theorem varint.TlsVarInt.Insts.CoreCloneClone.Lawful :
  core.clone.Clone.Lawful varint.TlsVarInt
    varint.TlsVarInt.Insts.CoreCloneClone
  := {
  clone_spec := by pf_only_combine varint.TlsVarInt.Insts.CoreCloneClone.clone_spec.panic_freedom
}

/-! ### core.fmt.Display -/

theorem Error.Insts.CoreFmtDisplay.Lawful :
  core.fmt.Display.Lawful Error Error.Insts.CoreFmtDisplay
  := ⟨⟩

theorem U24OverflowError.Insts.CoreFmtDisplay.Lawful :
  core.fmt.Display.Lawful U24OverflowError
    U24OverflowError.Insts.CoreFmtDisplay
  := ⟨⟩

/-! ### core.error.Error -/

theorem Error.Insts.CoreErrorError.Lawful :
  core.error.Error.Lawful Error Error.Insts.CoreErrorError
  := ⟨⟩

theorem U24OverflowError.Insts.CoreErrorError.Lawful :
  core.error.Error.Lawful U24OverflowError
    U24OverflowError.Insts.CoreErrorError
  := ⟨⟩

/-! ### core.marker.Copy -/

theorem U24.Insts.CoreMarkerCopy.Lawful :
  core.marker.Copy.Lawful U24 U24.Insts.CoreMarkerCopy
  := ⟨⟩

theorem U24OverflowError.Insts.CoreMarkerCopy.Lawful :
  core.marker.Copy.Lawful U24OverflowError
    U24OverflowError.Insts.CoreMarkerCopy
  := ⟨⟩

theorem varint.TlsVarInt.Insts.CoreMarkerCopy.Lawful :
  core.marker.Copy.Lawful varint.TlsVarInt
    varint.TlsVarInt.Insts.CoreMarkerCopy
  := ⟨⟩

/-! ### core.default.Default -/

theorem U24.Insts.CoreDefaultDefault.Lawful :
  core.default.Default.Lawful U24 U24.Insts.CoreDefaultDefault
  := {
  default_spec := by pf_only_combine U24.Insts.CoreDefaultDefault.default_spec.panic_freedom
}

theorem tls_vec.TlsVecU8.Insts.CoreDefaultDefault.Lawful (T : Type _) :
  core.default.Default.Lawful (tls_vec.TlsVecU8 T)
    (tls_vec.TlsVecU8.Insts.CoreDefaultDefault T)
  := {
  default_spec := by pf_only_combine tls_vec.TlsVecU8.Insts.CoreDefaultDefault.default_spec.panic_freedom
}

theorem tls_vec.TlsVecU16.Insts.CoreDefaultDefault.Lawful (T : Type _) :
  core.default.Default.Lawful (tls_vec.TlsVecU16 T)
    (tls_vec.TlsVecU16.Insts.CoreDefaultDefault T)
  := {
  default_spec := by pf_only_combine tls_vec.TlsVecU16.Insts.CoreDefaultDefault.default_spec.panic_freedom
}

theorem tls_vec.TlsVecU24.Insts.CoreDefaultDefault.Lawful (T : Type _) :
  core.default.Default.Lawful (tls_vec.TlsVecU24 T)
    (tls_vec.TlsVecU24.Insts.CoreDefaultDefault T)
  := {
  default_spec := by pf_only_combine tls_vec.TlsVecU24.Insts.CoreDefaultDefault.default_spec.panic_freedom
}

theorem tls_vec.TlsVecU32.Insts.CoreDefaultDefault.Lawful (T : Type _) :
  core.default.Default.Lawful (tls_vec.TlsVecU32 T)
    (tls_vec.TlsVecU32.Insts.CoreDefaultDefault T)
  := {
  default_spec := by pf_only_combine tls_vec.TlsVecU32.Insts.CoreDefaultDefault.default_spec.panic_freedom
}

theorem tls_vec.TlsByteVecU8.Insts.CoreDefaultDefault.Lawful :
  core.default.Default.Lawful tls_vec.TlsByteVecU8
    tls_vec.TlsByteVecU8.Insts.CoreDefaultDefault
  := {
  default_spec := by pf_only_combine tls_vec.TlsByteVecU8.Insts.CoreDefaultDefault.default_spec.panic_freedom
}

theorem tls_vec.TlsByteVecU16.Insts.CoreDefaultDefault.Lawful :
  core.default.Default.Lawful tls_vec.TlsByteVecU16
    tls_vec.TlsByteVecU16.Insts.CoreDefaultDefault
  := {
  default_spec := by pf_only_combine tls_vec.TlsByteVecU16.Insts.CoreDefaultDefault.default_spec.panic_freedom
}

theorem tls_vec.TlsByteVecU24.Insts.CoreDefaultDefault.Lawful :
  core.default.Default.Lawful tls_vec.TlsByteVecU24
    tls_vec.TlsByteVecU24.Insts.CoreDefaultDefault
  := {
  default_spec := by pf_only_combine tls_vec.TlsByteVecU24.Insts.CoreDefaultDefault.default_spec.panic_freedom
}

theorem tls_vec.TlsByteVecU32.Insts.CoreDefaultDefault.Lawful :
  core.default.Default.Lawful tls_vec.TlsByteVecU32
    tls_vec.TlsByteVecU32.Insts.CoreDefaultDefault
  := {
  default_spec := by pf_only_combine tls_vec.TlsByteVecU32.Insts.CoreDefaultDefault.default_spec.panic_freedom
}

theorem tls_vec.SecretTlsVecU8.Insts.CoreDefaultDefault.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.default.Default.Lawful (tls_vec.SecretTlsVecU8 T)
    (tls_vec.SecretTlsVecU8.Insts.CoreDefaultDefault zeroizeZeroizeInst)
  := {
  default_spec := by pf_only_combine tls_vec.SecretTlsVecU8.Insts.CoreDefaultDefault.default_spec.panic_freedom
}

theorem tls_vec.SecretTlsVecU16.Insts.CoreDefaultDefault.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.default.Default.Lawful (tls_vec.SecretTlsVecU16 T)
    (tls_vec.SecretTlsVecU16.Insts.CoreDefaultDefault zeroizeZeroizeInst)
  := {
  default_spec := by pf_only_combine tls_vec.SecretTlsVecU16.Insts.CoreDefaultDefault.default_spec.panic_freedom
}

theorem tls_vec.SecretTlsVecU24.Insts.CoreDefaultDefault.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.default.Default.Lawful (tls_vec.SecretTlsVecU24 T)
    (tls_vec.SecretTlsVecU24.Insts.CoreDefaultDefault zeroizeZeroizeInst)
  := {
  default_spec := by pf_only_combine tls_vec.SecretTlsVecU24.Insts.CoreDefaultDefault.default_spec.panic_freedom
}

theorem tls_vec.SecretTlsVecU32.Insts.CoreDefaultDefault.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.default.Default.Lawful (tls_vec.SecretTlsVecU32 T)
    (tls_vec.SecretTlsVecU32.Insts.CoreDefaultDefault zeroizeZeroizeInst)
  := {
  default_spec := by pf_only_combine tls_vec.SecretTlsVecU32.Insts.CoreDefaultDefault.default_spec.panic_freedom
}

/-! ### core.convert.TryFrom -/

theorem U24.Insts.CoreConvertTryFromUsizeU24OverflowError.Lawful :
  core.convert.TryFrom.Lawful U24 Std.Usize U24OverflowError
    U24.Insts.CoreConvertTryFromUsizeU24OverflowError
  := {
  try_from_spec := by pf_only_combine U24.Insts.CoreConvertTryFromUsizeU24OverflowError.try_from_spec.panic_freedom
}

theorem varint.TlsVarInt.Insts.CoreConvertTryFromU64Error.Lawful :
  core.convert.TryFrom.Lawful varint.TlsVarInt Std.U64 Error
    varint.TlsVarInt.Insts.CoreConvertTryFromU64Error
  := {
  try_from_spec := by pf_only_combine varint.TlsVarInt.Insts.CoreConvertTryFromU64Error.try_from_spec.panic_freedom
}

/-! ### core.ops.function.FnMut -/

theorem
  quic_vec.SizeShared0Slice.tls_serialized_len.closure.Insts.CoreOpsFunctionFnMutPairUsizeShared2TUsize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  core.ops.function.FnMut.Lawful
    (quic_vec.SizeShared0Slice.tls_serialized_len.closure T) (Std.Usize × T)
    Std.Usize
    (quic_vec.SizeShared0Slice.tls_serialized_len.closure.Insts.CoreOpsFunctionFnMutPairUsizeShared2TUsize
    SizeInst)
  := ⟨⟩

theorem
  tls_vec.TlsVecU8.tls_serialized_length.closure.Insts.CoreOpsFunctionFnMutPairUsizeShared0TUsize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  core.ops.function.FnMut.Lawful
    (tls_vec.TlsVecU8.tls_serialized_length.closure T) (Std.Usize × T)
    Std.Usize
    (tls_vec.TlsVecU8.tls_serialized_length.closure.Insts.CoreOpsFunctionFnMutPairUsizeShared0TUsize
    SizeInst)
  := ⟨⟩

theorem
  tls_vec.TlsVecU16.tls_serialized_length.closure.Insts.CoreOpsFunctionFnMutPairUsizeShared0TUsize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  core.ops.function.FnMut.Lawful
    (tls_vec.TlsVecU16.tls_serialized_length.closure T) (Std.Usize × T)
    Std.Usize
    (tls_vec.TlsVecU16.tls_serialized_length.closure.Insts.CoreOpsFunctionFnMutPairUsizeShared0TUsize
    SizeInst)
  := ⟨⟩

theorem
  tls_vec.TlsVecU24.tls_serialized_length.closure.Insts.CoreOpsFunctionFnMutPairUsizeShared0TUsize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  core.ops.function.FnMut.Lawful
    (tls_vec.TlsVecU24.tls_serialized_length.closure T) (Std.Usize × T)
    Std.Usize
    (tls_vec.TlsVecU24.tls_serialized_length.closure.Insts.CoreOpsFunctionFnMutPairUsizeShared0TUsize
    SizeInst)
  := ⟨⟩

theorem
  tls_vec.TlsVecU32.tls_serialized_length.closure.Insts.CoreOpsFunctionFnMutPairUsizeShared0TUsize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  core.ops.function.FnMut.Lawful
    (tls_vec.TlsVecU32.tls_serialized_length.closure T) (Std.Usize × T)
    Std.Usize
    (tls_vec.TlsVecU32.tls_serialized_length.closure.Insts.CoreOpsFunctionFnMutPairUsizeShared0TUsize
    SizeInst)
  := ⟨⟩

theorem
  tls_vec.SecretTlsVecU8.tls_serialized_length.closure.Insts.CoreOpsFunctionFnMutPairUsizeShared0TUsize.Lawful
  {T : Type _} (SizeInst : Size T) (zeroizeZeroizeInst : zeroize.Zeroize T)
  (SizeInstLawful : Size.Lawful T SizeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.ops.function.FnMut.Lawful
    (tls_vec.SecretTlsVecU8.tls_serialized_length.closure T) (Std.Usize × T)
    Std.Usize
    (tls_vec.SecretTlsVecU8.tls_serialized_length.closure.Insts.CoreOpsFunctionFnMutPairUsizeShared0TUsize
    SizeInst zeroizeZeroizeInst)
  := ⟨⟩

theorem
  tls_vec.SecretTlsVecU16.tls_serialized_length.closure.Insts.CoreOpsFunctionFnMutPairUsizeShared0TUsize.Lawful
  {T : Type _} (SizeInst : Size T) (zeroizeZeroizeInst : zeroize.Zeroize T)
  (SizeInstLawful : Size.Lawful T SizeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.ops.function.FnMut.Lawful
    (tls_vec.SecretTlsVecU16.tls_serialized_length.closure T) (Std.Usize × T)
    Std.Usize
    (tls_vec.SecretTlsVecU16.tls_serialized_length.closure.Insts.CoreOpsFunctionFnMutPairUsizeShared0TUsize
    SizeInst zeroizeZeroizeInst)
  := ⟨⟩

theorem
  tls_vec.SecretTlsVecU24.tls_serialized_length.closure.Insts.CoreOpsFunctionFnMutPairUsizeShared0TUsize.Lawful
  {T : Type _} (SizeInst : Size T) (zeroizeZeroizeInst : zeroize.Zeroize T)
  (SizeInstLawful : Size.Lawful T SizeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.ops.function.FnMut.Lawful
    (tls_vec.SecretTlsVecU24.tls_serialized_length.closure T) (Std.Usize × T)
    Std.Usize
    (tls_vec.SecretTlsVecU24.tls_serialized_length.closure.Insts.CoreOpsFunctionFnMutPairUsizeShared0TUsize
    SizeInst zeroizeZeroizeInst)
  := ⟨⟩

theorem
  tls_vec.SecretTlsVecU32.tls_serialized_length.closure.Insts.CoreOpsFunctionFnMutPairUsizeShared0TUsize.Lawful
  {T : Type _} (SizeInst : Size T) (zeroizeZeroizeInst : zeroize.Zeroize T)
  (SizeInstLawful : Size.Lawful T SizeInst)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.ops.function.FnMut.Lawful
    (tls_vec.SecretTlsVecU32.tls_serialized_length.closure T) (Std.Usize × T)
    Std.Usize
    (tls_vec.SecretTlsVecU32.tls_serialized_length.closure.Insts.CoreOpsFunctionFnMutPairUsizeShared0TUsize
    SizeInst zeroizeZeroizeInst)
  := ⟨⟩

theorem
  tls_vec.TlsSliceU8.tls_serialized_length.closure.Insts.CoreOpsFunctionFnMutPairUsizeShared1TUsize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  core.ops.function.FnMut.Lawful
    (tls_vec.TlsSliceU8.tls_serialized_length.closure T) (Std.Usize × T)
    Std.Usize
    (tls_vec.TlsSliceU8.tls_serialized_length.closure.Insts.CoreOpsFunctionFnMutPairUsizeShared1TUsize
    SizeInst)
  := ⟨⟩

theorem
  tls_vec.TlsSliceU16.tls_serialized_length.closure.Insts.CoreOpsFunctionFnMutPairUsizeShared1TUsize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  core.ops.function.FnMut.Lawful
    (tls_vec.TlsSliceU16.tls_serialized_length.closure T) (Std.Usize × T)
    Std.Usize
    (tls_vec.TlsSliceU16.tls_serialized_length.closure.Insts.CoreOpsFunctionFnMutPairUsizeShared1TUsize
    SizeInst)
  := ⟨⟩

theorem
  tls_vec.TlsSliceU24.tls_serialized_length.closure.Insts.CoreOpsFunctionFnMutPairUsizeShared1TUsize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  core.ops.function.FnMut.Lawful
    (tls_vec.TlsSliceU24.tls_serialized_length.closure T) (Std.Usize × T)
    Std.Usize
    (tls_vec.TlsSliceU24.tls_serialized_length.closure.Insts.CoreOpsFunctionFnMutPairUsizeShared1TUsize
    SizeInst)
  := ⟨⟩

theorem
  tls_vec.TlsSliceU32.tls_serialized_length.closure.Insts.CoreOpsFunctionFnMutPairUsizeShared1TUsize.Lawful
  {T : Type _} (SizeInst : Size T) (SizeInstLawful : Size.Lawful T SizeInst) :
  core.ops.function.FnMut.Lawful
    (tls_vec.TlsSliceU32.tls_serialized_length.closure T) (Std.Usize × T)
    Std.Usize
    (tls_vec.TlsSliceU32.tls_serialized_length.closure.Insts.CoreOpsFunctionFnMutPairUsizeShared1TUsize
    SizeInst)
  := ⟨⟩

/-! ### core.hash.Hash -/

theorem quic_vec.VLBytes.Insts.CoreHashHash.Lawful :
  core.hash.Hash.Lawful quic_vec.VLBytes quic_vec.VLBytes.Insts.CoreHashHash
  := ⟨⟩

theorem quic_vec.VLByteVec.Insts.CoreHashHash.Lawful :
  core.hash.Hash.Lawful quic_vec.VLByteVec
    quic_vec.VLByteVec.Insts.CoreHashHash
  := ⟨⟩

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.CoreHashHash.Lawful :
  core.hash.Hash.Lawful quic_vec.secret_bytes.SecretVLBytes
    quic_vec.secret_bytes.SecretVLBytes.Insts.CoreHashHash
  := ⟨⟩

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreHashHash.Lawful :
  core.hash.Hash.Lawful quic_vec.secret_byte_vec.SecretVLByteVec
    quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreHashHash
  := ⟨⟩

theorem tls_vec.TlsVecU8.Insts.CoreHashHash.Lawful
  {T : Type _} (corehashHashInst : core.hash.Hash T)
  (corehashHashInstLawful : core.hash.Hash.Lawful T corehashHashInst) :
  core.hash.Hash.Lawful (tls_vec.TlsVecU8 T)
    (tls_vec.TlsVecU8.Insts.CoreHashHash corehashHashInst)
  := ⟨⟩

theorem tls_vec.TlsVecU16.Insts.CoreHashHash.Lawful
  {T : Type _} (corehashHashInst : core.hash.Hash T)
  (corehashHashInstLawful : core.hash.Hash.Lawful T corehashHashInst) :
  core.hash.Hash.Lawful (tls_vec.TlsVecU16 T)
    (tls_vec.TlsVecU16.Insts.CoreHashHash corehashHashInst)
  := ⟨⟩

theorem tls_vec.TlsVecU24.Insts.CoreHashHash.Lawful
  {T : Type _} (corehashHashInst : core.hash.Hash T)
  (corehashHashInstLawful : core.hash.Hash.Lawful T corehashHashInst) :
  core.hash.Hash.Lawful (tls_vec.TlsVecU24 T)
    (tls_vec.TlsVecU24.Insts.CoreHashHash corehashHashInst)
  := ⟨⟩

theorem tls_vec.TlsVecU32.Insts.CoreHashHash.Lawful
  {T : Type _} (corehashHashInst : core.hash.Hash T)
  (corehashHashInstLawful : core.hash.Hash.Lawful T corehashHashInst) :
  core.hash.Hash.Lawful (tls_vec.TlsVecU32 T)
    (tls_vec.TlsVecU32.Insts.CoreHashHash corehashHashInst)
  := ⟨⟩

theorem tls_vec.TlsByteVecU8.Insts.CoreHashHash.Lawful :
  core.hash.Hash.Lawful tls_vec.TlsByteVecU8
    tls_vec.TlsByteVecU8.Insts.CoreHashHash
  := ⟨⟩

theorem tls_vec.TlsByteVecU16.Insts.CoreHashHash.Lawful :
  core.hash.Hash.Lawful tls_vec.TlsByteVecU16
    tls_vec.TlsByteVecU16.Insts.CoreHashHash
  := ⟨⟩

theorem tls_vec.TlsByteVecU24.Insts.CoreHashHash.Lawful :
  core.hash.Hash.Lawful tls_vec.TlsByteVecU24
    tls_vec.TlsByteVecU24.Insts.CoreHashHash
  := ⟨⟩

theorem tls_vec.TlsByteVecU32.Insts.CoreHashHash.Lawful :
  core.hash.Hash.Lawful tls_vec.TlsByteVecU32
    tls_vec.TlsByteVecU32.Insts.CoreHashHash
  := ⟨⟩

theorem tls_vec.SecretTlsVecU8.Insts.CoreHashHash.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corehashHashInst :
  core.hash.Hash T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corehashHashInstLawful : core.hash.Hash.Lawful T corehashHashInst) :
  core.hash.Hash.Lawful (tls_vec.SecretTlsVecU8 T)
    (tls_vec.SecretTlsVecU8.Insts.CoreHashHash zeroizeZeroizeInst
    corehashHashInst)
  := ⟨⟩

theorem tls_vec.SecretTlsVecU16.Insts.CoreHashHash.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corehashHashInst :
  core.hash.Hash T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corehashHashInstLawful : core.hash.Hash.Lawful T corehashHashInst) :
  core.hash.Hash.Lawful (tls_vec.SecretTlsVecU16 T)
    (tls_vec.SecretTlsVecU16.Insts.CoreHashHash zeroizeZeroizeInst
    corehashHashInst)
  := ⟨⟩

theorem tls_vec.SecretTlsVecU24.Insts.CoreHashHash.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corehashHashInst :
  core.hash.Hash T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corehashHashInstLawful : core.hash.Hash.Lawful T corehashHashInst) :
  core.hash.Hash.Lawful (tls_vec.SecretTlsVecU24 T)
    (tls_vec.SecretTlsVecU24.Insts.CoreHashHash zeroizeZeroizeInst
    corehashHashInst)
  := ⟨⟩

theorem tls_vec.SecretTlsVecU32.Insts.CoreHashHash.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T) (corehashHashInst :
  core.hash.Hash T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst)
  (corehashHashInstLawful : core.hash.Hash.Lawful T corehashHashInst) :
  core.hash.Hash.Lawful (tls_vec.SecretTlsVecU32 T)
    (tls_vec.SecretTlsVecU32.Insts.CoreHashHash zeroizeZeroizeInst
    corehashHashInst)
  := ⟨⟩

theorem varint.TlsVarInt.Insts.CoreHashHash.Lawful :
  core.hash.Hash.Lawful varint.TlsVarInt varint.TlsVarInt.Insts.CoreHashHash
  := ⟨⟩

/-! ### core.cmp.PartialOrd -/

theorem quic_vec.VLBytes.Insts.CoreCmpPartialOrdVLBytes.Lawful :
  core.cmp.PartialOrd.Lawful quic_vec.VLBytes quic_vec.VLBytes
    quic_vec.VLBytes.Insts.CoreCmpPartialOrdVLBytes
  := ⟨⟩

theorem quic_vec.VLByteVec.Insts.CoreCmpPartialOrdVLByteVec.Lawful :
  core.cmp.PartialOrd.Lawful quic_vec.VLByteVec quic_vec.VLByteVec
    quic_vec.VLByteVec.Insts.CoreCmpPartialOrdVLByteVec
  := ⟨⟩

theorem
  quic_vec.secret_bytes.SecretVLBytes.Insts.CoreCmpPartialOrdSecretVLBytes.Lawful :
  core.cmp.PartialOrd.Lawful quic_vec.secret_bytes.SecretVLBytes
    quic_vec.secret_bytes.SecretVLBytes
    quic_vec.secret_bytes.SecretVLBytes.Insts.CoreCmpPartialOrdSecretVLBytes
  := ⟨⟩

theorem
  quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreCmpPartialOrdSecretVLByteVec.Lawful :
  core.cmp.PartialOrd.Lawful quic_vec.secret_byte_vec.SecretVLByteVec
    quic_vec.secret_byte_vec.SecretVLByteVec
    quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreCmpPartialOrdSecretVLByteVec
  := ⟨⟩

theorem varint.TlsVarInt.Insts.CoreCmpPartialOrdTlsVarInt.Lawful :
  core.cmp.PartialOrd.Lawful varint.TlsVarInt varint.TlsVarInt
    varint.TlsVarInt.Insts.CoreCmpPartialOrdTlsVarInt
  := ⟨⟩

/-! ### core.cmp.Ord -/

theorem quic_vec.VLBytes.Insts.CoreCmpOrd.Lawful :
  core.cmp.Ord.Lawful quic_vec.VLBytes quic_vec.VLBytes.Insts.CoreCmpOrd
  := ⟨⟩

theorem quic_vec.VLByteVec.Insts.CoreCmpOrd.Lawful :
  core.cmp.Ord.Lawful quic_vec.VLByteVec quic_vec.VLByteVec.Insts.CoreCmpOrd
  := ⟨⟩

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.CoreCmpOrd.Lawful :
  core.cmp.Ord.Lawful quic_vec.secret_bytes.SecretVLBytes
    quic_vec.secret_bytes.SecretVLBytes.Insts.CoreCmpOrd
  := ⟨⟩

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreCmpOrd.Lawful :
  core.cmp.Ord.Lawful quic_vec.secret_byte_vec.SecretVLByteVec
    quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreCmpOrd
  := ⟨⟩

theorem varint.TlsVarInt.Insts.CoreCmpOrd.Lawful :
  core.cmp.Ord.Lawful varint.TlsVarInt varint.TlsVarInt.Insts.CoreCmpOrd
  := ⟨⟩

/-! ### core.convert.AsRef -/

theorem quic_vec.VLBytes.Insts.CoreConvertAsRefSliceU8.Lawful :
  core.convert.AsRef.Lawful quic_vec.VLBytes (Slice Std.U8)
    quic_vec.VLBytes.Insts.CoreConvertAsRefSliceU8
  := {
  as_ref_spec := by pf_only_combine quic_vec.VLBytes.Insts.CoreConvertAsRefSliceU8.as_ref_spec.panic_freedom
}

theorem quic_vec.VLByteVec.Insts.CoreConvertAsRefSliceU8.Lawful :
  core.convert.AsRef.Lawful quic_vec.VLByteVec (Slice Std.U8)
    quic_vec.VLByteVec.Insts.CoreConvertAsRefSliceU8
  := {
  as_ref_spec := by pf_only_combine quic_vec.VLByteVec.Insts.CoreConvertAsRefSliceU8.as_ref_spec.panic_freedom
}

theorem
  quic_vec.secret_bytes.SecretVLBytes.Insts.CoreConvertAsRefSliceU8.Lawful :
  core.convert.AsRef.Lawful quic_vec.secret_bytes.SecretVLBytes (Slice Std.U8)
    quic_vec.secret_bytes.SecretVLBytes.Insts.CoreConvertAsRefSliceU8
  := {
  as_ref_spec := by pf_only_combine quic_vec.secret_bytes.SecretVLBytes.Insts.CoreConvertAsRefSliceU8.as_ref_spec.panic_freedom
}

theorem
  quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreConvertAsRefSliceU8.Lawful :
  core.convert.AsRef.Lawful quic_vec.secret_byte_vec.SecretVLByteVec (Slice
    Std.U8)
    quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreConvertAsRefSliceU8
  := {
  as_ref_spec := by pf_only_combine quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreConvertAsRefSliceU8.as_ref_spec.panic_freedom
}

/-! ### zeroize.Zeroize -/

theorem quic_vec.VLBytes.Insts.ZeroizeZeroize.Lawful :
  zeroize.Zeroize.Lawful quic_vec.VLBytes quic_vec.VLBytes.Insts.ZeroizeZeroize
  := ⟨⟩

theorem quic_vec.VLByteVec.Insts.ZeroizeZeroize.Lawful :
  zeroize.Zeroize.Lawful quic_vec.VLByteVec
    quic_vec.VLByteVec.Insts.ZeroizeZeroize
  := ⟨⟩

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.ZeroizeZeroize.Lawful :
  zeroize.Zeroize.Lawful quic_vec.secret_bytes.SecretVLBytes
    quic_vec.secret_bytes.SecretVLBytes.Insts.ZeroizeZeroize
  := ⟨⟩

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.ZeroizeZeroize.Lawful :
  zeroize.Zeroize.Lawful quic_vec.secret_byte_vec.SecretVLByteVec
    quic_vec.secret_byte_vec.SecretVLByteVec.Insts.ZeroizeZeroize
  := ⟨⟩

theorem tls_vec.SecretTlsVecU8.Insts.ZeroizeZeroize.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  zeroize.Zeroize.Lawful (tls_vec.SecretTlsVecU8 T)
    (tls_vec.SecretTlsVecU8.Insts.ZeroizeZeroize zeroizeZeroizeInst)
  := ⟨⟩

theorem tls_vec.SecretTlsVecU16.Insts.ZeroizeZeroize.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  zeroize.Zeroize.Lawful (tls_vec.SecretTlsVecU16 T)
    (tls_vec.SecretTlsVecU16.Insts.ZeroizeZeroize zeroizeZeroizeInst)
  := ⟨⟩

theorem tls_vec.SecretTlsVecU24.Insts.ZeroizeZeroize.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  zeroize.Zeroize.Lawful (tls_vec.SecretTlsVecU24 T)
    (tls_vec.SecretTlsVecU24.Insts.ZeroizeZeroize zeroizeZeroizeInst)
  := ⟨⟩

theorem tls_vec.SecretTlsVecU32.Insts.ZeroizeZeroize.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  zeroize.Zeroize.Lawful (tls_vec.SecretTlsVecU32 T)
    (tls_vec.SecretTlsVecU32.Insts.ZeroizeZeroize zeroizeZeroizeInst)
  := ⟨⟩

/-! ### core.ops.drop.Drop -/

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.CoreOpsDropDrop.Lawful :
  core.ops.drop.Drop.Lawful quic_vec.secret_bytes.SecretVLBytes
    quic_vec.secret_bytes.SecretVLBytes.Insts.CoreOpsDropDrop
  := ⟨⟩

theorem quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreOpsDropDrop.Lawful :
  core.ops.drop.Drop.Lawful quic_vec.secret_byte_vec.SecretVLByteVec
    quic_vec.secret_byte_vec.SecretVLByteVec.Insts.CoreOpsDropDrop
  := ⟨⟩

theorem tls_vec.SecretTlsVecU8.Insts.CoreOpsDropDrop.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.ops.drop.Drop.Lawful (tls_vec.SecretTlsVecU8 T)
    (tls_vec.SecretTlsVecU8.Insts.CoreOpsDropDrop zeroizeZeroizeInst)
  := ⟨⟩

theorem tls_vec.SecretTlsVecU16.Insts.CoreOpsDropDrop.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.ops.drop.Drop.Lawful (tls_vec.SecretTlsVecU16 T)
    (tls_vec.SecretTlsVecU16.Insts.CoreOpsDropDrop zeroizeZeroizeInst)
  := ⟨⟩

theorem tls_vec.SecretTlsVecU24.Insts.CoreOpsDropDrop.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.ops.drop.Drop.Lawful (tls_vec.SecretTlsVecU24 T)
    (tls_vec.SecretTlsVecU24.Insts.CoreOpsDropDrop zeroizeZeroizeInst)
  := ⟨⟩

theorem tls_vec.SecretTlsVecU32.Insts.CoreOpsDropDrop.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.ops.drop.Drop.Lawful (tls_vec.SecretTlsVecU32 T)
    (tls_vec.SecretTlsVecU32.Insts.CoreOpsDropDrop zeroizeZeroizeInst)
  := ⟨⟩

/-! ### zeroize.ZeroizeOnDrop -/

theorem quic_vec.secret_bytes.SecretVLBytes.Insts.ZeroizeZeroizeOnDrop.Lawful :
  zeroize.ZeroizeOnDrop.Lawful quic_vec.secret_bytes.SecretVLBytes
    quic_vec.secret_bytes.SecretVLBytes.Insts.ZeroizeZeroizeOnDrop
  := ⟨⟩

theorem
  quic_vec.secret_byte_vec.SecretVLByteVec.Insts.ZeroizeZeroizeOnDrop.Lawful :
  zeroize.ZeroizeOnDrop.Lawful quic_vec.secret_byte_vec.SecretVLByteVec
    quic_vec.secret_byte_vec.SecretVLByteVec.Insts.ZeroizeZeroizeOnDrop
  := ⟨⟩

/-! ### spec.RoundTrip -/

theorem U8.Insts.Tls_codecSpecRoundTrip.Lawful :
  spec.RoundTrip.Lawful Std.U8 U8.Insts.Tls_codecSpecRoundTrip
  := {
  SerializeBytesInstLawful := by lawful_parent U8.Insts.Tls_codecSerializeBytes.Lawful
  DeserializeBytesInstLawful := by lawful_parent U8.Insts.Tls_codecDeserializeBytes.Lawful
  corecmpPartialEqInstLawful := by lawful_parent core.U8.Insts.CoreCmpPartialEqU8.Lawful
  round_trip_spec := by pf_fc_combine U8.Insts.Tls_codecSpecRoundTrip.round_trip_spec.panic_freedom U8.Insts.Tls_codecSpecRoundTrip.round_trip_spec.functional_correctness
}

theorem U16.Insts.Tls_codecSpecRoundTrip.Lawful :
  spec.RoundTrip.Lawful Std.U16 U16.Insts.Tls_codecSpecRoundTrip
  := {
  SerializeBytesInstLawful := by lawful_parent U16.Insts.Tls_codecSerializeBytes.Lawful
  DeserializeBytesInstLawful := by lawful_parent U16.Insts.Tls_codecDeserializeBytes.Lawful
  corecmpPartialEqInstLawful := by lawful_parent core.U16.Insts.CoreCmpPartialEqU16.Lawful
  round_trip_spec := by pf_fc_combine U16.Insts.Tls_codecSpecRoundTrip.round_trip_spec.panic_freedom U16.Insts.Tls_codecSpecRoundTrip.round_trip_spec.functional_correctness
}

theorem U32.Insts.Tls_codecSpecRoundTrip.Lawful :
  spec.RoundTrip.Lawful Std.U32 U32.Insts.Tls_codecSpecRoundTrip
  := {
  SerializeBytesInstLawful := by lawful_parent U32.Insts.Tls_codecSerializeBytes.Lawful
  DeserializeBytesInstLawful := by lawful_parent U32.Insts.Tls_codecDeserializeBytes.Lawful
  corecmpPartialEqInstLawful := by lawful_parent core.U32.Insts.CoreCmpPartialEqU32.Lawful
  round_trip_spec := by pf_fc_combine U32.Insts.Tls_codecSpecRoundTrip.round_trip_spec.panic_freedom U32.Insts.Tls_codecSpecRoundTrip.round_trip_spec.functional_correctness
}

theorem U64.Insts.Tls_codecSpecRoundTrip.Lawful :
  spec.RoundTrip.Lawful Std.U64 U64.Insts.Tls_codecSpecRoundTrip
  := {
  SerializeBytesInstLawful := by lawful_parent U64.Insts.Tls_codecSerializeBytes.Lawful
  DeserializeBytesInstLawful := by lawful_parent U64.Insts.Tls_codecDeserializeBytes.Lawful
  corecmpPartialEqInstLawful := by lawful_parent core.U64.Insts.CoreCmpPartialEqU64.Lawful
  round_trip_spec := by pf_fc_combine U64.Insts.Tls_codecSpecRoundTrip.round_trip_spec.panic_freedom U64.Insts.Tls_codecSpecRoundTrip.round_trip_spec.functional_correctness
}

theorem U24.Insts.Tls_codecSpecRoundTrip.Lawful :
  spec.RoundTrip.Lawful U24 U24.Insts.Tls_codecSpecRoundTrip
  := {
  SerializeBytesInstLawful := by lawful_parent U24.Insts.Tls_codecSerializeBytes.Lawful
  DeserializeBytesInstLawful := by lawful_parent U24.Insts.Tls_codecDeserializeBytes.Lawful
  corecmpPartialEqInstLawful := by lawful_parent U24.Insts.CoreCmpPartialEqU24.Lawful
  round_trip_spec := by pf_fc_combine U24.Insts.Tls_codecSpecRoundTrip.round_trip_spec.panic_freedom U24.Insts.Tls_codecSpecRoundTrip.round_trip_spec.functional_correctness
}

theorem ArrayU84.Insts.Tls_codecSpecRoundTrip.Lawful :
  spec.RoundTrip.Lawful (Array Std.U8 4#usize)
    ArrayU84.Insts.Tls_codecSpecRoundTrip
  := {
  SerializeBytesInstLawful := by lawful_parent ArrayU8LEN.Insts.Tls_codecSerializeBytes.Lawful
  DeserializeBytesInstLawful := by lawful_parent ArrayU8LEN.Insts.Tls_codecDeserializeBytes.Lawful
  corecmpPartialEqInstLawful := by lawful_parent core.Array.Insts.CoreCmpPartialEqArray.Lawful
  round_trip_spec := by pf_fc_combine ArrayU84.Insts.Tls_codecSpecRoundTrip.round_trip_spec.panic_freedom ArrayU84.Insts.Tls_codecSpecRoundTrip.round_trip_spec.functional_correctness
}

theorem core.option.Option.Insts.Tls_codecSpecRoundTrip.Lawful
  {T : Type _} (RoundTripInst : spec.RoundTrip T)
  (RoundTripInstLawful : spec.RoundTrip.Lawful T RoundTripInst) :
  spec.RoundTrip.Lawful (core.option.Option T)
    (core.option.Option.Insts.Tls_codecSpecRoundTrip RoundTripInst)
  := {
  SerializeBytesInstLawful := by lawful_parent core.option.Option.Insts.Tls_codecSerializeBytes.Lawful
  DeserializeBytesInstLawful := by lawful_parent core.option.Option.Insts.Tls_codecDeserializeBytes.Lawful
  corecmpPartialEqInstLawful := by lawful_parent core.option.Option.Insts.CoreCmpPartialEqOption.Lawful
  round_trip_spec := by pf_fc_combine core.option.Option.Insts.Tls_codecSpecRoundTrip.round_trip_spec.panic_freedom core.option.Option.Insts.Tls_codecSpecRoundTrip.round_trip_spec.functional_correctness
}

theorem varint.TlsVarInt.Insts.Tls_codecSpecRoundTrip.Lawful :
  spec.RoundTrip.Lawful varint.TlsVarInt
    varint.TlsVarInt.Insts.Tls_codecSpecRoundTrip
  := {
  SerializeBytesInstLawful := by lawful_parent varint.TlsVarInt.Insts.Tls_codecSerializeBytes.Lawful
  DeserializeBytesInstLawful := by lawful_parent varint.TlsVarInt.Insts.Tls_codecDeserializeBytes.Lawful
  corecmpPartialEqInstLawful := by lawful_parent varint.TlsVarInt.Insts.CoreCmpPartialEqTlsVarInt.Lawful
  round_trip_spec := by pf_fc_combine varint.TlsVarInt.Insts.Tls_codecSpecRoundTrip.round_trip_spec.panic_freedom varint.TlsVarInt.Insts.Tls_codecSpecRoundTrip.round_trip_spec.functional_correctness
}

theorem quic_vec.VLBytes.Insts.Tls_codecSpecRoundTrip.Lawful :
  spec.RoundTrip.Lawful quic_vec.VLBytes
    quic_vec.VLBytes.Insts.Tls_codecSpecRoundTrip
  := {
  SerializeBytesInstLawful := by lawful_parent quic_vec.VLBytes.Insts.Tls_codecSerializeBytes.Lawful
  DeserializeBytesInstLawful := by lawful_parent quic_vec.VLBytes.Insts.Tls_codecDeserializeBytes.Lawful
  corecmpPartialEqInstLawful := by lawful_parent quic_vec.VLBytes.Insts.CoreCmpPartialEqVLBytes.Lawful
  round_trip_spec := by pf_fc_combine quic_vec.VLBytes.Insts.Tls_codecSpecRoundTrip.round_trip_spec.panic_freedom quic_vec.VLBytes.Insts.Tls_codecSpecRoundTrip.round_trip_spec.functional_correctness
}

theorem tls_vec.TlsByteVecU8.Insts.Tls_codecSpecRoundTrip.Lawful :
  spec.RoundTrip.Lawful tls_vec.TlsByteVecU8
    tls_vec.TlsByteVecU8.Insts.Tls_codecSpecRoundTrip
  := {
  SerializeBytesInstLawful := by lawful_parent tls_vec.TlsByteVecU8.Insts.Tls_codecSerializeBytes.Lawful
  DeserializeBytesInstLawful := by lawful_parent tls_vec.TlsByteVecU8.Insts.Tls_codecDeserializeBytes.Lawful
  corecmpPartialEqInstLawful := by lawful_parent tls_vec.TlsByteVecU8.Insts.CoreCmpPartialEqTlsByteVecU8.Lawful
  round_trip_spec := by pf_fc_combine tls_vec.TlsByteVecU8.Insts.Tls_codecSpecRoundTrip.round_trip_spec.panic_freedom tls_vec.TlsByteVecU8.Insts.Tls_codecSpecRoundTrip.round_trip_spec.functional_correctness
}

theorem tls_vec.TlsByteVecU16.Insts.Tls_codecSpecRoundTrip.Lawful :
  spec.RoundTrip.Lawful tls_vec.TlsByteVecU16
    tls_vec.TlsByteVecU16.Insts.Tls_codecSpecRoundTrip
  := {
  SerializeBytesInstLawful := by lawful_parent tls_vec.TlsByteVecU16.Insts.Tls_codecSerializeBytes.Lawful
  DeserializeBytesInstLawful := by lawful_parent tls_vec.TlsByteVecU16.Insts.Tls_codecDeserializeBytes.Lawful
  corecmpPartialEqInstLawful := by lawful_parent tls_vec.TlsByteVecU16.Insts.CoreCmpPartialEqTlsByteVecU16.Lawful
  round_trip_spec := by pf_fc_combine tls_vec.TlsByteVecU16.Insts.Tls_codecSpecRoundTrip.round_trip_spec.panic_freedom tls_vec.TlsByteVecU16.Insts.Tls_codecSpecRoundTrip.round_trip_spec.functional_correctness
}

theorem tls_vec.TlsByteVecU24.Insts.Tls_codecSpecRoundTrip.Lawful :
  spec.RoundTrip.Lawful tls_vec.TlsByteVecU24
    tls_vec.TlsByteVecU24.Insts.Tls_codecSpecRoundTrip
  := {
  SerializeBytesInstLawful := by lawful_parent tls_vec.TlsByteVecU24.Insts.Tls_codecSerializeBytes.Lawful
  DeserializeBytesInstLawful := by lawful_parent tls_vec.TlsByteVecU24.Insts.Tls_codecDeserializeBytes.Lawful
  corecmpPartialEqInstLawful := by lawful_parent tls_vec.TlsByteVecU24.Insts.CoreCmpPartialEqTlsByteVecU24.Lawful
  round_trip_spec := by pf_fc_combine tls_vec.TlsByteVecU24.Insts.Tls_codecSpecRoundTrip.round_trip_spec.panic_freedom tls_vec.TlsByteVecU24.Insts.Tls_codecSpecRoundTrip.round_trip_spec.functional_correctness
}

theorem tls_vec.TlsByteVecU32.Insts.Tls_codecSpecRoundTrip.Lawful :
  spec.RoundTrip.Lawful tls_vec.TlsByteVecU32
    tls_vec.TlsByteVecU32.Insts.Tls_codecSpecRoundTrip
  := {
  SerializeBytesInstLawful := by lawful_parent tls_vec.TlsByteVecU32.Insts.Tls_codecSerializeBytes.Lawful
  DeserializeBytesInstLawful := by lawful_parent tls_vec.TlsByteVecU32.Insts.Tls_codecDeserializeBytes.Lawful
  corecmpPartialEqInstLawful := by lawful_parent tls_vec.TlsByteVecU32.Insts.CoreCmpPartialEqTlsByteVecU32.Lawful
  round_trip_spec := by pf_fc_combine tls_vec.TlsByteVecU32.Insts.Tls_codecSpecRoundTrip.round_trip_spec.panic_freedom tls_vec.TlsByteVecU32.Insts.Tls_codecSpecRoundTrip.round_trip_spec.functional_correctness
}

theorem alloc.string.String.Insts.Tls_codecSpecRoundTrip.Lawful :
  spec.RoundTrip.Lawful alloc.string.String
    alloc.string.String.Insts.Tls_codecSpecRoundTrip
  := {
  SerializeBytesInstLawful := by lawful_parent alloc.string.String.Insts.Tls_codecSerializeBytes.Lawful
  DeserializeBytesInstLawful := by lawful_parent alloc.string.String.Insts.Tls_codecDeserializeBytes.Lawful
  corecmpPartialEqInstLawful := by lawful_parent alloc.string.String.Insts.CoreCmpPartialEqString.Lawful
  round_trip_spec := by pf_fc_combine alloc.string.String.Insts.Tls_codecSpecRoundTrip.round_trip_spec.panic_freedom alloc.string.String.Insts.Tls_codecSpecRoundTrip.round_trip_spec.functional_correctness
}

theorem alloc.vec.Vec.Insts.Tls_codecSpecRoundTrip.Lawful
  {T : Type _} (NonEmptyInst : spec.NonEmpty T)
  (NonEmptyInstLawful : spec.NonEmpty.Lawful T NonEmptyInst) :
  spec.RoundTrip.Lawful (alloc.vec.Vec T)
    (alloc.vec.Vec.Insts.Tls_codecSpecRoundTrip NonEmptyInst)
  := {
  SerializeBytesInstLawful := by lawful_parent alloc.vec.Vec.Insts.Tls_codecSerializeBytes.Lawful
  DeserializeBytesInstLawful := by lawful_parent alloc.vec.Vec.Insts.Tls_codecDeserializeBytes.Lawful
  corecmpPartialEqInstLawful := by lawful_parent alloc.vec.Vec.Insts.CoreCmpPartialEqVec.Lawful
  round_trip_spec := by pf_fc_combine alloc.vec.Vec.Insts.Tls_codecSpecRoundTrip.round_trip_spec.panic_freedom alloc.vec.Vec.Insts.Tls_codecSpecRoundTrip.round_trip_spec.functional_correctness
}

/-! ### spec.NonEmpty -/

theorem U8.Insts.Tls_codecSpecNonEmpty.Lawful :
  spec.NonEmpty.Lawful Std.U8 U8.Insts.Tls_codecSpecNonEmpty
  := {
  RoundTripInstLawful := by lawful_parent U8.Insts.Tls_codecSpecRoundTrip.Lawful
  nonempty_spec := by pf_fc_combine U8.Insts.Tls_codecSpecNonEmpty.nonempty_spec.panic_freedom U8.Insts.Tls_codecSpecNonEmpty.nonempty_spec.functional_correctness
}

theorem U16.Insts.Tls_codecSpecNonEmpty.Lawful :
  spec.NonEmpty.Lawful Std.U16 U16.Insts.Tls_codecSpecNonEmpty
  := {
  RoundTripInstLawful := by lawful_parent U16.Insts.Tls_codecSpecRoundTrip.Lawful
  nonempty_spec := by pf_fc_combine U16.Insts.Tls_codecSpecNonEmpty.nonempty_spec.panic_freedom U16.Insts.Tls_codecSpecNonEmpty.nonempty_spec.functional_correctness
}

theorem U32.Insts.Tls_codecSpecNonEmpty.Lawful :
  spec.NonEmpty.Lawful Std.U32 U32.Insts.Tls_codecSpecNonEmpty
  := {
  RoundTripInstLawful := by lawful_parent U32.Insts.Tls_codecSpecRoundTrip.Lawful
  nonempty_spec := by pf_fc_combine U32.Insts.Tls_codecSpecNonEmpty.nonempty_spec.panic_freedom U32.Insts.Tls_codecSpecNonEmpty.nonempty_spec.functional_correctness
}

theorem U64.Insts.Tls_codecSpecNonEmpty.Lawful :
  spec.NonEmpty.Lawful Std.U64 U64.Insts.Tls_codecSpecNonEmpty
  := {
  RoundTripInstLawful := by lawful_parent U64.Insts.Tls_codecSpecRoundTrip.Lawful
  nonempty_spec := by pf_fc_combine U64.Insts.Tls_codecSpecNonEmpty.nonempty_spec.panic_freedom U64.Insts.Tls_codecSpecNonEmpty.nonempty_spec.functional_correctness
}

theorem U24.Insts.Tls_codecSpecNonEmpty.Lawful :
  spec.NonEmpty.Lawful U24 U24.Insts.Tls_codecSpecNonEmpty
  := {
  RoundTripInstLawful := by lawful_parent U24.Insts.Tls_codecSpecRoundTrip.Lawful
  nonempty_spec := by pf_fc_combine U24.Insts.Tls_codecSpecNonEmpty.nonempty_spec.panic_freedom U24.Insts.Tls_codecSpecNonEmpty.nonempty_spec.functional_correctness
}

theorem ArrayU84.Insts.Tls_codecSpecNonEmpty.Lawful :
  spec.NonEmpty.Lawful (Array Std.U8 4#usize)
    ArrayU84.Insts.Tls_codecSpecNonEmpty
  := {
  RoundTripInstLawful := by lawful_parent ArrayU84.Insts.Tls_codecSpecRoundTrip.Lawful
  nonempty_spec := by pf_fc_combine ArrayU84.Insts.Tls_codecSpecNonEmpty.nonempty_spec.panic_freedom ArrayU84.Insts.Tls_codecSpecNonEmpty.nonempty_spec.functional_correctness
}

theorem core.option.Option.Insts.Tls_codecSpecNonEmpty.Lawful
  {T : Type _} (RoundTripInst1 : spec.RoundTrip T)
  (RoundTripInst1Lawful : spec.RoundTrip.Lawful T RoundTripInst1) :
  spec.NonEmpty.Lawful (core.option.Option T)
    (core.option.Option.Insts.Tls_codecSpecNonEmpty RoundTripInst1)
  := {
  RoundTripInstLawful := by lawful_parent core.option.Option.Insts.Tls_codecSpecRoundTrip.Lawful
  nonempty_spec := by pf_fc_combine core.option.Option.Insts.Tls_codecSpecNonEmpty.nonempty_spec.panic_freedom core.option.Option.Insts.Tls_codecSpecNonEmpty.nonempty_spec.functional_correctness
}

theorem varint.TlsVarInt.Insts.Tls_codecSpecNonEmpty.Lawful :
  spec.NonEmpty.Lawful varint.TlsVarInt
    varint.TlsVarInt.Insts.Tls_codecSpecNonEmpty
  := {
  RoundTripInstLawful := by lawful_parent varint.TlsVarInt.Insts.Tls_codecSpecRoundTrip.Lawful
  nonempty_spec := by pf_fc_combine varint.TlsVarInt.Insts.Tls_codecSpecNonEmpty.nonempty_spec.panic_freedom varint.TlsVarInt.Insts.Tls_codecSpecNonEmpty.nonempty_spec.functional_correctness
}

theorem quic_vec.VLBytes.Insts.Tls_codecSpecNonEmpty.Lawful :
  spec.NonEmpty.Lawful quic_vec.VLBytes
    quic_vec.VLBytes.Insts.Tls_codecSpecNonEmpty
  := {
  RoundTripInstLawful := by lawful_parent quic_vec.VLBytes.Insts.Tls_codecSpecRoundTrip.Lawful
  nonempty_spec := by pf_fc_combine quic_vec.VLBytes.Insts.Tls_codecSpecNonEmpty.nonempty_spec.panic_freedom quic_vec.VLBytes.Insts.Tls_codecSpecNonEmpty.nonempty_spec.functional_correctness
}

theorem tls_vec.TlsByteVecU8.Insts.Tls_codecSpecNonEmpty.Lawful :
  spec.NonEmpty.Lawful tls_vec.TlsByteVecU8
    tls_vec.TlsByteVecU8.Insts.Tls_codecSpecNonEmpty
  := {
  RoundTripInstLawful := by lawful_parent tls_vec.TlsByteVecU8.Insts.Tls_codecSpecRoundTrip.Lawful
  nonempty_spec := by pf_fc_combine tls_vec.TlsByteVecU8.Insts.Tls_codecSpecNonEmpty.nonempty_spec.panic_freedom tls_vec.TlsByteVecU8.Insts.Tls_codecSpecNonEmpty.nonempty_spec.functional_correctness
}

theorem tls_vec.TlsByteVecU16.Insts.Tls_codecSpecNonEmpty.Lawful :
  spec.NonEmpty.Lawful tls_vec.TlsByteVecU16
    tls_vec.TlsByteVecU16.Insts.Tls_codecSpecNonEmpty
  := {
  RoundTripInstLawful := by lawful_parent tls_vec.TlsByteVecU16.Insts.Tls_codecSpecRoundTrip.Lawful
  nonempty_spec := by pf_fc_combine tls_vec.TlsByteVecU16.Insts.Tls_codecSpecNonEmpty.nonempty_spec.panic_freedom tls_vec.TlsByteVecU16.Insts.Tls_codecSpecNonEmpty.nonempty_spec.functional_correctness
}

theorem tls_vec.TlsByteVecU24.Insts.Tls_codecSpecNonEmpty.Lawful :
  spec.NonEmpty.Lawful tls_vec.TlsByteVecU24
    tls_vec.TlsByteVecU24.Insts.Tls_codecSpecNonEmpty
  := {
  RoundTripInstLawful := by lawful_parent tls_vec.TlsByteVecU24.Insts.Tls_codecSpecRoundTrip.Lawful
  nonempty_spec := by pf_fc_combine tls_vec.TlsByteVecU24.Insts.Tls_codecSpecNonEmpty.nonempty_spec.panic_freedom tls_vec.TlsByteVecU24.Insts.Tls_codecSpecNonEmpty.nonempty_spec.functional_correctness
}

theorem tls_vec.TlsByteVecU32.Insts.Tls_codecSpecNonEmpty.Lawful :
  spec.NonEmpty.Lawful tls_vec.TlsByteVecU32
    tls_vec.TlsByteVecU32.Insts.Tls_codecSpecNonEmpty
  := {
  RoundTripInstLawful := by lawful_parent tls_vec.TlsByteVecU32.Insts.Tls_codecSpecRoundTrip.Lawful
  nonempty_spec := by pf_fc_combine tls_vec.TlsByteVecU32.Insts.Tls_codecSpecNonEmpty.nonempty_spec.panic_freedom tls_vec.TlsByteVecU32.Insts.Tls_codecSpecNonEmpty.nonempty_spec.functional_correctness
}

theorem alloc.string.String.Insts.Tls_codecSpecNonEmpty.Lawful :
  spec.NonEmpty.Lawful alloc.string.String
    alloc.string.String.Insts.Tls_codecSpecNonEmpty
  := {
  RoundTripInstLawful := by lawful_parent alloc.string.String.Insts.Tls_codecSpecRoundTrip.Lawful
  nonempty_spec := by pf_fc_combine alloc.string.String.Insts.Tls_codecSpecNonEmpty.nonempty_spec.panic_freedom alloc.string.String.Insts.Tls_codecSpecNonEmpty.nonempty_spec.functional_correctness
}

theorem alloc.vec.Vec.Insts.Tls_codecSpecNonEmpty.Lawful
  {T : Type _} (NonEmptyInst : spec.NonEmpty T)
  (NonEmptyInstLawful : spec.NonEmpty.Lawful T NonEmptyInst) :
  spec.NonEmpty.Lawful (alloc.vec.Vec T)
    (alloc.vec.Vec.Insts.Tls_codecSpecNonEmpty NonEmptyInst)
  := {
  RoundTripInstLawful := by lawful_parent alloc.vec.Vec.Insts.Tls_codecSpecRoundTrip.Lawful
  nonempty_spec := by pf_fc_combine alloc.vec.Vec.Insts.Tls_codecSpecNonEmpty.nonempty_spec.panic_freedom alloc.vec.Vec.Insts.Tls_codecSpecNonEmpty.nonempty_spec.functional_correctness
}

/-! ### spec.io.RoundTripStd -/

theorem U8.Insts.Tls_codecSpecIoRoundTripStd.Lawful :
  spec.io.RoundTripStd.Lawful Std.U8 U8.Insts.Tls_codecSpecIoRoundTripStd
  := {
  SerializeInstLawful := by lawful_parent U8.Insts.Tls_codecSerialize.Lawful
  DeserializeInstLawful := by lawful_parent U8.Insts.Tls_codecDeserialize.Lawful
  corecmpPartialEqInstLawful := by lawful_parent core.U8.Insts.CoreCmpPartialEqU8.Lawful
  round_trip_std_spec := by pf_fc_combine U8.Insts.Tls_codecSpecIoRoundTripStd.round_trip_std_spec.panic_freedom U8.Insts.Tls_codecSpecIoRoundTripStd.round_trip_std_spec.functional_correctness
  round_trip_exact_spec := by pf_fc_combine U8.Insts.Tls_codecSpecIoRoundTripStd.round_trip_exact_spec.panic_freedom U8.Insts.Tls_codecSpecIoRoundTripStd.round_trip_exact_spec.functional_correctness
}

theorem quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripStd.Lawful :
  spec.io.RoundTripStd.Lawful quic_vec.VLBytes
    quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripStd
  := {
  SerializeInstLawful := by lawful_parent quic_vec.VLBytes.Insts.Tls_codecSerialize.Lawful
  DeserializeInstLawful := by lawful_parent quic_vec.VLBytes.Insts.Tls_codecDeserialize.Lawful
  corecmpPartialEqInstLawful := by lawful_parent quic_vec.VLBytes.Insts.CoreCmpPartialEqVLBytes.Lawful
  round_trip_std_spec := by pf_fc_combine quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripStd.round_trip_std_spec.panic_freedom quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripStd.round_trip_std_spec.functional_correctness
  round_trip_exact_spec := by pf_fc_combine quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripStd.round_trip_exact_spec.panic_freedom quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripStd.round_trip_exact_spec.functional_correctness
}

theorem alloc.vec.Vec.Insts.Tls_codecSpecIoRoundTripStd.Lawful
  {T : Type _} (NonEmptyStdInst : spec.io.NonEmptyStd T) (corefmtDebugInst :
  core.fmt.Debug T)
  (NonEmptyStdInstLawful : spec.io.NonEmptyStd.Lawful T NonEmptyStdInst)
  (corefmtDebugInstLawful : core.fmt.Debug.Lawful T corefmtDebugInst) :
  spec.io.RoundTripStd.Lawful (alloc.vec.Vec T)
    (alloc.vec.Vec.Insts.Tls_codecSpecIoRoundTripStd NonEmptyStdInst
    corefmtDebugInst)
  := {
  SerializeInstLawful := by lawful_parent alloc.vec.Vec.Insts.Tls_codecSerialize.Lawful
  DeserializeInstLawful := by lawful_parent alloc.vec.Vec.Insts.Tls_codecDeserialize.Lawful
  corecmpPartialEqInstLawful := by lawful_parent alloc.vec.Vec.Insts.CoreCmpPartialEqVec.Lawful
  round_trip_std_spec := by pf_fc_combine alloc.vec.Vec.Insts.Tls_codecSpecIoRoundTripStd.round_trip_std_spec.panic_freedom alloc.vec.Vec.Insts.Tls_codecSpecIoRoundTripStd.round_trip_std_spec.functional_correctness
  round_trip_exact_spec := by pf_fc_combine alloc.vec.Vec.Insts.Tls_codecSpecIoRoundTripStd.round_trip_exact_spec.panic_freedom alloc.vec.Vec.Insts.Tls_codecSpecIoRoundTripStd.round_trip_exact_spec.functional_correctness
}

/-! ### spec.io.NonEmptyStd -/

theorem U8.Insts.Tls_codecSpecIoNonEmptyStd.Lawful :
  spec.io.NonEmptyStd.Lawful Std.U8 U8.Insts.Tls_codecSpecIoNonEmptyStd
  := {
  RoundTripStdInstLawful := by lawful_parent U8.Insts.Tls_codecSpecIoRoundTripStd.Lawful
  nonempty_std_spec := by pf_fc_combine U8.Insts.Tls_codecSpecIoNonEmptyStd.nonempty_std_spec.panic_freedom U8.Insts.Tls_codecSpecIoNonEmptyStd.nonempty_std_spec.functional_correctness
}

theorem quic_vec.VLBytes.Insts.Tls_codecSpecIoNonEmptyStd.Lawful :
  spec.io.NonEmptyStd.Lawful quic_vec.VLBytes
    quic_vec.VLBytes.Insts.Tls_codecSpecIoNonEmptyStd
  := {
  RoundTripStdInstLawful := by lawful_parent quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripStd.Lawful
  nonempty_std_spec := by pf_fc_combine quic_vec.VLBytes.Insts.Tls_codecSpecIoNonEmptyStd.nonempty_std_spec.panic_freedom quic_vec.VLBytes.Insts.Tls_codecSpecIoNonEmptyStd.nonempty_std_spec.functional_correctness
}

theorem alloc.vec.Vec.Insts.Tls_codecSpecIoNonEmptyStd.Lawful
  {T : Type _} (NonEmptyStdInst : spec.io.NonEmptyStd T) (corefmtDebugInst :
  core.fmt.Debug T)
  (NonEmptyStdInstLawful : spec.io.NonEmptyStd.Lawful T NonEmptyStdInst)
  (corefmtDebugInstLawful : core.fmt.Debug.Lawful T corefmtDebugInst) :
  spec.io.NonEmptyStd.Lawful (alloc.vec.Vec T)
    (alloc.vec.Vec.Insts.Tls_codecSpecIoNonEmptyStd NonEmptyStdInst
    corefmtDebugInst)
  := {
  RoundTripStdInstLawful := by lawful_parent alloc.vec.Vec.Insts.Tls_codecSpecIoRoundTripStd.Lawful
  nonempty_std_spec := by pf_fc_combine alloc.vec.Vec.Insts.Tls_codecSpecIoNonEmptyStd.nonempty_std_spec.panic_freedom alloc.vec.Vec.Insts.Tls_codecSpecIoNonEmptyStd.nonempty_std_spec.functional_correctness
}

/-! ### spec.io.SameBytes -/

theorem U8.Insts.Tls_codecSpecIoSameBytes.Lawful :
  spec.io.SameBytes.Lawful Std.U8 U8.Insts.Tls_codecSpecIoSameBytes
  := {
  SerializeInstLawful := by lawful_parent U8.Insts.Tls_codecSerialize.Lawful
  SerializeBytesInstLawful := by lawful_parent U8.Insts.Tls_codecSerializeBytes.Lawful
  same_bytes_spec := by pf_fc_combine U8.Insts.Tls_codecSpecIoSameBytes.same_bytes_spec.panic_freedom U8.Insts.Tls_codecSpecIoSameBytes.same_bytes_spec.functional_correctness
}

theorem quic_vec.VLBytes.Insts.Tls_codecSpecIoSameBytes.Lawful :
  spec.io.SameBytes.Lawful quic_vec.VLBytes
    quic_vec.VLBytes.Insts.Tls_codecSpecIoSameBytes
  := {
  SerializeInstLawful := by lawful_parent quic_vec.VLBytes.Insts.Tls_codecSerialize.Lawful
  SerializeBytesInstLawful := by lawful_parent quic_vec.VLBytes.Insts.Tls_codecSerializeBytes.Lawful
  same_bytes_spec := by pf_fc_combine quic_vec.VLBytes.Insts.Tls_codecSpecIoSameBytes.same_bytes_spec.panic_freedom quic_vec.VLBytes.Insts.Tls_codecSpecIoSameBytes.same_bytes_spec.functional_correctness
}

/-! ### spec.io.DecodersAgree -/

theorem U8.Insts.Tls_codecSpecIoDecodersAgree.Lawful :
  spec.io.DecodersAgree.Lawful Std.U8 U8.Insts.Tls_codecSpecIoDecodersAgree
  := {
  DeserializeInstLawful := by lawful_parent U8.Insts.Tls_codecDeserialize.Lawful
  DeserializeBytesInstLawful := by lawful_parent U8.Insts.Tls_codecDeserializeBytes.Lawful
  corecmpPartialEqInstLawful := by lawful_parent core.U8.Insts.CoreCmpPartialEqU8.Lawful
  decoders_agree_spec := by pf_fc_combine U8.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.panic_freedom U8.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.functional_correctness
  bytes_prefix_only_spec := by pf_fc_combine U8.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.panic_freedom U8.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.functional_correctness
}

theorem U16.Insts.Tls_codecSpecIoDecodersAgree.Lawful :
  spec.io.DecodersAgree.Lawful Std.U16 U16.Insts.Tls_codecSpecIoDecodersAgree
  := {
  DeserializeInstLawful := by lawful_parent U16.Insts.Tls_codecDeserialize.Lawful
  DeserializeBytesInstLawful := by lawful_parent U16.Insts.Tls_codecDeserializeBytes.Lawful
  corecmpPartialEqInstLawful := by lawful_parent core.U16.Insts.CoreCmpPartialEqU16.Lawful
  decoders_agree_spec := by pf_fc_combine U16.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.panic_freedom U16.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.functional_correctness
  bytes_prefix_only_spec := by pf_fc_combine U16.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.panic_freedom U16.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.functional_correctness
}

theorem U32.Insts.Tls_codecSpecIoDecodersAgree.Lawful :
  spec.io.DecodersAgree.Lawful Std.U32 U32.Insts.Tls_codecSpecIoDecodersAgree
  := {
  DeserializeInstLawful := by lawful_parent U32.Insts.Tls_codecDeserialize.Lawful
  DeserializeBytesInstLawful := by lawful_parent U32.Insts.Tls_codecDeserializeBytes.Lawful
  corecmpPartialEqInstLawful := by lawful_parent core.U32.Insts.CoreCmpPartialEqU32.Lawful
  decoders_agree_spec := by pf_fc_combine U32.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.panic_freedom U32.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.functional_correctness
  bytes_prefix_only_spec := by pf_fc_combine U32.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.panic_freedom U32.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.functional_correctness
}

theorem U64.Insts.Tls_codecSpecIoDecodersAgree.Lawful :
  spec.io.DecodersAgree.Lawful Std.U64 U64.Insts.Tls_codecSpecIoDecodersAgree
  := {
  DeserializeInstLawful := by lawful_parent U64.Insts.Tls_codecDeserialize.Lawful
  DeserializeBytesInstLawful := by lawful_parent U64.Insts.Tls_codecDeserializeBytes.Lawful
  corecmpPartialEqInstLawful := by lawful_parent core.U64.Insts.CoreCmpPartialEqU64.Lawful
  decoders_agree_spec := by pf_fc_combine U64.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.panic_freedom U64.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.functional_correctness
  bytes_prefix_only_spec := by pf_fc_combine U64.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.panic_freedom U64.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.functional_correctness
}

theorem ArrayU8LEN.Insts.Tls_codecSpecIoDecodersAgree.Lawful
  (LEN : Std.Usize) :
  spec.io.DecodersAgree.Lawful (Array Std.U8 LEN)
    (ArrayU8LEN.Insts.Tls_codecSpecIoDecodersAgree LEN)
  := {
  DeserializeInstLawful := by lawful_parent ArrayU8LEN.Insts.Tls_codecDeserialize.Lawful
  DeserializeBytesInstLawful := by lawful_parent ArrayU8LEN.Insts.Tls_codecDeserializeBytes.Lawful
  corecmpPartialEqInstLawful := by lawful_parent core.Array.Insts.CoreCmpPartialEqArray.Lawful
  decoders_agree_spec := by pf_fc_combine ArrayU8LEN.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.panic_freedom ArrayU8LEN.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.functional_correctness
  bytes_prefix_only_spec := by pf_fc_combine ArrayU8LEN.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.panic_freedom ArrayU8LEN.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.functional_correctness
}

theorem quic_vec.VLBytes.Insts.Tls_codecSpecIoDecodersAgree.Lawful :
  spec.io.DecodersAgree.Lawful quic_vec.VLBytes
    quic_vec.VLBytes.Insts.Tls_codecSpecIoDecodersAgree
  := {
  DeserializeInstLawful := by lawful_parent quic_vec.VLBytes.Insts.Tls_codecDeserialize.Lawful
  DeserializeBytesInstLawful := by lawful_parent quic_vec.VLBytes.Insts.Tls_codecDeserializeBytes.Lawful
  corecmpPartialEqInstLawful := by lawful_parent quic_vec.VLBytes.Insts.CoreCmpPartialEqVLBytes.Lawful
  decoders_agree_spec := by pf_fc_combine quic_vec.VLBytes.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.panic_freedom quic_vec.VLBytes.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.functional_correctness
  bytes_prefix_only_spec := by pf_fc_combine quic_vec.VLBytes.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.panic_freedom quic_vec.VLBytes.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.functional_correctness
}

theorem
  quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSpecIoDecodersAgree.Lawful :
  spec.io.DecodersAgree.Lawful quic_vec.secret_bytes.SecretVLBytes
    quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSpecIoDecodersAgree
  := {
  DeserializeInstLawful := by lawful_parent quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserialize.Lawful
  DeserializeBytesInstLawful := by lawful_parent quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecDeserializeBytes.Lawful
  corecmpPartialEqInstLawful := by lawful_parent quic_vec.secret_bytes.SecretVLBytes.Insts.CoreCmpPartialEqSecretVLBytes.Lawful
  decoders_agree_spec := by pf_fc_combine quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.panic_freedom quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.functional_correctness
  bytes_prefix_only_spec := by pf_fc_combine quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.panic_freedom quic_vec.secret_bytes.SecretVLBytes.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.functional_correctness
}

theorem alloc.vec.Vec.Insts.Tls_codecSpecIoDecodersAgree.Lawful
  {T : Type _} (DecodersAgreeInst : spec.io.DecodersAgree T)
  (DecodersAgreeInstLawful : spec.io.DecodersAgree.Lawful T DecodersAgreeInst)
  :
  spec.io.DecodersAgree.Lawful (alloc.vec.Vec T)
    (alloc.vec.Vec.Insts.Tls_codecSpecIoDecodersAgree DecodersAgreeInst)
  := {
  DeserializeInstLawful := by lawful_parent alloc.vec.Vec.Insts.Tls_codecDeserialize.Lawful
  DeserializeBytesInstLawful := by lawful_parent alloc.vec.Vec.Insts.Tls_codecDeserializeBytes.Lawful
  corecmpPartialEqInstLawful := by lawful_parent alloc.vec.Vec.Insts.CoreCmpPartialEqVec.Lawful
  decoders_agree_spec := by pf_fc_combine alloc.vec.Vec.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.panic_freedom alloc.vec.Vec.Insts.Tls_codecSpecIoDecodersAgree.decoders_agree_spec.functional_correctness
  bytes_prefix_only_spec := by pf_fc_combine alloc.vec.Vec.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.panic_freedom alloc.vec.Vec.Insts.Tls_codecSpecIoDecodersAgree.bytes_prefix_only_spec.functional_correctness
}

/-! ### spec.io.RoundTripMixed -/

theorem U8.Insts.Tls_codecSpecIoRoundTripMixed.Lawful :
  spec.io.RoundTripMixed.Lawful Std.U8 U8.Insts.Tls_codecSpecIoRoundTripMixed
  := {
  RoundTripStdInstLawful := by lawful_parent U8.Insts.Tls_codecSpecIoRoundTripStd.Lawful
  DecodersAgreeInstLawful := by lawful_parent U8.Insts.Tls_codecSpecIoDecodersAgree.Lawful
  round_trip_mixed_spec := by pf_fc_combine U8.Insts.Tls_codecSpecIoRoundTripMixed.round_trip_mixed_spec.panic_freedom U8.Insts.Tls_codecSpecIoRoundTripMixed.round_trip_mixed_spec.functional_correctness
}

theorem quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripMixed.Lawful :
  spec.io.RoundTripMixed.Lawful quic_vec.VLBytes
    quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripMixed
  := {
  RoundTripStdInstLawful := by lawful_parent quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripStd.Lawful
  DecodersAgreeInstLawful := by lawful_parent quic_vec.VLBytes.Insts.Tls_codecSpecIoDecodersAgree.Lawful
  round_trip_mixed_spec := by pf_fc_combine quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripMixed.round_trip_mixed_spec.panic_freedom quic_vec.VLBytes.Insts.Tls_codecSpecIoRoundTripMixed.round_trip_mixed_spec.functional_correctness
}

/-! ### core.ops.index.Index -/

theorem tls_vec.TlsVecU8.Insts.CoreOpsIndexIndexUsizeT.Lawful (T : Type _) :
  core.ops.index.Index.Lawful (tls_vec.TlsVecU8 T) Std.Usize T
    (tls_vec.TlsVecU8.Insts.CoreOpsIndexIndexUsizeT T)
  := ⟨⟩

theorem tls_vec.TlsVecU16.Insts.CoreOpsIndexIndexUsizeT.Lawful (T : Type _) :
  core.ops.index.Index.Lawful (tls_vec.TlsVecU16 T) Std.Usize T
    (tls_vec.TlsVecU16.Insts.CoreOpsIndexIndexUsizeT T)
  := ⟨⟩

theorem tls_vec.TlsVecU24.Insts.CoreOpsIndexIndexUsizeT.Lawful (T : Type _) :
  core.ops.index.Index.Lawful (tls_vec.TlsVecU24 T) Std.Usize T
    (tls_vec.TlsVecU24.Insts.CoreOpsIndexIndexUsizeT T)
  := ⟨⟩

theorem tls_vec.TlsVecU32.Insts.CoreOpsIndexIndexUsizeT.Lawful (T : Type _) :
  core.ops.index.Index.Lawful (tls_vec.TlsVecU32 T) Std.Usize T
    (tls_vec.TlsVecU32.Insts.CoreOpsIndexIndexUsizeT T)
  := ⟨⟩

theorem tls_vec.TlsByteVecU8.Insts.CoreOpsIndexIndexUsizeU8.Lawful :
  core.ops.index.Index.Lawful tls_vec.TlsByteVecU8 Std.Usize Std.U8
    tls_vec.TlsByteVecU8.Insts.CoreOpsIndexIndexUsizeU8
  := ⟨⟩

theorem tls_vec.TlsByteVecU16.Insts.CoreOpsIndexIndexUsizeU8.Lawful :
  core.ops.index.Index.Lawful tls_vec.TlsByteVecU16 Std.Usize Std.U8
    tls_vec.TlsByteVecU16.Insts.CoreOpsIndexIndexUsizeU8
  := ⟨⟩

theorem tls_vec.TlsByteVecU24.Insts.CoreOpsIndexIndexUsizeU8.Lawful :
  core.ops.index.Index.Lawful tls_vec.TlsByteVecU24 Std.Usize Std.U8
    tls_vec.TlsByteVecU24.Insts.CoreOpsIndexIndexUsizeU8
  := ⟨⟩

theorem tls_vec.TlsByteVecU32.Insts.CoreOpsIndexIndexUsizeU8.Lawful :
  core.ops.index.Index.Lawful tls_vec.TlsByteVecU32 Std.Usize Std.U8
    tls_vec.TlsByteVecU32.Insts.CoreOpsIndexIndexUsizeU8
  := ⟨⟩

theorem tls_vec.SecretTlsVecU8.Insts.CoreOpsIndexIndexUsizeT.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.ops.index.Index.Lawful (tls_vec.SecretTlsVecU8 T) Std.Usize T
    (tls_vec.SecretTlsVecU8.Insts.CoreOpsIndexIndexUsizeT zeroizeZeroizeInst)
  := ⟨⟩

theorem tls_vec.SecretTlsVecU16.Insts.CoreOpsIndexIndexUsizeT.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.ops.index.Index.Lawful (tls_vec.SecretTlsVecU16 T) Std.Usize T
    (tls_vec.SecretTlsVecU16.Insts.CoreOpsIndexIndexUsizeT zeroizeZeroizeInst)
  := ⟨⟩

theorem tls_vec.SecretTlsVecU24.Insts.CoreOpsIndexIndexUsizeT.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.ops.index.Index.Lawful (tls_vec.SecretTlsVecU24 T) Std.Usize T
    (tls_vec.SecretTlsVecU24.Insts.CoreOpsIndexIndexUsizeT zeroizeZeroizeInst)
  := ⟨⟩

theorem tls_vec.SecretTlsVecU32.Insts.CoreOpsIndexIndexUsizeT.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.ops.index.Index.Lawful (tls_vec.SecretTlsVecU32 T) Std.Usize T
    (tls_vec.SecretTlsVecU32.Insts.CoreOpsIndexIndexUsizeT zeroizeZeroizeInst)
  := ⟨⟩

/-! ### core.ops.index.IndexMut -/

theorem tls_vec.TlsVecU8.Insts.CoreOpsIndexIndexMutUsizeT.Lawful (T : Type _) :
  core.ops.index.IndexMut.Lawful (tls_vec.TlsVecU8 T) Std.Usize T
    (tls_vec.TlsVecU8.Insts.CoreOpsIndexIndexMutUsizeT T)
  := ⟨⟩

theorem tls_vec.TlsVecU16.Insts.CoreOpsIndexIndexMutUsizeT.Lawful
  (T : Type _) :
  core.ops.index.IndexMut.Lawful (tls_vec.TlsVecU16 T) Std.Usize T
    (tls_vec.TlsVecU16.Insts.CoreOpsIndexIndexMutUsizeT T)
  := ⟨⟩

theorem tls_vec.TlsVecU24.Insts.CoreOpsIndexIndexMutUsizeT.Lawful
  (T : Type _) :
  core.ops.index.IndexMut.Lawful (tls_vec.TlsVecU24 T) Std.Usize T
    (tls_vec.TlsVecU24.Insts.CoreOpsIndexIndexMutUsizeT T)
  := ⟨⟩

theorem tls_vec.TlsVecU32.Insts.CoreOpsIndexIndexMutUsizeT.Lawful
  (T : Type _) :
  core.ops.index.IndexMut.Lawful (tls_vec.TlsVecU32 T) Std.Usize T
    (tls_vec.TlsVecU32.Insts.CoreOpsIndexIndexMutUsizeT T)
  := ⟨⟩

theorem tls_vec.TlsByteVecU8.Insts.CoreOpsIndexIndexMutUsizeU8.Lawful :
  core.ops.index.IndexMut.Lawful tls_vec.TlsByteVecU8 Std.Usize Std.U8
    tls_vec.TlsByteVecU8.Insts.CoreOpsIndexIndexMutUsizeU8
  := ⟨⟩

theorem tls_vec.TlsByteVecU16.Insts.CoreOpsIndexIndexMutUsizeU8.Lawful :
  core.ops.index.IndexMut.Lawful tls_vec.TlsByteVecU16 Std.Usize Std.U8
    tls_vec.TlsByteVecU16.Insts.CoreOpsIndexIndexMutUsizeU8
  := ⟨⟩

theorem tls_vec.TlsByteVecU24.Insts.CoreOpsIndexIndexMutUsizeU8.Lawful :
  core.ops.index.IndexMut.Lawful tls_vec.TlsByteVecU24 Std.Usize Std.U8
    tls_vec.TlsByteVecU24.Insts.CoreOpsIndexIndexMutUsizeU8
  := ⟨⟩

theorem tls_vec.TlsByteVecU32.Insts.CoreOpsIndexIndexMutUsizeU8.Lawful :
  core.ops.index.IndexMut.Lawful tls_vec.TlsByteVecU32 Std.Usize Std.U8
    tls_vec.TlsByteVecU32.Insts.CoreOpsIndexIndexMutUsizeU8
  := ⟨⟩

theorem tls_vec.SecretTlsVecU8.Insts.CoreOpsIndexIndexMutUsizeT.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.ops.index.IndexMut.Lawful (tls_vec.SecretTlsVecU8 T) Std.Usize T
    (tls_vec.SecretTlsVecU8.Insts.CoreOpsIndexIndexMutUsizeT
    zeroizeZeroizeInst)
  := ⟨⟩

theorem tls_vec.SecretTlsVecU16.Insts.CoreOpsIndexIndexMutUsizeT.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.ops.index.IndexMut.Lawful (tls_vec.SecretTlsVecU16 T) Std.Usize T
    (tls_vec.SecretTlsVecU16.Insts.CoreOpsIndexIndexMutUsizeT
    zeroizeZeroizeInst)
  := ⟨⟩

theorem tls_vec.SecretTlsVecU24.Insts.CoreOpsIndexIndexMutUsizeT.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.ops.index.IndexMut.Lawful (tls_vec.SecretTlsVecU24 T) Std.Usize T
    (tls_vec.SecretTlsVecU24.Insts.CoreOpsIndexIndexMutUsizeT
    zeroizeZeroizeInst)
  := ⟨⟩

theorem tls_vec.SecretTlsVecU32.Insts.CoreOpsIndexIndexMutUsizeT.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.ops.index.IndexMut.Lawful (tls_vec.SecretTlsVecU32 T) Std.Usize T
    (tls_vec.SecretTlsVecU32.Insts.CoreOpsIndexIndexMutUsizeT
    zeroizeZeroizeInst)
  := ⟨⟩

/-! ### core.borrow.Borrow -/

theorem tls_vec.TlsVecU8.Insts.CoreBorrowBorrowSlice.Lawful (T : Type _) :
  core.borrow.Borrow.Lawful (tls_vec.TlsVecU8 T) (Slice T)
    (tls_vec.TlsVecU8.Insts.CoreBorrowBorrowSlice T)
  := {
  borrow_spec := by pf_only_combine tls_vec.TlsVecU8.Insts.CoreBorrowBorrowSlice.borrow_spec.panic_freedom
}

theorem tls_vec.TlsVecU16.Insts.CoreBorrowBorrowSlice.Lawful (T : Type _) :
  core.borrow.Borrow.Lawful (tls_vec.TlsVecU16 T) (Slice T)
    (tls_vec.TlsVecU16.Insts.CoreBorrowBorrowSlice T)
  := {
  borrow_spec := by pf_only_combine tls_vec.TlsVecU16.Insts.CoreBorrowBorrowSlice.borrow_spec.panic_freedom
}

theorem tls_vec.TlsVecU24.Insts.CoreBorrowBorrowSlice.Lawful (T : Type _) :
  core.borrow.Borrow.Lawful (tls_vec.TlsVecU24 T) (Slice T)
    (tls_vec.TlsVecU24.Insts.CoreBorrowBorrowSlice T)
  := {
  borrow_spec := by pf_only_combine tls_vec.TlsVecU24.Insts.CoreBorrowBorrowSlice.borrow_spec.panic_freedom
}

theorem tls_vec.TlsVecU32.Insts.CoreBorrowBorrowSlice.Lawful (T : Type _) :
  core.borrow.Borrow.Lawful (tls_vec.TlsVecU32 T) (Slice T)
    (tls_vec.TlsVecU32.Insts.CoreBorrowBorrowSlice T)
  := {
  borrow_spec := by pf_only_combine tls_vec.TlsVecU32.Insts.CoreBorrowBorrowSlice.borrow_spec.panic_freedom
}

theorem tls_vec.TlsByteVecU8.Insts.CoreBorrowBorrowSliceU8.Lawful :
  core.borrow.Borrow.Lawful tls_vec.TlsByteVecU8 (Slice Std.U8)
    tls_vec.TlsByteVecU8.Insts.CoreBorrowBorrowSliceU8
  := {
  borrow_spec := by pf_only_combine tls_vec.TlsByteVecU8.Insts.CoreBorrowBorrowSliceU8.borrow_spec.panic_freedom
}

theorem tls_vec.TlsByteVecU16.Insts.CoreBorrowBorrowSliceU8.Lawful :
  core.borrow.Borrow.Lawful tls_vec.TlsByteVecU16 (Slice Std.U8)
    tls_vec.TlsByteVecU16.Insts.CoreBorrowBorrowSliceU8
  := {
  borrow_spec := by pf_only_combine tls_vec.TlsByteVecU16.Insts.CoreBorrowBorrowSliceU8.borrow_spec.panic_freedom
}

theorem tls_vec.TlsByteVecU24.Insts.CoreBorrowBorrowSliceU8.Lawful :
  core.borrow.Borrow.Lawful tls_vec.TlsByteVecU24 (Slice Std.U8)
    tls_vec.TlsByteVecU24.Insts.CoreBorrowBorrowSliceU8
  := {
  borrow_spec := by pf_only_combine tls_vec.TlsByteVecU24.Insts.CoreBorrowBorrowSliceU8.borrow_spec.panic_freedom
}

theorem tls_vec.TlsByteVecU32.Insts.CoreBorrowBorrowSliceU8.Lawful :
  core.borrow.Borrow.Lawful tls_vec.TlsByteVecU32 (Slice Std.U8)
    tls_vec.TlsByteVecU32.Insts.CoreBorrowBorrowSliceU8
  := {
  borrow_spec := by pf_only_combine tls_vec.TlsByteVecU32.Insts.CoreBorrowBorrowSliceU8.borrow_spec.panic_freedom
}

theorem tls_vec.SecretTlsVecU8.Insts.CoreBorrowBorrowSlice.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.borrow.Borrow.Lawful (tls_vec.SecretTlsVecU8 T) (Slice T)
    (tls_vec.SecretTlsVecU8.Insts.CoreBorrowBorrowSlice zeroizeZeroizeInst)
  := {
  borrow_spec := by pf_only_combine tls_vec.SecretTlsVecU8.Insts.CoreBorrowBorrowSlice.borrow_spec.panic_freedom
}

theorem tls_vec.SecretTlsVecU16.Insts.CoreBorrowBorrowSlice.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.borrow.Borrow.Lawful (tls_vec.SecretTlsVecU16 T) (Slice T)
    (tls_vec.SecretTlsVecU16.Insts.CoreBorrowBorrowSlice zeroizeZeroizeInst)
  := {
  borrow_spec := by pf_only_combine tls_vec.SecretTlsVecU16.Insts.CoreBorrowBorrowSlice.borrow_spec.panic_freedom
}

theorem tls_vec.SecretTlsVecU24.Insts.CoreBorrowBorrowSlice.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.borrow.Borrow.Lawful (tls_vec.SecretTlsVecU24 T) (Slice T)
    (tls_vec.SecretTlsVecU24.Insts.CoreBorrowBorrowSlice zeroizeZeroizeInst)
  := {
  borrow_spec := by pf_only_combine tls_vec.SecretTlsVecU24.Insts.CoreBorrowBorrowSlice.borrow_spec.panic_freedom
}

theorem tls_vec.SecretTlsVecU32.Insts.CoreBorrowBorrowSlice.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.borrow.Borrow.Lawful (tls_vec.SecretTlsVecU32 T) (Slice T)
    (tls_vec.SecretTlsVecU32.Insts.CoreBorrowBorrowSlice zeroizeZeroizeInst)
  := {
  borrow_spec := by pf_only_combine tls_vec.SecretTlsVecU32.Insts.CoreBorrowBorrowSlice.borrow_spec.panic_freedom
}

/-! ### core.iter.traits.collect.FromIterator -/

theorem tls_vec.TlsVecU8.Insts.CoreIterTraitsCollectFromIterator.Lawful
  (T : Type _) :
  core.iter.traits.collect.FromIterator.Lawful (tls_vec.TlsVecU8 T) T
    (tls_vec.TlsVecU8.Insts.CoreIterTraitsCollectFromIterator T)
  := ⟨⟩

theorem tls_vec.TlsVecU16.Insts.CoreIterTraitsCollectFromIterator.Lawful
  (T : Type _) :
  core.iter.traits.collect.FromIterator.Lawful (tls_vec.TlsVecU16 T) T
    (tls_vec.TlsVecU16.Insts.CoreIterTraitsCollectFromIterator T)
  := ⟨⟩

theorem tls_vec.TlsVecU24.Insts.CoreIterTraitsCollectFromIterator.Lawful
  (T : Type _) :
  core.iter.traits.collect.FromIterator.Lawful (tls_vec.TlsVecU24 T) T
    (tls_vec.TlsVecU24.Insts.CoreIterTraitsCollectFromIterator T)
  := ⟨⟩

theorem tls_vec.TlsVecU32.Insts.CoreIterTraitsCollectFromIterator.Lawful
  (T : Type _) :
  core.iter.traits.collect.FromIterator.Lawful (tls_vec.TlsVecU32 T) T
    (tls_vec.TlsVecU32.Insts.CoreIterTraitsCollectFromIterator T)
  := ⟨⟩

theorem tls_vec.TlsByteVecU8.Insts.CoreIterTraitsCollectFromIteratorU8.Lawful :
  core.iter.traits.collect.FromIterator.Lawful tls_vec.TlsByteVecU8 Std.U8
    tls_vec.TlsByteVecU8.Insts.CoreIterTraitsCollectFromIteratorU8
  := ⟨⟩

theorem
  tls_vec.TlsByteVecU16.Insts.CoreIterTraitsCollectFromIteratorU8.Lawful :
  core.iter.traits.collect.FromIterator.Lawful tls_vec.TlsByteVecU16 Std.U8
    tls_vec.TlsByteVecU16.Insts.CoreIterTraitsCollectFromIteratorU8
  := ⟨⟩

theorem
  tls_vec.TlsByteVecU24.Insts.CoreIterTraitsCollectFromIteratorU8.Lawful :
  core.iter.traits.collect.FromIterator.Lawful tls_vec.TlsByteVecU24 Std.U8
    tls_vec.TlsByteVecU24.Insts.CoreIterTraitsCollectFromIteratorU8
  := ⟨⟩

theorem
  tls_vec.TlsByteVecU32.Insts.CoreIterTraitsCollectFromIteratorU8.Lawful :
  core.iter.traits.collect.FromIterator.Lawful tls_vec.TlsByteVecU32 Std.U8
    tls_vec.TlsByteVecU32.Insts.CoreIterTraitsCollectFromIteratorU8
  := ⟨⟩

theorem tls_vec.SecretTlsVecU8.Insts.CoreIterTraitsCollectFromIterator.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.iter.traits.collect.FromIterator.Lawful (tls_vec.SecretTlsVecU8 T) T
    (tls_vec.SecretTlsVecU8.Insts.CoreIterTraitsCollectFromIterator
    zeroizeZeroizeInst)
  := ⟨⟩

theorem tls_vec.SecretTlsVecU16.Insts.CoreIterTraitsCollectFromIterator.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.iter.traits.collect.FromIterator.Lawful (tls_vec.SecretTlsVecU16 T) T
    (tls_vec.SecretTlsVecU16.Insts.CoreIterTraitsCollectFromIterator
    zeroizeZeroizeInst)
  := ⟨⟩

theorem tls_vec.SecretTlsVecU24.Insts.CoreIterTraitsCollectFromIterator.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.iter.traits.collect.FromIterator.Lawful (tls_vec.SecretTlsVecU24 T) T
    (tls_vec.SecretTlsVecU24.Insts.CoreIterTraitsCollectFromIterator
    zeroizeZeroizeInst)
  := ⟨⟩

theorem tls_vec.SecretTlsVecU32.Insts.CoreIterTraitsCollectFromIterator.Lawful
  {T : Type _} (zeroizeZeroizeInst : zeroize.Zeroize T)
  (zeroizeZeroizeInstLawful : zeroize.Zeroize.Lawful T zeroizeZeroizeInst) :
  core.iter.traits.collect.FromIterator.Lawful (tls_vec.SecretTlsVecU32 T) T
    (tls_vec.SecretTlsVecU32.Insts.CoreIterTraitsCollectFromIterator
    zeroizeZeroizeInst)
  := ⟨⟩

end tls_codec

end
