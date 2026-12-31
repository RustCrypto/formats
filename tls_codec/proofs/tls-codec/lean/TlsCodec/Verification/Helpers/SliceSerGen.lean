/- The generic slice serializer (`<&[T]>` / `Vec<T>` `tls_serialize_bytes`): it does not fail, and
an `Ok` output has the size given by `tls_serialized_len`.

Obligations: none directly; the bytes-path halves of `PanicFreedom.lean` /
`FunctionalCorrectness.lean` use them.
Axioms reached (`scripts/axiom_whitelist.txt`): nothing ASSUMED. -/
import TlsCodec.Verification.Helpers.QuicVec
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error
open Std.Do
set_option linter.dupNamespace false
set_option linter.hashCommand false
set_option mvcgen.warning false
set_option hax_mvcgen.warnings false

namespace tls_codec

/-! ### Generic slice serializer

An `Ok` result of the `Slice` serializer has the size given by `tls_serialized_len`
(`Shared0Slice.serialize_total`; partial form `serialize_partial`, panic freedom
`serialize_pf`). -/

/-- The folds are the exact sum when it fits. -/
theorem SizeFoldRel.val_eq {T : Type _} {S : Size T} {a : Std.Usize} {l : List T} {r : Std.Usize}
    (h : SizeFoldRel S a l r) {N : Nat} (hN : SizeNat S l N) (hle : a.val + N ≤ Usize.max) :
    r.val = a.val + N := by
  induction h generalizing N with
  | nil a => cases hN; simp
  | cons a x l n r hx _ ih =>
    rcases hN with _ | ⟨_, _, n2, N2, hx2, hN2⟩
    · rw [hx] at hx2
      have hnn : n2 = n := (ok.inj hx2).symm
      subst hnn
      have := lenAddVal_val a n2 (by omega)
      rw [ih hN2 (by omega), this]
      omega

/-- The element serializer of a lawful `SerializeBytes` instance does not panic and meets its size
contract (as a spec for `mvcgen`). -/
theorem SerializeBytes.elem_char {T : Type _} (inst : SerializeBytes T)
    (hlaw : SerializeBytes.Lawful T inst) (x : T) :
    ⦃ ⌜ True ⌝ ⦄ inst.tls_serialize_bytes x
    ⦃ ⇓ r => ⌜ ∀ b, r = .Ok b → ∃ n, inst.SizeInst.tls_serialized_len x = ok n ∧
      (b : Slice Std.U8).val.length = n.val ⌝ ⦄ := by
  obtain ⟨a, ha, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (hlaw.tls_serialize_bytes_spec x (pre_holds_of_ok_true rfl))
  rw [ha]
  apply RustM.ok_spec
  intro b hb
  subst hb
  exact SerializeBytes.post_ok_elim _ _ _ _ hP

/-- The elements of a lawful `Size` have an exact size sum. -/
theorem SizeNat.exists {T : Type _} {S : Size T} (hS : Size.Lawful T S) (l : List T) :
    ∃ N, SizeNat S l N := by
  induction l with
  | nil => exact ⟨0, .nil⟩
  | cons x l ih =>
    obtain ⟨n, hn⟩ := Size.lawful_ok S hS x
    obtain ⟨N, hN⟩ := ih
    exact ⟨_, .cons x l n N hn hN⟩

/-- The `<&[T]>::tls_serialize_bytes` of the trait contracts of `T` does not fail, and an `Ok out`
has the length given by `tls_serialized_len`. -/
theorem Shared0Slice.serialize_total {T : Type _} (inst : SerializeBytes T)
    (hlaw : SerializeBytes.Lawful T inst) (s : Slice T) :
    ⦃ ⌜ True ⌝ ⦄ Shared0Slice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes inst s
    ⦃ ⇓ r => ⌜ ∀ out, r = .Ok out → ∃ n,
        Shared0Slice.Insts.Tls_codecSize.tls_serialized_len inst.SizeInst s = ok n ∧
        (out : Slice Std.U8).val.length = n.val ⌝ ⦄ := by
  obtain ⟨N, hN⟩ := SizeNat.exists hlaw.SizeInstLawful s.val
  obtain ⟨n, hn, c', ll', hrel', hnv, hll'⟩ := Aeneas.Std.triple_iff_exists_ok.mp
    (Shared0Slice.size_rel inst.SizeInst hlaw.SizeInstLawful s)
  have hel := fun out (h : out.val.length + N ≤ Usize.max) =>
    quic_vec.serialize_elements_bytes_total inst False
      (fun x => triple_post_mono (SerializeBytes.elem_char inst hlaw x) (fun _ h => ⟨h, False.elim⟩))
      s out hN h
  unfold Shared0Slice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes
  refine triple_bind_of_total (checked_content_length_spec _ s hN) ?_
  rintro r ⟨hok, herr⟩
  by_cases hNm : N ≤ Usize.max
  · obtain ⟨c, rfl, hc⟩ := hok hNm
    mvcgen [quic_vec.ContentLength.from_usize_spec, varint.TlsVarInt.bytes_len_spec,
        checked_alloc_len_small, alloc.vec.Vec.with_capacity,
        alloc.vec.Vec.resize_U8_len_spec,
        alloc.vec.Vec.Insts.CoreOpsDerefDerefMutSlice.deref_mut, alloc.vec.Vec.as_mut_slice,
        rust_primitives.sequence.seq_to_slice_mut, varint.TlsVarInt.write_bytes_spec_le, hel]
    all_goals (try simp only [continue_eq_tryCF, core.result.Result.Ok.injEq] at *)
    all_goals subst_vars
    all_goals (try simp only at *)
    all_goals try (apply try_break_vc; intro e _; mvcgen [core.convert.From.Blanket.from_spec]; simp [PostCond.ok]; done)
    · -- the allocation size fits
      rename_i v cl ll hll hfu
      have := hll.2.1; have := hfu.2; omega
    · -- `value <= MAX` (from `write_bytes_spec_le`)
      rename_i v cl ll hll n o hol back hfu hcal
      have := hfu.1; have := hfu.2; omega
    · -- room for the elements after the prefix
      rename_i v cl ll hll n o hol back w hw wl hwl hfu hcal
      have hlc := varint.lenOf_char _ _ hll
      have hw2 := (hw.2 (by omega)).2
      show w.2.val.length + _ ≤ _
      have := hfu.2
      scalar_tac
    · intro _ h; cases h
    · -- success: the output has the length of `tls_serialized_len`
      rename_i v cl ll hll n o hol back w hw wl out d hne hwl hfu hcal hel' hd hle
      intro _ hout
      subst hout
      have hlc := varint.lenOf_char _ _ hll
      have hw2 := (hw.2 (by omega)).2
      have h3 : out.val.length = w.2.val.length + v.val := hel'.1 out rfl
      have hcl : cl.val = v.val := hfu.1
      rw [hcl] at hlc
      have hv30 := hfu.2
      have h0 : (0#usize).val = 0 := rfl
      have hc' := hrel'.val_eq hN (by omega)
      have hll'v : ll'.val = varint.lenOf v.val := by
        rw [hll', if_pos (by omega)]
        congr 1
        omega
      refine ⟨_, hn, ?_⟩
      have h8 := hll.2.1
      have hl1 := hlc.1
      rw [lenAddVal_val _ _ (by scalar_tac)]
      omega
    · -- `usize` subtraction does not underflow
      rename_i v cl ll hll n o hol back w hw wl out hwl hfu hcal hel' hlt
      exfalso
      have hlc := varint.lenOf_char _ _ hll
      have hw2 := (hw.2 (by omega)).2
      have h3 : out.val.length = w.2.val.length + v.val := hel'.1 out rfl
      simp only [Slice.len_val] at hlt
      scalar_tac
    · intro hb
      simp [tryCF] at hb
  · rw [herr (by omega)]
    mvcgen
    all_goals (apply try_break_vc; intro e _; mvcgen [core.convert.From.Blanket.from_spec]; simp [PostCond.ok])

/-- The `<&[T]>::tls_serialize_bytes` of the trait contracts of `T`: an `Ok out` has the length given
by `tls_serialized_len` (partial form). -/
theorem Shared0Slice.serialize_partial {T : Type _} (inst : SerializeBytes T)
    (hlaw : SerializeBytes.Lawful T inst) (s : Slice T) :
    ⦃ ⌜ True ⌝ ⦄ Shared0Slice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes inst s
    ⦃ ⇓? r => ⌜ ∀ out, r = .Ok out → ∃ n,
        Shared0Slice.Insts.Tls_codecSize.tls_serialized_len inst.SizeInst s = ok n ∧
        (out : Slice Std.U8).val.length = n.val ⌝ ⦄ :=
  partial_of_total (Shared0Slice.serialize_total inst hlaw s)

/-- The `<&[T]>::tls_serialize_bytes` of the trait contracts of `T` does not fail. -/
theorem Shared0Slice.serialize_pf {T : Type _} (inst : SerializeBytes T)
    (hlaw : SerializeBytes.Lawful T inst) (s : Slice T) :
    ⦃ ⌜ True ⌝ ⦄ Shared0Slice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes inst s
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ :=
  triple_post_mono (Shared0Slice.serialize_total inst hlaw s) (fun _ _ => trivial)

theorem alloc.vec.Vec.as_slice_ok {T : Type _} (v : alloc.vec.Vec T) :
    alloc.vec.Vec.as_slice v = ok (v : Slice T) := by
  obtain ⟨a, ha, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (alloc.vec.Vec.as_slice_spec v)
  rw [ha, hP]

/-- The `Vec<T>` size is the size of its slice. -/
theorem alloc.vec.Vec.size_eq_slice {T : Type _} (S : Size T) (v : alloc.vec.Vec T) :
    alloc.vec.Vec.Insts.Tls_codecSize.tls_serialized_len S v =
      Shared0Slice.Insts.Tls_codecSize.tls_serialized_len S (v : Slice T) := by
  unfold alloc.vec.Vec.Insts.Tls_codecSize.tls_serialized_len
  rw [alloc.vec.Vec.as_slice_ok]
  erw [Aeneas.Std.bind_ok]

theorem Shared0Vec.size_eq_slice {T : Type _} (S : Size T) (v : alloc.vec.Vec T) :
    Shared0Vec.Insts.Tls_codecSize.tls_serialized_len S v =
      Shared0Slice.Insts.Tls_codecSize.tls_serialized_len S (v : Slice T) := by
  unfold Shared0Vec.Insts.Tls_codecSize.tls_serialized_len
  rw [alloc.vec.Vec.size_eq_slice]

/-- The `&Vec<T>` serializer is the slice serializer of its slice. -/
theorem Shared0Vec.ser_eq_slice {T : Type _} (inst : SerializeBytes T) (v : alloc.vec.Vec T) :
    Shared0Vec.Insts.Tls_codecSerializeBytes.tls_serialize_bytes inst v =
      Shared0Slice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes inst (v : Slice T) := by
  unfold Shared0Vec.Insts.Tls_codecSerializeBytes.tls_serialize_bytes
  rw [alloc.vec.Vec.as_slice_ok]
  erw [Aeneas.Std.bind_ok]

/-- The `Vec<T>` serializer is the slice serializer of its slice. -/
theorem alloc.vec.Vec.ser_eq_slice {T : Type _} (inst : SerializeBytes T) (v : alloc.vec.Vec T) :
    alloc.vec.Vec.Insts.Tls_codecSerializeBytes.tls_serialize_bytes inst v =
      Shared0Slice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes inst (v : Slice T) := by
  unfold alloc.vec.Vec.Insts.Tls_codecSerializeBytes.tls_serialize_bytes
  rw [alloc.vec.Vec.as_slice_ok]
  erw [Aeneas.Std.bind_ok]

/-- The `&Vec<T>` serializer does not fail. -/
theorem Shared0Vec.serialize_pf {T : Type _} (inst : SerializeBytes T)
    (hlaw : SerializeBytes.Lawful T inst) (v : alloc.vec.Vec T) :
    ⦃ ⌜ True ⌝ ⦄ Shared0Vec.Insts.Tls_codecSerializeBytes.tls_serialize_bytes inst v
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  rw [Shared0Vec.ser_eq_slice]
  exact Shared0Slice.serialize_pf inst hlaw _

/-- The `Vec<T>` serializer does not fail. -/
theorem alloc.vec.Vec.serialize_pf {T : Type _} (inst : SerializeBytes T)
    (hlaw : SerializeBytes.Lawful T inst) (v : alloc.vec.Vec T) :
    ⦃ ⌜ True ⌝ ⦄ alloc.vec.Vec.Insts.Tls_codecSerializeBytes.tls_serialize_bytes inst v
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  rw [alloc.vec.Vec.ser_eq_slice]
  exact Shared0Slice.serialize_pf inst hlaw _

/-- The slice serializer meets the trait-level post (partial). -/
theorem Shared0Slice.trait_fc {T : Type _} (inst : SerializeBytes T)
    (hlaw : SerializeBytes.Lawful T inst) (s : Slice T) :
    ⦃ ⌜ True ⌝ ⦄ Shared0Slice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes inst s
    ⦃ ⇓? res => ⌜ (SerializeBytes.tls_serialize_bytes.post
        (Shared0Slice.Insts.Tls_codecSerializeBytes inst).SizeInst
        (Shared0Slice.Insts.Tls_codecSerializeBytes inst) s res).holds ⌝ ⦄ := by
  refine partial_triple_post_mono (Shared0Slice.serialize_partial inst hlaw s) ?_
  intro r h
  cases r with
  | Ok out =>
    obtain ⟨n, hn, hl⟩ := h out rfl
    exact SerializeBytes.post_ok _ _ _ out n hn hl
  | Err e => exact SerializeBytes.post_err _ _ _ e

/-- The `&Vec<T>` serializer meets the trait-level post (partial). -/
theorem Shared0Vec.trait_fc {T : Type _} (inst : SerializeBytes T)
    (hlaw : SerializeBytes.Lawful T inst) (v : alloc.vec.Vec T) :
    ⦃ ⌜ True ⌝ ⦄ Shared0Vec.Insts.Tls_codecSerializeBytes.tls_serialize_bytes inst v
    ⦃ ⇓? res => ⌜ (SerializeBytes.tls_serialize_bytes.post
        (Shared0Vec.Insts.Tls_codecSerializeBytes inst).SizeInst
        (Shared0Vec.Insts.Tls_codecSerializeBytes inst) v res).holds ⌝ ⦄ := by
  rw [Shared0Vec.ser_eq_slice]
  refine partial_triple_post_mono (Shared0Slice.serialize_partial inst hlaw _) ?_
  intro r h
  cases r with
  | Ok out =>
    obtain ⟨n, hn, hl⟩ := h out rfl
    refine SerializeBytes.post_ok _ _ _ out n ?_ hl
    show Shared0Vec.Insts.Tls_codecSize.tls_serialized_len _ v = ok n
    rw [Shared0Vec.size_eq_slice]
    exact hn
  | Err e => exact SerializeBytes.post_err _ _ _ e

/-- The `Vec<T>` serializer meets the trait-level post (partial). -/
theorem alloc.vec.Vec.ser_trait_fc {T : Type _} (inst : SerializeBytes T)
    (hlaw : SerializeBytes.Lawful T inst) (v : alloc.vec.Vec T) :
    ⦃ ⌜ True ⌝ ⦄ alloc.vec.Vec.Insts.Tls_codecSerializeBytes.tls_serialize_bytes inst v
    ⦃ ⇓? res => ⌜ (SerializeBytes.tls_serialize_bytes.post
        (alloc.vec.Vec.Insts.Tls_codecSerializeBytes inst).SizeInst
        (alloc.vec.Vec.Insts.Tls_codecSerializeBytes inst) v res).holds ⌝ ⦄ := by
  rw [alloc.vec.Vec.ser_eq_slice]
  refine partial_triple_post_mono (Shared0Slice.serialize_partial inst hlaw _) ?_
  intro r h
  cases r with
  | Ok out =>
    obtain ⟨n, hn, hl⟩ := h out rfl
    refine SerializeBytes.post_ok _ _ _ out n ?_ hl
    show alloc.vec.Vec.Insts.Tls_codecSize.tls_serialized_len _ v = ok n
    rw [alloc.vec.Vec.size_eq_slice]
    exact hn
  | Err e => exact SerializeBytes.post_err _ _ _ e

end tls_codec
