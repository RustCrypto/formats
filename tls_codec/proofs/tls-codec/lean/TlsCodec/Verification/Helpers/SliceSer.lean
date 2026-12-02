/- `<&[u8]>::tls_serialize_bytes`, and `Vec::clone` (total when the element
`clone` is).

Obligations: none directly; the bytes-path halves of `PanicFreedom.lean` /
`FunctionalCorrectness.lean` use them.
Axioms reached (`scripts/axiom_whitelist.txt`): nothing ASSUMED. -/
import TlsCodec.Verification.Helpers.TlsByteVecSer
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error
open Std.Do
set_option linter.dupNamespace false
set_option linter.hashCommand false
set_option mvcgen.warning false
set_option hax_mvcgen.warnings false

namespace tls_codec

/-! ### `<&[u8]>::tls_serialize_bytes` -/

/-- The element serializer of `u8` returns `Ok`, of its size (one byte). -/
theorem U8_serialize_size (x : Std.U8) :
    ⦃ ⌜ True ⌝ ⦄ U8.Insts.Tls_codecSerializeBytes.tls_serialize_bytes x
    ⦃ ⇓ r => ⌜ (∀ b, r = .Ok b → ∃ n, U8.Insts.Tls_codecSerializeBytes.SizeInst.tls_serialized_len x = ok n ∧
        (b : Slice Std.U8).val.length = n.val) ∧ (True → ∃ b, r = .Ok b) ⌝ ⦄ :=
  triple_post_mono (U8_serialize_char x) (fun _ ⟨v, hv, hvv⟩ => by
    subst hv
    refine ⟨fun b hb => ?_, fun _ => ⟨v, rfl⟩⟩
    cases hb
    exact ⟨1#usize, rfl, by rw [hvv, U8_to_be_bytes_val]; rfl⟩)

/-- `<&[u8]>::tls_serialize_bytes` never panics: a slice of at most `2^30 - 1` bytes gives the
varint length prefix followed by the payload (only the length is tracked), a longer one an error. -/
theorem Shared0Slice.serialize_U8_char (s : Slice Std.U8) :
    ⦃ ⌜ True ⌝ ⦄ Shared0Slice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes
      U8.Insts.Tls_codecSerializeBytes s
    ⦃ ⇓ r => ⌜ (s.val.length ≤ 2 ^ 30 - 1 → ∃ out : alloc.vec.Vec Std.U8, r = .Ok out ∧
                  out.val.length = s.val.length + varint.lenOf s.val.length) ∧
               (2 ^ 30 - 1 < s.val.length → ∃ e, r = .Err e) ⌝ ⦄ := by
  unfold Shared0Slice.Insts.Tls_codecSerializeBytes.tls_serialize_bytes
  refine triple_bind_of_total (checked_content_length_U8 s) ?_
  rintro _ ⟨c, rfl, hc⟩
  have hel := fun out (h : out.val.length + s.val.length ≤ Usize.max) =>
    quic_vec.serialize_elements_bytes_total U8.Insts.Tls_codecSerializeBytes True U8_serialize_size s
      out (SizeNat.u8 s.val) h
  mvcgen [quic_vec.ContentLength.from_usize_spec, varint.TlsVarInt.bytes_len_spec,
      checked_alloc_len_small, alloc.vec.Vec.with_capacity,
      alloc.vec.Vec.resize_U8_len_spec,
      alloc.vec.Vec.Insts.CoreOpsDerefDerefMutSlice.deref_mut, alloc.vec.Vec.as_mut_slice,
      rust_primitives.sequence.seq_to_slice_mut, varint.TlsVarInt.write_bytes_spec_le, hel]
  all_goals (try simp only [continue_eq_tryCF, core.result.Result.Ok.injEq] at *)
  all_goals subst_vars
  all_goals (try simp only at *)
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
  · -- the length check passes
    rename_i v cl ll hll n o hol back w hw wl out d hne hwl hfu hcal hel' hd hle
    exfalso
    have hlc := varint.lenOf_char _ _ hll
    have hw2 := (hw.2 (by omega)).2
    have h3 : out.val.length = w.2.val.length + s.val.length := hel'.1 out rfl
    simp only [bne_iff_ne, ne_eq] at hne
    simp only [Slice.len_val] at hd hle
    exact hne (by scalar_tac)
  · -- success
    rename_i v cl ll hll n o hol back w hw wl out d hne hwl hfu hcal hel' hd hle
    have hlc := varint.lenOf_char _ _ hll
    have hw2 := (hw.2 (by omega)).2
    have h3 : out.val.length = w.2.val.length + s.val.length := hel'.1 out rfl
    have hcl : cl.val = s.val.length := by rw [hfu.1, hc]
    rw [hcl] at hlc
    refine ⟨fun _ => ⟨out, rfl, by omega⟩, fun h => absurd h (by omega)⟩
  · -- `usize` subtraction does not underflow
    rename_i v cl ll hll n o hol back w hw wl out hwl hfu hcal hel' hlt
    exfalso
    have hlc := varint.lenOf_char _ _ hll
    have hw2 := (hw.2 (by omega)).2
    have h3 : out.val.length = w.2.val.length + s.val.length := hel'.1 out rfl
    simp only [Slice.len_val] at hlt
    scalar_tac
  · -- the element loop returns `Ok`
    rename_i v cl ll hll n o hol back w hw wl rel res hel' hwl hfu hcal
    intro hb
    obtain ⟨x, rfl⟩ := hel'.2
    simp [tryCF] at hb
  · -- `write_bytes` succeeds
    rename_i v cl ll hll n o hol back w hw res hfu hcal
    have hlc := varint.lenOf_char _ _ hll
    obtain ⟨⟨l, hl, _⟩, _⟩ := hw.2 (by omega)
    intro hb
    rw [hl] at hb
    simp [tryCF] at hb
  · -- `checked_alloc_len` succeeds
    rename_i v cl ll hll rc hrc res hfu
    obtain ⟨n, rfl, _⟩ := hrc
    intro hb
    simp [tryCF] at hb
  · -- `from_usize` fails: the payload is too long
    rename_i v rf hrf res
    apply try_break_vc
    intro e he
    subst he
    have hr' : 2 ^ 30 - 1 < s.val.length := by simp only at hrf; omega
    mvcgen
    intro _
    exact ⟨fun h => absurd h (by omega), fun _ => ⟨_, rfl⟩⟩
  · intro hb
    simp [tryCF] at hb

/-! ### `Vec::clone` does not fail, given that the element `clone` does not -/

theorem vecCloneLoop_pf {T : Type _} (inst : core.clone.Clone T)
    (hc : ∀ x, ⦃ ⌜ True ⌝ ⦄ inst.clone x ⦃ ⇓ _ => ⌜ True ⌝ ⦄)
    (it : core.slice.iter.Iter T) (w : rust_primitives.sequence.Seq T)
    (h : (w : Slice T).val.length + (it : Slice T).val.length ≤ Usize.max) :
    ⦃ ⌜ True ⌝ ⦄ alloc.vec.Vec.Insts.CoreCloneClone.clone_loop inst it w
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  unfold alloc.vec.Vec.Insts.CoreCloneClone.clone_loop
  apply Aeneas.Std.WP.spec_to_mvcgen
  apply Aeneas.Std.loop.spec_decr_nat
    (fun p : core.slice.iter.Iter T × rust_primitives.sequence.Seq T => (p.1 : Slice T).val.length)
    (fun p : core.slice.iter.Iter T × rust_primitives.sequence.Seq T =>
      (p.2 : Slice T).val.length + (p.1 : Slice T).val.length ≤ Usize.max)
  · rintro ⟨it, w⟩ hinv
    simp only [alloc.vec.Vec.Insts.CoreCloneClone.clone_loop.body,
      core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
      rust_primitives.sequence.seq_len, rust_primitives.sequence.seq_remove,
      rust_primitives.sequence.seq_push]
    simp only at hinv
    by_cases hz : Slice.len it = 0#usize
    · simp [hz]
    · have hpos : 0 < (it : Slice T).val.length := by scalar_tac
      have hw : (w : Slice T).val.length < Usize.max := by omega
      simp [hz, hpos]
      obtain ⟨r, hr, -⟩ := Aeneas.Std.triple_iff_exists_ok.mp (hc ((it : Slice T).val[0]))
      simp [hr, hw]
      omega
  · exact h

theorem vecClone_pf {T : Type _} (inst : core.clone.Clone T)
    (hc : ∀ x, ⦃ ⌜ True ⌝ ⦄ inst.clone x ⦃ ⇓ _ => ⌜ True ⌝ ⦄) (v : alloc.vec.Vec T) :
    ⦃ ⌜ True ⌝ ⦄ alloc.vec.Vec.Insts.CoreCloneClone.clone inst v ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  unfold alloc.vec.Vec.Insts.CoreCloneClone.clone
  simp only [alloc.vec.Vec.Insts.CoreOpsDerefDerefSlice.deref, alloc.vec.Vec.as_slice,
    core.slice.Slice.iter, rust_primitives.sequence.seq_empty,
    rust_primitives.sequence.seq_to_slice, rust_primitives.sequence.seq_from_slice]
  have hl := vecCloneLoop_pf inst hc
  mvcgen [hl]
  simp [Slice.new_val]

/-- Folding a slice iterator with a never-failing `call_mut` never fails. -/
theorem Shared0Slice.fold_pf {T C : Type _}
    (inst : core.ops.function.FnMut C (Std.Usize × T) Std.Usize)
    (h : ∀ c p, ⦃ ⌜ True ⌝ ⦄ inst.call_mut c p ⦃ ⇓ _ => ⌜ True ⌝ ⦄)
    (it : core.slice.iter.Iter T) (acc : Std.Usize) (c : C) :
    ⦃ ⌜ True ⌝ ⦄
    core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.fold inst it acc c
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  simp only [core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.fold,
    core.iter.traits.iterator.Iterator.fold.default, core.iter.traits.iterator.iter_fold,
    core.iter.traits.iterator.iter_fold_loop]
  apply Aeneas.Std.WP.spec_to_mvcgen
  apply Aeneas.Std.loop.spec_decr_nat
    (fun p : core.slice.iter.Iter T × C × Std.Usize => (p.1 : Slice T).val.length)
    (fun _ => True)
  · rintro ⟨it', c', a⟩ _
    simp only [core.iter.traits.iterator.iter_fold_loop.body,
      core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
      rust_primitives.sequence.seq_len, rust_primitives.sequence.seq_remove]
    by_cases hz : Slice.len it' = 0#usize
    · simp [hz]
    · have hpos : 0 < (it' : Slice T).val.length := by
        rcases Nat.eq_zero_or_pos (it' : Slice T).val.length with h0 | h0
        · exfalso; apply hz; apply UScalar.eq_of_val_eq; simp [Slice.len, h0]
        · exact h0
      obtain ⟨⟨a1, f1⟩, hv⟩ := triple_true_ok (h c' (a, (it' : Slice T).val[0]))
      simp [hz, hpos, hv]
  · trivial

/-- `<&[T]>::tls_serialized_len` does not fail when the element size does not. -/
theorem Shared0Slice.size_pf {T : Type _} (SizeInst : Size T)
    (SizeInstLawful : Size.Lawful T SizeInst) (self_ : Slice T) :
    ⦃ ⌜ True ⌝ ⦄ Shared0Slice.Insts.Tls_codecSize.tls_serialized_len SizeInst self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hcall : ∀ c p, ⦃ ⌜ True ⌝ ⦄
      (quic_vec.SizeShared0Slice.tls_serialized_len.closure.Insts.CoreOpsFunctionFnMutPairUsizeShared2TUsize
        SizeInst).call_mut c p ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
    rintro c ⟨a, e⟩
    have hs := SizeInstLawful.tls_serialized_len_spec
    mvcgen [quic_vec.SizeShared0Slice.tls_serialized_len.closure.Insts.CoreOpsFunctionFnMutPairUsizeShared2TUsize.call_mut,
      hs]
  have hl := Shared0Slice.fold_pf _ hcall
  have hm := Shared0Slice.size_closure_map_spec SizeInst
  mvcgen [Shared0Slice.Insts.Tls_codecSize.tls_serialized_len, hl, hm]

/-- `<&[T]>::tls_serialized_len` is positive, whatever the elements: the content length, or its
varint prefix when that is zero (and then `from_usize` succeeds). -/
theorem Shared0Slice.size_pos {T : Type _} (SizeInst : Size T)
    (SizeInstLawful : Size.Lawful T SizeInst) (self_ : Slice T) :
    ⦃ ⌜ True ⌝ ⦄ Shared0Slice.Insts.Tls_codecSize.tls_serialized_len SizeInst self_
    ⦃ ⇓ r => ⌜ 0 < r.val ⌝ ⦄ := by
  have hcall : ∀ c p, ⦃ ⌜ True ⌝ ⦄
      (quic_vec.SizeShared0Slice.tls_serialized_len.closure.Insts.CoreOpsFunctionFnMutPairUsizeShared2TUsize
        SizeInst).call_mut c p ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
    rintro c ⟨a, e⟩
    have hs := SizeInstLawful.tls_serialized_len_spec
    mvcgen [quic_vec.SizeShared0Slice.tls_serialized_len.closure.Insts.CoreOpsFunctionFnMutPairUsizeShared2TUsize.call_mut,
      hs]
  have hl := Shared0Slice.fold_pf _ hcall
  have hm := Shared0Slice.size_closure_map_spec SizeInst
  mvcgen [Shared0Slice.Insts.Tls_codecSize.tls_serialized_len, hl, hm, len_add_triple]
  rename_i _ _ cl rc _ _ hm ll hll _
  intro hf
  subst hf
  cases rc with
  | Ok c =>
    obtain ⟨u, rfl, hul⟩ := hm.1 c rfl
    simp only at hll
    subst hll
    have hle : varint.lenOf c.val ≤ 8 := by unfold varint.lenOf; split_ifs <;> omega
    have hge : 1 ≤ varint.lenOf c.val := by unfold varint.lenOf; split_ifs <;> omega
    have hsv := lenAddVal_val cl ll (by scalar_tac)
    scalar_tac
  | Err e =>
    obtain rfl := hm.2 e rfl
    simp only at hll
    subst hll
    have hsv := lenAddVal_val cl 0#usize (by scalar_tac)
    scalar_tac

/-- `Vec<T>::tls_serialized_len` does not fail when the element size does not. -/
theorem alloc.vec.Vec.size_pf {T : Type _} (SizeInst : Size T)
    (SizeInstLawful : Size.Lawful T SizeInst) (self_ : alloc.vec.Vec T) :
    ⦃ ⌜ True ⌝ ⦄ alloc.vec.Vec.Insts.Tls_codecSize.tls_serialized_len SizeInst self_
    ⦃ ⇓ _ => ⌜ True ⌝ ⦄ := by
  have hl := Shared0Slice.size_pf SizeInst SizeInstLawful
  mvcgen [alloc.vec.Vec.Insts.Tls_codecSize.tls_serialized_len, hl]

end tls_codec
