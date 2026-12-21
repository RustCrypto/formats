/- The extracted length and element loops of the slice serializers: `checked_content_length`
(lib.rs, the checked sum of the element sizes: `get_content_lengths` of the `tls_vec` types and
both `&[T]` serializers) and `quic_vec::serialize_elements_bytes` (the element loop of
`<&[T]>::tls_serialize_bytes`); the generic `loop` specs and `SizeNat` they are stated with; and
the specs of `TlsByteVecU*::get_content_lengths`.

Obligations: none directly; the bytes-path halves of `PanicFreedom.lean` /
`FunctionalCorrectness.lean` and the `std` path use them.
Axioms reached (`scripts/axiom_whitelist.txt`): ASSUMED `size_of`, `size_of_Usize`, `numBits_eq_64`. -/
import TlsCodec.Verification.Helpers.PrefixSer
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error
open Std.Do
set_option linter.dupNamespace false
set_option linter.hashCommand false
set_option mvcgen.warning false
set_option hax_mvcgen.warnings false

namespace tls_codec

/-! ### Generic `loop` specs -/

/-- Partial-correctness spec of `loop`: an invariant `inv` preserved by every step, and its `done`
values satisfy `Q`. -/
theorem loop_partial_spec {α β : Type _} (body : α → RustM (ControlFlow α β)) (init : α)
    (inv : α → Prop) (Q : β → Prop) (hinit : inv init)
    (hbody : ∀ x, inv x → ⦃ ⌜ True ⌝ ⦄ body x
      ⦃ ⇓? cf => ⌜ match cf with | .cont r => inv r | .done y => Q y ⌝ ⦄) :
    ⦃ ⌜ True ⌝ ⦄ loop body init ⦃ ⇓? y => ⌜ Q y ⌝ ⦄ := by
  -- `loop_spec` needs `α β` in one universe: fixpoint induction (divergence allowed by `⇓?`).
  let P : PostCond β RustM.postShape := ⇓? y => ⌜ Q y ⌝
  have hdiv : PostCond.div P := by simp [P, PostCond.div, PostCond.mayThrow]
  suffices h : ∀ x, inv x → (wp⟦loop body x⟧ P).down from fun _ => h init hinit
  have hadm : Lean.Order.admissible (fun g : α → RustM β => ∀ x, inv x → (wp⟦g x⟧ P).down) := by
    apply Lean.Order.admissible_pi; intro x
    apply Lean.Order.admissible_pi; intro _
    exact Lean.Order.admissible_apply (β := fun _ => RustM β)
      (fun _ (r : RustM β) => (wp⟦r⟧ P).down) x (Aeneas.Std.wp_admissible_of_div P hdiv)
  refine loop.fixpoint_induct body _ hadm (fun g ih x hinv => ?_)
  have hb := hbody x hinv trivial
  cases hc : body x with
  | ok cf =>
    rw [hc] at hb
    cases cf with
    | cont r =>
      simp only [hc, Aeneas.Std.bind_ok, Aeneas.Std.bind_tc_ok]
      exact ih r (by simpa [WP.wp, PredTrans.apply] using hb)
    | done r =>
      simp only [hc, Aeneas.Std.bind_ok, Aeneas.Std.bind_tc_ok]
      simpa [WP.wp, PredTrans.apply, P] using hb
  | fail e => simp [hc, WP.wp, PredTrans.apply, P]
  | div => simp [hc, WP.wp, PredTrans.apply, P]

/-- Weakening the post of a partial triple. -/
theorem partial_triple_post_mono {α : Type _} {x : RustM α} {P Q : α → Prop}
    (h : ⦃ ⌜ True ⌝ ⦄ x ⦃ ⇓? r => ⌜ P r ⌝ ⦄) (hPQ : ∀ r, P r → Q r) :
    ⦃ ⌜ True ⌝ ⦄ x ⦃ ⇓? r => ⌜ Q r ⌝ ⦄ :=
  partial_triple_of_ok fun _ hr => hPQ _ (ok_of_partial_triple h hr)

/-- Total spec of `loop`: an invariant `inv` preserved by every step with a decreasing measure `μ`,
and its `done` values satisfy `Q`. -/
theorem loop_total_spec {α β : Type _} (body : α → RustM (ControlFlow α β)) (init : α)
    (inv : α → Prop) (μ : α → Nat) (Q : β → Prop) (hinit : inv init)
    (hbody : ∀ x, inv x → ⦃ ⌜ True ⌝ ⦄ body x
      ⦃ ⇓ cf => ⌜ match cf with | .cont r => inv r ∧ μ r < μ x | .done y => Q y ⌝ ⦄) :
    ⦃ ⌜ True ⌝ ⦄ loop body init ⦃ ⇓ y => ⌜ Q y ⌝ ⦄ := by
  apply Aeneas.Std.WP.spec_to_mvcgen
  refine Aeneas.Std.loop.spec_decr_nat μ inv Q body init (fun x hx => ?_) hinit
  obtain ⟨r, hr, hP⟩ := Aeneas.Std.triple_iff_exists_ok.mp (hbody x hx)
  rw [hr, Aeneas.Std.WP.spec_ok]
  cases r <;> exact hP

/-! ### Exact sums of the element sizes -/

/-- Exact sums of the element sizes (as naturals). -/
inductive SizeNat {T : Type _} (S : Size T) : List T → Nat → Prop
  | nil : SizeNat S [] 0
  | cons (x : T) (l : List T) (n : Std.Usize) (N : Nat) :
      S.tls_serialized_len x = ok n → SizeNat S l N → SizeNat S (x :: l) (n.val + N)

/-- The size of a byte list is its length. -/
theorem SizeNat.u8 (l : List Std.U8) : SizeNat U8.Insts.Tls_codecSize l l.length := by
  induction l with
  | nil => exact .nil
  | cons x l ih =>
    have h := SizeNat.cons (S := U8.Insts.Tls_codecSize) x l 1#usize l.length rfl ih
    rwa [show (1#usize).val + l.length = (x :: l).length by simp [add_comm]] at h

/-! ### `checked_content_length`: the checked sum of the element sizes -/

/-- Invariant of the `checked_content_length` loop at `(sum, i)`: `sum` is the size of the first
`i` elements, `R` the size of the others, `N` the total. -/
def SumInv {T : Type _} (S : Size T) (s : List T) (N : Nat) (p : Std.Usize × Std.Usize) : Prop :=
  p.2.val ≤ s.length ∧ ∃ R, SizeNat S (s.drop p.2.val) R ∧ p.1.val + R = N

theorem checked_content_length_loop_spec {T : Type _} (S : Size T) (s : Slice T) {N : Nat}
    (hN : SizeNat S s.val N) :
    ⦃ ⌜ True ⌝ ⦄ checked_content_length_loop S s 0#usize 0#usize
    ⦃ ⇓ y => ⌜ (y.2 = core.option.Option.None → y.1.val = N) ∧
      (∀ e, y.2 = core.option.Option.Some e → e = Error.InvalidVectorLength ∧ Usize.max < N) ⌝ ⦄ := by
  unfold checked_content_length_loop
  refine loop_total_spec _ (0#usize, 0#usize) (SumInv S s.val N)
    (fun p => s.val.length - p.2.val) _ ⟨by simp, N, by simpa using hN, by simp⟩ ?_
  rintro ⟨sum, i⟩ ⟨hi, R, hR, hsum⟩
  dsimp only at hi hR hsum
  by_cases hlt : i.val < s.val.length
  · rw [List.drop_eq_getElem_cons hlt] at hR
    obtain _ | ⟨_, _, n, R', hn, hR'⟩ := hR
    have hz : ∀ x, ⦃ ⌜ x = s.val[i.val] ⌝ ⦄ S.tls_serialized_len x ⦃ ⇓ r => ⌜ r = n ⌝ ⦄ := by
      intro x hx; subst hx; rw [hn]; mvcgen
    mvcgen [checked_content_length_loop.body, hz, checked_len_add_triple]
    · rename_i h; obtain ⟨_, h⟩ := h; exact h
    · rename_i hn' _ s' _ hok r hr
      subst hn'
      obtain ⟨hv, -⟩ := checkedLenAddRes_ok _ _ _ hok.symm
      have hr' : r.val = i.val + 1 := by simpa using hr
      refine ⟨⟨?_, R', ?_, ?_⟩, ?_⟩
      · show r.val ≤ _; omega
      · show SizeNat S (s.val.drop r.val) R'; rw [hr']; exact hR'
      · show s'.val + R' = N; omega
      · show s.val.length - r.val < _; omega
    · scalar_tac
    · rename_i hn' _ e _ herr
      subst hn'
      unfold checkedLenAddRes at herr
      split at herr
      · cases herr
      · rename_i hov
        cases herr
        refine ⟨fun h => (by cases h), fun e' he => ?_⟩
        cases he
        exact ⟨rfl, by omega⟩
    · scalar_tac
    · scalar_tac
  · mvcgen [checked_content_length_loop.body]
    all_goals try (exfalso; scalar_tac)
    have : i.val = s.val.length := by omega
    rw [this, List.drop_length] at hR
    cases hR
    exact ⟨by omega, fun e he => (by cases he)⟩

/-- The checked sum of the element sizes (exact total `N`): `Ok N` when `N` fits in a `usize`,
`Err InvalidVectorLength` otherwise (the first overflowing partial sum stops the loop). -/
theorem checked_content_length_spec {T : Type _} (S : Size T) (s : Slice T) {N : Nat}
    (hN : SizeNat S s.val N) :
    ⦃ ⌜ True ⌝ ⦄ checked_content_length S s
    ⦃ ⇓ r => ⌜ (N ≤ Usize.max → ∃ c, r = .Ok c ∧ c.val = N) ∧
      (Usize.max < N → r = .Err Error.InvalidVectorLength) ⌝ ⦄ := by
  have hl := checked_content_length_loop_spec S s hN
  mvcgen [checked_content_length, hl]
  · rename_i r hn h
    have hv := h.1 hn
    refine ⟨fun _ => ⟨_, rfl, hv⟩, fun hlt => ?_⟩
    exfalso; have := r.1.hBounds; scalar_tac
  · rename_i r e hn h
    obtain ⟨rfl, hov⟩ := h.2 e hn
    exact ⟨fun h => by omega, fun _ => rfl⟩

/-! ### `serialize_elements_bytes`: the element loop of `<&[T]>::tls_serialize_bytes` -/

theorem alloc.vec.Vec.append_total {T : Type _} (a b : alloc.vec.Vec T)
    (h : a.val.length + b.val.length ≤ Usize.max) :
    ⦃ ⌜ True ⌝ ⦄ alloc.vec.Vec.append a b ⦃ ⇓ r => ⌜ r.1.val = a.val ++ b.val ⌝ ⦄ := by
  unfold alloc.vec.Vec.append rust_primitives.sequence.seq_concat
  rw [dif_pos (by simpa using h)]
  mvcgen
  simp [Slice.from_val]

theorem alloc.vec.Vec.append_partial {T : Type _} (a b : alloc.vec.Vec T) :
    ⦃ ⌜ True ⌝ ⦄ alloc.vec.Vec.append a b ⦃ ⇓? r => ⌜ r.1.val = a.val ++ b.val ⌝ ⦄ := by
  by_cases h : a.val.length + b.val.length ≤ Usize.max
  · exact partial_of_total (alloc.vec.Vec.append_total a b h)
  · unfold alloc.vec.Vec.append rust_primitives.sequence.seq_concat
    rw [dif_neg (by simpa using h)]
    simp [Std.Do.Triple, WP.wp, PredTrans.apply, PostCond.mayThrow]

/-- Total spec of the element loop, for element serializers that meet their size contract: with
room for the exact total size `N` after `out`, it does not fail, and an `Ok` output has `N` more
bytes than `out`; if `NoErr` (no element serializer returns an `Err`), the output is `Ok`. -/
theorem quic_vec.serialize_elements_bytes_total {T : Type _} (inst : SerializeBytes T)
    (NoErr : Prop)
    (hs : ∀ x, ⦃ ⌜ True ⌝ ⦄ inst.tls_serialize_bytes x
      ⦃ ⇓ r => ⌜ (∀ b, r = .Ok b → ∃ n, inst.SizeInst.tls_serialized_len x = ok n ∧
        (b : Slice Std.U8).val.length = n.val) ∧ (NoErr → ∃ b, r = .Ok b) ⌝ ⦄)
    (s : Slice T) (out : alloc.vec.Vec Std.U8) {N : Nat} (hN : SizeNat inst.SizeInst s.val N)
    (hroom : out.val.length + N ≤ Usize.max) :
    ⦃ ⌜ True ⌝ ⦄ quic_vec.serialize_elements_bytes inst s out
    ⦃ ⇓ r => ⌜ (∀ v, r = .Ok v → v.val.length = out.val.length + N) ∧
      (NoErr → ∃ v, r = .Ok v) ⌝ ⦄ := by
  have hl : ⦃ ⌜ True ⌝ ⦄ quic_vec.serialize_elements_bytes_loop inst s out 0#usize
      ⦃ ⇓ y => ⌜ (y.2 = core.option.Option.None → y.1.val.length = out.val.length + N) ∧
        (NoErr → y.2 = core.option.Option.None) ⌝ ⦄ := by
    unfold quic_vec.serialize_elements_bytes_loop
    refine loop_total_spec _ (out, 0#usize)
      (fun p => p.2.val ≤ s.val.length ∧ ∃ R, SizeNat inst.SizeInst (s.val.drop p.2.val) R ∧
        p.1.val.length + R = out.val.length + N)
      (fun p => s.val.length - p.2.val) _ ⟨by simp, N, by simpa using hN, rfl⟩ ?_
    rintro ⟨o, i⟩ ⟨hi, R, hR, hsum⟩
    dsimp only at hi hR hsum
    by_cases hlt : i.val < s.val.length
    · rw [List.drop_eq_getElem_cons hlt] at hR
      obtain _ | ⟨_, _, n, R', hn, hR'⟩ := hR
      mvcgen [quic_vec.serialize_elements_bytes_loop.body, hs]
      · rename_i hx _ bytes _ hb
        obtain ⟨_, rfl⟩ := hx
        obtain ⟨n', hn', hbl⟩ := hb.1 bytes rfl
        obtain rfl : n' = n := ok.inj (hn'.symm.trans hn)
        have ha := alloc.vec.Vec.append_total o bytes (by omega)
        mvcgen [ha]
        · rename_i a ha' j hj
          have hj' : j.val = i.val + 1 := by simpa using hj
          refine ⟨⟨by omega, R', by rw [hj']; exact hR', ?_⟩, by omega⟩
          rw [ha']; simp only [List.length_append]; omega
        · scalar_tac
      · rename_i hb
        refine ⟨fun h => (by cases h), fun hne => ?_⟩
        obtain ⟨b, hb'⟩ := hb.2 hne
        cases hb'
      · exfalso; scalar_tac
      · exfalso; scalar_tac
    · mvcgen [quic_vec.serialize_elements_bytes_loop.body]
      all_goals try (exfalso; scalar_tac)
      have : i.val = s.val.length := by omega
      rw [this, List.drop_length] at hR
      cases hR
      exact ⟨by omega, fun _ => trivial⟩
  mvcgen [quic_vec.serialize_elements_bytes, hl]
  · rename_i y hy h
    exact ⟨fun v hv => by cases hv; exact h.1 hy, fun _ => ⟨_, rfl⟩⟩
  · rename_i y e hy h
    refine ⟨fun v hv => (by cases hv), fun hne => ?_⟩
    have := h.2 hne
    rw [hy] at this
    cases this

/-- Partial spec of the element loop: an `Ok` output is `out` followed by the outputs `bs` of the
elements' serializers, each related to its element by `R` (the post of `hs`). -/
theorem quic_vec.serialize_elements_bytes_partial {T : Type _} (inst : SerializeBytes T)
    (R : T → List Std.U8 → Prop)
    (hs : ∀ x, ⦃ ⌜ True ⌝ ⦄ inst.tls_serialize_bytes x
      ⦃ ⇓? r => ⌜ ∀ b, r = .Ok b → R x (b : Slice Std.U8).val ⌝ ⦄)
    (s : Slice T) (out : alloc.vec.Vec Std.U8) :
    ⦃ ⌜ True ⌝ ⦄ quic_vec.serialize_elements_bytes inst s out
    ⦃ ⇓? r => ⌜ ∀ v, r = .Ok v → ∃ bs, List.Forall₂ R s.val bs ∧
      v.val = out.val ++ bs.flatten ⌝ ⦄ := by
  have hl : ⦃ ⌜ True ⌝ ⦄ quic_vec.serialize_elements_bytes_loop inst s out 0#usize
      ⦃ ⇓? y => ⌜ y.2 = core.option.Option.None → ∃ bs, List.Forall₂ R s.val bs ∧
        y.1.val = out.val ++ bs.flatten ⌝ ⦄ := by
    unfold quic_vec.serialize_elements_bytes_loop
    refine loop_partial_spec _ (out, 0#usize)
      (fun p => ∃ bs, List.Forall₂ R (s.val.take p.2.val) bs ∧ p.1.val = out.val ++ bs.flatten)
      _ ⟨[], by simp, by simp⟩ ?_
    rintro ⟨o, i⟩ ⟨bs, hbs, ho⟩
    dsimp only at hbs ho
    mvcgen [quic_vec.serialize_elements_bytes_loop.body, hs, alloc.vec.Vec.append_partial]
    · rename_i hx _ bytes _ hb q hq j hj
      obtain ⟨hlt, rfl⟩ := hx
      have hj' : j.val = i.val + 1 := by simpa using hj
      refine ⟨bs ++ [bytes.val], ?_, ?_⟩
      · rw [hj', List.take_add_one, List.getElem?_eq_getElem hlt]
        exact List.rel_append hbs (List.Forall₂.cons (hb bytes rfl) List.Forall₂.nil)
      · rw [hq, ho]; simp
    · intro h; cases h
    · rename_i hge _
      rw [List.take_of_length_le (by scalar_tac)] at hbs
      exact ⟨bs, hbs, ho⟩
  mvcgen [quic_vec.serialize_elements_bytes, hl]
  · rename_i y hy h
    intro v hv
    cases hv
    exact h hy
  · intro v hv; cases hv

/-! ### `TlsByteVecU*::get_content_lengths` -/

/-- `Vec` deref is the identity (re-packed, so the result is type-correct at instance
transparency and `Aeneas.Std.bind_ok` can fire after `erw`). -/
theorem deref_vec_ok {T : Type _} (v : alloc.vec.Vec T) :
    alloc.vec.Vec.Insts.CoreOpsDerefDerefSlice.deref v = RustM.ok (v : Slice T) := rfl

/-- Sequencing through a total step: if `x` returns with `P`, any post of `x >>= f` follows from
the posts of `f` on the `P` values (for `⇓` and `⇓?` alike). -/
theorem triple_bind_of_total {α β : Type _} {x : RustM α} {f : α → RustM β} {P : α → Prop}
    {Q : Std.Do.PostCond β RustM.postShape}
    (hx : ⦃ ⌜ True ⌝ ⦄ x ⦃ ⇓ r => ⌜ P r ⌝ ⦄) (hf : ∀ r, P r → ⦃ ⌜ True ⌝ ⦄ f r ⦃ Q ⦄) :
    ⦃ ⌜ True ⌝ ⦄ (Aeneas.Std.bind x f) ⦃ Q ⦄ := by
  obtain ⟨a, rfl, ha⟩ := Aeneas.Std.triple_iff_exists_ok.mp hx
  simpa using hf a ha

/-- The byte count of a byte vector, `Ok` (`checked_content_length` of its `u8`s). -/
theorem checked_content_length_U8 (s : Slice Std.U8) :
    ⦃ ⌜ True ⌝ ⦄ checked_content_length U8.Insts.Tls_codecSize s
    ⦃ ⇓ r => ⌜ ∃ c, r = .Ok c ∧ c.val = s.val.length ⌝ ⦄ :=
  triple_post_mono (checked_content_length_spec _ s (SizeNat.u8 s.val))
    (fun _ h => h.1 (by scalar_tac))

/-- The start of the `get_content_lengths_char` proofs (`g`, `a`: `get_content_lengths` and
`as_slice` of the width): `c` names the byte count. -/
macro "glen_start " g:ident a:ident c:ident : tactic => `(tactic| (
  unfold $g:ident $a:ident
  simp only [deref_vec_ok]
  erw [Aeneas.Std.bind_ok]
  refine triple_bind_of_total (checked_content_length_U8 _) ?_
  rintro _ ⟨$c:ident, rfl, _⟩))

/-- The rest of the `get_content_lengths_char` proofs for the plain-`MAX` widths: `max` is the
`core.num.U*.MAX` constant, `rmax` the matching `U*.rMax`, `w` the prefix width. -/
macro "glen_finish " c:ident max:term:max rmax:term:max w:term:max : tactic => `(tactic| (
  mvcgen [checked_len_add_triple]
  all_goals (simp_all [tryCF, $max:term, $rmax:term]; try fits_rw; try simp_all [tryCF])
  all_goals try (intro h; split at h <;> simp_all)
  all_goals try (mvcgen [core.convert.From.Blanket.from_spec]; try simp [PostCond.ok])
  all_goals first | scalar_tac | (have := checkedLenAddVal_val $c:ident $w (by scalar_tac); scalar_tac)))

/-- `get_content_lengths` of a `TlsByteVecU8` never fails (an over-long vector gives `Err`); an `Ok` result is `(len + 1, len)` with `len ≤ 255`. -/
theorem tls_vec.TlsByteVecU8.get_content_lengths_char (self : tls_vec.TlsByteVecU8) :
    ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU8.get_content_lengths self
    ⦃ ⇓ r => ⌜ ∀ p : Std.Usize × Std.Usize, r = .Ok p → p.2.val = self.vec.val.length ∧
        p.1.val = self.vec.val.length + 1 ∧ self.vec.val.length ≤ 255 ⌝ ⦄ := by
  glen_start tls_vec.TlsByteVecU8.get_content_lengths tls_vec.TlsByteVecU8.as_slice c
  glen_finish c core.num.U8.MAX U8.rMax 1#usize

/-- `get_content_lengths` of a `TlsByteVecU16` never fails (an over-long vector gives `Err`); an `Ok` result is `(len + 2, len)` with `len ≤ 65535`. -/
theorem tls_vec.TlsByteVecU16.get_content_lengths_char (self : tls_vec.TlsByteVecU16) :
    ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU16.get_content_lengths self
    ⦃ ⇓ r => ⌜ ∀ p : Std.Usize × Std.Usize, r = .Ok p → p.2.val = self.vec.val.length ∧
        p.1.val = self.vec.val.length + 2 ∧ self.vec.val.length ≤ 65535 ⌝ ⦄ := by
  glen_start tls_vec.TlsByteVecU16.get_content_lengths tls_vec.TlsByteVecU16.as_slice c
  glen_finish c core.num.U16.MAX U16.rMax 2#usize

/-- `get_content_lengths` of a `TlsByteVecU32` never fails (an over-long vector gives `Err`); an `Ok` result is `(len + 4, len)` with `len ≤ 2^32 - 1`. -/
theorem tls_vec.TlsByteVecU32.get_content_lengths_char (self : tls_vec.TlsByteVecU32) :
    ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU32.get_content_lengths self
    ⦃ ⇓ r => ⌜ ∀ p : Std.Usize × Std.Usize, r = .Ok p → p.2.val = self.vec.val.length ∧
        p.1.val = self.vec.val.length + 4 ∧ self.vec.val.length ≤ 4294967295 ⌝ ⦄ := by
  glen_start tls_vec.TlsByteVecU32.get_content_lengths tls_vec.TlsByteVecU32.as_slice c
  have := numBits_eq_64
  glen_finish c core.num.U32.MAX U32.rMax 4#usize

/-- `U24::MAX` (now a monadic constant: `[255u8; 3]` is `core.array.repeat`). -/
theorem U24.MAX_ok : U24.MAX = ok (Std.Array.repeat 3#usize 255#u8) := by
  unfold U24.MAX
  simp [core.array.repeat_U8]

/-- The bytes of `U24::MAX`. -/
theorem U24.MAX_val : (Std.Array.repeat 3#usize 255#u8 : U24).val = [255#u8, 255#u8, 255#u8] := by
  simp [Std.Array.repeat_val]

/-- `U24::MAX.try_into()` as a `usize` (`From<U24>`): `Ok (2^24 - 1)`. -/
theorem try_from_U24_MAX :
    ⦃ ⌜ True ⌝ ⦄ core.convert.TryFromTUNever.Blanket.try_from
      (core.convert.Into.Blanket Usize.Insts.CoreConvertFromU24) (Std.Array.repeat 3#usize 255#u8)
    ⦃ ⇓ r => ⌜ ∃ y : Std.Usize, r = .Ok y ∧ y.val = 16777215 ⌝ ⦄ := triple_post_mono (core.convert.TryFromTUNever.Blanket.try_from_Usize_U24_content _)
    (fun _ ⟨y, hy, hv⟩ => ⟨y, hy, by simpa using hv 255#u8 255#u8 255#u8 U24.MAX_val⟩)

/-- `get_content_lengths` of a `TlsByteVecU24` never fails (an over-long vector gives `Err`); an `Ok` result is `(len + 3, len)` with `len ≤ 2^24 - 1`. -/
theorem tls_vec.TlsByteVecU24.get_content_lengths_char (self : tls_vec.TlsByteVecU24) :
    ⦃ ⌜ True ⌝ ⦄ tls_vec.TlsByteVecU24.get_content_lengths self
    ⦃ ⇓ r => ⌜ ∀ p : Std.Usize × Std.Usize, r = .Ok p → p.2.val = self.vec.val.length ∧
        p.1.val = self.vec.val.length + 3 ∧ self.vec.val.length ≤ 16777215 ⌝ ⦄ := by
  glen_start tls_vec.TlsByteVecU24.get_content_lengths tls_vec.TlsByteVecU24.as_slice c
  mvcgen [checked_len_add_triple, try_from_U24_MAX, core.result.Result.unwrap_ok_spec, U24.MAX_ok]
  all_goals (simp_all [tryCF, -List.length_eq_zero_iff]; try fits_rw; try simp_all [tryCF])
  all_goals try (intro h; split at h <;> simp_all)
  all_goals try (mvcgen [core.convert.From.Blanket.from_spec]; try simp [PostCond.ok])
  all_goals first | scalar_tac | (have := checkedLenAddVal_val c 3#usize (by scalar_tac); scalar_tac) | (obtain ⟨y, hy, -⟩ := ‹∃ y, _ = core.result.Result.Ok y ∧ _›; exact ⟨y, hy⟩)

end tls_codec
