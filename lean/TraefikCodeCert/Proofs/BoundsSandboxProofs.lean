/-
  TraefikCodeCert.Proofs.BoundsSandboxProofs — Pillar IV Proofs (T09–T12)
  Pure-Init Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound, <= {propext}).
-/
import TraefikCodeCert.Spec.SecuritySpec

namespace TraefikCodeCert.Proofs.BoundsSandboxProofs

open TraefikCodeCert.Spec.BoundsSandbox
open TraefikCodeCert.Spec.SecuritySpec

private theorem nat_beq_self (n : Nat) : (n == n) = true := Nat.beq_refl n

private theorem bool_and_split {a b : Bool} (h : (a && b) = true) : a = true ∧ b = true := by
  cases a with
  | false => cases h
  | true => exact ⟨rfl, h⟩

private theorem ite_of_true {α : Sort u} {P : Prop} [d : Decidable P] {a b : α} (h : P) :
    (if P then a else b) = a := by
  cases d with
  | isTrue _ => rfl
  | isFalse hn => exact False.elim (hn h)

private theorem ite_of_false {α : Sort u} {P : Prop} [d : Decidable P] {a b : α} (h : ¬ P) :
    (if P then a else b) = b := by
  cases d with
  | isTrue hp => exact False.elim (h hp)
  | isFalse _ => rfl

/-! ### T09: Compress `Accept-Encoding` Bounded Allocation & RFC 9110 `qvalue` Proofs -/

private theorem decimalsToMilli_le_999 (ds : List Nat)
    (hlen : ds.length ≤ 3) (hdig : allDigits ds = true) :
    decimalsToMilli ds ≤ 999 := by
  match ds with
  | [] => exact Nat.zero_le 999
  | [d1] =>
    have ⟨h1, _⟩ := bool_and_split hdig
    have hd1 : d1 ≤ 9 := of_decide_eq_true h1
    have hmul : d1 * 100 ≤ 9 * 100 := Nat.mul_le_mul_right 100 hd1
    exact Nat.le_trans hmul (by decide : 9 * 100 ≤ 999)
  | [d1, d2] =>
    have ⟨h1, hr1⟩ := bool_and_split hdig
    have ⟨h2, _⟩ := bool_and_split hr1
    have hd1 : d1 ≤ 9 := of_decide_eq_true h1
    have hd2 : d2 ≤ 9 := of_decide_eq_true h2
    have hsum : d1 * 100 + d2 * 10 ≤ 9 * 100 + 9 * 10 :=
      Nat.add_le_add (Nat.mul_le_mul_right 100 hd1) (Nat.mul_le_mul_right 10 hd2)
    exact Nat.le_trans hsum (by decide : 9 * 100 + 9 * 10 ≤ 999)
  | [d1, d2, d3] =>
    have ⟨h1, hr1⟩ := bool_and_split hdig
    have ⟨h2, hr2⟩ := bool_and_split hr1
    have ⟨h3, _⟩ := bool_and_split hr2
    have hd1 : d1 ≤ 9 := of_decide_eq_true h1
    have hd2 : d2 ≤ 9 := of_decide_eq_true h2
    have hd3 : d3 ≤ 9 := of_decide_eq_true h3
    have h12 : d1 * 100 + d2 * 10 ≤ 9 * 100 + 9 * 10 :=
      Nat.add_le_add (Nat.mul_le_mul_right 100 hd1) (Nat.mul_le_mul_right 10 hd2)
    exact Nat.add_le_add h12 hd3
  | _ :: _ :: _ :: _ :: rest =>
    have h4 : 4 ≤ rest.length + 4 := Nat.le_add_left 4 rest.length
    have hle3 : rest.length + 4 ≤ 3 := hlen
    exact False.elim (Nat.not_lt_of_ge (Nat.le_trans h4 hle3) (by decide : 3 < 4))

theorem t09_parseQValueMilli_le_1000 (q : QToken) : parseQValueMilli q ≤ 1000 := by
  cases q with
  | omitted => exact Nat.le_refl 1000
  | invalid => exact Nat.zero_le 1000
  | one ds =>
    show (if (decide (ds.length ≤ 3) && allZeroDigits ds) = true then 1000 else 0) ≤ 1000
    cases (decide (ds.length ≤ 3) && allZeroDigits ds) with
    | true => exact Nat.le_refl 1000
    | false => exact Nat.zero_le 1000
  | zero ds =>
    show (if (decide (ds.length ≤ 3) && allDigits ds) = true then decimalsToMilli ds else 0) ≤ 1000
    cases hlen : decide (ds.length ≤ 3) with
    | false => exact Nat.zero_le 1000
    | true =>
      cases hdig : allDigits ds with
      | false => exact Nat.zero_le 1000
      | true =>
        exact Nat.le_trans (decimalsToMilli_le_999 ds (of_decide_eq_true hlen) hdig) (by decide : 999 ≤ 1000)

private def eraseFirstNat (x : Nat) : List Nat → List Nat
  | [] => []
  | y :: ys => if x == y then ys else y :: eraseFirstNat x ys

private theorem eraseFirstNat_length_succ (x : Nat) (xs : List Nat) (h : natInList x xs = true) :
    (eraseFirstNat x xs).length + 1 = xs.length := by
  induction xs with
  | nil => cases h
  | cons y ys ih =>
    unfold eraseFirstNat
    cases hxy : (x == y) with
    | true => rfl
    | false =>
      unfold natInList at h
      rw [hxy] at h
      exact congrArg Nat.succ (ih h)

private theorem natInList_eraseFirstNat_of_ne {x y : Nat} (hne : y ≠ x) (xs : List Nat)
    (hy : natInList y xs = true) : natInList y (eraseFirstNat x xs) = true := by
  induction xs with
  | nil => cases hy
  | cons z zs ih =>
    unfold eraseFirstNat
    cases hxz : (x == z) with
    | true =>
      have heq_xz : x = z := Nat.eq_of_beq_eq_true hxz
      unfold natInList at hy
      cases hyz : (y == z) with
      | true =>
        have heq_yz : y = z := Nat.eq_of_beq_eq_true hyz
        exact False.elim (hne (Eq.trans heq_yz heq_xz.symm))
      | false =>
        rw [hyz] at hy
        exact hy
    | false =>
      unfold natInList at hy
      cases hyz : (y == z) with
      | true =>
        show ((y == z) || natInList y (eraseFirstNat x zs)) = true
        rw [hyz]
        rfl
      | false =>
        rw [hyz] at hy
        show ((y == z) || natInList y (eraseFirstNat x zs)) = true
        rw [hyz]
        exact ih hy

private def noDupEncIds : List ParsedEnc → Prop
  | [] => True
  | e :: es => encInParsed e.encId es = false ∧ noDupEncIds es

private def allSupported (supported : List Nat) (acc : List ParsedEnc) : Prop :=
  ∀ e, e ∈ acc → natInList e.encId supported = true

private def allWeightsValid (acc : List ParsedEnc) : Prop :=
  ∀ e, e ∈ acc → 0 < e.milliWeight ∧ e.milliWeight ≤ 1000

private theorem encInParsed_false_ne {id : Nat} {es : List ParsedEnc}
    (h : encInParsed id es = false) {e : ParsedEnc} (hm : e ∈ es) : e.encId ≠ id := by
  induction es with
  | nil => cases hm
  | cons x xs ih =>
    unfold encInParsed at h
    cases hx : (x.encId == id) with
    | true =>
      rw [hx] at h
      cases h
    | false =>
      rw [hx] at h
      cases hm with
      | head =>
        intro heq
        rw [heq, nat_beq_self id] at hx
        cases hx
      | tail _ hm' => exact ih h hm'

private theorem nodup_supported_length_le (acc : List ParsedEnc) (supported : List Nat)
    (hnd : noDupEncIds acc) (hsup : allSupported supported acc) :
    acc.length ≤ supported.length := by
  induction acc generalizing supported with
  | nil => exact Nat.zero_le supported.length
  | cons e es ih =>
    have he_in : natInList e.encId supported = true := hsup e (.head es)
    have hsup' : allSupported (eraseFirstNat e.encId supported) es := by
      intro e' hm'
      have hne : e'.encId ≠ e.encId := encInParsed_false_ne hnd.1 hm'
      exact natInList_eraseFirstNat_of_ne hne supported (hsup e' (.tail e hm'))
    have hle : es.length ≤ (eraseFirstNat e.encId supported).length := ih (eraseFirstNat e.encId supported) hnd.2 hsup'
    have hsucc : es.length + 1 ≤ (eraseFirstNat e.encId supported).length + 1 := Nat.succ_le_succ hle
    rw [eraseFirstNat_length_succ e.encId supported he_in] at hsucc
    exact hsucc

private theorem encInParsed_upsert_eq (id x w : Nat) (acc : List ParsedEnc) :
    encInParsed x (upsertMaxWeight id w acc) = ((id == x) || encInParsed x acc) := by
  induction acc with
  | nil =>
    unfold upsertMaxWeight encInParsed
    cases (id == x) <;> rfl
  | cons e es ih =>
    unfold upsertMaxWeight
    cases he : (e.encId == id) with
    | true =>
      have heq : e.encId = id := Nat.eq_of_beq_eq_true he
      show ((e.encId == x) || encInParsed x es) = ((id == x) || ((e.encId == x) || encInParsed x es))
      rw [heq]
      cases (id == x) <;> rfl
    | false =>
      show ((e.encId == x) || encInParsed x (upsertMaxWeight id w es)) =
           ((id == x) || ((e.encId == x) || encInParsed x es))
      rw [ih]
      cases (e.encId == x) <;> cases (id == x) <;> rfl

private theorem upsert_preserves_nodup (id w : Nat) (acc : List ParsedEnc) (hnd : noDupEncIds acc) :
    noDupEncIds (upsertMaxWeight id w acc) := by
  induction acc with
  | nil => exact ⟨rfl, trivial⟩
  | cons e es ih =>
    unfold upsertMaxWeight
    cases he : (e.encId == id) with
    | true =>
      exact ⟨hnd.1, hnd.2⟩
    | false =>
      refine ⟨?_, ih hnd.2⟩
      show encInParsed e.encId (upsertMaxWeight id w es) = false
      rw [encInParsed_upsert_eq]
      have hid_ne : (id == e.encId) = false := by
        cases hrev : (id == e.encId) with
        | false => rfl
        | true =>
          have h1 : id = e.encId := Nat.eq_of_beq_eq_true hrev
          rw [h1, nat_beq_self e.encId] at he
          cases he
      rw [hid_ne, hnd.1]
      rfl

private theorem upsert_preserves_supported (supported : List Nat) (id w : Nat) (acc : List ParsedEnc)
    (hid : natInList id supported = true) (hsup : allSupported supported acc) :
    allSupported supported (upsertMaxWeight id w acc) := by
  induction acc with
  | nil =>
    intro e hm
    cases hm with
    | head => exact hid
    | tail _ hm' => cases hm'
  | cons e es ih =>
    unfold upsertMaxWeight
    cases he : (e.encId == id) with
    | true =>
      intro e' hm'
      cases hm' with
      | head => exact hsup e (.head es)
      | tail _ hm2 => exact hsup e' (.tail e hm2)
    | false =>
      intro e' hm'
      cases hm' with
      | head => exact hsup e (.head es)
      | tail _ hm2 => exact ih (fun x hx => hsup x (.tail e hx)) e' hm2

private theorem upsert_preserves_weights (id w : Nat) (acc : List ParsedEnc)
    (hwpos : 0 < w) (hwle : w ≤ 1000) (hacc : allWeightsValid acc) :
    allWeightsValid (upsertMaxWeight id w acc) := by
  induction acc with
  | nil =>
    intro e hm
    cases hm with
    | head => exact ⟨hwpos, hwle⟩
    | tail _ hm' => cases hm'
  | cons e es ih =>
    unfold upsertMaxWeight
    cases he : (e.encId == id) with
    | true =>
      intro e' hm'
      cases hm' with
      | head =>
        cases hlt : decide (e.milliWeight < w) with
        | true =>
          have h' : e.milliWeight < w := of_decide_eq_true hlt
          show 0 < (if e.milliWeight < w then w else e.milliWeight) ∧
               (if e.milliWeight < w then w else e.milliWeight) ≤ 1000
          rw [ite_of_true h']
          exact ⟨hwpos, hwle⟩
        | false =>
          have h' : ¬ (e.milliWeight < w) := of_decide_eq_false hlt
          show 0 < (if e.milliWeight < w then w else e.milliWeight) ∧
               (if e.milliWeight < w then w else e.milliWeight) ≤ 1000
          rw [ite_of_false h']
          exact hacc e (.head es)
      | tail _ hm2 => exact hacc e' (.tail e hm2)
    | false =>
      intro e' hm'
      cases hm' with
      | head => exact hacc e (.head es)
      | tail _ hm2 => exact ih (fun x hx => hacc x (.tail e hx)) e' hm2

private theorem nat_pos_of_beq_zero_false {w : Nat} (h : (w == 0) = false) : 0 < w := by
  cases w with
  | zero => cases h
  | succ _ => exact Nat.zero_lt_succ _

private theorem parseAcceptableStep_preserves (supported : List Nat) (acc : List ParsedEnc) (it : AcceptItem)
    (hnd : noDupEncIds acc) (hsup : allSupported supported acc) (hw : allWeightsValid acc) :
    noDupEncIds (parseAcceptableStep supported acc it) ∧
    allSupported supported (parseAcceptableStep supported acc it) ∧
    allWeightsValid (parseAcceptableStep supported acc it) := by
  unfold parseAcceptableStep
  dsimp only
  cases hmem : natInList it.encId supported with
  | false => exact ⟨hnd, hsup, hw⟩
  | true =>
    cases hw0 : (parseQValueMilli it.q == 0) with
    | true => exact ⟨hnd, hsup, hw⟩
    | false =>
      have hpos : 0 < parseQValueMilli it.q := nat_pos_of_beq_zero_false hw0
      have hle : parseQValueMilli it.q ≤ 1000 := t09_parseQValueMilli_le_1000 it.q
      exact ⟨upsert_preserves_nodup it.encId _ acc hnd,
             upsert_preserves_supported supported it.encId _ acc hmem hsup,
             upsert_preserves_weights it.encId _ acc hpos hle hw⟩

private theorem parseAcceptableAux_preserves (supported : List Nat) (items : List AcceptItem)
    (acc : List ParsedEnc)
    (hnd : noDupEncIds acc) (hsup : allSupported supported acc) (hw : allWeightsValid acc) :
    noDupEncIds (parseAcceptableAux supported items acc) ∧
    allSupported supported (parseAcceptableAux supported items acc) ∧
    allWeightsValid (parseAcceptableAux supported items acc) := by
  induction items generalizing acc with
  | nil => exact ⟨hnd, hsup, hw⟩
  | cons it rest ih =>
    have hstep := parseAcceptableStep_preserves supported acc it hnd hsup hw
    exact ih (parseAcceptableStep supported acc it) hstep.1 hstep.2.1 hstep.2.2

theorem t09_accept_encoding_bounded_sound (items : List AcceptItem) (supported : List Nat) :
    SpecT09_AcceptEncodingBounded items supported := by
  have hinv := parseAcceptableAux_preserves supported items [] trivial
    (fun _ hm => by cases hm) (fun _ hm => by cases hm)
  exact ⟨nodup_supported_length_le _ supported hinv.1 hinv.2.1, hinv.2.2⟩

theorem t09_default_four_encodings_cap (items : List AcceptItem) (supported : List Nat)
    (h4 : supported.length ≤ 4) :
    (parseAcceptableEncodings items supported).length ≤ 4 :=
  Nat.le_trans (t09_accept_encoding_bounded_sound items supported).1 h4

theorem t09_invalid_qvalue_rejected :
    parseQValueMilli .invalid = 0 ∧
    parseQValueMilli (.zero [1, 2, 3, 4]) = 0 ∧
    parseQValueMilli (.one [0, 1]) = 0 := ⟨rfl, rfl, rfl⟩

/-! ### T10: Compress Middleware Brotli & Zstd Memory Cap Proofs (`compress.go`) -/

theorem t10_compress_memory_capped_sound (k : Nat) :
    SpecT10_CompressMemoryCapped k := by
  refine ⟨rfl, rfl, ?_, ?_⟩
  · exact Nat.mul_le_mul_left k (by decide : 3840 ≤ 4096)
  · exact Nat.mul_le_mul_left k (by decide : 960 ≤ 1024)

theorem t10_brotli_options_within_cap :
    traefikBrotliOpts.quality ≤ 5 ∧ traefikBrotliOpts.lgWin ≤ 18 :=
  ⟨Nat.le_refl 5, Nat.le_refl 18⟩

theorem t10_zstd_options_within_cap :
    traefikZstdOpts.concurrency = 1 ∧ traefikZstdOpts.lowerEncoderMem = true ∧
    traefikZstdOpts.windowBytes ≤ 131072 :=
  ⟨rfl, rfl, Nat.le_refl 131072⟩

/-! ### T11: WASM Plugin `os.Root` Mount & Symlink Confinement Proofs -/

private theorem resolveUnderRoot_never_escapes (fuel : Nat) (cur : List Nat) (symlinks : List GuestPath) :
    resolveUnderRoot fuel cur symlinks ≠ .escapedHost := by
  induction fuel generalizing cur symlinks with
  | zero =>
    cases symlinks with
    | nil => intro h; cases h
    | cons _ _ => intro h; cases h
  | succ f ih =>
    cases symlinks with
    | nil => intro h; cases h
    | cons t rest =>
      unfold resolveUnderRoot
      cases joinRel (parentDir cur) t with
      | none => intro h; cases h
      | some nextCur => exact ih nextCur rest

theorem t11_wasm_root_confinement_sound (dirStack : List Nat) (p : GuestPath) (symlinks : List GuestPath) :
    SpecT11_WasmRootConfinement dirStack p symlinks := by
  refine ⟨?_, ?_, rfl⟩
  · unfold wasmOpenConfined
    cases joinRel dirStack p with
    | none => intro h; cases h
    | some base => exact resolveUnderRoot_never_escapes maxSymlinkHops base symlinks
  · intro habs
    unfold wasmOpenConfined joinRel
    rw [habs]
    rfl

theorem t11_parent_escape_from_root_rejected (rest : List PathSeg) (symlinks : List GuestPath) :
    wasmOpenConfined [] ⟨false, .parent :: rest⟩ symlinks = .errPerm := rfl

theorem t11_absolute_symlink_target_rejected (dirStack : List Nat) (p : GuestPath)
    (base : List Nat) (hbase : joinRel dirStack p = some base)
    (segs : List PathSeg) (rest : List GuestPath) :
    wasmOpenConfined dirStack p (⟨true, segs⟩ :: rest) = .errPerm := by
  show (match joinRel dirStack p with
        | none => WasmFsOutcome.errPerm
        | some b => resolveUnderRoot maxSymlinkHops b (⟨true, segs⟩ :: rest)) = WasmFsOutcome.errPerm
  rw [hbase]
  rfl

/-! ### T12: Kubernetes `crossProviderNamespaces` Empty-List Deny-All Proofs -/

theorem t12_k8s_empty_cross_provider_deny_all_sound (nsId : Nat) :
    SpecT12_K8sEmptyCrossProviderDenyAll nsId := rfl

theorem t12_unset_allows_all (nsId : Nat) :
    isCrossProviderNsAllowed .unset nsId = true := rfl

theorem t12_explicit_list_membership_exact (xs : List Nat) (nsId : Nat) :
    isCrossProviderNsAllowed (.explicitList xs) nsId = natInList nsId xs := rfl

theorem t12_explicit_list_head_allowed (nsId : Nat) (xs : List Nat) :
    isCrossProviderNsAllowed (.explicitList (nsId :: xs)) nsId = true := by
  show ((nsId == nsId) || natInList nsId xs) = true
  rw [nat_beq_self nsId]
  rfl

end TraefikCodeCert.Proofs.BoundsSandboxProofs
