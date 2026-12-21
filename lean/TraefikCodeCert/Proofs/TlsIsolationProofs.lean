/-
  TraefikCodeCert.Proofs.TlsIsolationProofs — Pillar I Proofs (T01–T04)
  Pure-Init Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound, <= {propext}).
-/
import TraefikCodeCert.Spec.SecuritySpec

namespace TraefikCodeCert.Proofs.TlsIsolationProofs

open TraefikCodeCert.Spec.TlsIsolation
open TraefikCodeCert.Spec.SecuritySpec

private theorem nat_beq_self (n : Nat) : (n == n) = true := Nat.beq_refl n

/-! ### T01: File Provider Unreadable CA Fail-Closed Proofs (`pkg/provider/file/file.go`) -/

theorem t01_loadCaFiles_preserves_length (cas : List CaEntry) :
    (loadCaFiles cas).length = cas.length := by
  induction cas with
  | nil => rfl
  | cons c cs ih =>
    show (readCaPatched c :: loadCaFiles cs).length = cs.length + 1
    exact congrArg Nat.succ ih

theorem t01_hasRetainedUnreadable_iff_hasUnreadable (cas : List CaEntry) :
    hasRetainedUnreadable (loadCaFiles cas) = hasUnreadableEntry cas := by
  induction cas with
  | nil => rfl
  | cons c cs ih =>
    cases hst : c.state with
    | readablePem =>
      show hasRetainedUnreadable (readCaPatched c :: loadCaFiles cs) =
        match c.state with | .unreadablePath => true | .readablePem => hasUnreadableEntry cs
      rw [readCaPatched, hst]
      exact ih
    | unreadablePath =>
      show hasRetainedUnreadable (readCaPatched c :: loadCaFiles cs) =
        match c.state with | .unreadablePath => true | .readablePem => hasUnreadableEntry cs
      rw [readCaPatched, hst]
      rfl

theorem t01_file_ca_fail_closed_sound (mode : ClientAuthMode) (cas : List CaEntry) :
    SpecT01_FileCaFailClosed mode cas := by
  intro hunread
  unfold evalTlsCaConsumer
  rw [t01_hasRetainedUnreadable_iff_hasUnreadable cas, hunread]
  rfl

theorem t01_unreadable_never_accepts_open (mode : ClientAuthMode) (cas : List CaEntry)
    (h : hasUnreadableEntry cas = true) :
    evalTlsCaConsumer mode (loadCaFiles cas) ≠ .openNoClientAuth := by
  rw [t01_file_ca_fail_closed_sound mode cas h]
  intro heq
  cases heq

theorem t01_all_readable_nonempty_enforces_mtls (c : CaEntry) (cs : List CaEntry)
    (h : hasUnreadableEntry (c :: cs) = false) :
    evalTlsCaConsumer .requireAndVerifyClientCert (loadCaFiles (c :: cs)) = .mtlsEnforced := by
  unfold evalTlsCaConsumer
  rw [t01_hasRetainedUnreadable_iff_hasUnreadable (c :: cs), h]
  rfl

theorem t01_empty_cas_no_client_auth :
    evalTlsCaConsumer .defaultOmitted (loadCaFiles []) = .openNoClientAuth ∧
    evalTlsCaConsumer .noClientCert (loadCaFiles []) = .openNoClientAuth ∧
    evalTlsCaConsumer .requireAndVerifyClientCert (loadCaFiles []) = .failClosedEmptyCa :=
  ⟨rfl, rfl, rfl⟩

/-! ### T02: EntryPoint Model TLS DeepCopy Isolation Proofs (`pkg/server/aggregator.go`) -/

def epTlsInv (initOpt : Nat) (h : EpTlsHeap) : Prop :=
  h.r1Opt = initOpt ∧ h.aliased = false

theorem t02_epTlsInv_preserved (initOpt : Nat) :
    ConstellationCore.Protocol.InvPreserved (epTlsTransSys initOpt) (epTlsInv initOpt) := by
  refine ⟨?_, ?_⟩
  · intro h hinit
    rw [hinit]
    exact ⟨rfl, rfl⟩
  · intro h h' hinv hstep
    match hstep with
    | ⟨newOpt, hnext⟩ =>
      rw [hnext]
      unfold resolveRouter2TlsStep
      rw [hinv.2]
      exact ⟨hinv.1, rfl⟩

theorem t02_entrypoint_tls_isolation_sound (initOpt : Nat) :
    SpecT02_EntrypointTlsIsolation initOpt :=
  ConstellationCore.Protocol.inv_holds_all_reachable
    (epTlsTransSys initOpt) (epTlsInv initOpt) (t02_epTlsInv_preserved initOpt)

theorem t02_single_write_preserves_r1 (initOpt newOpt : Nat) :
    (resolveRouter2TlsStep (initEpTlsHeap initOpt) newOpt).r1Opt = initOpt := rfl

theorem t02_single_write_updates_r2 (initOpt newOpt : Nat) :
    (resolveRouter2TlsStep (initEpTlsHeap initOpt) newOpt).r2Opt = newOpt := rfl

theorem t02_model_opt_preserved (initOpt newOpt : Nat) :
    (resolveRouter2TlsStep (initEpTlsHeap initOpt) newOpt).modelOpt = initOpt := rfl

/-! ### T03: Trailing-Dot FQDN Conflict Detection Proofs (`pkg/server/aggregator.go`) -/

theorem t03_natListEq_refl (xs : List Nat) : natListEq xs xs = true := by
  induction xs with
  | nil => rfl
  | cons x rest ih =>
    show ((x == x) && natListEq rest rest) = true
    rw [nat_beq_self x, ih]
    rfl

theorem t03_natListEq_eq {xs ys : List Nat} (h : natListEq xs ys = true) : xs = ys := by
  induction xs generalizing ys with
  | nil =>
    cases ys with
    | nil => rfl
    | cons _ _ => cases h
  | cons x rest ih =>
    cases ys with
    | nil => cases h
    | cons y rest2 =>
      show x :: rest = y :: rest2
      unfold natListEq at h
      cases hxy : (x == y) with
      | false =>
        rw [hxy] at h
        cases h
      | true =>
        rw [hxy] at h
        have heq_xy : x = y := Nat.eq_of_beq_eq_true hxy
        have heq_rest : rest = rest2 := ih h
        rw [heq_xy, heq_rest]

theorem t03_canonicalize_idempotent (h : FqdnHost) :
    canonicalizeHost (canonicalizeHost h) = canonicalizeHost h := rfl

theorem t03_canonicalize_ignores_trailing_dot (labels : List Nat) (d1 d2 : Bool) :
    canonicalizeHost ⟨labels, d1⟩ = canonicalizeHost ⟨labels, d2⟩ := rfl

theorem t03_trailing_dot_conflict_sound (r1 r2 : RouterTlsBinding) :
    SpecT03_TrailingDotConflict r1 r2 := by
  intro hlabels hdiff
  unfold detectTlsConflict hostExactEq canonicalizeHost
  rw [hlabels, t03_natListEq_refl r2.host.labels]
  cases hopt : (r1.tlsOption == r2.tlsOption) with
  | false => rfl
  | true =>
    exact False.elim (hdiff (Nat.eq_of_beq_eq_true hopt))

theorem t03_same_tls_option_no_conflict (r1 r2 : RouterTlsBinding)
    (heq : r1.tlsOption = r2.tlsOption) :
    detectTlsConflict r1 r2 = false := by
  unfold detectTlsConflict
  rw [heq, nat_beq_self r2.tlsOption]
  cases hostExactEq (canonicalizeHost r1.host) (canonicalizeHost r2.host) <;> rfl

theorem t03_conflict_symmetric_labels (r1 r2 : RouterTlsBinding)
    (h : detectTlsConflict r1 r2 = true) :
    r1.host.labels = r2.host.labels ∧ r1.tlsOption ≠ r2.tlsOption := by
  unfold detectTlsConflict hostExactEq canonicalizeHost at h
  cases hnl : natListEq r1.host.labels r2.host.labels with
  | false =>
    rw [hnl] at h
    cases h
  | true =>
    rw [hnl] at h
    cases hopt : (r1.tlsOption == r2.tlsOption) with
    | true =>
      rw [hopt] at h
      cases h
    | false =>
      refine ⟨t03_natListEq_eq hnl, ?_⟩
      intro heq
      rw [heq, nat_beq_self r2.tlsOption] at hopt
      cases hopt

/-! ### T04: TCP Router TLS Handshake Timeout Proofs (`pkg/tcp/tls.go`) -/

private theorem nat_beq_zero_false_of_pos {n : Nat} (h : 0 < n) : (n == 0) = false := by
  cases n with
  | zero => exact False.elim (Nat.not_lt_zero 0 h)
  | succ _ => rfl

private theorem evalHandshakeWithTimeout_pos (t c : Nat) (ht : 0 < t) :
    evalHandshakeWithTimeout t c = if c ≤ t then .completed else .timedOut := by
  unfold evalHandshakeWithTimeout
  rw [nat_beq_zero_false_of_pos ht]
  rfl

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

theorem t04_tcp_tls_handshake_bounded_sound (ctx : TcpTlsCtx) :
    SpecT04_TcpTlsHandshakeBounded ctx := by
  intro hnotHttps hpos
  have heff : effectiveHandshakeTimeout ctx = ctx.epReadTimeoutMs := by
    unfold effectiveHandshakeTimeout
    rw [hnotHttps]
    rfl
  unfold evalTcpTlsHandshake
  rw [heff, evalHandshakeWithTimeout_pos ctx.epReadTimeoutMs ctx.clientHandshakeMs hpos]
  refine ⟨?_, ?_⟩
  · cases hle : decide (ctx.clientHandshakeMs ≤ ctx.epReadTimeoutMs) with
    | true =>
      have h' : ctx.clientHandshakeMs ≤ ctx.epReadTimeoutMs := of_decide_eq_true hle
      rw [ite_of_true h']
      intro heq
      cases heq
    | false =>
      have h' : ¬ (ctx.clientHandshakeMs ≤ ctx.epReadTimeoutMs) := of_decide_eq_false hle
      rw [ite_of_false h']
      intro heq
      cases heq
  · intro hgt
    have hnotle : ¬ (ctx.clientHandshakeMs ≤ ctx.epReadTimeoutMs) := Nat.not_le_of_gt hgt
    exact ite_of_false hnotle

theorem t04_fast_handshake_completes (ctx : TcpTlsCtx)
    (hnotHttps : ctx.isHttpsForwarder = false)
    (hpos : 0 < ctx.epReadTimeoutMs)
    (hle : ctx.clientHandshakeMs ≤ ctx.epReadTimeoutMs) :
    evalTcpTlsHandshake ctx = .completed := by
  have heff : effectiveHandshakeTimeout ctx = ctx.epReadTimeoutMs := by
    unfold effectiveHandshakeTimeout
    rw [hnotHttps]
    rfl
  unfold evalTcpTlsHandshake
  rw [heff, evalHandshakeWithTimeout_pos ctx.epReadTimeoutMs ctx.clientHandshakeMs hpos]
  exact ite_of_true hle

theorem t04_https_forwarder_preserves_zero_timeout (ctx : TcpTlsCtx)
    (hhttps : ctx.isHttpsForwarder = true) :
    effectiveHandshakeTimeout ctx = 0 := by
  unfold effectiveHandshakeTimeout
  rw [hhttps]
  rfl

end TraefikCodeCert.Proofs.TlsIsolationProofs
