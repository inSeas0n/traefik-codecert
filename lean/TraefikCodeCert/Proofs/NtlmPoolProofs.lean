/-
  TraefikCodeCert.Proofs.NtlmPoolProofs — Pillar III Proofs (T07–T08)
  Pure-Init Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound, <= {propext}).
-/
import TraefikCodeCert.Spec.SecuritySpec

namespace TraefikCodeCert.Proofs.NtlmPoolProofs

open TraefikCodeCert.Spec.NtlmPool
open TraefikCodeCert.Spec.SecuritySpec

private theorem nat_beq_self (n : Nat) : (n == n) = true := Nat.beq_refl n

/-! ### T07: KerberosRoundTripper `Authorization` & `Proxy-Authorization` Isolation (`kerberos/roundtripper.go`) -/

theorem t07_proxy_auth_connection_bound_sound (ctx : KerberosReqCtx) :
    SpecT07_ProxyAuthConnectionBound ctx := by
  intro hctx hscheme
  unfold selectKerberosPool
  rw [hctx]
  cases hstuck : ctx.alreadyStuck with
  | true => rfl
  | false =>
    cases hscheme with
    | inl ha =>
      rw [ha]
      rfl
    | inr hp =>
      rw [hp]
      cases hasConnBoundScheme ctx.authHeaders <;> rfl

theorem t07_already_stuck_stays_dedicated (ctx : KerberosReqCtx)
    (hctx : ctx.hasConnCtx = true) (hstuck : ctx.alreadyStuck = true) :
    selectKerberosPool ctx = .dedicatedSticky := by
  unfold selectKerberosPool
  rw [hctx, hstuck]
  rfl

theorem t07_non_connbound_uses_shared (ctx : KerberosReqCtx)
    (hctx : ctx.hasConnCtx = true)
    (hstuck : ctx.alreadyStuck = false)
    (ha : hasConnBoundScheme ctx.authHeaders = false)
    (hp : hasConnBoundScheme ctx.proxyAuthHeaders = false) :
    selectKerberosPool ctx = .sharedOriginal := by
  unfold selectKerberosPool
  rw [hctx, hstuck, ha, hp]
  rfl

theorem t07_ntlm_head_detected (rest : List AuthScheme) :
    hasConnBoundScheme (.ntlm :: rest) = true := rfl

theorem t07_negotiate_head_detected (rest : List AuthScheme) :
    hasConnBoundScheme (.negotiate :: rest) = true := rfl

theorem t07_basic_bearer_not_connbound :
    hasConnBoundScheme [.basic, .bearer, .none] = false := rfl

/-! ### T08: FastProxy Sticky Dedicated Connection Pool Isolation (`pkg/proxy/fast/{connpool,proxy}.go`) -/

def fastPoolInv (st : FastPoolState) : Prop :=
  allSocketsUntainted st.sharedIdle

theorem t08_fastPoolInv_preserved :
    ConstellationCore.Protocol.InvPreserved fastPoolTransSys fastPoolInv := by
  refine ⟨?_, ?_⟩
  · intro st hinit
    rw [hinit]
    exact trivial
  · intro st st' hinv hstep
    match hstep with
    | ⟨r, hnext⟩ =>
      rw [hnext]
      unfold fastProxyStep
      dsimp only
      cases hcond : (natMem r.frontendId st.stuckFrontends || reqCarriesConnBoundAuth r) with
      | true => exact hinv
      | false => exact ⟨rfl, hinv⟩

theorem t08_fast_proxy_pool_isolation_sound :
    SpecT08_FastProxyPoolIsolation :=
  ConstellationCore.Protocol.inv_holds_all_reachable
    fastPoolTransSys fastPoolInv t08_fastPoolInv_preserved

theorem t08_ntlm_request_never_grows_shared_pool (st : FastPoolState) (r : FastProxyReq)
    (h : reqCarriesConnBoundAuth r = true) :
    (fastProxyStep st r).sharedIdle = st.sharedIdle := by
  unfold fastProxyStep
  dsimp only
  rw [h]
  cases natMem r.frontendId st.stuckFrontends <;> rfl

theorem t08_ntlm_request_sticks_frontend (st : FastPoolState) (r : FastProxyReq)
    (h : reqCarriesConnBoundAuth r = true) :
    natMem r.frontendId (fastProxyStep st r).stuckFrontends = true := by
  unfold fastProxyStep
  dsimp only
  rw [h]
  cases hm : natMem r.frontendId st.stuckFrontends with
  | true => exact hm
  | false =>
    show ((r.frontendId == r.frontendId) || natMem r.frontendId st.stuckFrontends) = true
    rw [nat_beq_self r.frontendId]
    rfl

theorem t08_subsequent_req_on_stuck_frontend_isolated (st : FastPoolState) (r : FastProxyReq)
    (h : natMem r.frontendId st.stuckFrontends = true) :
    (fastProxyStep st r).sharedIdle = st.sharedIdle := by
  unfold fastProxyStep
  dsimp only
  rw [h]
  rfl

theorem t08_allSocketsUntaintedBool_sound (ss : List BackendSocket)
    (h : allSocketsUntaintedBool ss = true) : allSocketsUntainted ss := by
  induction ss with
  | nil => exact trivial
  | cons s rest ih =>
    cases ht : s.taintedByFrontend with
    | none =>
      unfold allSocketsUntaintedBool at h
      rw [ht] at h
      exact ⟨ht, ih h⟩
    | some _ =>
      unfold allSocketsUntaintedBool at h
      rw [ht] at h
      cases h

end TraefikCodeCert.Proofs.NtlmPoolProofs
