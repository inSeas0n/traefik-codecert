import TraefikCodeCert.BugInjection.Historical.T07.Witness

namespace TraefikCodeCert.BugInjection.Historical.T07

open TraefikCodeCert.Spec.NtlmPool

theorem t07_buggy_routes_proxy_auth_shared :
    selectKerberosPool_buggy_T07 witnessT07Ctx ≠ .dedicatedSticky := by
  decide

theorem t07_disproof_buggy_violates_spec :
    ¬ (∀ ctx : KerberosReqCtx,
      ctx.hasConnCtx = true →
      (hasConnBoundScheme ctx.authHeaders = true ∨ hasConnBoundScheme ctx.proxyAuthHeaders = true) →
      selectKerberosPool_buggy_T07 ctx = .dedicatedSticky) := by
  intro hall
  exact t07_buggy_routes_proxy_auth_shared (hall witnessT07Ctx rfl (Or.inr rfl))

end TraefikCodeCert.BugInjection.Historical.T07
