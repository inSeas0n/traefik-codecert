import TraefikCodeCert.BugInjection.Historical.T08.Witness

namespace TraefikCodeCert.BugInjection.Historical.T08

open TraefikCodeCert.Spec.NtlmPool

theorem t08_buggy_taints_shared_idle_pool :
    allSocketsUntaintedBool (fastProxyStep_buggy_T08 initFastPoolState witnessT08Req).sharedIdle ≠ true := by
  decide

theorem t08_disproof_buggy_violates_spec :
    ¬ (∀ r : FastProxyReq,
      allSocketsUntaintedBool (fastProxyStep_buggy_T08 initFastPoolState r).sharedIdle = true) := by
  intro hall
  exact t08_buggy_taints_shared_idle_pool (hall witnessT08Req)

end TraefikCodeCert.BugInjection.Historical.T08
