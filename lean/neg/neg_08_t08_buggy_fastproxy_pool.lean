import TraefikCodeCert
open TraefikCodeCert.Spec.NtlmPool
open TraefikCodeCert.BugInjection.Historical.T08
theorem neg_08 : allSocketsUntaintedBool (fastProxyStep_buggy_T08 initFastPoolState witnessT08Req).sharedIdle = true := by
  decide
