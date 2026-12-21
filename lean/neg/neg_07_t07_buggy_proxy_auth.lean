import TraefikCodeCert
open TraefikCodeCert.Spec.NtlmPool
open TraefikCodeCert.BugInjection.Historical.T07
theorem neg_07 : selectKerberosPool_buggy_T07 witnessT07Ctx = .dedicatedSticky := by
  decide
