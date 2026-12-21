import TraefikCodeCert
open TraefikCodeCert.Spec.BoundsSandbox
open TraefikCodeCert.BugInjection.Historical.T12
theorem neg_12 : isCrossProviderNsAllowed_buggy_T12 .explicitEmpty witnessT12NsId = false := by
  decide
