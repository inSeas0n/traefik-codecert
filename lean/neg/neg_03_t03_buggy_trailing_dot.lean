import TraefikCodeCert
open TraefikCodeCert.Spec.TlsIsolation
open TraefikCodeCert.BugInjection.Historical.T03
theorem neg_03 : detectTlsConflict_buggy_T03 witnessT03R1 witnessT03R2 = true := by
  decide
