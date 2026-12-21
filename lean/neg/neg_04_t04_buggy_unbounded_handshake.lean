import TraefikCodeCert
open TraefikCodeCert.Spec.TlsIsolation
open TraefikCodeCert.BugInjection.Historical.T04
theorem neg_04 : evalTcpTlsHandshake_buggy_T04 witnessT04Ctx = .timedOut := by
  decide
