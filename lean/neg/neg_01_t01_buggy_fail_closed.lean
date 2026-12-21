import TraefikCodeCert
open TraefikCodeCert.Spec.TlsIsolation
open TraefikCodeCert.BugInjection.Historical.T01
theorem neg_01 : evalTlsCaConsumer .defaultOmitted (loadCaFiles_buggy_T01 witnessT01Cas) = .failClosedUnreadable := by
  decide
