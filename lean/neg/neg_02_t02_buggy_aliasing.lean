import TraefikCodeCert
open TraefikCodeCert.Spec.TlsIsolation
open TraefikCodeCert.BugInjection.Historical.T02
theorem neg_02 : (resolveRouter2TlsStep (initEpTlsHeap_buggy_T02 witnessT02InitOpt) witnessT02MutOpt).r1Opt = witnessT02InitOpt := by
  decide
