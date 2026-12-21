import TraefikCodeCert.BugInjection.Historical.T02.Witness

namespace TraefikCodeCert.BugInjection.Historical.T02

open TraefikCodeCert.Spec.TlsIsolation

theorem t02_buggy_aliases_r1_tls_opt :
    (resolveRouter2TlsStep (initEpTlsHeap_buggy_T02 witnessT02InitOpt) witnessT02MutOpt).r1Opt ≠ witnessT02InitOpt := by
  decide

theorem t02_disproof_buggy_violates_spec :
    ¬ (∀ (initOpt newOpt : Nat),
      (resolveRouter2TlsStep (initEpTlsHeap_buggy_T02 initOpt) newOpt).r1Opt = initOpt) := by
  intro hall
  exact t02_buggy_aliases_r1_tls_opt (hall witnessT02InitOpt witnessT02MutOpt)

end TraefikCodeCert.BugInjection.Historical.T02
