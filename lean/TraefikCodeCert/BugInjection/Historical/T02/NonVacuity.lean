import TraefikCodeCert.BugInjection.Historical.T02.Witness
import TraefikCodeCert.Proofs.TlsIsolationProofs

namespace TraefikCodeCert.BugInjection.Historical.T02

open TraefikCodeCert.Spec.TlsIsolation
open TraefikCodeCert.Proofs.TlsIsolationProofs

theorem t02_non_vacuity :
    (resolveRouter2TlsStep (initEpTlsHeap witnessT02InitOpt) witnessT02MutOpt).r1Opt = witnessT02InitOpt ∧
    (resolveRouter2TlsStep (initEpTlsHeap witnessT02InitOpt) witnessT02MutOpt).r2Opt = witnessT02MutOpt := by
  exact ⟨t02_single_write_preserves_r1 witnessT02InitOpt witnessT02MutOpt,
         t02_single_write_updates_r2 witnessT02InitOpt witnessT02MutOpt⟩

end TraefikCodeCert.BugInjection.Historical.T02
