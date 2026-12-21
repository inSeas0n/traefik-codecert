import TraefikCodeCert.BugInjection.Historical.T03.Witness
import TraefikCodeCert.Proofs.TlsIsolationProofs

namespace TraefikCodeCert.BugInjection.Historical.T03

open TraefikCodeCert.Spec.TlsIsolation
open TraefikCodeCert.Proofs.TlsIsolationProofs

theorem t03_non_vacuity :
    witnessT03R1.host.labels = witnessT03R2.host.labels ∧
    detectTlsConflict witnessT03R1 witnessT03R2 = true := by
  exact ⟨rfl, t03_trailing_dot_conflict_sound witnessT03R1 witnessT03R2 rfl (by decide)⟩

end TraefikCodeCert.BugInjection.Historical.T03
