import TraefikCodeCert.BugInjection.Historical.T01.Witness
import TraefikCodeCert.Proofs.TlsIsolationProofs

namespace TraefikCodeCert.BugInjection.Historical.T01

open TraefikCodeCert.Spec.TlsIsolation
open TraefikCodeCert.Proofs.TlsIsolationProofs

theorem t01_non_vacuity :
    hasUnreadableEntry witnessT01Cas = true ∧
    evalTlsCaConsumer .defaultOmitted (loadCaFiles witnessT01Cas) = .failClosedUnreadable := by
  exact ⟨rfl, t01_file_ca_fail_closed_sound .defaultOmitted witnessT01Cas rfl⟩

end TraefikCodeCert.BugInjection.Historical.T01
