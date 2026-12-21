import TraefikCodeCert.BugInjection.Historical.T09.Witness
import TraefikCodeCert.Proofs.BoundsSandboxProofs

namespace TraefikCodeCert.BugInjection.Historical.T09

open TraefikCodeCert.Spec.BoundsSandbox
open TraefikCodeCert.Proofs.BoundsSandboxProofs

theorem t09_non_vacuity :
    (parseAcceptableEncodings witnessT09Items witnessT09Supported).length ≤ witnessT09Supported.length := by
  exact (t09_accept_encoding_bounded_sound witnessT09Items witnessT09Supported).1

end TraefikCodeCert.BugInjection.Historical.T09
