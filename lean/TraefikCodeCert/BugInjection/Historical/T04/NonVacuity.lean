import TraefikCodeCert.BugInjection.Historical.T04.Witness
import TraefikCodeCert.Proofs.TlsIsolationProofs

namespace TraefikCodeCert.BugInjection.Historical.T04

open TraefikCodeCert.Spec.TlsIsolation
open TraefikCodeCert.Proofs.TlsIsolationProofs

theorem t04_non_vacuity :
    evalTcpTlsHandshake witnessT04Ctx = .timedOut := by
  exact (t04_tcp_tls_handshake_bounded_sound witnessT04Ctx rfl (by decide)).2 (by decide)

end TraefikCodeCert.BugInjection.Historical.T04
