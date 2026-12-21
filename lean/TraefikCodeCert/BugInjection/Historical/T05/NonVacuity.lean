import TraefikCodeCert.BugInjection.Historical.T05.Witness
import TraefikCodeCert.Proofs.HeaderFirewallProofs

namespace TraefikCodeCert.BugInjection.Historical.T05

open TraefikCodeCert.Spec.HeaderFirewall
open TraefikCodeCert.Proofs.HeaderFirewallProofs

theorem t05_non_vacuity :
    allTrailerValuesEmpty (stripOutTrailers witnessT05Trailers) = true ∧
    trailerNames (stripOutTrailers witnessT05Trailers) = [42] := by
  exact t05_request_trailers_stripped_sound witnessT05Trailers

end TraefikCodeCert.BugInjection.Historical.T05
