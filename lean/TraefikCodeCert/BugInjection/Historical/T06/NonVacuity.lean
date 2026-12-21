import TraefikCodeCert.BugInjection.Historical.T06.Witness
import TraefikCodeCert.Proofs.HeaderFirewallProofs

namespace TraefikCodeCert.BugInjection.Historical.T06

open TraefikCodeCert.Spec.HeaderFirewall
open TraefikCodeCert.Proofs.HeaderFirewallProofs

theorem t06_non_vacuity :
    buildAuthForwardHeaders witnessT06Server witnessT06ClientClean =
      buildAuthForwardHeaders witnessT06Server witnessT06ClientForged ∧
    (buildAuthForwardHeaders witnessT06Server witnessT06ClientForged).xOriginalUri = 100 ∧
    (buildAuthForwardHeaders witnessT06Server witnessT06ClientForged).xSentFrom = none := by
  exact t06_ingress_auth_identity_derived_sound witnessT06Server witnessT06ClientClean witnessT06ClientForged

end TraefikCodeCert.BugInjection.Historical.T06
