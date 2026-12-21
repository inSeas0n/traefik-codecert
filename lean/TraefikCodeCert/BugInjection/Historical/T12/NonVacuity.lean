import TraefikCodeCert.BugInjection.Historical.T12.Witness
import TraefikCodeCert.Proofs.BoundsSandboxProofs

namespace TraefikCodeCert.BugInjection.Historical.T12

open TraefikCodeCert.Spec.BoundsSandbox
open TraefikCodeCert.Proofs.BoundsSandboxProofs

theorem t12_non_vacuity :
    isCrossProviderNsAllowed .explicitEmpty witnessT12NsId = false := by
  exact t12_k8s_empty_cross_provider_deny_all_sound witnessT12NsId

end TraefikCodeCert.BugInjection.Historical.T12
