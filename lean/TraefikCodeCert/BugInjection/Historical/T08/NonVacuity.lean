import TraefikCodeCert.BugInjection.Historical.T08.Witness
import TraefikCodeCert.Proofs.NtlmPoolProofs

namespace TraefikCodeCert.BugInjection.Historical.T08

open TraefikCodeCert.Spec.NtlmPool
open TraefikCodeCert.Proofs.NtlmPoolProofs

theorem t08_non_vacuity :
    allSocketsUntaintedBool (fastProxyStep initFastPoolState witnessT08Req).sharedIdle = true ∧
    natMem 7 (fastProxyStep initFastPoolState witnessT08Req).stuckFrontends = true := by
  exact ⟨rfl, t08_ntlm_request_sticks_frontend initFastPoolState witnessT08Req rfl⟩

end TraefikCodeCert.BugInjection.Historical.T08
