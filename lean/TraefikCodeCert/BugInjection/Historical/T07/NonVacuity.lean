import TraefikCodeCert.BugInjection.Historical.T07.Witness
import TraefikCodeCert.Proofs.NtlmPoolProofs

namespace TraefikCodeCert.BugInjection.Historical.T07

open TraefikCodeCert.Spec.NtlmPool
open TraefikCodeCert.Proofs.NtlmPoolProofs

theorem t07_non_vacuity :
    selectKerberosPool witnessT07Ctx = .dedicatedSticky := by
  exact t07_proxy_auth_connection_bound_sound witnessT07Ctx rfl (Or.inr rfl)

end TraefikCodeCert.BugInjection.Historical.T07
