import TraefikCodeCert.BugInjection.Historical.T12.Witness

namespace TraefikCodeCert.BugInjection.Historical.T12

open TraefikCodeCert.Spec.BoundsSandbox

theorem t12_buggy_allows_namespace_when_empty :
    isCrossProviderNsAllowed_buggy_T12 .explicitEmpty witnessT12NsId ≠ false := by
  decide

theorem t12_disproof_buggy_violates_spec :
    ¬ (∀ nsId : Nat, isCrossProviderNsAllowed_buggy_T12 .explicitEmpty nsId = false) := by
  intro hall
  exact t12_buggy_allows_namespace_when_empty (hall witnessT12NsId)

end TraefikCodeCert.BugInjection.Historical.T12
