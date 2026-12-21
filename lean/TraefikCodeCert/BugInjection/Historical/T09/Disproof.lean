import TraefikCodeCert.BugInjection.Historical.T09.Witness

namespace TraefikCodeCert.BugInjection.Historical.T09

open TraefikCodeCert.Spec.BoundsSandbox

theorem t09_buggy_exceeds_supported_len :
    ¬ ((parseAcceptableEncodings_buggy_T09 witnessT09Items witnessT09Supported).length ≤ witnessT09Supported.length) := by
  decide

theorem t09_disproof_buggy_violates_spec :
    ¬ (∀ (items : List AcceptItem) (supported : List Nat),
      (parseAcceptableEncodings_buggy_T09 items supported).length ≤ supported.length) := by
  intro hall
  exact t09_buggy_exceeds_supported_len (hall witnessT09Items witnessT09Supported)

end TraefikCodeCert.BugInjection.Historical.T09
