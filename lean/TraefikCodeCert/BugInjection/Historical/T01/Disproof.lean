import TraefikCodeCert.BugInjection.Historical.T01.Witness

namespace TraefikCodeCert.BugInjection.Historical.T01

open TraefikCodeCert.Spec.TlsIsolation

theorem t01_buggy_drops_unreadable_ca :
    evalTlsCaConsumer .defaultOmitted (loadCaFiles_buggy_T01 witnessT01Cas) = .openNoClientAuth := by
  decide

theorem t01_disproof_buggy_violates_spec :
    ¬ (∀ (mode : ClientAuthMode) (cas : List CaEntry),
      hasUnreadableEntry cas = true →
      evalTlsCaConsumer mode (loadCaFiles_buggy_T01 cas) = .failClosedUnreadable) := by
  intro hall
  have h1 := hall .defaultOmitted witnessT01Cas rfl
  rw [t01_buggy_drops_unreadable_ca] at h1
  cases h1

end TraefikCodeCert.BugInjection.Historical.T01
