import TraefikCodeCert.BugInjection.Historical.T03.Witness

namespace TraefikCodeCert.BugInjection.Historical.T03

open TraefikCodeCert.Spec.TlsIsolation

theorem t03_buggy_misses_trailing_dot_conflict :
    detectTlsConflict_buggy_T03 witnessT03R1 witnessT03R2 ≠ true := by
  decide

theorem t03_disproof_buggy_violates_spec :
    ¬ (∀ r1 r2 : RouterTlsBinding,
      r1.host.labels = r2.host.labels → r1.tlsOption ≠ r2.tlsOption →
      detectTlsConflict_buggy_T03 r1 r2 = true) := by
  intro hall
  exact t03_buggy_misses_trailing_dot_conflict (hall witnessT03R1 witnessT03R2 rfl (by decide))

end TraefikCodeCert.BugInjection.Historical.T03
