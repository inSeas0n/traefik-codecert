import TraefikCodeCert.BugInjection.Historical.T06.Witness

namespace TraefikCodeCert.BugInjection.Historical.T06

open TraefikCodeCert.Spec.HeaderFirewall

theorem t06_buggy_accepts_forged_headers :
    buildAuthForwardHeaders_buggy_T06 witnessT06Server witnessT06ClientClean ≠
      buildAuthForwardHeaders_buggy_T06 witnessT06Server witnessT06ClientForged := by
  decide

theorem t06_disproof_buggy_violates_spec :
    ¬ (∀ (s : ServerReqFacts) (c1 c2 : ClientForgedHeaders),
      buildAuthForwardHeaders_buggy_T06 s c1 = buildAuthForwardHeaders_buggy_T06 s c2) := by
  intro hall
  exact t06_buggy_accepts_forged_headers (hall witnessT06Server witnessT06ClientClean witnessT06ClientForged)

end TraefikCodeCert.BugInjection.Historical.T06
