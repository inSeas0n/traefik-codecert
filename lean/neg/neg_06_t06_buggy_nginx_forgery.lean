import TraefikCodeCert
open TraefikCodeCert.Spec.HeaderFirewall
open TraefikCodeCert.BugInjection.Historical.T06
theorem neg_06 : buildAuthForwardHeaders_buggy_T06 witnessT06Server witnessT06ClientClean =
    buildAuthForwardHeaders_buggy_T06 witnessT06Server witnessT06ClientForged := by
  decide
