import TraefikCodeCert
open TraefikCodeCert.Spec.BoundsSandbox
open TraefikCodeCert.BugInjection.Historical.T09
theorem neg_09 : (parseAcceptableEncodings_buggy_T09 witnessT09Items witnessT09Supported).length ≤ witnessT09Supported.length := by
  decide
