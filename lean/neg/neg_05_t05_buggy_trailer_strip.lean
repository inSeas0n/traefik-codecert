import TraefikCodeCert
open TraefikCodeCert.Spec.HeaderFirewall
open TraefikCodeCert.BugInjection.Historical.T05
theorem neg_05 : allTrailerValuesEmpty (stripOutTrailers_buggy_T05 witnessT05Trailers) = true := by
  decide
