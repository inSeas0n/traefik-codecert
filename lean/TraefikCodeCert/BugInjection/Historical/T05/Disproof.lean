import TraefikCodeCert.BugInjection.Historical.T05.Witness

namespace TraefikCodeCert.BugInjection.Historical.T05

open TraefikCodeCert.Spec.HeaderFirewall

theorem t05_buggy_forwards_trailer_values :
    allTrailerValuesEmpty (stripOutTrailers_buggy_T05 witnessT05Trailers) ≠ true := by
  decide

theorem t05_disproof_buggy_violates_spec :
    ¬ (∀ ts : List TrailerEntry, allTrailerValuesEmpty (stripOutTrailers_buggy_T05 ts) = true) := by
  intro hall
  exact t05_buggy_forwards_trailer_values (hall witnessT05Trailers)

end TraefikCodeCert.BugInjection.Historical.T05
