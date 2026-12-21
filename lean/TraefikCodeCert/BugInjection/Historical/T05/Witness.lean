import TraefikCodeCert.Spec.HeaderFirewall

namespace TraefikCodeCert.BugInjection.Historical.T05

open TraefikCodeCert.Spec.HeaderFirewall

def witnessT05Trailers : List TrailerEntry :=
  [{ nameId := 42, values := [999] }]

end TraefikCodeCert.BugInjection.Historical.T05
