import TraefikCodeCert.Spec.TlsIsolation

namespace TraefikCodeCert.BugInjection.Historical.T03

open TraefikCodeCert.Spec.TlsIsolation

def witnessT03R1 : RouterTlsBinding :=
  { routerId := 1, host := { labels := [101, 202], trailingDot := false }, tlsOption := 1 }

def witnessT03R2 : RouterTlsBinding :=
  { routerId := 2, host := { labels := [101, 202], trailingDot := true }, tlsOption := 2 }

end TraefikCodeCert.BugInjection.Historical.T03
