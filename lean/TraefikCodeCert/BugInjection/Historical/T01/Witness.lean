import TraefikCodeCert.Spec.TlsIsolation

namespace TraefikCodeCert.BugInjection.Historical.T01

open TraefikCodeCert.Spec.TlsIsolation

def witnessT01Cas : List CaEntry :=
  [{ id := 1, state := .unreadablePath }]

end TraefikCodeCert.BugInjection.Historical.T01
