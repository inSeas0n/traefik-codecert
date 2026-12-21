import TraefikCodeCert.Spec.TlsIsolation

namespace TraefikCodeCert.BugInjection.Historical.T04

open TraefikCodeCert.Spec.TlsIsolation

def witnessT04Ctx : TcpTlsCtx :=
  { epReadTimeoutMs := 200, isHttpsForwarder := false, clientHandshakeMs := 5000 }

end TraefikCodeCert.BugInjection.Historical.T04
