import TraefikCodeCert.Spec.NtlmPool

namespace TraefikCodeCert.BugInjection.Historical.T08

open TraefikCodeCert.Spec.NtlmPool

def witnessT08Req : FastProxyReq :=
  { frontendId := 7, authHeaders := [.negotiate], proxyAuthHeaders := [] }

end TraefikCodeCert.BugInjection.Historical.T08
