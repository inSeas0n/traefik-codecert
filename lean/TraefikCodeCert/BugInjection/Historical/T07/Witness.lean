import TraefikCodeCert.Spec.NtlmPool

namespace TraefikCodeCert.BugInjection.Historical.T07

open TraefikCodeCert.Spec.NtlmPool

def witnessT07Ctx : KerberosReqCtx :=
  { hasConnCtx := true
    alreadyStuck := false
    authHeaders := []
    proxyAuthHeaders := [.ntlm] }

end TraefikCodeCert.BugInjection.Historical.T07
