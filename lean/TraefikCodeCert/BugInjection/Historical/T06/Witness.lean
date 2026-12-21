import TraefikCodeCert.Spec.HeaderFirewall

namespace TraefikCodeCert.BugInjection.Historical.T06

open TraefikCodeCert.Spec.HeaderFirewall

def witnessT06Server : ServerReqFacts :=
  { originalUriId := 100
    rewrittenUriId := 200
    methodId := 1
    hostId := 10
    connTls := true
    remoteIpId := 50
    trustedXffFirstIp := none
    trustedXfp := none }

def witnessT06ClientClean : ClientForgedHeaders :=
  { forgedOrigUri := none
    forgedOrigUrlHost := none
    forgedOrigMethod := none
    forgedRedirect := none
    forgedRealIp := none
    forgedScheme := none
    forgedSentFrom := none }

def witnessT06ClientForged : ClientForgedHeaders :=
  { forgedOrigUri := some 999
    forgedOrigUrlHost := some 888
    forgedOrigMethod := some 7
    forgedRedirect := some 777
    forgedRealIp := some 666
    forgedScheme := some .http
    forgedSentFrom := some 555 }

end TraefikCodeCert.BugInjection.Historical.T06
