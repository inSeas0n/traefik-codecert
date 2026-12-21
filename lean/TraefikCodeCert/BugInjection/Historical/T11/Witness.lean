import TraefikCodeCert.Spec.BoundsSandbox

namespace TraefikCodeCert.BugInjection.Historical.T11

open TraefikCodeCert.Spec.BoundsSandbox

def witnessT11Path : GuestPath :=
  { isAbs := false, segs := [.name 1] }

def witnessT11EscapeSymlink : List GuestPath :=
  [{ isAbs := false, segs := [.parent, .name 99] }]

end TraefikCodeCert.BugInjection.Historical.T11
