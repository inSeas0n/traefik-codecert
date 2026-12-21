import TraefikCodeCert.Spec.BoundsSandbox

namespace TraefikCodeCert.BugInjection.Historical.T09

open TraefikCodeCert.Spec.BoundsSandbox

def witnessT09Supported : List Nat := [1, 2, 3, 4]

def witnessT09Items : List AcceptItem :=
  [ { encId := 1, q := .omitted }
  , { encId := 1, q := .omitted }
  , { encId := 1, q := .omitted }
  , { encId := 1, q := .omitted }
  , { encId := 1, q := .omitted } ]

end TraefikCodeCert.BugInjection.Historical.T09
