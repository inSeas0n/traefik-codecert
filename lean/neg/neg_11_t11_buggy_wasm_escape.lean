import TraefikCodeCert
open TraefikCodeCert.Spec.BoundsSandbox
open TraefikCodeCert.BugInjection.Historical.T11
theorem neg_11 : wasmOpen_buggy_T11 [] witnessT11Path witnessT11EscapeSymlink = .errPerm := by
  decide
