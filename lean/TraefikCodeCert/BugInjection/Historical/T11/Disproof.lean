import TraefikCodeCert.BugInjection.Historical.T11.Witness

namespace TraefikCodeCert.BugInjection.Historical.T11

open TraefikCodeCert.Spec.BoundsSandbox

theorem t11_buggy_escapes_host_mount :
    wasmOpen_buggy_T11 [] witnessT11Path witnessT11EscapeSymlink = .escapedHost := by
  decide

theorem t11_disproof_buggy_violates_spec :
    ¬ (∀ (dir : List Nat) (p : GuestPath) (syms : List GuestPath),
      wasmOpen_buggy_T11 dir p syms ≠ .escapedHost) := by
  intro hall
  exact hall [] witnessT11Path witnessT11EscapeSymlink t11_buggy_escapes_host_mount

end TraefikCodeCert.BugInjection.Historical.T11
