import TraefikCodeCert.BugInjection.Historical.T11.Witness
import TraefikCodeCert.Proofs.BoundsSandboxProofs

namespace TraefikCodeCert.BugInjection.Historical.T11

open TraefikCodeCert.Spec.BoundsSandbox
open TraefikCodeCert.Proofs.BoundsSandboxProofs

theorem t11_non_vacuity :
    wasmOpenConfined [] witnessT11Path witnessT11EscapeSymlink = .errPerm ∧
    wasmOpenConfined [] witnessT11Path witnessT11EscapeSymlink ≠ .escapedHost := by
  exact ⟨rfl, (t11_wasm_root_confinement_sound [] witnessT11Path witnessT11EscapeSymlink).1⟩

end TraefikCodeCert.BugInjection.Historical.T11
