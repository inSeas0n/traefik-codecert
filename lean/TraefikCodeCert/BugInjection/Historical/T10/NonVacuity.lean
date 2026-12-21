import TraefikCodeCert.BugInjection.Historical.T10.Witness
import TraefikCodeCert.Proofs.BoundsSandboxProofs

namespace TraefikCodeCert.BugInjection.Historical.T10

open TraefikCodeCert.Spec.BoundsSandbox
open TraefikCodeCert.Proofs.BoundsSandboxProofs

theorem t10_non_vacuity :
    brotliWithinCap traefikBrotliOpts = true ∧ zstdWithinCap traefikZstdOpts = true := by
  have h := t10_compress_memory_capped_sound 1
  exact ⟨h.1, h.2.1⟩

end TraefikCodeCert.BugInjection.Historical.T10
