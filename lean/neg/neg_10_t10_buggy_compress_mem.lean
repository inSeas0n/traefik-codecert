import TraefikCodeCert
open TraefikCodeCert.Spec.BoundsSandbox
open TraefikCodeCert.BugInjection.Historical.T10
theorem neg_10 : brotliWithinCap witnessT10Brotli = true ∧ zstdWithinCap witnessT10Zstd = true := by
  decide
