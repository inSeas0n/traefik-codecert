import TraefikCodeCert.BugInjection.Historical.T10.Witness

namespace TraefikCodeCert.BugInjection.Historical.T10

open TraefikCodeCert.Spec.BoundsSandbox

theorem t10a_buggy_brotli_exceeds_mem_cap :
    ¬ (brotliWriterMemKiB witnessT10Brotli ≤ 4096) := by
  decide

theorem t10b_buggy_zstd_exceeds_mem_cap :
    ¬ (zstdWriterMemKiB witnessT10Zstd ≤ 1024) := by
  decide

theorem t10_disproof_buggy_violates_spec :
    ¬ (brotliWithinCap witnessT10Brotli = true ∧ zstdWithinCap witnessT10Zstd = true) := by
  decide

end TraefikCodeCert.BugInjection.Historical.T10
