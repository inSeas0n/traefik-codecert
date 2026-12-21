import TraefikCodeCert.BugInjection.Historical.T04.Witness

namespace TraefikCodeCert.BugInjection.Historical.T04

open TraefikCodeCert.Spec.TlsIsolation

theorem t04_buggy_hangs_unbounded :
    evalTcpTlsHandshake_buggy_T04 witnessT04Ctx = .unboundedHang := by
  decide

theorem t04_disproof_buggy_violates_spec :
    ¬ (∀ ctx : TcpTlsCtx,
      ctx.isHttpsForwarder = false → 0 < ctx.epReadTimeoutMs →
      evalTcpTlsHandshake_buggy_T04 ctx ≠ .unboundedHang) := by
  intro hall
  exact hall witnessT04Ctx rfl (by decide) t04_buggy_hangs_unbounded

end TraefikCodeCert.BugInjection.Historical.T04
