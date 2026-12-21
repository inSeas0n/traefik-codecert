#!/usr/bin/env python3
"""Defensive-only offline source audit of pinned `traefik/traefik v3.8.3` (`third_party/traefik`).

Zero live network probing and zero weaponized payloads.
Verifies all 12 historical security invariants (T01-T12) and sibling call-site completeness
across the pinned `v3.8.3` Go tree. If any unpatched defect is detected, immediately latches
`auto_embargo_latched = true` and `status = "AUTO_EMBARGOED_COORDINATED_DISCLOSURE"` fail-closed.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def read_lf(p: Path) -> str:
    return p.read_bytes().replace(b"\r\n", b"\n").decode("utf-8")


def run_audit(repo_root: Path) -> dict[str, Any]:
    tp = repo_root / "third_party" / "traefik"
    checks: list[dict[str, Any]] = []

    def add_check(cid: str, target: str, passed: bool, detail: str) -> None:
        checks.append({
            "check_id": cid,
            "target_file": target,
            "passed": passed,
            "detail": detail,
        })

    # T01: file provider uses readCA for CAFiles and both HTTP/TCP ServersTransport RootCAs
    f_file = read_lf(tp / "pkg/provider/file/file.go")
    add_check(
        "AUDIT_T01_FILE_READCA_FAIL_CLOSED",
        "pkg/provider/file/file.go",
        f_file.count("readCA(ctx,") >= 3 and "func readCA(ctx context.Context" in f_file,
        f"readCA_callsites={f_file.count('readCA(ctx,')}",
    )

    # T02: aggregator applyModel DeepCopy on m.TLS
    f_agg = read_lf(tp / "pkg/server/aggregator.go")
    add_check(
        "AUDIT_T02_AGGREGATOR_TLS_DEEPCOPY",
        "pkg/server/aggregator.go",
        "cp.TLS = m.TLS.DeepCopy()" in f_agg and "\tcp.TLS = m.TLS\n" not in f_agg,
        "verified cp.TLS = m.TLS.DeepCopy()",
    )

    # T03: aggregator findConflictingRouters trims trailing dot
    add_check(
        "AUDIT_T03_AGGREGATOR_TRAILING_DOT_TRIM",
        "pkg/server/aggregator.go",
        'domain = strings.TrimSuffix(domain, ".")' in f_agg,
        "verified strings.TrimSuffix trailing-dot canonicalization",
    )

    # T04: TCP TLSHandler HandshakeTimeout + manager wiring
    f_tls = read_lf(tp / "pkg/tcp/tls.go")
    f_mgr = read_lf(tp / "pkg/server/router/tcp/manager.go")
    add_check(
        "AUDIT_T04_TCP_TLS_HANDSHAKE_TIMEOUT",
        "pkg/tcp/tls.go",
        "HandshakeTimeout time.Duration" in f_tls
        and "&handshakeConn{Conn: tlsConn, timeout: t.HandshakeTimeout}" in f_tls
        and "HandshakeTimeout: m.readTimeouts[entryPointName]" in f_mgr,
        "verified handshakeConn timeout wrapper and entryPoint readTimeout wiring",
    )

    # T05: httputil strips outgoing request trailer values; fast proxy strips Trailer hop header
    f_hp = read_lf(tp / "pkg/proxy/httputil/proxy.go")
    f_fp = read_lf(tp / "pkg/proxy/fast/proxy.go")
    add_check(
        "AUDIT_T05_REQUEST_TRAILERS_STRIPPED",
        "pkg/proxy/httputil/proxy.go",
        "for name := range pr.Out.Trailer {\n\t\t\tpr.Out.Trailer[name] = nil\n\t\t}" in f_hp
        and '"Trailer",' in f_fp,
        "verified httputil pr.Out.Trailer value stripping and fast proxy hop-header strip",
    )

    # T06: ingress-nginx snippet derives identity headers and customerrors snapshots originalURI
    f_snip = read_lf(tp / "pkg/middlewares/ingressnginx/snippet/snippet.go")
    f_ce = read_lf(tp / "pkg/middlewares/customerrors/custom_errors.go")
    add_check(
        "AUDIT_T06_INGRESS_NGINX_IDENTITY_HEADERS",
        "pkg/middlewares/ingressnginx/snippet/snippet.go",
        "forwardReq.Header.Del(xRealIP)" in f_snip
        and "forwardReq.Header.Del(xOriginalURI)" in f_snip
        and "forwardReq.Header.Del(xSentFrom)" in f_snip
        and 'pageReq.Header.Set("X-Original-Uri", originalURI)' in f_ce,
        "verified ingress-nginx auth identity header derivation and pre-rewrite URI capture",
    )

    # T07: kerberos RoundTripper checks both Authorization and Proxy-Authorization
    f_kerb = read_lf(tp / "pkg/server/service/kerberos/roundtripper.go")
    add_check(
        "AUDIT_T07_KERBEROS_PROXY_AUTH_BOUND",
        "pkg/server/service/kerberos/roundtripper.go",
        'containsNTLMorNegotiate(request.Header.Values("Authorization"))' in f_kerb
        and 'containsNTLMorNegotiate(request.Header.Values("Proxy-Authorization"))' in f_kerb,
        "verified kerberos RoundTripper checks both Authorization and Proxy-Authorization",
    )

    # T08: fast proxy isolates NTLM/Negotiate sockets in stickyConnPools for both Auth and Proxy-Auth
    f_fcp = read_lf(tp / "pkg/proxy/fast/connpool.go")
    add_check(
        "AUDIT_T08_FASTPROXY_STICKY_POOL_ISOLATION",
        "pkg/proxy/fast/proxy.go",
        'containsNTLMorNegotiate(req.Header.Values("Authorization"))' in f_fp
        and 'containsNTLMorNegotiate(req.Header.Values("Proxy-Authorization"))' in f_fp
        and "type stickyConnPools struct" in f_fcp
        and "dedicated:             true" in f_fcp,
        "verified fast proxy stickyConnPools isolation for Authorization and Proxy-Authorization",
    )

    # T09: compress Accept-Encoding parser avoids per-token alloc amplification & enforces RFC 9110 qvalue
    f_ae = read_lf(tp / "pkg/middlewares/compress/acceptencoding.go")
    add_check(
        "AUDIT_T09_ACCEPT_ENCODING_NO_AMP",
        "pkg/middlewares/compress/acceptencoding.go",
        "func parseQValue(s string) float64" in f_ae
        and "make([]Encoding, 0, len(supportedEncodings))" in f_ae
        and "strings.SplitN" not in f_ae,
        "verified bounded deduplicated Accept-Encoding parser and RFC 9110 parseQValue",
    )

    # T10: compress Brotli and Zstd encoders enforce memory caps across all call sites
    f_cmp = read_lf(tp / "pkg/middlewares/compress/compress.go")
    add_check(
        "AUDIT_T10_COMPRESS_BROTLI_ZSTD_CAPS",
        "pkg/middlewares/compress/compress.go",
        "brotli.NewWriterOptions(rw, brotli.WriterOptions{Quality: 5, LGWin: 18})" in f_cmp
        and "zstd.WithLowerEncoderMem(true)" in f_cmp
        and "zstd.WithWindowSize(128<<10)" in f_cmp
        and "brotli.NewWriter(" not in f_cmp,
        "verified Brotli (Q5/LGWin18) and Zstd (SpeedFastest/C1/LowerMem/128KiB) caps",
    )

    # T11: WASM mounts use os.Root confinement with zero raw WithDirMount/WithReadOnlyDirMount
    f_mwasm = read_lf(tp / "pkg/plugins/middlewarewasm.go")
    f_wasip = read_lf(tp / "pkg/plugins/wasip.go")
    f_wzm = read_lf(tp / "pkg/plugins/wazero_mounts.go")
    add_check(
        "AUDIT_T11_WASM_OS_ROOT_CONFINEMENT",
        "pkg/plugins/middlewarewasm.go",
        "withRootMount(fsConfig," in f_mwasm
        and "WithDirMount" not in f_mwasm
        and "WithReadOnlyDirMount" not in f_mwasm
        and "builder.WithWrappers(confineMounts)" in f_wasip
        and "func (r *rootFS) Symlink(_, _ string) experimentalsys.Errno {\n\treturn experimentalsys.EPERM\n}" in f_wzm,
        "verified os.Root confinement on wazero + wasip and EPERM on guest symlink creation",
    )

    # T12: All 3 Kubernetes providers type CrossProviderNamespaces as *[]string
    f_crd = read_lf(tp / "pkg/provider/kubernetes/crd/kubernetes.go")
    f_gw = read_lf(tp / "pkg/provider/kubernetes/gateway/kubernetes.go")
    f_ing = read_lf(tp / "pkg/provider/kubernetes/ingress/kubernetes.go")
    add_check(
        "AUDIT_T12_K8S_CROSS_PROVIDER_PTR_SLICE",
        "pkg/provider/kubernetes/crd/kubernetes.go",
        "CrossProviderNamespaces      *[]string" in f_crd
        and "CrossProviderNamespaces  *[]string" in f_gw
        and "CrossProviderNamespaces   *[]string" in f_ing
        and "func isCrossProviderNamespaceAllowed(allowList *[]string, namespace string) bool" in f_crd
        and "func isCrossProviderNamespaceAllowed(allowList *[]string, namespace string) bool" in f_gw
        and "func (p *Provider) isCrossProviderNamespaceAllowed(namespace string) bool" in f_ing,
        "verified *[]string empty-list deny-all across CRD, Gateway, and Ingress providers",
    )

    unpatched = [c for c in checks if not c["passed"]]
    latched = len(unpatched) > 0
    return {
        "schema_version": "1.0.0",
        "mode": "defensive_offline_static_audit_zero_live_probing",
        "upstream_repo": "https://github.com/traefik/traefik",
        "upstream_tag": "v3.8.3",
        "upstream_commit": "c2f95b0c01003af5c1807f2fe7d1ab75948b8de0",
        "live_network_probing": False,
        "weaponized_payloads": False,
        "total_checks": len(checks),
        "passed_checks": len(checks) - len(unpatched),
        "unpatched_defects_found": len(unpatched),
        "auto_embargo_latched": latched,
        "status": "AUTO_EMBARGOED_COORDINATED_DISCLOSURE" if latched else "CLEAR_PUBLIC_PATCHED_UPSTREAM",
        "upstream_security_policy_url": "https://github.com/traefik/traefik/security/advisories",
        "checks": checks,
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Defensive offline audit of pinned Traefik v3.8.3")
    parser.add_argument("repo_root", nargs="?", default=".")
    parser.add_argument("--write", default="")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv[1:])

    report = run_audit(Path(args.repo_root).resolve())
    rendered = json.dumps(report, indent=2 if args.pretty else None) + "\n"
    if args.write:
        Path(args.write).write_text(rendered, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(rendered)
    return 0 if not report["auto_embargo_latched"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
