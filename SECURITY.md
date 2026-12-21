# Security Policy

## Scope & Defensive Research Posture

`TraefikCodeCert` is an independent, defensive-only formal verification repository certifying 12 historical, upstream-patched 2026 security advisories (`T01`–`T12`) in `traefik/traefik v3.8.3` (`c2f95b0c01003af5c1807f2fe7d1ab75948b8de0`).

- **Zero live probing:** All analysis is strictly offline against the pinned MIT-licensed `v3.8.3` source archive.
- **Zero unpatched vulnerabilities:** The offline defensive audit (`artifacts/live_audit_report.json`) found `0` unpatched defects in `traefik/traefik v3.8.3` (`auto_embargo_latched = false`).
- **Fail-closed disclosure policy:** If any unpatched vulnerability were discovered during future verification work, this repository would latch `auto_embargo_latched = true`, emit `0` public benchmark rows, remain strictly local (`0` remotes), and follow coordinated disclosure with Traefik Labs.

## Reporting Upstream Traefik Vulnerabilities

If you discover a security vulnerability in Traefik itself, report it responsibly directly to Traefik Labs via GitHub Security Advisories:

- **GitHub Security Advisories:** https://github.com/traefik/traefik/security/advisories
- **Traefik Security Documentation:** https://doc.traefik.io/traefik/contributing/submitting-security-issues/
- **Supported Traefik Releases:** https://doc.traefik.io/traefik/deprecation/releases/

## Reporting Issues in `TraefikCodeCert`

For proof soundness, harness parity, or specification issues in `TraefikCodeCert` itself, contact **Jordan D. Endres** (`jdendres93@gmail.com`).

> **Affiliation Disclaimer:** This work is independent research by Jordan D. Endres and is not affiliated with, endorsed by, sponsored by, or officially connected to Google LLC, Google DeepMind, Alphabet Inc., Traefik Labs, or Springer Nature / Nature Portfolio.
