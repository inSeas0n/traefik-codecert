# T04_GHSA-7vpc-68c2-vjw4

- **Advisory:** `GHSA-7vpc-68c2-vjw4`
- **Upstream Fix Commit (`v3.8.3` ancestor):** `2472a325af9f6b4d55ba3db0fc580cad11ec2e4f`
- **Target Files:** `pkg/tcp/tls.go`, `pkg/server/router/tcp/manager.go`, `pkg/server/routerfactory.go`
- **Reverse Patch:** `patches/T04_tcp_tls_handshake_timeout.diff`
- **Canonical Witness Token:** `WITNESS_T04_TCP_TLS_HANDSHAKE_TIMEOUT`
- **Summary:** TCP router TLSHandler omitted HandshakeTimeout from entryPoint ReadTimeout, allowing stalled TLS handshakes to hang indefinitely
