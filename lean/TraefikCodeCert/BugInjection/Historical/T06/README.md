# T06_GHSA-h7j7-gm2j-mq6j

- **Advisory:** `GHSA-h7j7-gm2j-mq6j`
- **Upstream Fix Commit (`v3.8.3` ancestor):** `ab8bce3363c0261bf7ab8725458ba0bed448b84b`
- **Target Files:** `pkg/middlewares/ingressnginx/request_uri.go`, `pkg/middlewares/ingressnginx/interpolation.go`, `pkg/middlewares/ingressnginx/snippet/snippet.go`, `pkg/middlewares/customerrors/custom_errors.go`
- **Reverse Patch:** `patches/T06_ingress_nginx_auth_forgery.diff`
- **Canonical Witness Token:** `WITNESS_T06_INGRESS_NGINX_AUTH_FORGERY`
- **Summary:** Ingress-NGINX forward auth forwarded client-forged X-Original-Url/Uri/Real-IP/Sent-From headers instead of deriving them from the request
