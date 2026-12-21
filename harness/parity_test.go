package harness

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/traefik/traefik/v3/pkg/config/dynamic"
	"github.com/traefik/traefik/v3/pkg/config/static"
	"github.com/traefik/traefik/v3/pkg/middlewares/compress"
	"github.com/traefik/traefik/v3/pkg/middlewares/ingressnginx"
	"github.com/traefik/traefik/v3/pkg/proxy/fast"
	proxyhttputil "github.com/traefik/traefik/v3/pkg/proxy/httputil"
	"github.com/traefik/traefik/v3/pkg/server/service/kerberos"
	"github.com/traefik/traefik/v3/pkg/tcp"
)

type goldenFile struct {
	TotalVectors int            `json:"total_vectors"`
	Vectors      []goldenVector `json:"vectors"`
}

type goldenVector struct {
	VectorID string         `json:"vector_id"`
	Advisory string         `json:"advisory"`
	Kind     string         `json:"kind"`
	Params   map[string]any `json:"params"`
	Expected map[string]any `json:"expected"`
}

func loadGoldenVectors(t *testing.T) goldenFile {
	t.Helper()
	p := os.Getenv("TRAEFIK_CODECERT_VECTORS_PATH")
	if p == "" {
		p = filepath.Join("..", "artifacts", "golden_vectors.json")
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read golden_vectors.json: %v", err)
	}
	var gf goldenFile
	if err := json.Unmarshal(raw, &gf); err != nil {
		t.Fatalf("unmarshal golden_vectors.json: %v", err)
	}
	return gf
}

func pearsonR(xs, ys []float64) float64 {
	n := len(xs)
	if n == 0 || len(ys) != n {
		return 0
	}
	var mx, my float64
	for i := range n {
		mx += xs[i]
		my += ys[i]
	}
	mx /= float64(n)
	my /= float64(n)
	var num, dx, dy float64
	for i := range n {
		a := xs[i] - mx
		b := ys[i] - my
		num += a * b
		dx += a * a
		dy += b * b
	}
	if dx == 0 || dy == 0 {
		return 0
	}
	return num / math.Sqrt(dx*dy)
}

type pipeWriteCloser struct {
	net.Conn
}

func (p pipeWriteCloser) CloseWrite() error { return p.Conn.Close() }

func makeEphemeralServerTLS(t *testing.T) *tls.Config {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	}
}

type stubHTTPTransportMgr struct {
	rt http.RoundTripper
}

func (s *stubHTTPTransportMgr) Get(_ string) (*dynamic.ServersTransport, error) {
	return &dynamic.ServersTransport{}, nil
}

func (s *stubHTTPTransportMgr) GetRoundTripper(_ string) (http.RoundTripper, error) {
	return s.rt, nil
}

func (s *stubHTTPTransportMgr) GetTLSConfig(_ string) (*tls.Config, error) {
	return nil, nil
}

type stubFastTransportMgr struct{}

func (s *stubFastTransportMgr) Get(_ string) (*dynamic.ServersTransport, error) {
	return &dynamic.ServersTransport{MaxIdleConnsPerHost: 10}, nil
}

func (s *stubFastTransportMgr) GetTLSConfig(_ string) (*tls.Config, error) {
	return nil, nil
}

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func strSlice(v any) []string {
	raw, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, x := range raw {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func TestLayer1A_BlackBoxExportedParity(t *testing.T) {
	gf := loadGoldenVectors(t)
	if gf.TotalVectors < 120 || len(gf.Vectors) != gf.TotalVectors {
		t.Fatalf("expected >=120 golden vectors, got %d", len(gf.Vectors))
	}

	serverTLS := makeEphemeralServerTLS(t)
	var xs, ys []float64
	checked := 0

	for _, vec := range gf.Vectors {
		switch vec.Advisory {
		case "T04":
			// Exported tcp.TLSHandler black-box test over net.Pipe() (incl. isHTTPS=true with HandshakeTimeout=0)
			timeoutMs := int(vec.Params["ep_read_timeout_ms"].(float64))
			isHTTPS := vec.Params["is_https_forwarder"].(bool)
			clientMs := int(vec.Params["client_handshake_ms"].(float64))
			wantTimedOut := vec.Expected["timed_out"].(bool)

			effTimeout := time.Duration(timeoutMs) * time.Millisecond
			if isHTTPS {
				effTimeout = 0
			}

			c1, c2 := net.Pipe()
			errCh := make(chan error, 1)
			h := &tcp.TLSHandler{
				Config:           serverTLS,
				HandshakeTimeout: effTimeout,
				Next: tcp.HandlerFunc(func(conn tcp.WriteCloser) {
					defer conn.Close()
					buf := make([]byte, 1)
					_, rerr := conn.Read(buf)
					errCh <- rerr
				}),
			}
			go h.ServeTCP(pipeWriteCloser{c1})

			var gotTimedOut bool
			if !isHTTPS && clientMs > timeoutMs {
				// Stalled client: expect DeadlineExceeded within timeout + 400ms
				select {
				case gotErr := <-errCh:
					gotTimedOut = errors.Is(gotErr, context.DeadlineExceeded)
					_ = c2.Close()
				case <-time.After(time.Duration(timeoutMs+400) * time.Millisecond):
					_ = c2.Close()
					t.Fatalf("%s: handshake hung past timeout", vec.VectorID)
				}
			} else {
				// Fast client completes TLS handshake cleanly
				client := tls.Client(c2, &tls.Config{InsecureSkipVerify: true, ServerName: "localhost"})
				if herr := client.Handshake(); herr != nil {
					_ = c2.Close()
					t.Fatalf("%s: client handshake failed: %v", vec.VectorID, herr)
				}
				_ = client.Close()
				<-errCh
				gotTimedOut = false
			}
			if gotTimedOut != wantTimedOut {
				t.Fatalf("%s: gotTimedOut=%v want=%v", vec.VectorID, gotTimedOut, wantTimedOut)
			}
			xs = append(xs, b2f(wantTimedOut))
			ys = append(ys, b2f(gotTimedOut))
			checked++

		case "T05":
			// Exported httputil.NewProxyBuilder strips request trailer values end-to-end
			names := strSlice(vec.Params["trailer_names"])
			vals := strSlice(vec.Params["trailer_values"])
			wantStripped := vec.Expected["all_values_stripped"].(bool)

			hadNonEmpty := false
			for _, v := range vals {
				if v != "" {
					hadNonEmpty = true
					break
				}
			}

			var seenValues int
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.ReadAll(r.Body)
				for _, vs := range r.Trailer {
					for _, v := range vs {
						if v != "" {
							seenValues++
						}
					}
				}
				w.WriteHeader(http.StatusOK)
			}))
			target, _ := url.Parse(backend.URL)
			pb := proxyhttputil.NewProxyBuilder(&stubHTTPTransportMgr{rt: backend.Client().Transport}, nil)
			handler, err := pb.Build("default", target, false, false, 0)
			if err != nil {
				backend.Close()
				t.Fatalf("httputil.Build: %v", err)
			}

			req := httptest.NewRequest(http.MethodPost, "http://example.test/upload", bytes.NewBufferString("payload"))
			req.ContentLength = -1
			req.Trailer = make(http.Header)
			for i, name := range names {
				if i < len(vals) && vals[i] != "" {
					req.Trailer.Set(name, vals[i])
				} else {
					req.Trailer[http.CanonicalHeaderKey(name)] = nil
				}
			}
			rw := httptest.NewRecorder()
			handler.ServeHTTP(rw, req)
			backend.Close()

			gotStripped := seenValues == 0
			if gotStripped != wantStripped {
				t.Fatalf("%s: gotStripped=%v want=%v seenValues=%d", vec.VectorID, gotStripped, wantStripped, seenValues)
			}
			xs = append(xs, b2f(hadNonEmpty && wantStripped))
			ys = append(ys, b2f(hadNonEmpty && gotStripped))
			checked++

		case "T06":
			// Exported ingressnginx.WithRequestURI / RequestURI pre-rewrite immutability against forged headers
			origURI := vec.Params["orig_uri"].(string)
			rewURI := vec.Params["rewritten_uri"].(string)
			hasForged := vec.Params["has_forged_headers"].(bool)
			wantOrig := vec.Expected["x_original_uri"].(string)

			req := httptest.NewRequest(http.MethodGet, "http://example.test"+origURI, nil)
			if hasForged {
				req.Header.Set("X-Original-URL", "/forged/bypass")
				req.Header.Set("X-Original-URI", "/forged/bypass")
			}
			req = ingressnginx.WithRequestURI(req)
			rewParsed, _ := url.Parse(rewURI)
			req.URL.Path = rewParsed.Path
			req.URL.RawQuery = rewParsed.RawQuery
			gotURI := ingressnginx.RequestURI(req)
			gotImmutable := gotURI == wantOrig && gotURI != "/forged/bypass"
			if !gotImmutable {
				t.Fatalf("%s: RequestURI=%q want=%q", vec.VectorID, gotURI, wantOrig)
			}
			xs = append(xs, b2f(hasForged))
			ys = append(ys, b2f(hasForged && gotImmutable))
			checked++

		case "T07":
			// Exported kerberos.NewRoundTripper + AddTransportOnContext
			hasCtx := vec.Params["has_conn_ctx"].(bool)
			alreadyStuck := vec.Params["already_stuck"].(bool)
			authSchemes := strSlice(vec.Params["auth_schemes"])
			proxySchemes := strSlice(vec.Params["proxy_auth_schemes"])
			wantDedicated := vec.Expected["uses_dedicated"].(bool)

			var sharedHits, dedicatedHits atomic.Int32
			sharedRT := rtFunc(func(r *http.Request) (*http.Response, error) {
				sharedHits.Add(1)
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("shared"))}, nil
			})
			newDedRT := func() http.RoundTripper {
				return rtFunc(func(r *http.Request) (*http.Response, error) {
					dedicatedHits.Add(1)
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("dedicated"))}, nil
				})
			}
			krt := kerberos.NewRoundTripper(sharedRT, newDedRT)
			ctx := context.Background()
			if hasCtx {
				ctx = kerberos.AddTransportOnContext(ctx)
			}
			if alreadyStuck {
				seed := httptest.NewRequest(http.MethodGet, "http://backend/", nil).WithContext(ctx)
				seed.Header.Set("Authorization", "NTLM seed")
				_, _ = krt.RoundTrip(seed)
				sharedHits.Store(0)
				dedicatedHits.Store(0)
			}
			req := httptest.NewRequest(http.MethodGet, "http://backend/", nil).WithContext(ctx)
			for _, sc := range authSchemes {
				if sc != "none" {
					req.Header.Add("Authorization", sc+" tok")
				}
			}
			for _, sc := range proxySchemes {
				if sc != "none" {
					req.Header.Add("Proxy-Authorization", sc+" tok")
				}
			}
			if _, err := krt.RoundTrip(req); err != nil {
				t.Fatalf("%s: RoundTrip error: %v", vec.VectorID, err)
			}
			gotDedicated := dedicatedHits.Load() > 0 && sharedHits.Load() == 0
			if gotDedicated != wantDedicated {
				t.Fatalf("%s: gotDedicated=%v want=%v (shared=%d ded=%d)", vec.VectorID, gotDedicated, wantDedicated, sharedHits.Load(), dedicatedHits.Load())
			}
			xs = append(xs, b2f(wantDedicated))
			ys = append(ys, b2f(gotDedicated))
			checked++

		case "T08":
			// Exported fast.ProxyBuilder black-box TCP connection-reuse isolation measurement:
			// Client 1 sends vec's auth headers; Client 2 (distinct frontend context, unauthenticated) sends plain GET.
			// If Client 1 leaked into the shared pool, Client 2 reuses Client 1's backend TCP socket (addr2 == addr1).
			// If Client 1 stayed isolated on its sticky pool, Client 2 dials a distinct backend socket (addr2 != addr1).
			authSchemes := strSlice(vec.Params["auth_schemes"])
			proxySchemes := strSlice(vec.Params["proxy_auth_schemes"])
			wantStuck := vec.Expected["stuck_to_dedicated"].(bool)

			var mu sync.Mutex
			var remoteAddrs []string
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				remoteAddrs = append(remoteAddrs, r.RemoteAddr)
				mu.Unlock()
				w.Header().Set("Content-Length", "2")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("ok"))
			}))
			target, _ := url.Parse(backend.URL)
			builder := fast.NewProxyBuilder(&stubFastTransportMgr{}, static.FastProxyConfig{})
			handler, err := builder.Build("default", target, false, false)
			if err != nil {
				backend.Close()
				t.Fatalf("fast.Build: %v", err)
			}

			ctx1 := fast.AddConnPoolsOnContext(context.Background())
			req1 := httptest.NewRequest(http.MethodGet, "http://example.test/c1", nil).WithContext(ctx1)
			for _, sc := range authSchemes {
				if sc != "none" {
					req1.Header.Add("Authorization", sc+" tok")
				}
			}
			for _, sc := range proxySchemes {
				if sc != "none" {
					req1.Header.Add("Proxy-Authorization", sc+" tok")
				}
			}
			rw1 := httptest.NewRecorder()
			handler.ServeHTTP(rw1, req1)
			if rw1.Code != http.StatusOK {
				backend.Close()
				t.Fatalf("%s: client1 fastproxy status=%d", vec.VectorID, rw1.Code)
			}

			ctx2 := fast.AddConnPoolsOnContext(context.Background())
			req2 := httptest.NewRequest(http.MethodGet, "http://example.test/c2", nil).WithContext(ctx2)
			rw2 := httptest.NewRecorder()
			handler.ServeHTTP(rw2, req2)
			backend.Close()
			if rw2.Code != http.StatusOK {
				t.Fatalf("%s: client2 fastproxy status=%d", vec.VectorID, rw2.Code)
			}

			mu.Lock()
			if len(remoteAddrs) != 2 {
				mu.Unlock()
				t.Fatalf("%s: expected 2 backend requests, got %d", vec.VectorID, len(remoteAddrs))
			}
			addr1, addr2 := remoteAddrs[0], remoteAddrs[1]
			mu.Unlock()

			gotIsolated := addr2 != addr1
			if gotIsolated != wantStuck {
				t.Fatalf("%s: backend socket isolation mismatch: gotIsolated=%v want=%v (addr1=%s addr2=%s)",
					vec.VectorID, gotIsolated, wantStuck, addr1, addr2)
			}
			xs = append(xs, b2f(wantStuck))
			ys = append(ys, b2f(gotIsolated))
			checked++

		case "T09":
			// Exported compress.New middleware serving Accept-Encoding headers
			hdr := vec.Params["accept_encoding_header"].(string)
			wantEntries := int(vec.Expected["entry_count"].(float64))

			payload := bytes.Repeat([]byte("traefik-codecert-compress-payload-"), 64)
			mw, err := compress.New(context.Background(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(payload)
			}), dynamic.Compress{Encodings: []string{"br", "gzip", "zstd"}, MinResponseBodyBytes: 64}, "test-compress")
			if err != nil {
				t.Fatalf("compress.New: %v", err)
			}
			req := httptest.NewRequest(http.MethodGet, "http://example.test/data", nil)
			req.Header.Set("Accept-Encoding", hdr)
			rw := httptest.NewRecorder()
			mw.ServeHTTP(rw, req)
			gotEncoded := rw.Header().Get("Content-Encoding") != ""
			wantEncoded := wantEntries > 0
			if gotEncoded != wantEncoded {
				t.Fatalf("%s: hdr=%q gotEncoded=%v (ce=%q) wantEncoded=%v", vec.VectorID, hdr, gotEncoded, rw.Header().Get("Content-Encoding"), wantEncoded)
			}
			xs = append(xs, b2f(wantEncoded))
			ys = append(ys, b2f(gotEncoded))
			checked++
		}
	}

	r := pearsonR(xs, ys)
	if checked < 72 || r < 0.85 {
		t.Fatalf("Layer1A parity insufficient: checked=%d pearson_r=%.6f", checked, r)
	}
	t.Logf("LAYER1A_BLACKBOX_PARITY checked=%d pearson_r=%.6f", checked, r)
}
