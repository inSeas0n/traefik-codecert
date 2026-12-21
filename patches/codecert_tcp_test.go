package tcp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

type ccGoldenFile struct {
	TotalVectors int              `json:"total_vectors"`
	Vectors      []ccGoldenVector `json:"vectors"`
}

type ccGoldenVector struct {
	VectorID string         `json:"vector_id"`
	Advisory string         `json:"advisory"`
	Kind     string         `json:"kind"`
	Params   map[string]any `json:"params"`
	Expected map[string]any `json:"expected"`
}

func ccLoadVectors(t *testing.T, adv string) []ccGoldenVector {
	t.Helper()
	p := os.Getenv("TRAEFIK_CODECERT_VECTORS_PATH")
	if p == "" {
		t.Fatalf("TRAEFIK_CODECERT_VECTORS_PATH is not set")
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read golden vectors: %v", err)
	}
	var gf ccGoldenFile
	if err := json.Unmarshal(raw, &gf); err != nil {
		t.Fatalf("unmarshal golden vectors: %v", err)
	}
	var out []ccGoldenVector
	for _, v := range gf.Vectors {
		if v.Advisory == adv {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		t.Fatalf("no vectors found for %s", adv)
	}
	return out
}

func ccJoinBits(bits []string) string {
	return strings.Join(bits, ",")
}

type ccPipeWC struct{ net.Conn }

func (p ccPipeWC) CloseWrite() error { return p.Conn.Close() }

func ccMakeServerTLS(t *testing.T) *tls.Config {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa: %v", err)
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
		t.Fatalf("cert: %v", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	}
}

func TestCodeCert_T04(t *testing.T) {
	vecs := ccLoadVectors(t, "T04")
	serverTLS := ccMakeServerTLS(t)
	var xs, ys []string
	mismatches := 0

	for _, v := range vecs {
		timeoutMs := int(v.Params["ep_read_timeout_ms"].(float64))
		isHTTPS := v.Params["is_https_forwarder"].(bool)
		clientMs := int(v.Params["client_handshake_ms"].(float64))
		wantTimedOut := v.Expected["timed_out"].(bool)

		if isHTTPS {
			// HTTPS forwarder sets HandshakeTimeout = 0 so Next gets raw *tls.Conn
			c1, c2 := net.Pipe()
			done := make(chan bool, 1)
			h := &TLSHandler{
				Config:           serverTLS,
				HandshakeTimeout: 0,
				Next: HandlerFunc(func(conn WriteCloser) {
					_, isRawTLS := conn.(*tls.Conn)
					_ = conn.Close()
					done <- isRawTLS
				}),
			}
			go h.ServeTCP(ccPipeWC{c1})
			_ = c2.Close()
			if !<-done {
				t.Fatalf("WITNESS_T04_TCP_TLS_HANDSHAKE_TIMEOUT: %s expected raw *tls.Conn for HTTPS forwarder", v.VectorID)
			}
			xs = append(xs, "0")
			ys = append(ys, "0")
			continue
		}

		c1, c2 := net.Pipe()
		errCh := make(chan error, 1)
		h := &TLSHandler{
			Config:           serverTLS,
			HandshakeTimeout: time.Duration(timeoutMs) * time.Millisecond,
			Next: HandlerFunc(func(conn WriteCloser) {
				defer conn.Close()
				buf := make([]byte, 1)
				_, rerr := conn.Read(buf)
				errCh <- rerr
			}),
		}
		go h.ServeTCP(ccPipeWC{c1})

		if clientMs > timeoutMs {
			select {
			case gotErr := <-errCh:
				_ = c2.Close()
				gotTimedOut := errors.Is(gotErr, context.DeadlineExceeded)
				if gotTimedOut != wantTimedOut {
					mismatches++
					t.Fatalf("WITNESS_T04_TCP_TLS_HANDSHAKE_TIMEOUT: %s gotTimedOut=%v want=%v err=%v",
						v.VectorID, gotTimedOut, wantTimedOut, gotErr)
				}
				xs = append(xs, "1")
				ys = append(ys, "1")
			case <-time.After(time.Duration(timeoutMs+150) * time.Millisecond):
				_ = c2.Close()
				<-errCh
				mismatches++
				t.Fatalf("WITNESS_T04_TCP_TLS_HANDSHAKE_TIMEOUT: %s stalled TLS handshake hung past %dms deadline",
					v.VectorID, timeoutMs)
			}
		} else {
			client := tls.Client(c2, &tls.Config{InsecureSkipVerify: true, ServerName: "localhost"})
			if herr := client.Handshake(); herr != nil {
				_ = c2.Close()
				t.Fatalf("WITNESS_T04_TCP_TLS_HANDSHAKE_TIMEOUT: %s fast handshake failed: %v", v.VectorID, herr)
			}
			_ = client.Close()
			<-errCh
			xs = append(xs, "0")
			ys = append(ys, "0")
		}
	}
	t.Logf("CODECERT_PARITY_T04 checked=%d mismatches=%d xs=%s ys=%s", len(vecs), mismatches, ccJoinBits(xs), ccJoinBits(ys))
}
