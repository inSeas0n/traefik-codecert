package file

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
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

func ccMakeTestCAFile(t *testing.T, dir string, idx int) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("WITNESS_T01_FILE_MTLS_UNREADABLE_CA: ecdsa: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(int64(idx + 1)),
		Subject:               pkix.Name{CommonName: fmt.Sprintf("codecert-ca-%d", idx)},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("WITNESS_T01_FILE_MTLS_UNREADABLE_CA: cert: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	p := filepath.Join(dir, fmt.Sprintf("ca_%d.pem", idx))
	if err := os.WriteFile(p, pemBytes, 0o600); err != nil {
		t.Fatalf("WITNESS_T01_FILE_MTLS_UNREADABLE_CA: write ca: %v", err)
	}
	return p
}

func TestCodeCert_T01(t *testing.T) {
	vecs := ccLoadVectors(t, "T01")
	var xs, ys []string
	mismatches := 0
	tmp := t.TempDir()
	unreadableDir := filepath.Join(tmp, "unreadable_ca_dir")
	if err := os.MkdirAll(unreadableDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	validCA := ccMakeTestCAFile(t, tmp, 1)

	for i, v := range vecs {
		modeStr, _ := v.Params["client_auth_mode"].(string)
		rawFlags := v.Params["ca_readable_flags"].([]any)
		wantRetained := int(v.Expected["retained_count"].(float64))
		wantHasUnreadable := v.Expected["has_unreadable"].(bool)

		var sb strings.Builder
		sb.WriteString("tls:\n  options:\n    default:\n      clientAuth:\n")
		switch modeStr {
		case "require_and_verify":
			sb.WriteString("        clientAuthType: RequireAndVerifyClientCert\n")
		case "no_client_cert":
			sb.WriteString("        clientAuthType: NoClientCert\n")
		default:
			sb.WriteString("        clientAuthType: \"\"\n")
		}
		if len(rawFlags) > 0 {
			sb.WriteString("        caFiles:\n")
			for _, fl := range rawFlags {
				if fl.(bool) {
					sb.WriteString(fmt.Sprintf("          - %q\n", filepath.ToSlash(validCA)))
				} else {
					sb.WriteString(fmt.Sprintf("          - %q\n", filepath.ToSlash(unreadableDir)))
				}
			}
			sb.WriteString("http:\n  serversTransports:\n    codecert:\n      rootCAs:\n")
			for _, fl := range rawFlags {
				if fl.(bool) {
					sb.WriteString(fmt.Sprintf("        - %q\n", filepath.ToSlash(validCA)))
				} else {
					sb.WriteString(fmt.Sprintf("        - %q\n", filepath.ToSlash(unreadableDir)))
				}
			}
		}
		cfgPath := filepath.Join(tmp, fmt.Sprintf("cfg_%d.yml", i))
		if err := os.WriteFile(cfgPath, []byte(sb.String()), 0o600); err != nil {
			t.Fatalf("write cfg: %v", err)
		}

		p := &Provider{}
		cfg, err := p.loadFileConfig(context.Background(), cfgPath, false)
		if err != nil {
			t.Fatalf("WITNESS_T01_FILE_MTLS_UNREADABLE_CA: loadFileConfig failed: %v", err)
		}
		gotCAs := cfg.TLS.Options["default"].ClientAuth.CAFiles
		gotRetained := len(gotCAs)
		gotHasUnreadable := false
		for _, ca := range gotCAs {
			if _, rerr := ca.Read(); rerr != nil {
				gotHasUnreadable = true
			}
		}
		if len(rawFlags) > 0 {
			st := cfg.HTTP.ServersTransports["codecert"]
			if st == nil || len(st.RootCAs) != wantRetained {
				mismatches++
				t.Fatalf("WITNESS_T01_FILE_MTLS_UNREADABLE_CA: %s ServersTransport.RootCAs retained mismatch", v.VectorID)
			}
		}
		if gotRetained != wantRetained || gotHasUnreadable != wantHasUnreadable {
			mismatches++
			t.Fatalf("WITNESS_T01_FILE_MTLS_UNREADABLE_CA: %s retained=%d (want %d) hasUnreadable=%v (want %v)",
				v.VectorID, gotRetained, wantRetained, gotHasUnreadable, wantHasUnreadable)
		}
		if wantHasUnreadable {
			xs = append(xs, "1")
		} else {
			xs = append(xs, "0")
		}
		if gotHasUnreadable {
			ys = append(ys, "1")
		} else {
			ys = append(ys, "0")
		}
	}
	t.Logf("CODECERT_PARITY_T01 checked=%d mismatches=%d xs=%s ys=%s", len(vecs), mismatches, ccJoinBits(xs), ccJoinBits(ys))
}
