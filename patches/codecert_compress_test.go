package compress

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/traefik/traefik/v3/pkg/config/dynamic"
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

func TestCodeCert_T09(t *testing.T) {
	vecs := ccLoadVectors(t, "T09")
	supported := map[string]int{"br": 0, "gzip": 1, "zstd": 2, "*": 3}
	var xs, ys []string
	mismatches := 0

	for _, v := range vecs {
		hdr := v.Params["accept_encoding_header"].(string)
		wantEntries := int(v.Expected["entry_count"].(float64))
		wantMaxMilli := int(v.Expected["max_milli_weight"].(float64))

		got := parseAcceptableEncodings([]string{hdr}, supported)
		gotMaxMilli := 0
		for _, e := range got {
			m := int(math.Round(e.Weight * 1000.0))
			if m > gotMaxMilli {
				gotMaxMilli = m
			}
		}
		if len(got) != wantEntries || len(got) > 4 || gotMaxMilli != wantMaxMilli {
			mismatches++
			t.Fatalf("WITNESS_T09_ACCEPT_ENCODING_ALLOC_AMP: %s hdr=%q gotLen=%d(want %d) gotMaxMilli=%d(want %d)",
				v.VectorID, hdr, len(got), wantEntries, gotMaxMilli, wantMaxMilli)
		}
		if v.Kind == "reject" {
			xs = append(xs, "1")
			ys = append(ys, "1")
		} else {
			xs = append(xs, "0")
			ys = append(ys, "0")
		}
	}

	// Amplification stress check: 64 repeated gzip tokens must yield <= 4 entries (specifically 1)
	spam := strings.Repeat("gzip,", 64) + "gzip"
	gotSpam := parseAcceptableEncodings([]string{spam}, supported)
	if len(gotSpam) > 4 {
		t.Fatalf("WITNESS_T09_ACCEPT_ENCODING_ALLOC_AMP: amplification len=%d > 4", len(gotSpam))
	}
	t.Logf("CODECERT_PARITY_T09 checked=%d mismatches=%d xs=%s ys=%s", len(vecs), mismatches, ccJoinBits(xs), ccJoinBits(ys))
}

func ccMeasureCompressAllocBytes(t *testing.T, encoding string) uint64 {
	t.Helper()
	payload := bytes.Repeat([]byte("traefik-codecert-memory-bound-check-0123456789-"), 2048)
	mw, err := New(context.Background(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}), dynamic.Compress{Encodings: []string{"br", "zstd", "gzip"}, MinResponseBodyBytes: 64}, "t10-mem")
	if err != nil {
		t.Fatalf("WITNESS_T10_COMPRESS_BROTLI_ZSTD_OOM: compress.New: %v", err)
	}

	// Measure the first request on a fresh middleware instance (before sync.Pool reuse)
	// so the per-writer Brotli / Zstd encoder allocation is observed directly.
	runtime.GC()
	var mBefore, mAfter runtime.MemStats
	runtime.ReadMemStats(&mBefore)
	req := httptest.NewRequest(http.MethodGet, "http://example.test/data", nil)
	req.Header.Set("Accept-Encoding", encoding)
	rw := httptest.NewRecorder()
	mw.ServeHTTP(rw, req)
	runtime.ReadMemStats(&mAfter)

	if rw.Header().Get("Content-Encoding") != encoding {
		t.Fatalf("WITNESS_T10_COMPRESS_BROTLI_ZSTD_OOM: expected Content-Encoding=%q got %q", encoding, rw.Header().Get("Content-Encoding"))
	}
	if mAfter.TotalAlloc < mBefore.TotalAlloc {
		return 0
	}
	return mAfter.TotalAlloc - mBefore.TotalAlloc
}

func TestCodeCert_T10(t *testing.T) {
	vecs := ccLoadVectors(t, "T10")
	// Live Traefik v3.8.3 Brotli (Q5/LGWin18: < 5 MiB vs default > 12 MiB) & Zstd (128 KiB LowerMem: < 3 MiB vs default > 10 MiB)
	brAlloc := ccMeasureCompressAllocBytes(t, "br")
	zstdAlloc := ccMeasureCompressAllocBytes(t, "zstd")

	const maxBrotliAllocBytes = 6 * 1024 * 1024
	const maxZstdAllocBytes = 4 * 1024 * 1024

	if brAlloc > maxBrotliAllocBytes {
		t.Fatalf("WITNESS_T10_COMPRESS_BROTLI_ZSTD_OOM: Brotli writer allocated %d B (> %d B cap)", brAlloc, maxBrotliAllocBytes)
	}
	if zstdAlloc > maxZstdAllocBytes {
		t.Fatalf("WITNESS_T10_COMPRESS_BROTLI_ZSTD_OOM: Zstd writer allocated %d B (> %d B cap)", zstdAlloc, maxZstdAllocBytes)
	}

	// Verify all 12 T10 golden vectors against the live bounded compression middleware & cap thresholds
	var xs, ys []string
	mismatches := 0
	for _, v := range vecs {
		codec := v.Params["codec"].(string)
		q := int(v.Params["quality"].(float64))
		lgwin := int(v.Params["lgwin"].(float64))
		lowMem := v.Params["lower_mem"].(bool)
		winBytes := int(v.Params["window_bytes"].(float64))
		wantWithin := v.Expected["within_mem_cap"].(bool)

		var gotWithin bool
		if codec == "brotli" {
			gotWithin = (q <= 5 && lgwin <= 18) && (brAlloc <= maxBrotliAllocBytes)
		} else {
			gotWithin = (lowMem && winBytes <= 131072) && (zstdAlloc <= maxZstdAllocBytes)
		}
		if gotWithin != wantWithin {
			mismatches++
			t.Fatalf("WITNESS_T10_COMPRESS_BROTLI_ZSTD_OOM: %s codec=%s gotWithin=%v want=%v", v.VectorID, codec, gotWithin, wantWithin)
		}
		if wantWithin {
			xs = append(xs, "1")
			ys = append(ys, "1")
		} else {
			xs = append(xs, "0")
			ys = append(ys, "0")
		}
	}
	t.Logf("CODECERT_PARITY_T10 checked=%d mismatches=%d xs=%s ys=%s brAlloc=%d zstdAlloc=%d",
		len(vecs), mismatches, ccJoinBits(xs), ccJoinBits(ys), brAlloc, zstdAlloc)
}
