//go:build linux && (amd64 || arm64)

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestExportFailureAndRecovery(t *testing.T) {
	for _, tc := range []struct {
		name             string
		status, attempts int
		response         string
		sent             uint64
	}{
		{"retry-recovery", 503, 3, `{}`, 1},
		{"permanent-error", 400, 1, `{}`, 0},
		{"partial-rejection", 200, 1, `{"partialSuccess":{"rejectedSpans":"1"}}`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			var bodies []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				body, _ := io.ReadAll(r.Body)
				bodies = append(bodies, string(body))
				if tc.name == "retry-recovery" && calls == 3 {
					w.WriteHeader(200)
				} else {
					w.WriteHeader(tc.status)
				}
				_, _ = io.WriteString(w, tc.response)
			}))
			defer server.Close()
			e := newExporter(server.URL, "export-test")
			e.queue <- exportItem{span: object{"spanId": "1234567812345678"}}
			e.flush()
			close(e.queue)
			<-e.done
			if calls != tc.attempts || e.sent.Load() != tc.sent || e.failed.Load() != 1-tc.sent {
				t.Fatalf("calls=%d sent=%d failed=%d", calls, e.sent.Load(), e.failed.Load())
			}
			for _, body := range bodies {
				if body != bodies[0] {
					t.Fatal("retry changed span IDs or payload")
				}
			}
		})
	}
}

func TestExecStatus(t *testing.T) {
	for result, want := range map[string]int{"0": 1, "-2": 2, "-13": 2} {
		payload := object{"event": "EXEC", "syscall_return": json.Number(result)}
		if got := eventStatus(payload); got != want {
			t.Errorf("exec returned %s, got status %d, want %d", result, got, want)
		}
	}
}
