package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func serve(t *testing.T, path string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	securityHeaders(newMux()).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

func TestEndpoints(t *testing.T) {
	cases := []struct {
		path     string
		status   int
		contains string
	}{
		{"/healthz", http.StatusOK, `"ok"`},
		{"/version", http.StatusOK, `"commit"`},
		{"/api/quotes", http.StatusOK, "verify the signature"},
		{"/api/quotes/2", http.StatusOK, "Automate"},
		{"/api/quotes/99", http.StatusNotFound, "not found"},
		{"/api/quotes/abc", http.StatusBadRequest, "must be a number"},
		{"/nope", http.StatusNotFound, ""},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			rec := serve(t, tc.path)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d", rec.Code, tc.status)
			}
			if !strings.Contains(rec.Body.String(), tc.contains) {
				t.Fatalf("body %q does not contain %q", rec.Body.String(), tc.contains)
			}
		})
	}
}

func TestQuotesAreValidJSON(t *testing.T) {
	var got []quote
	if err := json.Unmarshal(serve(t, "/api/quotes").Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != len(quotes) {
		t.Fatalf("got %d quotes, want %d", len(got), len(quotes))
	}
}

func TestSecurityHeaders(t *testing.T) {
	rec := serve(t, "/healthz")
	for header, want := range map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
		"Referrer-Policy":        "no-referrer",
	} {
		if got := rec.Header().Get(header); got != want {
			t.Errorf("%s = %q, want %q", header, got, want)
		}
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Error("missing restrictive Content-Security-Policy")
	}
}

func TestHealthcheck(t *testing.T) {
	srv := httptest.NewServer(newMux())
	defer srv.Close()
	port := srv.URL[strings.LastIndex(srv.URL, ":"):]
	if code := healthcheck(port); code != 0 {
		t.Fatalf("healthcheck against a healthy server = %d, want 0", code)
	}
	if code := healthcheck(":1"); code != 1 {
		t.Fatalf("healthcheck against nothing = %d, want 1", code)
	}
}
