package mtlsuser

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestCreateConfig(t *testing.T) {
	config := CreateConfig()

	if config.HeaderName != "X-Remote-User" {
		t.Fatalf("HeaderName = %q, want %q", config.HeaderName, "X-Remote-User")
	}

	if config.URIPrefix != "urn:mtls:user:" {
		t.Fatalf("URIPrefix = %q, want %q", config.URIPrefix, "urn:mtls:user:")
	}

	if config.UsernameRegex != "[a-zA-Z0-9]+" {
		t.Fatalf("UsernameRegex = %q, want %q", config.UsernameRegex, "[a-zA-Z0-9]+")
	}
}

func TestNewRejectsInvalidConfig(t *testing.T) {
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})

	tests := []struct {
		name   string
		config *Config
		want   string
	}{
		{
			name:   "nil config",
			config: nil,
			want:   "config is nil",
		},
		{
			name: "empty header name",
			config: &Config{
				HeaderName:    "",
				URIPrefix:     "urn:mtls:user:",
				UsernameRegex: "[a-zA-Z0-9]+",
			},
			want: "headerName must not be empty",
		},
		{
			name: "header name with invalid characters",
			config: &Config{
				HeaderName:    "X-Remote-U$er",
				URIPrefix:     "urn:mtls:user:",
				UsernameRegex: "[a-zA-Z0-9]+",
			},
			want: "header name contains invalid characters",
		},
		{
			name: "empty URI prefix",
			config: &Config{
				HeaderName:    "X-Remote-User",
				URIPrefix:     "",
				UsernameRegex: "[a-zA-Z0-9]+",
			},
			want: "uriPrefix must not be empty",
		},
		{
			name: "invalid regex",
			config: &Config{
				HeaderName:    "X-Remote-User",
				URIPrefix:     "urn:mtls:user:",
				UsernameRegex: "[a-zA-Z0-9",
			},
			want: "[a-zA-Z0-9 is not a valid regular expression",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New(context.Background(), next, tt.config, "test")
			if err == nil {
				t.Fatal("New() returned nil error, want error")
			}
			if err.Error() != tt.want {
				t.Fatalf("New() error = %q, want %q", err, tt.want)
			}
		})
	}
}

func TestServeHTTPForwardsVerifiedIdentity(t *testing.T) {
	cert := certificateWithURIs(t, "urn:mtls:user:alice")
	req := requestWithVerifiedCertificate(cert)

	// Simulate spoofed values supplied by the client. Header.Set must replace
	// all existing values before the request reaches the next handler.
	req.Header["X-Remote-User"] = []string{"admin", "root"}

	var called bool
	next := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		called = true

		if got := req.Header.Get("X-Remote-User"); got != "alice" {
			t.Errorf("X-Remote-User = %q, want %q", got, "alice")
		}
		if values := req.Header.Values("X-Remote-User"); len(values) != 1 {
			t.Errorf("X-Remote-User has %d values, want 1: %v", len(values), values)
		}

		rw.WriteHeader(http.StatusNoContent)
	})

	handler := newTestMiddleware(t, CreateConfig(), next)
	rw := httptest.NewRecorder()
	handler.ServeHTTP(rw, req)

	if !called {
		t.Fatal("next handler was not called")
	}
	if rw.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", rw.Code, http.StatusNoContent)
	}
}

func TestServeHTTPPreservesTrustedUsername(t *testing.T) {
	cert := certificateWithURIs(t, "urn:mtls:user:bob")
	req := requestWithVerifiedCertificate(cert)

	next := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		if got := req.Header.Get("X-Remote-User"); got != "bob" {
			t.Errorf("X-Remote-User = %q, want %q", got, "bob")
		}
		rw.WriteHeader(http.StatusNoContent)
	})

	handler := newTestMiddleware(t, CreateConfig(), next)
	rw := httptest.NewRecorder()
	handler.ServeHTTP(rw, req)

	if rw.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", rw.Code, http.StatusNoContent)
	}
}

func TestServeHTTPRejectsInvalidRequests(t *testing.T) {
	tests := []struct {
		name    string
		config  *Config
		request func(t *testing.T) *http.Request
	}{
		{
			name:   "no TLS",
			config: CreateConfig(),
			request: func(t *testing.T) *http.Request {
				req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
				req.TLS = nil
				return req
			},
		},
		{
			name:   "no verified chains",
			config: CreateConfig(),
			request: func(t *testing.T) *http.Request {
				req := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
				req.TLS = &tls.ConnectionState{}
				return req
			},
		},
		{
			name:   "empty verified chain",
			config: CreateConfig(),
			request: func(t *testing.T) *http.Request {
				req := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
				req.TLS = &tls.ConnectionState{
					VerifiedChains: [][]*x509.Certificate{{}},
				}
				return req
			},
		},
		{
			name:   "regex doesn't match",
			config: CreateConfig(),
			request: func(t *testing.T) *http.Request {
				return requestWithVerifiedCertificate(
					certificateWithURIs(t, "urn:mtls:user:alice smith"),
				)
			},
		},
		{
			name:   "no matching identity",
			config: CreateConfig(),
			request: func(t *testing.T) *http.Request {
				return requestWithVerifiedCertificate(
					certificateWithURIs(t, "urn:example:device:laptop"),
				)
			},
		},
		{
			name:   "multiple identities",
			config: CreateConfig(),
			request: func(t *testing.T) *http.Request {
				return requestWithVerifiedCertificate(
					certificateWithURIs(
						t,
						"urn:mtls:user:alice",
						"urn:mtls:user:bob",
					),
				)
			},
		},
		{
			name: "empty matching URI with disabled regex",
			config: &Config{
				HeaderName:    "X-Remote-User",
				URIPrefix:     "urn:mtls:user:",
				UsernameRegex: "",
			},
			request: func(t *testing.T) *http.Request {
				return requestWithVerifiedCertificate(
					certificateWithURIs(t, "urn:mtls:user:"),
				)
			},
		},
		{
			name: "empty matching URI with .* regex",
			config: &Config{
				HeaderName:    "X-Remote-User",
				URIPrefix:     "urn:mtls:user:",
				UsernameRegex: ".*",
			},
			request: func(t *testing.T) *http.Request {
				return requestWithVerifiedCertificate(
					certificateWithURIs(t, "urn:mtls:user:"),
				)
			},
		},
		{
			name: "whitespace only username with disabled regex",
			config: &Config{
				HeaderName:    "X-Remote-User",
				URIPrefix:     "urn:mtls:user:",
				UsernameRegex: "",
			},
			request: func(t *testing.T) *http.Request {
				return requestWithVerifiedCertificate(
					certificateWithURIs(t, "urn:mtls:user:     "),
				)
			},
		},
		{
			name: "partial regex match",
			config: &Config{
				HeaderName:    "X-Remote-User",
				URIPrefix:     "urn:mtls:user:",
				UsernameRegex: "alice",
			},
			request: func(t *testing.T) *http.Request {
				return requestWithVerifiedCertificate(
					certificateWithURIs(t, "urn:mtls:user:alice123"),
				)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			called := false
			next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				called = true
			})

			handler := newTestMiddleware(t, tt.config, next)
			rw := httptest.NewRecorder()
			handler.ServeHTTP(rw, tt.request(t))

			if called {
				t.Fatal("next handler was called for a rejected request")
			}
			if rw.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want %d", rw.Code, http.StatusForbidden)
			}
			if body := strings.TrimSpace(rw.Body.String()); body != "authentication failure" {
				t.Fatalf("body = %q, want %q", body, "authentication failure")
			}
		})
	}
}

func newTestMiddleware(t *testing.T, config *Config, next http.Handler) http.Handler {
	t.Helper()

	handler, err := New(context.Background(), next, config, "test")
	if err != nil {
		t.Fatalf("New() returned unexpected error: %v", err)
	}

	return handler
}

func requestWithVerifiedCertificate(cert *x509.Certificate) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
	req.TLS = &tls.ConnectionState{
		VerifiedChains: [][]*x509.Certificate{{cert}},
	}

	return req
}

func certificateWithURIs(t *testing.T, rawURIs ...string) *x509.Certificate {
	t.Helper()

	cert := &x509.Certificate{}
	for _, raw := range rawURIs {
		uri, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", raw, err)
		}

		cert.URIs = append(cert.URIs, uri)
	}

	return cert
}
