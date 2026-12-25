package mtlsuser

import (
	"regexp"
	"testing"
)

func TestExtractUsernameFromURIs(t *testing.T) {
	tests := []struct {
		name     string
		uris     []string
		prefix   string
		regex    *regexp.Regexp
		wantUser string
		wantErr  bool
	}{
		{
			name:    "no URI SANs",
			prefix:  "urn:mtls:user:",
			wantErr: true,
		},
		{
			name:    "unrelated URI",
			uris:    []string{"urn:example:device:laptop"},
			prefix:  "urn:mtls:user:",
			wantErr: true,
		},
		{
			name:     "single matching user",
			uris:     []string{"urn:mtls:user:alice"},
			prefix:   "urn:mtls:user:",
			wantUser: "alice",
		},
		{
			name:     "single matching user with regex",
			uris:     []string{"urn:mtls:user:alice"},
			prefix:   "urn:mtls:user:",
			regex:    regexp.MustCompile("^[a-zA-Z0-9]+$"),
			wantUser: "alice",
		},
		{
			name: "matching user among unrelated URIs",
			uris: []string{
				"urn:example:device:laptop",
				"urn:mtls:user:alice",
				"https://example.test/identity",
			},
			prefix:   "urn:mtls:user:",
			wantUser: "alice",
		},
		{
			name:    "username doesn't match regex",
			uris:    []string{"urn:mtls:user:alice smith"},
			prefix:  "urn:mtls:user:",
			regex:   regexp.MustCompile(`\A[a-zA-Z0-9]+\z`),
			wantErr: true,
		},
		{
			name: "multiple matching users",
			uris: []string{
				"urn:mtls:user:alice",
				"urn:mtls:user:bob",
			},
			prefix:  "urn:mtls:user:",
			wantErr: true,
		},
		{
			name: "duplicate matching user is still ambiguous",
			uris: []string{
				"urn:mtls:user:alice",
				"urn:mtls:user:alice",
			},
			prefix:  "urn:mtls:user:",
			wantErr: true,
		},
		{
			name: "empty match followed by another match is still ambiguous",
			uris: []string{
				"urn:mtls:user:",
				"urn:mtls:user:alice",
			},
			prefix:  "urn:mtls:user:",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cert := certificateWithURIs(t, tt.uris...)

			got, err := extractUsername(cert, tt.prefix, tt.regex)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("extractUsername() error = nil, want error")
				}
				return
			}

			if err != nil {
				t.Fatalf("extractUsername() unexpected error: %v", err)
			}
			if got != tt.wantUser {
				t.Fatalf("extractUsername() = %q, want %q", got, tt.wantUser)
			}
		})
	}
}
