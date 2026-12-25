package mtlsuser

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
)

type Config struct {
	HeaderName    string `json:"headerName,omitempty"`
	URIPrefix     string `json:"uriPrefix,omitempty"`
	UsernameRegex string `json:"usernameRegex,omitempty"`
}

func CreateConfig() *Config {
	return &Config{
		HeaderName:    "X-Remote-User",
		URIPrefix:     "urn:mtls:user:",
		UsernameRegex: "[a-zA-Z0-9]+",
	}
}

type remoteUser struct {
	next          http.Handler
	headerName    string
	uriPrefix     string
	usernameRegex *regexp.Regexp
}

var headerRegex = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

func New(
	_ context.Context,
	next http.Handler,
	config *Config,
	_ string,
) (http.Handler, error) {
	if config == nil {
		return nil, fmt.Errorf("config is nil")
	}

	if config.HeaderName == "" {
		return nil, fmt.Errorf("headerName must not be empty")
	}

	if !headerRegex.MatchString(config.HeaderName) {
		return nil, fmt.Errorf("header name contains invalid characters")
	}

	if config.URIPrefix == "" {
		return nil, fmt.Errorf("uriPrefix must not be empty")
	}

	var usernameRegex *regexp.Regexp
	if config.UsernameRegex != "" {
		var err error
		usernameRegex, err = regexp.Compile(config.UsernameRegex)

		if err != nil {
			return nil, fmt.Errorf("%s is not a valid regular expression", config.UsernameRegex)
		}
		usernameRegex.Longest()
	}

	return &remoteUser{
		next:          next,
		headerName:    config.HeaderName,
		uriPrefix:     config.URIPrefix,
		usernameRegex: usernameRegex,
	}, nil
}

func (m *remoteUser) ServeHTTP(
	rw http.ResponseWriter,
	req *http.Request,
) {
	if req.TLS == nil ||
		len(req.TLS.VerifiedChains) == 0 ||
		len(req.TLS.VerifiedChains[0]) == 0 {
		http.Error(rw, "authentication failure", http.StatusForbidden)
		return
	}

	cert := req.TLS.VerifiedChains[0][0]
	username, err := extractUsername(cert, m.uriPrefix, m.usernameRegex)
	if err != nil {
		http.Error(rw, "authentication failure", http.StatusForbidden)
		return
	}

	req.Header.Set(m.headerName, username)
	m.next.ServeHTTP(rw, req)
}
