package mtlsuser

import (
	"crypto/x509"
	"fmt"
	"regexp"
	"strings"
)

func extractUsername(
	cert *x509.Certificate,
	prefix string,
	usernameRegex *regexp.Regexp,
) (string, error) {
	username := ""
	found := false

	for _, uri := range cert.URIs {
		s, match := strings.CutPrefix(uri.String(), prefix)

		if match {
			if found {
				return "", fmt.Errorf("certificate contains multiple usernames")
			}

			found = true
			username = s
		}
	}

	if !found || username == "" {
		return "", fmt.Errorf("certificate contains no username")
	}

	if strings.TrimSpace(username) != username {
		return "", fmt.Errorf("username contains surrounding whitespace")
	}

	if usernameRegex != nil && usernameRegex.FindString(username) != username {
		return "", fmt.Errorf("certificate contains invalid username")
	}

	return username, nil
}
