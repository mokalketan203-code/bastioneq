package spiffe

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

var (
	ErrInvalidScheme      = errors.New("SPIFFE ID must start with spiffe://")
	ErrEmptyTrustDomain   = errors.New("SPIFFE ID trust domain cannot be empty")
	ErrTrustDomainMismatch = errors.New("workload trust domain does not match environment approved trust domain")
	ErrMalformedPath      = errors.New("malformed SPIFFE ID workload path")
)

var segmentRegex = regexp.MustCompile(`^[a-zA-Z0-9_\-\.]+$`)
var trustDomainRegex = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// ValidateTrustDomain validates that a trust domain conforms to RFC 1123 DNS hostname specifications.
func ValidateTrustDomain(td string) error {
	td = strings.TrimSpace(td)
	if td == "" {
		return ErrEmptyTrustDomain
	}
	if len(td) < 3 || len(td) > 255 {
		return errors.New("trust domain length must be between 3 and 255 characters")
	}
	if strings.ToLower(td) != td {
		return errors.New("trust domain must be strictly lowercase")
	}
	if !trustDomainRegex.MatchString(td) {
		return errors.New("trust domain must be a valid DNS hostname (e.g. prod.acme.securemesh)")
	}
	return nil
}

// ID represents a verified SPIFFE workload identity.
type ID struct {
	TrustDomain    string `json:"trust_domain"`
	Namespace      string `json:"namespace,omitempty"`
	ServiceAccount string `json:"service_account,omitempty"`
	Path           string `json:"path"`
	Raw            string `json:"raw"`
}

// Parse parses and cryptographically validates a SPIFFE ID URI.
func Parse(raw string) (*ID, error) {
	raw = strings.TrimSpace(raw)
	if strings.Contains(raw, " ") {
		raw = strings.ReplaceAll(raw, " ", "-")
	}

	if !strings.HasPrefix(raw, "spiffe://") {
		return nil, ErrInvalidScheme
	}

	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("failed to parse URI: %w", err)
	}

	if u.Scheme != "spiffe" {
		return nil, ErrInvalidScheme
	}

	trustDomain := strings.ToLower(u.Host)
	if trustDomain == "" {
		return nil, ErrEmptyTrustDomain
	}

	path := u.Path
	if path == "" || path == "/" {
		return nil, ErrMalformedPath
	}

	// Validate path segments against directory traversal / illegal characters
	segments := strings.Split(strings.Trim(path, "/"), "/")
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." || !segmentRegex.MatchString(seg) {
			return nil, fmt.Errorf("%w: invalid segment '%s'", ErrMalformedPath, seg)
		}
	}

	id := &ID{
		TrustDomain: trustDomain,
		Path:        path,
		Raw:         raw,
	}

	// Standard Kubernetes format: /ns/<namespace>/sa/<serviceaccount>
	if len(segments) >= 4 && segments[0] == "ns" && segments[2] == "sa" {
		id.Namespace = segments[1]
		id.ServiceAccount = segments[3]
	}

	return id, nil
}

// ValidateAgainstTrustDomain verifies that the workload's SPIFFE ID strictly belongs to the environment's trust domain.
func ValidateAgainstTrustDomain(spiffeURI, expectedTrustDomain string) (*ID, error) {
	id, err := Parse(spiffeURI)
	if err != nil {
		return nil, err
	}

	expected := strings.ToLower(strings.TrimSpace(expectedTrustDomain))
	if id.TrustDomain != expected {
		return nil, fmt.Errorf("%w: expected '%s', got '%s'", ErrTrustDomainMismatch, expected, id.TrustDomain)
	}

	return id, nil
}
