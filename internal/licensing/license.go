package licensing

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrInvalidLicenseFormat = errors.New("invalid license token format")
	ErrSignatureInvalid     = errors.New("cryptographic license signature verification failed (tampered license)")
	ErrLicenseExpired       = errors.New("license has expired")
	ErrLicenseNotYetValid   = errors.New("license is not yet active")
)

// LicenseData represents the signed payload of a customer self-hosted license.
type LicenseData struct {
	OrganizationID string    `json:"org_id"`
	OrganizationName string  `json:"org_name"`
	Tier           string    `json:"tier"`
	MaxWorkloads   int       `json:"max_workloads"`
	ValidFrom      time.Time `json:"valid_from"`
	ValidUntil     time.Time `json:"valid_until"`
}

// GenerateLicense signs a customer license using SecureMesh's master Ed25519 private key.
func GenerateLicense(privKey ed25519.PrivateKey, data LicenseData) (string, error) {
	b, err := json.Marshal(data)
	if err != nil {
		return "", err
	}

	sig := ed25519.Sign(privKey, b)
	encodedPayload := base64.RawURLEncoding.EncodeToString(b)
	encodedSig := base64.RawURLEncoding.EncodeToString(sig)

	return encodedPayload + "." + encodedSig, nil
}

// VerifyLicense cryptographically validates a license token against the master public key.
func VerifyLicense(pubKey ed25519.PublicKey, token string) (*LicenseData, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return nil, ErrInvalidLicenseFormat
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, ErrInvalidLicenseFormat
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, ErrInvalidLicenseFormat
	}

	if !ed25519.Verify(pubKey, payloadBytes, sigBytes) {
		return nil, ErrSignatureInvalid
	}

	var data LicenseData
	if err := json.Unmarshal(payloadBytes, &data); err != nil {
		return nil, fmt.Errorf("failed to unmarshal license: %w", err)
	}

	now := time.Now().UTC()
	if now.Before(data.ValidFrom) {
		return nil, ErrLicenseNotYetValid
	}
	if now.After(data.ValidUntil) {
		return nil, ErrLicenseExpired
	}

	return &data, nil
}
