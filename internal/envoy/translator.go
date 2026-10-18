package envoy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/securemesh/securemesh/internal/models"
)

// DynamicConfigBundle represents a versioned, authenticated configuration payload delivered to Envoy sidecars.
type DynamicConfigBundle struct {
	Version        string                 `json:"version"`
	OrganizationID string                 `json:"organization_id"`
	EnvironmentID  string                 `json:"environment_id"`
	ConfigHash     string                 `json:"config_hash"`
	EnvoyRBAC      map[string]interface{} `json:"envoy_rbac"`
	TLSContext     map[string]interface{} `json:"tls_context"`
}

// Translator converts high-level SecureMesh declarative rules into Envoy filter configurations.
type Translator struct{}

func NewTranslator() *Translator {
	return &Translator{}
}

// Compile compiles a list of validated policy rules into an Envoy RBAC filter structure.
func (t *Translator) Compile(orgID, envID, version string, trustDomain string, rules []models.PolicyRule) (*DynamicConfigBundle, error) {
	policies := make(map[string]interface{})

	for i, r := range rules {
		ruleKey := fmt.Sprintf("rule_%d", i+1)

		// Principal: Verified SPIFFE ID in TLS peer certificate SAN
		principals := []map[string]interface{}{
			{
				"authenticated": map[string]interface{}{
					"principal_name": map[string]interface{}{
						"exact": r.SourceSPIFFEID,
					},
				},
			},
		}

		// Permissions: Method + Path
		permissions := make([]map[string]interface{}, 0)

		if len(r.Methods) > 0 {
			for _, m := range r.Methods {
				permissions = append(permissions, map[string]interface{}{
					"header": map[string]interface{}{
						"name":         ":method",
						"exact_match": m,
					},
				})
			}
		}

		if len(r.Paths) > 0 {
			for _, p := range r.Paths {
				permissions = append(permissions, map[string]interface{}{
					"url_path": map[string]interface{}{
						"path": map[string]interface{}{
							"prefix": p,
						},
					},
				})
			}
		}

		policies[ruleKey] = map[string]interface{}{
			"permissions": permissions,
			"principals":  principals,
		}
	}

	rbacFilter := map[string]interface{}{
		"@type":  "type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC",
		"action": "ALLOW", // Evaluates explicit allow policies; everything else falls through to default-deny
		"rules": map[string]interface{}{
			"action":   "ALLOW",
			"policies": policies,
		},
	}

	tlsContext := map[string]interface{}{
		"common_tls_context": map[string]interface{}{
			"tls_params": map[string]interface{}{
				"tls_minimum_protocol_version": "TLSv1_3",
			},
			"validation_context": map[string]interface{}{
				"match_typed_subject_alt_names": []map[string]interface{}{
					{
						"san_type": "URI",
						"matcher": map[string]interface{}{
							"prefix": fmt.Sprintf("spiffe://%s", trustDomain),
						},
					},
				},
			},
		},
		"require_client_certificate": true,
	}

	bundleBytes, err := json.Marshal(map[string]interface{}{
		"rbac": rbacFilter,
		"tls":  tlsContext,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to serialize Envoy configuration: %w", err)
	}

	h := sha256.Sum256(bundleBytes)
	configHash := hex.EncodeToString(h[:])

	return &DynamicConfigBundle{
		Version:        version,
		OrganizationID: orgID,
		EnvironmentID:  envID,
		ConfigHash:     configHash,
		EnvoyRBAC:      rbacFilter,
		TLSContext:     tlsContext,
	}, nil
}
