package policy

import (
	"errors"
	"fmt"
	"strings"

	"github.com/securemesh/securemesh/internal/models"
	"github.com/securemesh/securemesh/internal/spiffe"
)

var (
	ErrEmptyRules     = errors.New("policy must contain at least one rule")
	ErrInvalidMethod  = errors.New("invalid HTTP method")
	ErrInvalidPath    = errors.New("path must start with /")
	ErrInvalidPort    = errors.New("port must be between 1 and 65535")
	ErrInvalidAction  = errors.New("action must be ALLOW or DENY")
	ErrConflictingRule = errors.New("conflicting policy rule detected")
)

var validHTTPMethods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "DELETE": true,
	"PATCH": true, "HEAD": true, "OPTIONS": true, "*": true,
}

// ValidationResult summarizes the outcome of policy syntax and conflict analysis.
type ValidationResult struct {
	Valid     bool     `json:"valid"`
	Conflicts []string `json:"conflicts,omitempty"`
	Warnings  []string `json:"warnings,omitempty"`
	Errors    []string `json:"errors,omitempty"`
}

// Validator validates syntax, semantics, and conflicts in declarative policies.
type Validator struct{}

func NewValidator() *Validator {
	return &Validator{}
}

// Validate performs comprehensive checking of policy rules.
func (v *Validator) Validate(rules []models.PolicyRule, approvedTrustDomain string) *ValidationResult {
	res := &ValidationResult{Valid: true, Conflicts: []string{}, Warnings: []string{}, Errors: []string{}}

	if len(rules) == 0 {
		res.Valid = false
		res.Errors = append(res.Errors, ErrEmptyRules.Error())
		return res
	}

	seenRules := make(map[string]models.PolicyRule)

	for i, r := range rules {
		ruleIdx := fmt.Sprintf("Rule #%d", i+1)

		// 1. SPIFFE Identity Verification
		if _, err := spiffe.ValidateAgainstTrustDomain(r.SourceSPIFFEID, approvedTrustDomain); err != nil {
			res.Valid = false
			res.Errors = append(res.Errors, fmt.Sprintf("%s: invalid source SPIFFE ID: %v", ruleIdx, err))
		}
		if _, err := spiffe.ValidateAgainstTrustDomain(r.DestinationSPIFFEID, approvedTrustDomain); err != nil {
			res.Valid = false
			res.Errors = append(res.Errors, fmt.Sprintf("%s: invalid destination SPIFFE ID: %v", ruleIdx, err))
		}

		// 2. Action Verification
		action := strings.ToUpper(r.Action)
		if action != "ALLOW" && action != "DENY" {
			res.Valid = false
			res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", ruleIdx, ErrInvalidAction))
		}

		// 3. Protocol Verification
		proto := strings.ToLower(r.Protocol)
		if proto != "http" && proto != "grpc" && proto != "tcp" {
			res.Valid = false
			res.Errors = append(res.Errors, fmt.Sprintf("%s: protocol must be http, grpc, or tcp", ruleIdx))
		}

		// 4. HTTP Methods
		if proto == "http" {
			for _, m := range r.Methods {
				if !validHTTPMethods[strings.ToUpper(m)] {
					res.Valid = false
					res.Errors = append(res.Errors, fmt.Sprintf("%s: invalid method '%s'", ruleIdx, m))
				}
			}
			for _, p := range r.Paths {
				if !strings.HasPrefix(p, "/") && p != "*" {
					res.Valid = false
					res.Errors = append(res.Errors, fmt.Sprintf("%s: invalid path '%s' (must start with /)", ruleIdx, p))
				}
			}
		}

		// 5. Ports
		for _, port := range r.Ports {
			if port < 1 || port > 65535 {
				res.Valid = false
				res.Errors = append(res.Errors, fmt.Sprintf("%s: invalid port %d (must be 1-65535)", ruleIdx, port))
			}
		}

		// 6. Conflict Detection (Contradictory Allow vs Deny)
		signature := fmt.Sprintf("%s->%s|%s|%s|%s",
			r.SourceSPIFFEID,
			r.DestinationSPIFFEID,
			strings.Join(r.Methods, ","),
			strings.Join(r.Paths, ","),
			proto,
		)

		if existing, exists := seenRules[signature]; exists {
			if strings.ToUpper(existing.Action) != action {
				res.Valid = false
				msg := fmt.Sprintf("%s conflicts directly with earlier rule for (%s -> %s): contradictory actions %s vs %s",
					ruleIdx, r.SourceSPIFFEID, r.DestinationSPIFFEID, existing.Action, action)
				res.Conflicts = append(res.Conflicts, msg)
			} else {
				res.Warnings = append(res.Warnings, fmt.Sprintf("%s is a duplicate of an earlier rule", ruleIdx))
			}
		}
		seenRules[signature] = r
	}

	if len(res.Errors) > 0 || len(res.Conflicts) > 0 {
		res.Valid = false
	}

	return res
}
