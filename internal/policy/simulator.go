package policy

import (
	"fmt"
	"strings"

	"github.com/securemesh/securemesh/internal/models"
)

// SimulationRequest specifies traffic parameters to evaluate against policy rules.
type SimulationRequest struct {
	SourceSPIFFEID      string `json:"source_spiffe_id"`
	DestinationSPIFFEID string `json:"destination_spiffe_id"`
	Protocol            string `json:"protocol"`
	Method              string `json:"method"`
	Path                string `json:"path"`
	Port                int    `json:"port"`
}

// SimulationResponse explains the exact authorization outcome.
type SimulationResponse struct {
	Decision    string `json:"decision"` // PERMITTED, DENIED_DEFAULT, DENIED_EXPLICIT
	Allowed     bool   `json:"allowed"`
	MatchedRule int    `json:"matched_rule,omitempty"` // 1-indexed
	Explanation string `json:"explanation"`
}

// Simulator executes dry-run evaluations against declarative policies.
type Simulator struct{}

func NewSimulator() *Simulator {
	return &Simulator{}
}

// Evaluate applies zero-trust default-deny evaluation against active rules.
func (s *Simulator) Evaluate(rules []models.PolicyRule, req SimulationRequest) SimulationResponse {
	reqProto := strings.ToLower(req.Protocol)
	reqMethod := strings.ToUpper(req.Method)

	for i, r := range rules {
		ruleNum := i + 1

		// 1. Check Source SPIFFE ID (exact, wildcard, or subpath prefix)
		if r.SourceSPIFFEID != "*" && r.SourceSPIFFEID != req.SourceSPIFFEID && !strings.HasPrefix(req.SourceSPIFFEID, r.SourceSPIFFEID+"/") {
			continue
		}

		// 2. Check Destination SPIFFE ID (exact, wildcard, or subpath prefix)
		if r.DestinationSPIFFEID != "*" && r.DestinationSPIFFEID != req.DestinationSPIFFEID && !strings.HasPrefix(req.DestinationSPIFFEID, r.DestinationSPIFFEID+"/") {
			continue
		}

		// 3. Check Protocol
		if r.Protocol != "" && strings.ToLower(r.Protocol) != reqProto {
			continue
		}

		// 4. Check HTTP Method
		if len(r.Methods) > 0 {
			methodMatch := false
			for _, m := range r.Methods {
				if m == "*" || strings.ToUpper(m) == reqMethod {
					methodMatch = true
					break
				}
			}
			if !methodMatch {
				continue
			}
		}

		// 5. Check Path Prefix
		if len(r.Paths) > 0 {
			pathMatch := false
			for _, p := range r.Paths {
				if p == "*" || p == req.Path || strings.HasPrefix(req.Path, strings.TrimSuffix(p, "*")) {
					pathMatch = true
					break
				}
			}
			if !pathMatch {
				continue
			}
		}

		// 6. Check Port
		if len(r.Ports) > 0 && req.Port > 0 {
			portMatch := false
			for _, port := range r.Ports {
				if port == req.Port {
					portMatch = true
					break
				}
			}
			if !portMatch {
				continue
			}
		}

		// Match found!
		if strings.ToUpper(r.Action) == "ALLOW" {
			return SimulationResponse{
				Decision:    "PERMITTED",
				Allowed:     true,
				MatchedRule: ruleNum,
				Explanation: fmt.Sprintf("Request permitted by Rule #%d allowing (%s -> %s %s %s)",
					ruleNum, r.SourceSPIFFEID, r.DestinationSPIFFEID, reqMethod, req.Path),
			}
		}

		return SimulationResponse{
			Decision:    "DENIED_EXPLICIT",
			Allowed:     false,
			MatchedRule: ruleNum,
			Explanation: fmt.Sprintf("Request blocked by explicit DENY in Rule #%d for (%s -> %s)",
				ruleNum, r.SourceSPIFFEID, r.DestinationSPIFFEID),
		}
	}

	// Zero-Trust Default Deny
	return SimulationResponse{
		Decision:    "DENIED_DEFAULT",
		Allowed:     false,
		Explanation: fmt.Sprintf("Zero-Trust Default Deny: No policy rule explicitly authorizes communication from '%s' to '%s' (%s %s)",
			req.SourceSPIFFEID, req.DestinationSPIFFEID, reqMethod, req.Path),
	}
}
