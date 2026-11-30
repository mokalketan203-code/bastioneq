package licensing

import (
	"errors"
	"fmt"
)

var (
	ErrQuotaExceeded = errors.New("plan resource quota exceeded")
)

// PlanLimits defines the resource allowances for each commercial tier.
type PlanLimits struct {
	MaxWorkloads    int  `json:"max_workloads"`
	MaxEnvironments int  `json:"max_environments"`
	MaxPolicies     int  `json:"max_policies"`
	AuditExport     bool `json:"audit_export"`
	CustomSSO       bool `json:"custom_sso"`
}

var TierLimits = map[string]PlanLimits{
	"starter": {
		MaxWorkloads:    20,
		MaxEnvironments: 2,
		MaxPolicies:     50,
		AuditExport:     false,
		CustomSSO:       false,
	},
	"business": {
		MaxWorkloads:    100,
		MaxEnvironments: 10,
		MaxPolicies:     200,
		AuditExport:     true,
		CustomSSO:       true,
	},
	"enterprise": {
		MaxWorkloads:    10000,
		MaxEnvironments: 100,
		MaxPolicies:     5000,
		AuditExport:     true,
		CustomSSO:       true,
	},
}

// CheckWorkloadQuota verifies that adding a workload does not exceed plan limits.
func CheckWorkloadQuota(plan string, currentCount int) error {
	limits, ok := TierLimits[plan]
	if !ok {
		limits = TierLimits["starter"]
	}

	if currentCount >= limits.MaxWorkloads {
		return fmt.Errorf("%w: plan '%s' allows a maximum of %d workloads (current: %d). Upgrade to Business or Enterprise.",
			ErrQuotaExceeded, plan, limits.MaxWorkloads, currentCount)
	}
	return nil
}

// CheckEnvironmentQuota verifies environment limits.
func CheckEnvironmentQuota(plan string, currentCount int) error {
	limits, ok := TierLimits[plan]
	if !ok {
		limits = TierLimits["starter"]
	}

	if currentCount >= limits.MaxEnvironments {
		return fmt.Errorf("%w: plan '%s' allows a maximum of %d environments (current: %d). Upgrade to Business or Enterprise.",
			ErrQuotaExceeded, plan, limits.MaxEnvironments, currentCount)
	}
	return nil
}

// CheckPolicyQuota verifies policy limits.
func CheckPolicyQuota(plan string, currentCount int) error {
	limits, ok := TierLimits[plan]
	if !ok {
		limits = TierLimits["starter"]
	}

	if currentCount >= limits.MaxPolicies {
		return fmt.Errorf("%w: plan '%s' allows a maximum of %d policies (current: %d). Upgrade to Business or Enterprise.",
			ErrQuotaExceeded, plan, limits.MaxPolicies, currentCount)
	}
	return nil
}

// CheckAuditExportAllowed verifies if audit export is permitted for the plan.
func CheckAuditExportAllowed(plan string) error {
	limits, ok := TierLimits[plan]
	if !ok {
		limits = TierLimits["starter"]
	}

	if !limits.AuditExport {
		return fmt.Errorf("%w: CSV audit log export requires a Business or Enterprise plan.", ErrQuotaExceeded)
	}
	return nil
}
