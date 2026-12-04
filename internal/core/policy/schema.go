// Package policy provides schema validation and versioning for policies.
package policy

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// semverRegex matches a simple semver version (major.minor.patch).
var semverRegex = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$`)

// ValidatePolicy checks that a Policy conforms to the schema requirements.
// It returns an error describing the first problem found, or nil if valid.
func ValidatePolicy(p *Policy) error {
	if p == nil {
		return fmt.Errorf("policy is nil")
	}
	if p.ID == "" {
		return fmt.Errorf("policy.id is required")
	}
	if !isValidID(p.ID) {
		return fmt.Errorf("policy.id must contain only lowercase letters, digits, and hyphens")
	}
	if p.Name == "" {
		return fmt.Errorf("policy.name is required")
	}
	if p.Version == "" {
		return fmt.Errorf("policy.version is required")
	}
	if !semverRegex.MatchString(p.Version) {
		return fmt.Errorf("policy.version must be a valid semver string (e.g., 1.0.0)")
	}
	if p.Mode != AuditMode && p.Mode != AdvisoryMode && p.Mode != EnforcementMode {
		return fmt.Errorf("policy.mode must be one of: audit, advisory, enforcement")
	}
	if p.CreatedAt == "" {
		return fmt.Errorf("policy.created_at is required")
	}
	if p.UpdatedAt == "" {
		return fmt.Errorf("policy.updated_at is required")
	}
	if _, err := time.Parse(time.RFC3339, p.CreatedAt); err != nil {
		return fmt.Errorf("policy.created_at is not a valid RFC3339 timestamp: %w", err)
	}
	if _, err := time.Parse(time.RFC3339, p.UpdatedAt); err != nil {
		return fmt.Errorf("policy.updated_at is not a valid RFC3339 timestamp: %w", err)
	}

	seenRuleIDs := make(map[string]bool)
	for i, rule := range p.Rules {
		if err := validateRule(&rule); err != nil {
			return fmt.Errorf("policy.rules[%d]: %w", i, err)
		}
		if seenRuleIDs[rule.ID] {
			return fmt.Errorf("policy.rules[%d]: duplicate rule id %q", i, rule.ID)
		}
		seenRuleIDs[rule.ID] = true
	}

	seenExceptionIDs := make(map[string]bool)
	for i, ex := range p.Exceptions {
		if err := validateException(&ex); err != nil {
			return fmt.Errorf("policy.exceptions[%d]: %w", i, err)
		}
		if seenExceptionIDs[ex.ID] {
			return fmt.Errorf("policy.exceptions[%d]: duplicate exception id %q", i, ex.ID)
		}
		seenExceptionIDs[ex.ID] = true
	}

	return nil
}

// validateRule checks a single Rule for schema conformance.
func validateRule(r *Rule) error {
	if r.ID == "" {
		return fmt.Errorf("rule.id is required")
	}
	if !isValidID(r.ID) {
		return fmt.Errorf("rule.id must contain only lowercase letters, digits, and hyphens")
	}
	if r.Name == "" {
		return fmt.Errorf("rule.name is required")
	}
	if r.Description == "" {
		return fmt.Errorf("rule.description is required")
	}
	switch r.Severity {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo:
	default:
		return fmt.Errorf("rule.severity must be one of: critical, high, medium, low, info")
	}
	if r.Condition.Field == "" {
		return fmt.Errorf("rule.condition.field is required")
	}
	if r.Condition.Op == "" {
		return fmt.Errorf("rule.condition.op is required")
	}
	if !isValidOperator(r.Condition.Op) {
		return fmt.Errorf("rule.condition.op %q is not a valid operator", r.Condition.Op)
	}
	switch r.Action {
	case ActionPass, ActionFail, ActionWarn:
	default:
		return fmt.Errorf("rule.action must be one of: pass, fail, warn")
	}
	return nil
}

// validateException checks a single Exception for schema conformance.
func validateException(e *Exception) error {
	if e.ID == "" {
		return fmt.Errorf("exception.id is required")
	}
	if !isValidID(e.ID) {
		return fmt.Errorf("exception.id must contain only lowercase letters, digits, and hyphens")
	}
	if e.RuleID == "" {
		return fmt.Errorf("exception.rule_id is required")
	}
	if e.AssetID == "" {
		return fmt.Errorf("exception.asset_id is required")
	}
	if e.Reason == "" {
		return fmt.Errorf("exception.reason is required")
	}
	if e.ExpiresAt != "" {
		if _, err := time.Parse(time.RFC3339, e.ExpiresAt); err != nil {
			return fmt.Errorf("exception.expires_at is not a valid RFC3339 timestamp: %w", err)
		}
	}
	return nil
}

// isValidID checks that an ID contains only lowercase letters, digits, and hyphens.
func isValidID(id string) bool {
	if id == "" {
		return false
	}
	for _, c := range id {
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

// isValidOperator checks that an operator is one of the defined operators.
func isValidOperator(op Operator) bool {
	switch op {
	case OperatorEqual, OperatorNotEqual, OperatorContains, OperatorNotContains,
		OperatorGreaterThan, OperatorLessThan, OperatorGreaterEqual, OperatorLessEqual,
		OperatorIn, OperatorNotIn, OperatorExists, OperatorNotExists:
		return true
	default:
		return false
	}
}

// BumpVersion increments the patch version of a policy (e.g., 1.0.0 -> 1.0.1).
// It returns the new version string or an error if the current version is invalid.
func BumpVersion(current string) (string, error) {
	if !semverRegex.MatchString(current) {
		return "", fmt.Errorf("invalid semver: %s", current)
	}
	parts := strings.SplitN(current, ".", 3)
	if len(parts) != 3 {
		return "", fmt.Errorf("invalid semver: %s", current)
	}
	var major, minor, patchInt int
	if _, err := fmt.Sscanf(parts[0], "%d", &major); err != nil {
		return "", fmt.Errorf("invalid major version: %s", parts[0])
	}
	if _, err := fmt.Sscanf(parts[1], "%d", &minor); err != nil {
		return "", fmt.Errorf("invalid minor version: %s", parts[1])
	}
	patch := parts[2]
	if idx := strings.IndexAny(patch, "-+"); idx >= 0 {
		patch = patch[:idx]
	}
	if _, err := fmt.Sscanf(patch, "%d", &patchInt); err != nil {
		return "", fmt.Errorf("invalid patch version: %s", patch)
	}
	return fmt.Sprintf("%d.%d.%d", major, minor, patchInt+1), nil
}
