// Package policy provides the policy evaluator for Phase 4 Policy Engine.
package policy

import (
	"fmt"
)

// EvaluatePolicy evaluates a Policy against the provided asset data and returns an EvaluationResult.
// The policy mode (audit/advisory/enforcement) determines how violations are treated.
func EvaluatePolicy(p *Policy, assetID string, data map[string]interface{}) (*EvaluationResult, error) {
	if p == nil {
		return nil, fmt.Errorf("policy is nil")
	}
	if err := ValidatePolicy(p); err != nil {
		return nil, fmt.Errorf("policy validation failed: %w", err)
	}

	result := NewEvaluationResult(p.ID, p.Name, p.Version, p.Mode, assetID)

	// Build a set of active (non-expired) exception rule IDs.
	activeExceptions := make(map[string]bool)
	for _, ex := range p.Exceptions {
		if !ex.IsExpired() && ex.AssetID == assetID {
			activeExceptions[ex.RuleID] = true
			result.ExceptionsApplied = append(result.ExceptionsApplied, ex.ID)
		}
	}

	compliant := true
	for _, rule := range p.Rules {
		// Skip rules that have an active exception for this asset.
		if activeExceptions[rule.ID] {
			result.RuleResults = append(result.RuleResults, RuleResult{
				RuleID:   rule.ID,
				RuleName: rule.Name,
				Severity: rule.Severity,
				Passed:   true,
				Action:   ActionPass,
				Message:  fmt.Sprintf("rule %q skipped due to active exception", rule.ID),
				Evidence: map[string]interface{}{
					"exceptioned": true,
				},
			})
			continue
		}

		matched, detail, err := EvaluateCondition(rule.Condition, data)
		if err != nil {
			result.RuleResults = append(result.RuleResults, RuleResult{
				RuleID:   rule.ID,
				RuleName: rule.Name,
				Severity: rule.Severity,
				Passed:   false,
				Action:   ActionFail,
				Message:  fmt.Sprintf("evaluation error: %v", err),
				Evidence: map[string]interface{}{
					"error": err.Error(),
				},
			})
			compliant = false
			continue
		}

		passed := matched
		var action Action
		var message string

		switch rule.Action {
		case ActionPass:
			action = ActionPass
			if passed {
				message = fmt.Sprintf("rule %q passed: %s", rule.ID, detail)
			} else {
				message = fmt.Sprintf("rule %q failed: %s", rule.ID, detail)
				passed = false
				action = ActionFail
			}
		case ActionFail:
			// ActionFail means: if the condition IS met, it's a violation (e.g.,
			// "tls_version == TLS 1.0" is prohibited). If not met, the rule passes.
			action = ActionFail
			if passed {
				message = fmt.Sprintf("rule %q violated: %s", rule.ID, detail)
				passed = false
			} else {
				message = fmt.Sprintf("rule %q passed: %s", rule.ID, detail)
				passed = true
			}
		case ActionWarn:
			action = ActionWarn
			if passed {
				message = fmt.Sprintf("rule %q passed: %s", rule.ID, detail)
			} else {
				message = fmt.Sprintf("rule %q warning: %s", rule.ID, detail)
				passed = true
			}
		}

		result.RuleResults = append(result.RuleResults, RuleResult{
			RuleID:   rule.ID,
			RuleName: rule.Name,
			Severity: rule.Severity,
			Passed:   passed,
			Action:   action,
			Message:  message,
			Evidence: map[string]interface{}{
				"condition_field": rule.Condition.Field,
				"condition_op":    rule.Condition.Op,
				"condition_value": rule.Condition.Value,
				"detail":          detail,
			},
		})

		if !passed {
			switch {
			case rule.Severity == SeverityCritical:
				compliant = false
			case rule.Severity == SeverityHigh && p.Mode == EnforcementMode:
				compliant = false
			case p.Mode == EnforcementMode:
				compliant = false
			}
		}
	}

	result.Compliant = compliant
	result.Summary = buildSummary(result)

	return result, nil
}

// buildSummary creates a human-readable summary of the evaluation result.
func buildSummary(r *EvaluationResult) string {
	if r.Compliant {
		return fmt.Sprintf("policy %q evaluated against asset %q: compliant (%d rules passed)",
			r.PolicyName, r.AssetID, len(r.RuleResults))
	}
	return fmt.Sprintf("policy %q evaluated against asset %q: NON-COMPLIANT (%d violations, %d critical)",
		r.PolicyName, r.AssetID, r.ViolationCount(), r.CriticalViolationCount())
}

// CompatibilityCheck validates that a proposed fallback configuration is compatible
// with the policy before allowing enforcement to reject it.
// Returns true if the fallback is compatible, false otherwise.
func CompatibilityCheck(p *Policy, fallbackData map[string]interface{}) (bool, []string, error) {
	if p == nil {
		return false, nil, fmt.Errorf("policy is nil")
	}
	if p.Mode != EnforcementMode {
		// Compatibility check is only meaningful in enforcement mode.
		return true, nil, nil
	}

	_, err := EvaluatePolicy(p, "compatibility-check", fallbackData)
	if err != nil {
		return false, nil, fmt.Errorf("compatibility evaluation failed: %w", err)
	}

	// We need to re-evaluate to get the results. For simplicity, evaluate again.
	result, err := EvaluatePolicy(p, "compatibility-check", fallbackData)
	if err != nil {
		return false, nil, fmt.Errorf("compatibility evaluation failed: %w", err)
	}

	var reasons []string
	for _, rr := range result.RuleResults {
		if !rr.Passed && rr.Action == ActionFail {
			reasons = append(reasons, rr.Message)
		}
	}

	return result.Compliant, reasons, nil
}
