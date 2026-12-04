// Package policy implements the Phase 4 Policy Engine for rdktls.
// It provides policy schema, validation, versioning, and audit/advisory/enforcement
// modes for evaluating TLS/PQC/certificate assessment findings against defined rules.
package policy

import (
	"time"
)

// Mode defines how the policy engine behaves when evaluating assets.
type Mode string

const (
	// AuditMode records violations without blocking or changing behavior.
	AuditMode Mode = "audit"
	// AdvisoryMode records violations and provides recommendations without enforcing.
	AdvisoryMode Mode = "advisory"
	// EnforcementMode rejects non-compliant configurations and validates compatibility.
	EnforcementMode Mode = "enforcement"
)

// Severity levels for policy rules and findings.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// Operator defines comparison operators for policy conditions.
type Operator string

const (
	OperatorEqual        Operator = "=="
	OperatorNotEqual     Operator = "!="
	OperatorContains     Operator = "contains"
	OperatorNotContains  Operator = "not_contains"
	OperatorGreaterThan  Operator = ">"
	OperatorLessThan     Operator = "<"
	OperatorGreaterEqual Operator = ">="
	OperatorLessEqual    Operator = "<="
	OperatorIn           Operator = "in"
	OperatorNotIn        Operator = "not_in"
	OperatorExists       Operator = "exists"
	OperatorNotExists    Operator = "not_exists"
)

// Condition is a single predicate evaluated against assessment data.
type Condition struct {
	// Field is the dotted path to the field being evaluated (e.g., "tls_version", "pqc.supported").
	Field string `json:"field"`
	// Op is the comparison operator.
	Op Operator `json:"op"`
	// Value is the expected value for comparison operators.
	Value interface{} `json:"value,omitempty"`
}

// Action defines what happens when a rule condition matches.
type Action string

const (
	// ActionPass means the rule is satisfied.
	ActionPass Action = "pass"
	// ActionFail means the rule is violated.
	ActionFail Action = "fail"
	// ActionWarn means the rule produces a warning.
	ActionWarn Action = "warn"
)

// Rule is a single policy rule with a condition and action.
type Rule struct {
	// ID is a unique identifier for the rule.
	ID string `json:"id"`
	// Name is a human-readable rule name.
	Name string `json:"name"`
	// Description explains what the rule checks.
	Description string `json:"description"`
	// Severity indicates the impact level of a violation.
	Severity Severity `json:"severity"`
	// Condition is the predicate evaluated against assessment data.
	Condition Condition `json:"condition"`
	// Action is taken when the condition is evaluated.
	Action Action `json:"action"`
	// Recommendation provides guidance for remediation.
	Recommendation string `json:"recommendation,omitempty"`
}

// Exception allows a specific asset to bypass a rule temporarily.
type Exception struct {
	// ID is a unique identifier for the exception.
	ID string `json:"id"`
	// RuleID references the rule being excepted.
	RuleID string `json:"rule_id"`
	// AssetID identifies the asset receiving the exception.
	AssetID string `json:"asset_id"`
	// Reason explains why the exception exists.
	Reason string `json:"reason"`
	// ExpiresAt is when the exception expires (empty = no expiration).
	ExpiresAt string `json:"expires_at,omitempty"`
}

// Policy represents a complete policy definition with versioning.
type Policy struct {
	// ID is a unique identifier for the policy.
	ID string `json:"id"`
	// Name is a human-readable policy name.
	Name string `json:"name"`
	// Version is the policy schema version (semver-compatible).
	Version string `json:"version"`
	// Description explains the policy purpose.
	Description string `json:"description"`
	// Mode determines enforcement behavior.
	Mode Mode `json:"mode"`
	// Rules are the individual rules evaluated against assets.
	Rules []Rule `json:"rules"`
	// Exceptions allow specific assets to bypass rules.
	Exceptions []Exception `json:"exceptions,omitempty"`
	// CreatedAt is when the policy was created (RFC3339).
	CreatedAt string `json:"created_at"`
	// UpdatedAt is when the policy was last modified (RFC3339).
	UpdatedAt string `json:"updated_at"`
}

// RuleResult captures the outcome of evaluating a single rule.
type RuleResult struct {
	// RuleID references the evaluated rule.
	RuleID string `json:"rule_id"`
	// RuleName is the human-readable rule name.
	RuleName string `json:"rule_name"`
	// Severity is the rule severity level.
	Severity Severity `json:"severity"`
	// Passed indicates whether the rule condition was satisfied.
	Passed bool `json:"passed"`
	// Action is the action taken based on the condition evaluation.
	Action Action `json:"action"`
	// Message explains the evaluation outcome.
	Message string `json:"message"`
	// Evidence references supporting data for the evaluation.
	Evidence map[string]interface{} `json:"evidence,omitempty"`
}

// EvaluationResult captures the outcome of evaluating a policy against an asset.
type EvaluationResult struct {
	// PolicyID identifies the evaluated policy.
	PolicyID string `json:"policy_id"`
	// PolicyName is the human-readable policy name.
	PolicyName string `json:"policy_name"`
	// PolicyVersion is the policy version.
	PolicyVersion string `json:"policy_version"`
	// Mode is the enforcement mode used.
	Mode Mode `json:"mode"`
	// EvaluatedAt is when the evaluation occurred (RFC3339).
	EvaluatedAt string `json:"evaluated_at"`
	// AssetID identifies the evaluated asset.
	AssetID string `json:"asset_id"`
	// Compliant indicates whether all non-exceptioned rules passed.
	Compliant bool `json:"compliant"`
	// RuleResults contains the outcome of each rule evaluation.
	RuleResults []RuleResult `json:"rule_results"`
	// ExceptionsApplied lists exceptions that affected the result.
	ExceptionsApplied []string `json:"exceptions_applied,omitempty"`
	// Summary provides a brief overview of the evaluation.
	Summary string `json:"summary"`
}

// NewPolicy creates a new Policy with default timestamps and version.
func NewPolicy(id, name, description string, mode Mode) *Policy {
	now := time.Now().UTC().Format(time.RFC3339)
	return &Policy{
		ID:          id,
		Name:        name,
		Version:     "1.0.0",
		Description: description,
		Mode:        mode,
		Rules:       []Rule{},
		Exceptions:  []Exception{},
		CreatedAt:   now,
		UpdatedAt:   now,
	}
}

// NewRule creates a new Rule with the given fields.
func NewRule(id, name, description string, severity Severity, condition Condition, action Action, recommendation string) Rule {
	return Rule{
		ID:             id,
		Name:           name,
		Description:    description,
		Severity:       severity,
		Condition:      condition,
		Action:         action,
		Recommendation: recommendation,
	}
}

// NewEvaluationResult creates a new EvaluationResult.
func NewEvaluationResult(policyID, policyName, policyVersion string, mode Mode, assetID string) *EvaluationResult {
	return &EvaluationResult{
		PolicyID:          policyID,
		PolicyName:        policyName,
		PolicyVersion:     policyVersion,
		Mode:              mode,
		EvaluatedAt:       time.Now().UTC().Format(time.RFC3339),
		AssetID:           assetID,
		Compliant:         true,
		RuleResults:       []RuleResult{},
		ExceptionsApplied: []string{},
		Summary:           "",
	}
}

// IsExpired checks if an exception has expired based on its ExpiresAt field.
func (e *Exception) IsExpired() bool {
	if e.ExpiresAt == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, e.ExpiresAt)
	if err != nil {
		return false
	}
	return time.Now().UTC().After(t)
}

// IsCompliant returns whether the evaluation result indicates full compliance.
func (r *EvaluationResult) IsCompliant() bool {
	return r.Compliant
}

// ViolationCount returns the number of failed rules in the evaluation.
func (r *EvaluationResult) ViolationCount() int {
	count := 0
	for _, rr := range r.RuleResults {
		if !rr.Passed {
			count++
		}
	}
	return count
}

// CriticalViolationCount returns the number of critical-severity violations.
func (r *EvaluationResult) CriticalViolationCount() int {
	count := 0
	for _, rr := range r.RuleResults {
		if !rr.Passed && rr.Severity == SeverityCritical {
			count++
		}
	}
	return count
}
