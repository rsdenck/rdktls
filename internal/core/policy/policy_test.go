package policy

import (
	"encoding/json"
	"testing"
)

func TestNewPolicy(t *testing.T) {
	p := NewPolicy("pqc-tls-1.3", "PQC TLS 1.3 Policy", "Require TLS 1.3 with PQC", EnforcementMode)
	if p.ID != "pqc-tls-1.3" {
		t.Fatalf("expected ID 'pqc-tls-1.3', got %q", p.ID)
	}
	if p.Name != "PQC TLS 1.3 Policy" {
		t.Fatalf("expected name 'PQC TLS 1.3 Policy', got %q", p.Name)
	}
	if p.Version != "1.0.0" {
		t.Fatalf("expected version '1.0.0', got %q", p.Version)
	}
	if p.Mode != EnforcementMode {
		t.Fatalf("expected mode 'enforcement', got %q", p.Mode)
	}
	if p.CreatedAt == "" {
		t.Fatal("expected CreatedAt to be set")
	}
	if p.UpdatedAt == "" {
		t.Fatal("expected UpdatedAt to be set")
	}
	if len(p.Rules) != 0 {
		t.Fatalf("expected no rules, got %d", len(p.Rules))
	}
}

func TestValidatePolicy(t *testing.T) {
	// Valid policy
	p := &Policy{
		ID:          "test-policy",
		Name:        "Test Policy",
		Version:     "1.0.0",
		Description: "A test policy",
		Mode:        AdvisoryMode,
		CreatedAt:   "2026-12-03T10:00:00Z",
		UpdatedAt:   "2026-12-03T10:00:00Z",
		Rules: []Rule{
			NewRule(
				"tls-version-check",
				"TLS Version Check",
				"Require TLS 1.3",
				SeverityHigh,
				Condition{Field: "tls_version", Op: OperatorEqual, Value: "TLS 1.3"},
				ActionFail,
				"Upgrade to TLS 1.3",
			),
		},
	}
	if err := ValidatePolicy(p); err != nil {
		t.Fatalf("valid policy should pass validation: %v", err)
	}

	// Nil policy
	if err := ValidatePolicy(nil); err == nil {
		t.Fatal("nil policy should fail validation")
	}

	// Empty ID
	p2 := *p
	p2.ID = ""
	if err := ValidatePolicy(&p2); err == nil {
		t.Fatal("empty policy ID should fail validation")
	}

	// Invalid semver
	p3 := *p
	p3.Version = "not-a-version"
	if err := ValidatePolicy(&p3); err == nil {
		t.Fatal("invalid semver should fail validation")
	}

	// Invalid mode
	p4 := *p
	p4.Mode = "invalid-mode"
	if err := ValidatePolicy(&p4); err == nil {
		t.Fatal("invalid mode should fail validation")
	}

	// Duplicate rule IDs
	p5 := *p
	p5.Rules = append(p5.Rules, p5.Rules[0])
	if err := ValidatePolicy(&p5); err == nil {
		t.Fatal("duplicate rule IDs should fail validation")
	}
}

func TestValidatePolicyInvalidID(t *testing.T) {
	p := &Policy{
		ID:          "Invalid_ID!", // contains uppercase and special char
		Name:        "Test",
		Version:     "1.0.0",
		Description: "Test",
		Mode:        AuditMode,
		CreatedAt:   "2026-12-03T10:00:00Z",
		UpdatedAt:   "2026-12-03T10:00:00Z",
	}
	if err := ValidatePolicy(p); err == nil {
		t.Fatal("invalid ID should fail validation")
	}
}

func TestValidateRule(t *testing.T) {
	// Valid rule
	r := NewRule("r1", "Rule 1", "Desc", SeverityMedium,
		Condition{Field: "x", Op: OperatorEqual, Value: 1}, ActionPass, "rec")
	if err := validateRule(&r); err != nil {
		t.Fatalf("valid rule should pass: %v", err)
	}

	// Empty ID
	r2 := r
	r2.ID = ""
	if err := validateRule(&r2); err == nil {
		t.Fatal("empty rule ID should fail")
	}

	// Invalid severity
	r3 := r
	r3.Severity = "invalid"
	if err := validateRule(&r3); err == nil {
		t.Fatal("invalid severity should fail")
	}

	// Empty condition field
	r4 := r
	r4.Condition.Field = ""
	if err := validateRule(&r4); err == nil {
		t.Fatal("empty condition field should fail")
	}

	// Invalid operator
	r5 := r
	r5.Condition.Op = "invalid-op"
	if err := validateRule(&r5); err == nil {
		t.Fatal("invalid operator should fail")
	}

	// Invalid action
	r6 := r
	r6.Action = "invalid-action"
	if err := validateRule(&r6); err == nil {
		t.Fatal("invalid action should fail")
	}
}

func TestEvaluateCondition(t *testing.T) {
	data := map[string]interface{}{
		"tls_version":      "TLS 1.3",
		"pqc_supported":    true,
		"cipher_suite":     "TLS_AES_128_GCM_SHA256",
		"cert_verified":    true,
		"negotiated_group": "X25519MLKEM768",
		"port":             443,
	}

	// Equal match
	matched, detail, err := EvaluateCondition(Condition{Field: "tls_version", Op: OperatorEqual, Value: "TLS 1.3"}, data)
	if err != nil {
		t.Fatal(err)
	}
	if !matched {
		t.Fatalf("expected match, detail=%s", detail)
	}

	// Equal no match
	matched, _, err = EvaluateCondition(Condition{Field: "tls_version", Op: OperatorEqual, Value: "TLS 1.2"}, data)
	if err != nil {
		t.Fatal(err)
	}
	if matched {
		t.Fatal("expected no match")
	}

	// Not equal
	matched, _, err = EvaluateCondition(Condition{Field: "tls_version", Op: OperatorNotEqual, Value: "TLS 1.2"}, data)
	if err != nil {
		t.Fatal(err)
	}
	if !matched {
		t.Fatal("expected match for not equal")
	}

	// Contains
	matched, _, err = EvaluateCondition(Condition{Field: "cipher_suite", Op: OperatorContains, Value: "AES_128_GCM"}, data)
	if err != nil {
		t.Fatal(err)
	}
	if !matched {
		t.Fatal("expected contains match")
	}

	// Greater than
	matched, _, err = EvaluateCondition(Condition{Field: "port", Op: OperatorGreaterThan, Value: float64(100)}, data)
	if err != nil {
		t.Fatal(err)
	}
	if !matched {
		t.Fatal("expected greater than match")
	}

	// In slice
	matched, _, err = EvaluateCondition(Condition{Field: "negotiated_group", Op: OperatorIn, Value: []interface{}{"X25519MLKEM768", "P256"}}, data)
	if err != nil {
		t.Fatal(err)
	}
	if !matched {
		t.Fatal("expected in-slice match")
	}

	// Exists
	matched, _, err = EvaluateCondition(Condition{Field: "cert_verified", Op: OperatorExists, Value: nil}, data)
	if err != nil {
		t.Fatal(err)
	}
	if !matched {
		t.Fatal("expected exists match")
	}

	// Not exists
	matched, _, err = EvaluateCondition(Condition{Field: "nonexistent_field", Op: OperatorNotExists, Value: nil}, data)
	if err != nil {
		t.Fatal(err)
	}
	if !matched {
		t.Fatal("expected not-exists match")
	}

	// Field not exists for equal
	matched, _, err = EvaluateCondition(Condition{Field: "missing", Op: OperatorEqual, Value: "x"}, data)
	if err != nil {
		t.Fatal(err)
	}
	if matched {
		t.Fatal("expected no match for missing field")
	}
}

func TestEvaluatePolicy(t *testing.T) {
	p := NewPolicy("tls-policy", "TLS Policy", "Require TLS 1.3 and PQC", EnforcementMode)
	p.Rules = []Rule{
		NewRule("tls-version", "TLS Version", "Require TLS 1.3", SeverityHigh,
			Condition{Field: "tls_version", Op: OperatorEqual, Value: "TLS 1.3"}, ActionPass, "Upgrade TLS"),
		NewRule("pqc-supported", "PQC Supported", "Require PQC support", SeverityCritical,
			Condition{Field: "pqc_supported", Op: OperatorEqual, Value: true}, ActionPass, "Enable PQC"),
		NewRule("cert-verified", "Cert Verified", "Require cert verification", SeverityMedium,
			Condition{Field: "cert_verified", Op: OperatorEqual, Value: true}, ActionWarn, "Verify cert"),
	}

	// Compliant data
	data := map[string]interface{}{
		"tls_version":      "TLS 1.3",
		"pqc_supported":    true,
		"cert_verified":    true,
		"negotiated_group": "X25519MLKEM768",
	}
	result, err := EvaluatePolicy(p, "asset-1", data)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Compliant {
		t.Fatalf("expected compliant, got: %s", result.Summary)
	}
	if result.ViolationCount() != 0 {
		t.Fatalf("expected 0 violations, got %d", result.ViolationCount())
	}

	// Non-compliant data
	data2 := map[string]interface{}{
		"tls_version":   "TLS 1.2",
		"pqc_supported": false,
		"cert_verified": false,
	}
	result2, err := EvaluatePolicy(p, "asset-2", data2)
	if err != nil {
		t.Fatal(err)
	}
	if result2.Compliant {
		t.Fatal("expected non-compliant")
	}
	if result2.ViolationCount() < 2 {
		t.Fatalf("expected at least 2 violations, got %d", result2.ViolationCount())
	}
	if result2.CriticalViolationCount() != 1 {
		t.Fatalf("expected 1 critical violation, got %d", result2.CriticalViolationCount())
	}
}

func TestEvaluateActionFailProhibition(t *testing.T) {
	// ActionFail means: if the condition IS met, it's a violation.
	// e.g., "tls_version == TLS 1.0" is prohibited.
	p := NewPolicy("prohibition-policy", "Prohibition Policy", "Prohibit weak TLS", EnforcementMode)
	p.Rules = []Rule{
		NewRule("no-tls10", "No TLS 1.0", "Prohibit TLS 1.0", SeverityCritical,
			Condition{Field: "tls_version", Op: OperatorEqual, Value: "TLS 1.0"}, ActionFail, "Disable TLS 1.0"),
		NewRule("no-tls11", "No TLS 1.1", "Prohibit TLS 1.1", SeverityHigh,
			Condition{Field: "tls_version", Op: OperatorEqual, Value: "TLS 1.1"}, ActionFail, "Disable TLS 1.1"),
	}

	// TLS 1.3 - no prohibitions matched, should be compliant
	dataOk := map[string]interface{}{
		"tls_version": "TLS 1.3",
	}
	result, err := EvaluatePolicy(p, "asset-ok", dataOk)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Compliant {
		t.Fatalf("expected compliant with TLS 1.3, got: %s", result.Summary)
	}
	if result.ViolationCount() != 0 {
		t.Fatalf("expected 0 violations, got %d", result.ViolationCount())
	}

	// TLS 1.0 - prohibition matched, should be non-compliant
	dataBad := map[string]interface{}{
		"tls_version": "TLS 1.0",
	}
	result2, err := EvaluatePolicy(p, "asset-bad", dataBad)
	if err != nil {
		t.Fatal(err)
	}
	if result2.Compliant {
		t.Fatal("expected non-compliant with TLS 1.0")
	}
	if result2.ViolationCount() != 1 {
		t.Fatalf("expected 1 violation, got %d", result2.ViolationCount())
	}
	if result2.CriticalViolationCount() != 1 {
		t.Fatalf("expected 1 critical violation, got %d", result2.CriticalViolationCount())
	}
}

func TestEvaluatePolicyWithException(t *testing.T) {
	p := NewPolicy("tls-policy", "TLS Policy", "Test", EnforcementMode)
	p.Rules = []Rule{
		NewRule("tls-version", "TLS Version", "Require TLS 1.3", SeverityHigh,
			Condition{Field: "tls_version", Op: OperatorEqual, Value: "TLS 1.3"}, ActionPass, "Upgrade"),
	}
	p.Exceptions = []Exception{
		{ID: "exc-1", RuleID: "tls-version", AssetID: "asset-exempt", Reason: "legacy system", ExpiresAt: "2027-12-31T23:59:59Z"},
	}

	// Non-compliant data but exceptioned asset
	data := map[string]interface{}{
		"tls_version": "TLS 1.0",
	}
	result, err := EvaluatePolicy(p, "asset-exempt", data)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Compliant {
		t.Fatalf("expected compliant due to exception, got: %s", result.Summary)
	}
	if len(result.ExceptionsApplied) != 1 {
		t.Fatalf("expected 1 exception applied, got %d", len(result.ExceptionsApplied))
	}
}

func TestBumpVersion(t *testing.T) {
	v, err := BumpVersion("1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if v != "1.0.1" {
		t.Fatalf("expected 1.0.1, got %s", v)
	}

	v, err = BumpVersion("2.5.9")
	if err != nil {
		t.Fatal(err)
	}
	if v != "2.5.10" {
		t.Fatalf("expected 2.5.10, got %s", v)
	}

	// Invalid semver
	_, err = BumpVersion("not-a-version")
	if err == nil {
		t.Fatal("invalid semver should fail")
	}
}

func TestIsCompliantAndViolationCount(t *testing.T) {
	r := NewEvaluationResult("p1", "Policy 1", "1.0.0", AdvisoryMode, "a1")
	if !r.IsCompliant() {
		t.Fatal("new result should be compliant")
	}
	if r.ViolationCount() != 0 {
		t.Fatal("new result should have 0 violations")
	}

	r.RuleResults = append(r.RuleResults, RuleResult{
		RuleID:   "r1",
		RuleName: "Rule 1",
		Severity: SeverityHigh,
		Passed:   false,
		Action:   ActionFail,
		Message:  "failed",
	})
	r.RuleResults = append(r.RuleResults, RuleResult{
		RuleID:   "r2",
		RuleName: "Rule 2",
		Severity: SeverityCritical,
		Passed:   false,
		Action:   ActionFail,
		Message:  "failed",
	})
	r.Compliant = false

	if r.IsCompliant() {
		t.Fatal("should not be compliant")
	}
	if r.ViolationCount() != 2 {
		t.Fatalf("expected 2 violations, got %d", r.ViolationCount())
	}
	if r.CriticalViolationCount() != 1 {
		t.Fatalf("expected 1 critical violation, got %d", r.CriticalViolationCount())
	}
}

func TestExceptionIsExpired(t *testing.T) {
	// No expiration
	e := Exception{ID: "e1", RuleID: "r1", AssetID: "a1", Reason: "test"}
	if e.IsExpired() {
		t.Fatal("exception without expiration should not be expired")
	}

	// Future expiration
	e2 := Exception{ID: "e2", RuleID: "r1", AssetID: "a1", Reason: "test", ExpiresAt: "2099-12-31T23:59:59Z"}
	if e2.IsExpired() {
		t.Fatal("future exception should not be expired")
	}

	// Past expiration
	e3 := Exception{ID: "e3", RuleID: "r1", AssetID: "a1", Reason: "test", ExpiresAt: "2000-01-01T00:00:00Z"}
	if !e3.IsExpired() {
		t.Fatal("past exception should be expired")
	}

	// Invalid expiration
	e4 := Exception{ID: "e4", RuleID: "r1", AssetID: "a1", Reason: "test", ExpiresAt: "not-a-date"}
	if e4.IsExpired() {
		t.Fatal("invalid expiration should not be considered expired")
	}
}

func TestPolicyJSONSerialization(t *testing.T) {
	p := NewPolicy("json-test", "JSON Test", "Test JSON serialization", AuditMode)
	p.Rules = []Rule{
		NewRule("r1", "Rule 1", "Desc", SeverityInfo,
			Condition{Field: "field", Op: OperatorEqual, Value: "val"}, ActionPass, "rec"),
	}

	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}

	var p2 Policy
	if err := json.Unmarshal(data, &p2); err != nil {
		t.Fatal(err)
	}
	if p2.ID != "json-test" {
		t.Fatalf("expected ID 'json-test', got %q", p2.ID)
	}
	if len(p2.Rules) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(p2.Rules))
	}
	if p2.Rules[0].ID != "r1" {
		t.Fatalf("expected rule ID 'r1', got %q", p2.Rules[0].ID)
	}
}
