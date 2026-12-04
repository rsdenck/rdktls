// Package validation implements Phase 9: Validation and Interoperability for rdktls.
// It provides deterministic local test servers/fixtures, engine interop tests,
// hybrid handshake tests, fallback/negative tests, and before/after validation.
package validation

import (
	"time"
)

// TestResult represents the result of a single validation test.
type TestResult struct {
	// ID is a unique identifier for the test.
	ID string `json:"id"`
	// Name is a human-readable test name.
	Name string `json:"name"`
	// Type is the test type.
	Type TestType `json:"type"`
	// Status is the current status of the test.
	Status TestStatus `json:"status"`
	// Duration is how long the test took to execute.
	Duration string `json:"duration,omitempty"`
	// Error is the error if the test failed.
	Error string `json:"error,omitempty"`
	// Details contains test-specific details.
	Details map[string]interface{} `json:"details,omitempty"`
	// ExecutedAt is when the test was executed (RFC3339).
	ExecutedAt string `json:"executedAt,omitempty"`
}

// TestType represents the type of validation test.
type TestType string

const (
	// TestTypeInterop represents engine interoperability tests.
	TestTypeInterop TestType = "interop"
	// TestTypeHybrid represents hybrid handshake tests.
	TestTypeHybrid TestType = "hybrid"
	// TestTypeFallback represents fallback behavior tests.
	TestTypeFallback TestType = "fallback"
	// TestTypeNegative represents negative/error case tests.
	TestTypeNegative TestType = "negative"
	// TestTypeBeforeAfter represents before/after validation tests.
	TestTypeBeforeAfter TestType = "before_after"
)

// TestStatus represents the status of a validation test.
type TestStatus string

const (
	// TestStatusPending means the test has not yet been executed.
	TestStatusPending TestStatus = "pending"
	// TestStatusRunning means the test is currently executing.
	TestStatusRunning TestStatus = "running"
	// TestStatusPassed means the test passed.
	TestStatusPassed TestStatus = "passed"
	// TestStatusFailed means the test failed.
	TestStatusFailed TestStatus = "failed"
	// TestStatusSkipped means the test was skipped.
	TestStatusSkipped TestStatus = "skipped"
)

// NewTestResult creates a new TestResult.
func NewTestResult(id, name string, testType TestType) *TestResult {
	return &TestResult{
		ID:         id,
		Name:       name,
		Type:       testType,
		Status:     TestStatusPending,
		Details:    map[string]interface{}{},
		ExecutedAt: time.Now().UTC().Format(time.RFC3339),
	}
}

// InteropResult represents the result of an engine interoperability test.
type InteropResult struct {
	// Engine is the engine being tested.
	Engine string `json:"engine"`
	// Connected is whether the engine could connect.
	Connected bool `json:"connected"`
	// TLSVersion is the negotiated TLS version.
	TLSVersion string `json:"tlsVersion,omitempty"`
	// CipherSuite is the negotiated cipher suite.
	CipherSuite string `json:"cipherSuite,omitempty"`
	// PQCGroup is the negotiated PQC group (if any).
	PQCGroup string `json:"pqcGroup,omitempty"`
	// Error is the error if the connection failed.
	Error string `json:"error,omitempty"`
}

// HybridHandshakeResult represents the result of a hybrid handshake test.
type HybridHandshakeResult struct {
	// Group is the hybrid group tested.
	Group string `json:"group"`
	// Supported is whether the group is supported.
	Supported bool `json:"supported"`
	// Connected is whether the handshake completed.
	Connected bool `json:"connected"`
	// Error is the error if the handshake failed.
	Error string `json:"error,omitempty"`
}

// FallbackResult represents the result of a fallback test.
type FallbackResult struct {
	// Scenario is the fallback scenario tested.
	Scenario string `json:"scenario"`
	// FallbackOccurred is whether a fallback occurred.
	FallbackOccurred bool `json:"fallbackOccurred"`
	// FallbackTo is what the connection fell back to (if any).
	FallbackTo string `json:"fallbackTo,omitempty"`
	// Error is the error if the test failed.
	Error string `json:"error,omitempty"`
}

// NegativeTestResult represents the result of a negative test case.
type NegativeTestResult struct {
	// TestCase is the negative test case name.
	TestCase string `json:"testCase"`
	// ExpectedFailure is whether a failure was expected.
	ExpectedFailure bool `json:"expectedFailure"`
	// FailureOccurred is whether a failure actually occurred.
	FailureOccurred bool `json:"failureOccurred"`
	// Error is the error message (if any).
	Error string `json:"error,omitempty"`
}

// BeforeAfterResult represents the result of a before/after validation.
type BeforeAfterResult struct {
	// Change is the change that was made.
	Change string `json:"change"`
	// Before is the state before the change.
	Before string `json:"before,omitempty"`
	// After is the state after the change.
	After string `json:"after,omitempty"`
	// Improved is whether the change improved the state.
	Improved bool `json:"improved"`
	// Error is the error if validation failed.
	Error string `json:"error,omitempty"`
}

// ValidationSuite represents a complete validation suite.
type ValidationSuite struct {
	// ID is a unique identifier for the suite.
	ID string `json:"id"`
	// Name is a human-readable suite name.
	Name string `json:"name"`
	// Description describes the suite purpose.
	Description string `json:"description"`
	// TestResults are the results of all tests in the suite.
	TestResults []*TestResult `json:"testResults"`
	// InteropResults are the engine interop results.
	InteropResults []*InteropResult `json:"interopResults,omitempty"`
	// HybridResults are the hybrid handshake results.
	HybridResults []*HybridHandshakeResult `json:"hybridResults,omitempty"`
	// FallbackResults are the fallback test results.
	FallbackResults []*FallbackResult `json:"fallbackResults,omitempty"`
	// NegativeResults are the negative test results.
	NegativeResults []*NegativeTestResult `json:"negativeResults,omitempty"`
	// BeforeAfterResults are the before/after validation results.
	BeforeAfterResults []*BeforeAfterResult `json:"beforeAfterResults,omitempty"`
	// CreatedAt is when the suite was created (RFC3339).
	CreatedAt string `json:"createdAt"`
	// UpdatedAt is when the suite was last updated (RFC3339).
	UpdatedAt string `json:"updatedAt"`
}

// NewValidationSuite creates a new ValidationSuite.
func NewValidationSuite(id, name, description string) *ValidationSuite {
	now := time.Now().UTC().Format(time.RFC3339)
	return &ValidationSuite{
		ID:                 id,
		Name:               name,
		Description:        description,
		TestResults:        []*TestResult{},
		InteropResults:     []*InteropResult{},
		HybridResults:      []*HybridHandshakeResult{},
		FallbackResults:    []*FallbackResult{},
		NegativeResults:    []*NegativeTestResult{},
		BeforeAfterResults: []*BeforeAfterResult{},
		CreatedAt:          now,
		UpdatedAt:          now,
	}
}

// AddTestResult adds a test result to the suite.
func (s *ValidationSuite) AddTestResult(result *TestResult) {
	s.TestResults = append(s.TestResults, result)
	s.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
}

// AddInteropResult adds an interop result to the suite.
func (s *ValidationSuite) AddInteropResult(result *InteropResult) {
	s.InteropResults = append(s.InteropResults, result)
	s.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
}

// AddHybridResult adds a hybrid handshake result to the suite.
func (s *ValidationSuite) AddHybridResult(result *HybridHandshakeResult) {
	s.HybridResults = append(s.HybridResults, result)
	s.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
}

// AddFallbackResult adds a fallback result to the suite.
func (s *ValidationSuite) AddFallbackResult(result *FallbackResult) {
	s.FallbackResults = append(s.FallbackResults, result)
	s.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
}

// AddNegativeResult adds a negative test result to the suite.
func (s *ValidationSuite) AddNegativeResult(result *NegativeTestResult) {
	s.NegativeResults = append(s.NegativeResults, result)
	s.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
}

// AddBeforeAfterResult adds a before/after result to the suite.
func (s *ValidationSuite) AddBeforeAfterResult(result *BeforeAfterResult) {
	s.BeforeAfterResults = append(s.BeforeAfterResults, result)
	s.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
}

// PassedCount returns the number of passed tests.
func (s *ValidationSuite) PassedCount() int {
	count := 0
	for _, r := range s.TestResults {
		if r.Status == TestStatusPassed {
			count++
		}
	}
	return count
}

// FailedCount returns the number of failed tests.
func (s *ValidationSuite) FailedCount() int {
	count := 0
	for _, r := range s.TestResults {
		if r.Status == TestStatusFailed {
			count++
		}
	}
	return count
}

// SkippedCount returns the number of skipped tests.
func (s *ValidationSuite) SkippedCount() int {
	count := 0
	for _, r := range s.TestResults {
		if r.Status == TestStatusSkipped {
			count++
		}
	}
	return count
}

// TotalCount returns the total number of tests.
func (s *ValidationSuite) TotalCount() int {
	return len(s.TestResults)
}

// IsAllPassed returns whether all tests passed.
func (s *ValidationSuite) IsAllPassed() bool {
	for _, r := range s.TestResults {
		if r.Status != TestStatusPassed {
			return false
		}
	}
	return len(s.TestResults) > 0
}

// InteropEngines returns the list of engines tested for interop.
func (s *ValidationSuite) InteropEngines() []string {
	engines := []string{}
	for _, r := range s.InteropResults {
		engines = append(engines, r.Engine)
	}
	return engines
}

// HybridGroups returns the list of hybrid groups tested.
func (s *ValidationSuite) HybridGroups() []string {
	groups := []string{}
	for _, r := range s.HybridResults {
		groups = append(groups, r.Group)
	}
	return groups
}
