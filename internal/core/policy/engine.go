// Package policy provides the evaluation engine for Phase 4 Policy Engine.
package policy

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
)

// FieldLookup resolves a dotted field path against a data map.
// It supports nested map access (e.g., "pqc.supported" resolves data["pqc"]["supported"]).
func FieldLookup(data map[string]interface{}, field string) (interface{}, bool, error) {
	if data == nil {
		return nil, false, nil
	}
	parts := strings.Split(field, ".")
	var current interface{} = data
	for i, part := range parts {
		m, ok := current.(map[string]interface{})
		if !ok {
			// If we reached a non-map before the final part, the field doesn't exist.
			if i < len(parts)-1 {
				return nil, false, nil
			}
			// Final part against a non-map: direct value.
			if current == nil {
				return nil, false, nil
			}
			return current, true, nil
		}
		val, ok := m[part]
		if !ok {
			return nil, false, nil
		}
		current = val
	}
	return current, true, nil
}

// EvaluateCondition evaluates a single Condition against the provided data map.
// It returns whether the condition matched and a human-readable explanation.
func EvaluateCondition(cond Condition, data map[string]interface{}) (bool, string, error) {
	value, exists, err := FieldLookup(data, cond.Field)
	if err != nil {
		return false, "", fmt.Errorf("failed to lookup field %q: %w", cond.Field, err)
	}

	switch cond.Op {
	case OperatorExists:
		return exists, fmt.Sprintf("field %q exists=%v", cond.Field, exists), nil
	case OperatorNotExists:
		return !exists, fmt.Sprintf("field %q exists=%v", cond.Field, exists), nil
	}

	if !exists {
		return false, fmt.Sprintf("field %q does not exist", cond.Field), nil
	}

	matched, err := compareValues(cond.Op, value, cond.Value)
	if err != nil {
		return false, "", fmt.Errorf("failed to compare field %q: %w", cond.Field, err)
	}

	detail := fmt.Sprintf("field %q=%v op=%s expected=%v matched=%v",
		cond.Field, value, cond.Op, cond.Value, matched)
	return matched, detail, nil
}

// compareValues performs the actual comparison for non-existence operators.
func compareValues(op Operator, actual, expected interface{}) (bool, error) {
	switch op {
	case OperatorEqual:
		return reflect.DeepEqual(actual, expected), nil
	case OperatorNotEqual:
		return !reflect.DeepEqual(actual, expected), nil
	case OperatorContains:
		return stringContains(actual, expected)
	case OperatorNotContains:
		contained, err := stringContains(actual, expected)
		return !contained, err
	case OperatorGreaterThan:
		return compareNumeric(actual, expected, func(a, b float64) bool { return a > b })
	case OperatorLessThan:
		return compareNumeric(actual, expected, func(a, b float64) bool { return a < b })
	case OperatorGreaterEqual:
		return compareNumeric(actual, expected, func(a, b float64) bool { return a >= b })
	case OperatorLessEqual:
		return compareNumeric(actual, expected, func(a, b float64) bool { return a <= b })
	case OperatorIn:
		return isInSlice(actual, expected)
	case OperatorNotIn:
		in, err := isInSlice(actual, expected)
		return !in, err
	default:
		return false, fmt.Errorf("unsupported operator: %s", op)
	}
}

// stringContains checks if the expected string is contained in the actual value.
func stringContains(actual, expected interface{}) (bool, error) {
	actualStr := toString(actual)
	expectedStr := toString(expected)
	return strings.Contains(actualStr, expectedStr), nil
}

// toString converts an interface{} to its string representation.
func toString(v interface{}) string {
	switch val := v.(type) {
	case string:
		return val
	case []byte:
		return string(val)
	case fmt.Stringer:
		return val.String()
	default:
		b, err := json.Marshal(val)
		if err != nil {
			return fmt.Sprintf("%v", val)
		}
		return string(b)
	}
}

// compareNumeric converts both values to float64 and applies the comparison function.
func compareNumeric(actual, expected interface{}, cmp func(float64, float64) bool) (bool, error) {
	a, ok := toFloat64(actual)
	if !ok {
		return false, fmt.Errorf("actual value %v is not numeric", actual)
	}
	b, ok := toFloat64(expected)
	if !ok {
		return false, fmt.Errorf("expected value %v is not numeric", expected)
	}
	return cmp(a, b), nil
}

// toFloat64 converts an interface{} to float64 if possible.
func toFloat64(v interface{}) (float64, bool) {
	switch val := v.(type) {
	case float64:
		return val, true
	case float32:
		return float64(val), true
	case int:
		return float64(val), true
	case int64:
		return float64(val), true
	case int32:
		return float64(val), true
	case json.Number:
		f, err := val.Float64()
		if err != nil {
			return 0, false
		}
		return f, true
	case string:
		var f float64
		_, err := fmt.Sscanf(val, "%f", &f)
		if err != nil {
			return 0, false
		}
		return f, true
	default:
		return 0, false
	}
}

// isInSlice checks if actual is an element of the expected slice.
func isInSlice(actual, expected interface{}) (bool, error) {
	expectedSlice, ok := expected.([]interface{})
	if !ok {
		// Try JSON unmarshaled slice.
		b, err := json.Marshal(expected)
		if err != nil {
			return false, fmt.Errorf("expected value for 'in' is not a slice: %w", err)
		}
		var slice []interface{}
		if err := json.Unmarshal(b, &slice); err != nil {
			return false, fmt.Errorf("expected value for 'in' is not a slice: %w", err)
		}
		expectedSlice = slice
	}
	actualStr := toString(actual)
	for _, item := range expectedSlice {
		if toString(item) == actualStr {
			return true, nil
		}
	}
	return false, nil
}
