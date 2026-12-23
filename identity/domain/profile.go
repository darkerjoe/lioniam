package domain

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

const maxProfileClaimValueLength = 512

// ProfileClaimKeys are the optional OpenID Connect profile claims stored as a
// JSON object on the user. name, locale, zoneinfo and updated_at are derived
// from dedicated user columns and are intentionally not accepted here.
var ProfileClaimKeys = []string{
	"given_name", "family_name", "middle_name", "nickname", "preferred_username",
	"profile", "picture", "website", "gender", "birthdate",
}

var allowedProfileClaimKeys = func() map[string]bool {
	keys := make(map[string]bool, len(ProfileClaimKeys))
	for _, key := range ProfileClaimKeys {
		keys[key] = true
	}
	return keys
}()

// ValidateProfileClaims normalizes the optional profile claim JSON. Empty input
// stores an empty object; unknown keys, non-string values and reserved fields
// derived from user columns are rejected.
func ValidateProfileClaims(raw []byte) ([]byte, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return []byte(`{}`), nil
	}
	var input map[string]json.RawMessage
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&input); err != nil {
		return nil, fmt.Errorf("profile_claims must be a JSON object")
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("profile_claims must contain a single JSON object")
	}
	normalized := make(map[string]string, len(input))
	for key, value := range input {
		if !allowedProfileClaimKeys[key] {
			return nil, fmt.Errorf("profile claim %q is not supported", key)
		}
		var text string
		if err := json.Unmarshal(value, &text); err != nil {
			return nil, fmt.Errorf("profile claim %q must be a string", key)
		}
		text = strings.TrimSpace(text)
		if utf8.RuneCountInString(text) > maxProfileClaimValueLength {
			return nil, fmt.Errorf("profile claim %q is too long", key)
		}
		if text != "" {
			normalized[key] = text
		}
	}
	encoded, err := json.Marshal(normalized)
	if err != nil {
		return nil, fmt.Errorf("profile_claims cannot be encoded")
	}
	return encoded, nil
}
