package protocol

import (
	"fmt"
	"slices"
	"strings"
)

// FactoryTaskTokenPrefix is the prefix of short-lived per-task bearer tokens
// (lgf_<jwt>) core hands factories on task calls when api_scopes are granted.
const FactoryTaskTokenPrefix = "lgf_"

// Permission scopes a command or factory command may declare in api_scopes
// (docs: contracts/factory-api.md). Every scope is confined to the task's
// operation (and session:read / build:read to the task's own session and build).
const (
	ScopeSessionRead       = "session:read"
	ScopeBuildRead         = "build:read"
	ScopeMachinesRead      = "machines:read"
	ScopeMachinesWrite     = "machines:write"
	ScopeCredentialsRead   = "credentials:read"
	ScopeCredentialsWrite  = "credentials:write"
	ScopeHashesRead        = "hashes:read"
	ScopeHashesWrite       = "hashes:write"
	ScopeWikiRead          = "wiki:read"
	ScopeWikiWrite         = "wiki:write"
	ScopeTasksRead         = "tasks:read"
	ScopeTasksWrite        = "tasks:write"
	ScopeTimelineRead      = "timeline:read"
	ScopeTimelineWrite     = "timeline:write"
	ScopeFilesRead         = "files:read"
	ScopeFilesWrite        = "files:write"
	ScopeDistributionRead  = "distribution:read"
	ScopeDistributionWrite = "distribution:write"
)

var apiScopesOrder = []string{
	ScopeSessionRead,
	ScopeBuildRead,
	ScopeMachinesRead,
	ScopeMachinesWrite,
	ScopeCredentialsRead,
	ScopeCredentialsWrite,
	ScopeHashesRead,
	ScopeHashesWrite,
	ScopeWikiRead,
	ScopeWikiWrite,
	ScopeTasksRead,
	ScopeTasksWrite,
	ScopeTimelineRead,
	ScopeTimelineWrite,
	ScopeFilesRead,
	ScopeFilesWrite,
	ScopeDistributionRead,
	ScopeDistributionWrite,
}

var knownAPIScopes = map[string]bool{
	ScopeSessionRead:       true,
	ScopeBuildRead:         true,
	ScopeMachinesRead:      true,
	ScopeMachinesWrite:     true,
	ScopeCredentialsRead:   true,
	ScopeCredentialsWrite:  true,
	ScopeHashesRead:        true,
	ScopeHashesWrite:       true,
	ScopeWikiRead:          true,
	ScopeWikiWrite:         true,
	ScopeTasksRead:         true,
	ScopeTasksWrite:        true,
	ScopeTimelineRead:      true,
	ScopeTimelineWrite:     true,
	ScopeFilesRead:         true,
	ScopeFilesWrite:        true,
	ScopeDistributionRead:  true,
	ScopeDistributionWrite: true,
}

// KnownAPIScope reports whether scope is one of the protocol's factory API
// permission tags.
func KnownAPIScope(scope string) bool {
	return knownAPIScopes[scope]
}

// ValidateAPIScopes checks that every entry is a known permission tag and no
// tag is listed twice.
func ValidateAPIScopes(scopes []string) error {
	seen := make(map[string]bool, len(scopes))
	for i, s := range scopes {
		if !knownAPIScopes[s] {
			return fmt.Errorf("api_scopes[%d]: %q is not a known permission scope", i, s)
		}
		if seen[s] {
			return fmt.Errorf("api_scopes[%d]: duplicate scope %q", i, s)
		}
		seen[s] = true
	}
	return nil
}

// ExpandAPIScopes expands every :write scope to include its matching :read
// scope and returns the deduplicated set in canonical order.
func ExpandAPIScopes(scopes []string) []string {
	if len(scopes) == 0 {
		return nil
	}
	has := make(map[string]bool, len(scopes)*2)
	for _, s := range scopes {
		if !knownAPIScopes[s] {
			continue
		}
		has[s] = true
		if area, ok := strings.CutSuffix(s, ":write"); ok {
			has[area+":read"] = true
		}
	}
	out := make([]string, 0, len(has))
	for _, s := range apiScopesOrder {
		if has[s] {
			out = append(out, s)
		}
	}
	return out
}

// ReadOnlyAPIScopes returns the :read scopes from an expanded scope list,
// dropping all :write scopes (for read-only callers such as VIEWER users or
// agent keys with AllowWrites disabled).
func ReadOnlyAPIScopes(scopes []string) []string {
	expanded := ExpandAPIScopes(scopes)
	if len(expanded) == 0 {
		return nil
	}
	out := slices.DeleteFunc(expanded, func(s string) bool {
		return strings.HasSuffix(s, ":write")
	})
	if len(out) == 0 {
		return nil
	}
	return out
}

func validateTaskAPI(operationID, apiToken string, apiScopes []string) error {
	if operationID != "" && !syncIDPattern.MatchString(operationID) {
		return fmt.Errorf("operation_id must be a lowercase UUID")
	}
	if err := ValidateAPIScopes(apiScopes); err != nil {
		return err
	}
	if apiToken != "" && len(apiScopes) == 0 {
		return fmt.Errorf("api_token requires non-empty api_scopes")
	}
	if len(apiScopes) > 0 && apiToken == "" {
		return fmt.Errorf("api_scopes requires api_token")
	}
	if apiToken != "" && operationID == "" {
		return fmt.Errorf("api_token requires operation_id")
	}
	return nil
}
