package protocol

import (
	"errors"
	"fmt"
	"slices"
	"time"
)

// This file defines file distribution (docs: contracts/file-distribution/):
// a channel that hands out the files operators keep in an operation, by the
// files' distribution strategies. The channel declares at module.register,
// under "distribution", the params a strategy it distributes by takes
// (DistributionSchema). Core tells the instance which strategies naming it
// serve now, each by its id and params alone: all of them
// (distribution.sync), then what changes in that set (distribution.update),
// on its rpc_queue. The instance asks core for a strategy's file
// (distribution.fetch, on logos.core.rpc), which core grants while the
// strategy serves, taking one download off for each grant. Whether a
// strategy serves (on, before its end, with downloads left) is core's to
// know: the channel never learns it.

// RegisterFieldDistribution is the module.register key a channel declares
// its distribution under.
const RegisterFieldDistribution = "distribution"

// File distribution's operation types.
const (
	// TypeDistributionSync is core → channel: the strategies the instance
	// serves, all of them, which replace what it held
	// (DistributionSyncRequest).
	TypeDistributionSync = "distribution.sync"
	// TypeDistributionUpdate is core → channel: the strategies that came to
	// serve or whose params changed, and those that stopped
	// (DistributionUpdateRequest).
	TypeDistributionUpdate = "distribution.update"
	// TypeDistributionFetch is channel → core: a strategy's file, granted
	// (DistributionFetchReply) or refused: CodeNotFound when the instance
	// has no strategy of that id that serves (core does not say why),
	// CodeUnknownInstance when the instance is not registered,
	// CodeValidationFailed for a malformed payload or an instance that
	// declares no distribution (DistributionFetchRequest).
	TypeDistributionFetch = "distribution.fetch"
)

// Distribution limits.
const (
	// MaxDistributionFields bounds a distribution's params.
	MaxDistributionFields = 32
	// MaxDistributionSummary bounds its Summary.
	MaxDistributionSummary = 4
)

// DistributionSchema is what a channel that distributes files declares at
// module.register under "distribution": the params of the strategies it
// distributes by, which an operator fills in for each one (a path to serve
// the file at), and the ones that tell them apart.
//
// Fields are field specs of every type but file and the credential types,
// MaxDistributionFields at most, keys unique. Each has a Num, 1 to
// MaxFieldNumber, once in the list, as every field a channel declares does.
// A field may apply only while another of them, an enum with no condition of
// its own, holds some values (When), as a connection kind's fields; none is
// Advanced. No fields: the channel distributes with no params.
//
// Summary names up to MaxDistributionSummary of the Fields, each once, none
// a secret: the params that tell one strategy from another, for people, in
// the order shown. Without it, the app shows a strategy by the first params
// set.
type DistributionSchema struct {
	Fields  []FieldSpec `json:"fields"`
	Summary []string    `json:"summary,omitempty"`
}

// ValidateDistributionSchema checks a distribution declaration: its fields
// (types, numbers, conditions, defaults) and its summary.
func ValidateDistributionSchema(s DistributionSchema) error {
	if len(s.Fields) > MaxDistributionFields {
		return fmt.Errorf("fields: %d at most", MaxDistributionFields)
	}
	keys := map[string]bool{}
	for _, f := range s.Fields {
		if isCredentialField(f.Type) {
			return fmt.Errorf("field %q: a distribution's params take no credentials", f.Key)
		}
		// A connection schema's rules: no file, no platforms; credentials
		// refused above.
		if err := validateConnectionFieldSpec(f); err != nil {
			return fmt.Errorf("field %q: %w", f.Key, err)
		}
		if f.Advanced {
			return fmt.Errorf("field %q: advanced is only for a command's or an action's params", f.Key)
		}
		if f.Num == 0 {
			return fmt.Errorf("field %q: a num is required, as every field a channel declares has", f.Key)
		}
		if keys[f.Key] {
			return fmt.Errorf("duplicate field key %q", f.Key)
		}
		keys[f.Key] = true
	}
	if err := checkFieldConditions(s.Fields); err != nil {
		return err
	}
	if err := checkFieldNumbers(s.Fields); err != nil {
		return err
	}
	return checkSummaryKeys(s.Summary, s.Fields, MaxDistributionSummary, "its fields")
}

// ValidateDistributionParams checks a strategy's params against s, as
// ValidateFieldValues does: every key declared, every value valid, every
// required field set, none given to a field whose condition does not hold.
// It returns the problems by key, nil when there are none.
func ValidateDistributionParams(s DistributionSchema, params map[string]any) map[string]string {
	return validateValues(s.Fields, params, "not a param of this channel's distribution")
}

// ResolveDistributionParams are a strategy's params as its channel gets
// them: the values over s's defaults, for the fields that apply.
func ResolveDistributionParams(s DistributionSchema, params map[string]any) map[string]any {
	return ResolveFieldValues(s.Fields, params)
}

// DistributionStrategy is a strategy as the instance it names gets it: one
// that serves now, by its id and params alone. Core sends no other: a
// strategy the instance holds is one it serves.
type DistributionStrategy struct {
	// StrategyID is what the instance asks core for the file by.
	StrategyID string `json:"strategy_id"`
	// Params are the strategy's values over the defaults the instance
	// declared, for the params that apply (ResolveDistributionParams).
	Params map[string]any `json:"params"`
}

// Validate checks a strategy's id.
func (s DistributionStrategy) Validate() error {
	if !buildIDPattern.MatchString(s.StrategyID) {
		return errors.New("strategy_id must be a lowercase UUIDv4")
	}
	return nil
}

// DistributionSyncRequest is the distribution.sync payload: the strategies
// the instance serves, all of them, which replace whatever it held.
type DistributionSyncRequest struct {
	Strategies []DistributionStrategy `json:"strategies"`
}

// Validate checks every strategy, and that none comes twice.
func (r DistributionSyncRequest) Validate() error {
	_, err := checkStrategies(r.Strategies)
	return err
}

// DistributionUpdateRequest is the distribution.update payload: what
// changed in the set the instance serves. Strategies came to serve or had
// their params changed, each whole as it is now; Removed are the ids of
// those that stopped. Core never says why. It changes something: one of
// them at least.
type DistributionUpdateRequest struct {
	Strategies []DistributionStrategy `json:"strategies,omitempty"`
	Removed    []string               `json:"removed,omitempty"`
}

// Validate checks every strategy and removed id, and that no id comes twice
// across both.
func (r DistributionUpdateRequest) Validate() error {
	if len(r.Strategies) == 0 && len(r.Removed) == 0 {
		return errors.New("an update has strategies or removed ids")
	}
	seen, err := checkStrategies(r.Strategies)
	if err != nil {
		return err
	}
	for i, id := range r.Removed {
		switch {
		case !buildIDPattern.MatchString(id):
			return fmt.Errorf("removed[%d]: must be a lowercase UUIDv4", i)
		case seen[id]:
			return fmt.Errorf("removed[%d]: %s comes twice", i, id)
		}
		seen[id] = true
	}
	return nil
}

// checkStrategies checks each strategy, and that no id comes twice; it
// returns the ids.
func checkStrategies(strategies []DistributionStrategy) (map[string]bool, error) {
	seen := make(map[string]bool, len(strategies))
	for i, s := range strategies {
		if err := s.Validate(); err != nil {
			return nil, fmt.Errorf("strategies[%d]: %w", i, err)
		}
		if seen[s.StrategyID] {
			return nil, fmt.Errorf("strategies[%d]: %s comes twice", i, s.StrategyID)
		}
		seen[s.StrategyID] = true
	}
	return seen, nil
}

// DistributionFetchRequest is the distribution.fetch payload: the strategy
// whose file the instance asks for. The instance is the envelope's
// source.instance.
type DistributionFetchRequest struct {
	StrategyID string `json:"strategy_id"`
}

// Validate checks the strategy's id.
func (r DistributionFetchRequest) Validate() error {
	if !buildIDPattern.MatchString(r.StrategyID) {
		return errors.New("strategy_id must be a lowercase UUIDv4")
	}
	return nil
}

// DistributedFile is the file a grant's link serves.
type DistributedFile struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	// SHA256 is the file's, in lowercase hex: what tells a channel that a
	// copy it keeps is the file.
	SHA256 string `json:"sha256"`
	// ContentType is what the file's first bytes say it is.
	ContentType string `json:"content_type"`
}

// Validate checks a file's fields.
func (f DistributedFile) Validate() error {
	switch {
	case f.Name == "":
		return errors.New("name is required")
	case f.Size < 0:
		return errors.New("size must not be negative")
	case !sha256Pattern.MatchString(f.SHA256):
		return errors.New("sha256 must be 64 lowercase hex digits")
	}
	return nil
}

// DistributionFetchReply is core's grant, a download taken: the file and a
// link to it.
type DistributionFetchReply struct {
	File DistributedFile `json:"file"`
	// URL is a link to the file (IsLink): a path on core's address, signed
	// for the file, to GET (ranges served) until ExpiresAt.
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Validate checks a grant's fields.
func (r DistributionFetchReply) Validate() error {
	switch {
	case !IsLink(r.URL):
		return errors.New("url must be a path on core's address or an absolute URL")
	case r.ExpiresAt.IsZero():
		return errors.New("expires_at is required")
	}
	if err := r.File.Validate(); err != nil {
		return fmt.Errorf("file: %w", err)
	}
	return nil
}

// checkSummaryKeys checks a summary: up to max keys of fields (of, what they
// are, for the message), each once, none a secret or a credential (a summary
// is shown wherever the thing is listed).
func checkSummaryKeys(summary []string, fields []FieldSpec, max int, of string) error {
	if len(summary) > max {
		return fmt.Errorf("summary: %d fields at most", max)
	}
	seen := map[string]bool{}
	for _, key := range summary {
		i := slices.IndexFunc(fields, func(f FieldSpec) bool { return f.Key == key })
		if i < 0 {
			return fmt.Errorf("summary: %q is none of %s", key, of)
		}
		switch fields[i].Type {
		case FieldSecret, FieldCredential, FieldCredentialList:
			return fmt.Errorf("summary: %q is a %s: never shown in a list", key, fields[i].Type)
		}
		if seen[key] {
			return fmt.Errorf("summary: %q twice", key)
		}
		seen[key] = true
	}
	return nil
}
