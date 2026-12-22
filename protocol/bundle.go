package protocol

import (
	"fmt"
	"slices"
	"strings"
)

// Build target kinds (BuildTarget.Kind; contracts/minion-build.md, Bundles and
// artifact inputs).
const (
	// BuildKindMinion is the default target kind (also when BuildTarget.Kind is
	// omitted): builds a minion with channels, connections, commands and keys.
	BuildKindMinion = "minion"
	// BuildKindBundle wraps or transforms existing build artifacts and creates
	// no minion of its own: takes no channels, connections, commands, keys,
	// minion config or field numbers.
	BuildKindBundle = "bundle"
)

// Input item sources on BuildInputArtifact.Source.
const (
	// BuildInputSourceBuild (default when Source is omitted) is a succeeded
	// Logos build's artifact.
	BuildInputSourceBuild = "build"
	// BuildInputSourceFile is a user-provided BuildFile supplied to a slot with
	// AllowFiles: true.
	BuildInputSourceFile = "file"
)

// Bundle and artifact input limits.
const (
	MaxBuildInputs         = 16 // input slots per target
	MaxBuildInputItems     = 32 // max_items upper bound on a multiple: true slot
	DefaultBuildInputItems = 16 // default max_items on a multiple: true slot
	MaxBuildTotalInputs    = 32 // distinct source builds per build request
	MaxAcceptsItems        = 32 // formats, traits, exclude_traits, metadata per accepts
)

// BuildInput is one artifact input slot declared on a BuildTarget. Required on
// bundle targets (1..MaxBuildInputs), optional on minion targets
// (0..MaxBuildInputs, e.g. a stager embedding another build).
type BuildInput struct {
	Key         string           `json:"key"`
	Label       string           `json:"label,omitempty"`
	Description string           `json:"description,omitempty"`
	Required    bool             `json:"required,omitempty"`
	Multiple    bool             `json:"multiple,omitempty"`
	MaxItems    int              `json:"max_items,omitempty"`
	Accepts     *ArtifactAccepts `json:"accepts,omitempty"`
	// AllowFiles permits user-provided BuildFiles in this slot alongside or
	// instead of Logos builds.
	AllowFiles bool `json:"allow_files,omitempty"`
	// RequireBuildFilename requires operators (and recipe edges) to supply an
	// explicit filename override whenever binding a Logos build to this slot
	// (user-uploaded BuildFiles may keep their uploaded filename).
	RequireBuildFilename bool `json:"require_build_filename,omitempty"`
	// AcceptFiles restricts accepted file extensions (.bin, .zip) and MIME
	// types when AllowFiles is true (same rules as FieldSpec.Accept).
	AcceptFiles []string `json:"accept_files,omitempty"`
	// MaxFileSize caps each uploaded file's size in bytes when AllowFiles is
	// true (0 uses core's upload limit).
	MaxFileSize int64 `json:"max_file_size,omitempty"`
	// FileMetadata declares form fields rendered when an operator supplies a
	// raw file instead of a build. Every key in Accepts.Metadata must be
	// declared here with Required: true when AllowFiles is true.
	FileMetadata []FieldSpec `json:"file_metadata,omitempty"`
}

// EffectiveMaxItems returns the maximum number of builds the slot accepts: 1
// when Multiple is false, MaxItems when set, or DefaultBuildInputItems.
func (in BuildInput) EffectiveMaxItems() int {
	if !in.Multiple {
		return 1
	}
	if in.MaxItems > 0 {
		return in.MaxItems
	}
	return DefaultBuildInputItems
}

// ArtifactAccepts filters which succeeded build artifacts qualify for a
// BuildInput slot. An empty or nil ArtifactAccepts accepts any artifact.
type ArtifactAccepts struct {
	// Formats is an OR list of accepted artifact format slugs.
	Formats []string `json:"formats,omitempty"`
	// Platforms is an OR list of accepted os/arch patterns ("any" wildcards
	// allowed, matched by the same rules as FieldSpec.Platforms).
	Platforms []string `json:"platforms,omitempty"`
	// Traits is an AND list of traits the artifact must carry.
	Traits []string `json:"traits,omitempty"`
	// ExcludeTraits is a NONE list of traits the artifact must not carry.
	ExcludeTraits []string `json:"exclude_traits,omitempty"`
	// Metadata is an AND list of metadata keys that must be present and
	// non-empty on the artifact.
	Metadata []string `json:"metadata,omitempty"`
}

// Matches checks whether art satisfies every constraint of a. A nil receiver
// accepts any artifact.
func (a *ArtifactAccepts) Matches(art BuildArtifact) error {
	if a == nil {
		return nil
	}
	if len(a.Formats) > 0 && !slices.Contains(a.Formats, art.Format) {
		return fmt.Errorf("format %q is not one of %s", art.Format, strings.Join(a.Formats, ", "))
	}
	if len(a.Platforms) > 0 && !onPlatforms(a.Platforms, art.Platform) {
		return fmt.Errorf("platform %q does not match %s", art.Platform, strings.Join(a.Platforms, ", "))
	}
	for _, tr := range a.Traits {
		if !slices.Contains(art.Traits, tr) {
			return fmt.Errorf("lacks required trait %q", tr)
		}
	}
	for _, tr := range a.ExcludeTraits {
		if slices.Contains(art.Traits, tr) {
			return fmt.Errorf("has excluded trait %q", tr)
		}
	}
	for _, k := range a.Metadata {
		if !hasPresentMetadata(art.Metadata, k) {
			return fmt.Errorf("lacks required metadata %q", k)
		}
	}
	return nil
}

// Accepts reports whether art satisfies a.
func (a *ArtifactAccepts) Accepts(art BuildArtifact) bool {
	return a.Matches(art) == nil
}

func hasPresentMetadata(meta map[string]any, key string) bool {
	if len(meta) == 0 {
		return false
	}
	v, ok := meta[key]
	if !ok || v == nil {
		return false
	}
	switch x := v.(type) {
	case string:
		return x != ""
	case []string:
		return len(x) > 0
	case []any:
		return len(x) > 0
	case map[string]string:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0
	}
	return true
}

// BuildInputArtifact is an input item passed to a factory in
// BuildRequest.InputArtifacts, keyed by its ID (BuildID for a build, FileID for
// a user-provided BuildFile): its file identity, its descriptor (Format,
// Platform, Traits), its structured Metadata, and core's signed URL to stream
// its bytes.
type BuildInputArtifact struct {
	// Source is BuildInputSourceBuild (default when omitted) or
	// BuildInputSourceFile.
	Source    string         `json:"source,omitempty"`
	BuildID   string         `json:"build_id,omitempty"`
	FileID    string         `json:"file_id,omitempty"`
	Factory   string         `json:"factory,omitempty"`
	Target    string         `json:"target,omitempty"`
	Filename  string         `json:"filename"`
	Size      int64          `json:"size"`
	SHA256    string         `json:"sha256"` // lowercase hex
	MediaType string         `json:"media_type,omitempty"`
	Format    string         `json:"format,omitempty"`
	Platform  string         `json:"platform"`
	Traits    []string       `json:"traits,omitempty"`
	Metadata  map[string]any `json:"metadata,omitempty"`
	// URL is core's signed download link (IsLink), valid until a minute past
	// the build's deadline.
	URL string `json:"url,omitempty"`
}

// EffectiveSource returns BuildInputSourceFile when Source is
// BuildInputSourceFile, or BuildInputSourceBuild otherwise.
func (in BuildInputArtifact) EffectiveSource() string {
	if in.Source == BuildInputSourceFile {
		return BuildInputSourceFile
	}
	return BuildInputSourceBuild
}

// IsFile reports whether in is a user-provided BuildFile rather than a Logos
// build artifact.
func (in BuildInputArtifact) IsFile() bool {
	return in.Source == BuildInputSourceFile
}

// ID returns in.FileID when in.IsFile(), or in.BuildID otherwise.
func (in BuildInputArtifact) ID() string {
	if in.IsFile() {
		return in.FileID
	}
	return in.BuildID
}

// Artifact returns the BuildArtifact descriptor view of in.
func (in BuildInputArtifact) Artifact() BuildArtifact {
	return BuildArtifact{
		Filename:  in.Filename,
		Size:      in.Size,
		SHA256:    in.SHA256,
		MediaType: in.MediaType,
		Format:    in.Format,
		Platform:  in.Platform,
		Traits:    in.Traits,
		Metadata:  in.Metadata,
	}
}

// EffectiveKind returns t's target kind: BuildKindMinion when Kind is omitted,
// or t.Kind.
func (t BuildTarget) EffectiveKind() string {
	if t.Kind == "" {
		return BuildKindMinion
	}
	return t.Kind
}

// IsBundle reports whether t is a bundle target (Kind == BuildKindBundle).
func (t BuildTarget) IsBundle() bool {
	return t.Kind == BuildKindBundle
}

// Input returns the declared BuildInput with key on t, if any.
func (t BuildTarget) Input(key string) (BuildInput, bool) {
	for _, in := range t.Inputs {
		if in.Key == key {
			return in, true
		}
	}
	return BuildInput{}, false
}

// HasMinionTargets reports whether s has at least one minion target.
func (s BuildSchema) HasMinionTargets() bool {
	for _, t := range s.Targets {
		if !t.IsBundle() {
			return true
		}
	}
	return false
}

// IsPureBundle reports whether s declares targets and every one is a bundle
// target.
func (s BuildSchema) IsPureBundle() bool {
	return len(s.Targets) > 0 && !s.HasMinionTargets()
}

// validatePureBundleSchema checks that a schema with no minion targets declares
// no minion-only top-level settings.
func validatePureBundleSchema(s BuildSchema) error {
	switch {
	case len(s.Channels) > 0:
		return fmt.Errorf("channels: a schema of bundle targets alone declares no channels")
	case s.Crypto != "":
		return fmt.Errorf("crypto: a schema of bundle targets alone declares no crypto suite")
	case s.Envelope != "":
		return fmt.Errorf("envelope: a schema of bundle targets alone declares no envelope")
	case s.Codec != nil:
		return fmt.Errorf("codec: a schema of bundle targets alone declares no codec")
	case len(s.Commands) > 0:
		return fmt.Errorf("commands: a schema of bundle targets alone declares no minion commands")
	case len(s.FactoryCommands) > 0:
		return fmt.Errorf("factory_commands: a schema of bundle targets alone has no sessions to run factory commands")
	case len(s.ErrorCodes) > 0 || s.ErrorCodesPerBuild:
		return fmt.Errorf("error_codes: a schema of bundle targets alone declares no minion error codes")
	case s.Failover:
		return fmt.Errorf("failover: a schema of bundle targets alone builds no minions")
	case s.MaxTasks:
		return fmt.Errorf("max_tasks: a schema of bundle targets alone builds no minions")
	case len(s.Compression) > 0:
		return fmt.Errorf("compression: a schema of bundle targets alone builds no minions")
	case s.PersistedSessions:
		return fmt.Errorf("persisted_sessions: a schema of bundle targets alone builds no minions")
	case s.MinionConfig:
		return fmt.Errorf("minion_config: a schema of bundle targets alone builds no minions")
	case len(s.DefaultFeedbackIgnores) > 0:
		return fmt.Errorf("default_feedback_ignores: a schema of bundle targets alone has no sessions")
	case s.DynamicCommands != nil:
		return fmt.Errorf("dynamic_commands: a schema of bundle targets alone builds no minions")
	case s.HelloHook != nil:
		return fmt.Errorf("hello_hook: a schema of bundle targets alone has no sessions")
	}
	return nil
}

// validateTargetBundle checks t.Kind, bundle-target exclusions, t.Inputs, and
// t.PlatformFrom.
func validateTargetBundle(t BuildTarget) error {
	switch t.Kind {
	case "", BuildKindMinion, BuildKindBundle:
	default:
		return fmt.Errorf("kind must be %q or %q, got %q", BuildKindMinion, BuildKindBundle, t.Kind)
	}
	if t.IsBundle() {
		switch {
		case len(t.Channels) > 0:
			return fmt.Errorf("channels: a bundle target takes no channels")
		case len(t.Opens) > 0:
			return fmt.Errorf("opens: a bundle target takes no opens")
		case t.Crypto != "":
			return fmt.Errorf("crypto: a bundle target takes no crypto suite")
		case t.Envelope != "":
			return fmt.Errorf("envelope: a bundle target takes no envelope")
		case len(t.DefaultFeedbackIgnores) > 0:
			return fmt.Errorf("default_feedback_ignores: a bundle target has no sessions")
		case t.DynamicCommands != nil:
			return fmt.Errorf("dynamic_commands: a bundle target has no sessions")
		case t.HelloHook != nil:
			return fmt.Errorf("hello_hook: a bundle target has no sessions")
		case len(t.Inputs) == 0:
			return fmt.Errorf("inputs: a bundle target requires at least one input")
		}
	}
	if len(t.Inputs) > MaxBuildInputs {
		return fmt.Errorf("too many inputs (%d > %d)", len(t.Inputs), MaxBuildInputs)
	}
	seen := make(map[string]BuildInput, len(t.Inputs))
	for _, in := range t.Inputs {
		if err := validateBuildInput(in); err != nil {
			return fmt.Errorf("input %q: %w", in.Key, err)
		}
		if _, dup := seen[in.Key]; dup {
			return fmt.Errorf("duplicate input key %q", in.Key)
		}
		seen[in.Key] = in
	}
	if t.PlatformFrom != "" {
		in, ok := seen[t.PlatformFrom]
		if !ok {
			return fmt.Errorf("platform_from %q is not an input of target %q", t.PlatformFrom, t.ID)
		}
		if !in.Required || in.Multiple {
			return fmt.Errorf("platform_from %q must name a required single-build input", t.PlatformFrom)
		}
		if in.Accepts != nil && len(in.Accepts.Platforms) > 0 {
			if err := checkFieldPlatforms(in.Accepts.Platforms, t.Platforms); err != nil {
				return fmt.Errorf("platform_from %q: accepts.platforms: %w", t.PlatformFrom, err)
			}
		}
	}
	return nil
}

func validateBuildInput(in BuildInput) error {
	if !keyPattern.MatchString(in.Key) {
		return fmt.Errorf("key must match %s", keyPattern)
	}
	if err := validateText(in.Label, in.Description); err != nil {
		return err
	}
	if !in.Multiple && in.MaxItems != 0 {
		return fmt.Errorf("max_items applies only when multiple is true")
	}
	if in.Multiple && (in.MaxItems < 0 || in.MaxItems > MaxBuildInputItems) {
		return fmt.Errorf("max_items must be 1..%d", MaxBuildInputItems)
	}
	if in.Accepts != nil {
		if err := validateArtifactAccepts(*in.Accepts); err != nil {
			return fmt.Errorf("accepts: %w", err)
		}
	}
	if !in.AllowFiles {
		switch {
		case len(in.AcceptFiles) > 0:
			return fmt.Errorf("accept_files applies only when allow_files is true")
		case in.MaxFileSize != 0:
			return fmt.Errorf("max_file_size applies only when allow_files is true")
		case len(in.FileMetadata) > 0:
			return fmt.Errorf("file_metadata applies only when allow_files is true")
		}
		return nil
	}
	if err := checkFieldSpec(FieldSpec{
		Key:     in.Key,
		Type:    FieldFile,
		Accept:  in.AcceptFiles,
		MaxSize: in.MaxFileSize,
	}, scopeBuild); err != nil {
		return fmt.Errorf("file constraints: %w", err)
	}
	if len(in.FileMetadata) > MaxBuildTargetMetadata {
		return fmt.Errorf("too many file_metadata fields (%d > %d)", len(in.FileMetadata), MaxBuildTargetMetadata)
	}
	metaFields := make(map[string]FieldSpec, len(in.FileMetadata))
	for _, f := range in.FileMetadata {
		if err := validateFileMetadataFieldSpec(f); err != nil {
			return fmt.Errorf("file_metadata %q: %w", f.Key, err)
		}
		if _, dup := metaFields[f.Key]; dup {
			return fmt.Errorf("duplicate file_metadata key %q", f.Key)
		}
		metaFields[f.Key] = f
	}
	if in.Accepts != nil {
		for _, k := range in.Accepts.Metadata {
			f, ok := metaFields[k]
			if !ok || !f.Required {
				return fmt.Errorf("accepts.metadata %q must be declared in file_metadata with required: true when allow_files is true", k)
			}
		}
	}
	return nil
}

func validateFileMetadataFieldSpec(f FieldSpec) error {
	return validateAuxFieldSpec(f, "file_metadata", "file_metadata", true)
}

func validateArtifactAccepts(a ArtifactAccepts) error {
	if len(a.Formats) > MaxAcceptsItems {
		return fmt.Errorf("too many formats (%d > %d)", len(a.Formats), MaxAcceptsItems)
	}
	for i, f := range a.Formats {
		if !formatPattern.MatchString(f) {
			return fmt.Errorf("format %q must match %s", f, formatPattern)
		}
		if slices.Contains(a.Formats[:i], f) {
			return fmt.Errorf("duplicate format %q", f)
		}
	}
	if len(a.Platforms) > MaxBuildPlatforms {
		return fmt.Errorf("too many platforms (%d > %d)", len(a.Platforms), MaxBuildPlatforms)
	}
	for i, p := range a.Platforms {
		if !platformPattern.MatchString(p) {
			return fmt.Errorf("platform %q must be os/arch, e.g. windows/amd64 or windows/any", p)
		}
		if slices.Contains(a.Platforms[:i], p) {
			return fmt.Errorf("duplicate platform %q", p)
		}
	}
	if len(a.Traits) > MaxAcceptsItems {
		return fmt.Errorf("too many traits (%d > %d)", len(a.Traits), MaxAcceptsItems)
	}
	for i, tr := range a.Traits {
		if !targetIDPattern.MatchString(tr) {
			return fmt.Errorf("trait %q must match %s", tr, targetIDPattern)
		}
		if slices.Contains(a.Traits[:i], tr) {
			return fmt.Errorf("duplicate trait %q", tr)
		}
	}
	if len(a.ExcludeTraits) > MaxAcceptsItems {
		return fmt.Errorf("too many exclude_traits (%d > %d)", len(a.ExcludeTraits), MaxAcceptsItems)
	}
	for i, tr := range a.ExcludeTraits {
		if !targetIDPattern.MatchString(tr) {
			return fmt.Errorf("exclude_trait %q must match %s", tr, targetIDPattern)
		}
		if slices.Contains(a.ExcludeTraits[:i], tr) {
			return fmt.Errorf("duplicate exclude_trait %q", tr)
		}
		if slices.Contains(a.Traits, tr) {
			return fmt.Errorf("trait %q cannot be in both traits and exclude_traits", tr)
		}
	}
	if len(a.Metadata) > MaxAcceptsItems {
		return fmt.Errorf("too many metadata keys (%d > %d)", len(a.Metadata), MaxAcceptsItems)
	}
	for i, k := range a.Metadata {
		if !keyPattern.MatchString(k) {
			return fmt.Errorf("metadata key %q must match %s", k, keyPattern)
		}
		if slices.Contains(a.Metadata[:i], k) {
			return fmt.Errorf("duplicate metadata key %q", k)
		}
	}
	return nil
}

func validateRequestInputArtifact(id string, in BuildInputArtifact) error {
	switch in.Source {
	case "", BuildInputSourceBuild:
		switch {
		case in.BuildID != id:
			return fmt.Errorf("build_id %q does not match its key", in.BuildID)
		case in.FileID != "":
			return fmt.Errorf("build input must not set file_id")
		case !buildIDPattern.MatchString(in.BuildID):
			return fmt.Errorf("build_id must be a lowercase UUIDv4")
		case !moduleNamePattern.MatchString(in.Factory):
			return fmt.Errorf("factory must be 1..64 characters without spaces")
		case !targetIDPattern.MatchString(in.Target):
			return fmt.Errorf("target must match %s", targetIDPattern)
		case in.Format == "":
			return fmt.Errorf("format is required")
		case in.Platform == "":
			return fmt.Errorf("platform is required")
		case !IsLink(in.URL):
			return fmt.Errorf("url must be a path on core's address or an absolute URL")
		}
		return in.Artifact().validate()
	case BuildInputSourceFile:
		switch {
		case in.FileID != id:
			return fmt.Errorf("file_id %q does not match its key", in.FileID)
		case in.BuildID != "":
			return fmt.Errorf("file input must not set build_id")
		case !buildIDPattern.MatchString(in.FileID):
			return fmt.Errorf("file_id must be a lowercase UUIDv4")
		case in.Platform == "" || !platformPattern.MatchString(in.Platform):
			return fmt.Errorf("platform must be os/arch, e.g. windows/amd64 or any/any")
		case in.Format != "" && !formatPattern.MatchString(in.Format):
			return fmt.Errorf("format %q must match %s", in.Format, formatPattern)
		case !IsLink(in.URL):
			return fmt.Errorf("url must be a path on core's address or an absolute URL")
		}
		return in.Artifact().validate()
	default:
		return fmt.Errorf("source must be %q or %q, got %q", BuildInputSourceBuild, BuildInputSourceFile, in.Source)
	}
}

// validateRequestInputs checks r.InputArtifacts, r.Inputs against t.Inputs,
// total input bounds, and t.PlatformFrom.
func validateRequestInputs(t BuildTarget, r BuildRequest, add func(key, format string, args ...any)) {
	validArtifacts := make(map[string]BuildInputArtifact, len(r.InputArtifacts))
	for id, art := range r.InputArtifacts {
		if err := validateRequestInputArtifact(id, art); err != nil {
			add("input_artifacts."+id, "%v", err)
			continue
		}
		validArtifacts[id] = art
	}

	declared := make(map[string]BuildInput, len(t.Inputs))
	for _, in := range t.Inputs {
		declared[in.Key] = in
	}
	for k := range r.Inputs {
		if _, ok := declared[k]; !ok {
			add("inputs."+k, "not a declared input of target %q", t.ID)
		}
	}

	distinct := map[string]bool{}
	totalSupplied := 0
	for _, in := range t.Inputs {
		ids := r.Inputs[in.Key]
		if len(ids) == 0 {
			if in.Required {
				add("inputs."+in.Key, "is required")
			}
			continue
		}
		totalSupplied += len(ids)
		if !in.Multiple && len(ids) > 1 {
			add("inputs."+in.Key, "takes a single build, got %d", len(ids))
			continue
		}
		if in.Multiple && len(ids) > in.EffectiveMaxItems() {
			add("inputs."+in.Key, "at most %d builds", in.EffectiveMaxItems())
			continue
		}
		for i, id := range ids {
			itemKey := fmt.Sprintf("inputs.%s[%d]", in.Key, i)
			if !in.Multiple {
				itemKey = "inputs." + in.Key
			}
			if !buildIDPattern.MatchString(id) {
				add(itemKey, "must be a lowercase UUIDv4")
				continue
			}
			if slices.Contains(ids[:i], id) {
				add(itemKey, "%q is listed twice", id)
				continue
			}
			distinct[id] = true
			art, exists := r.InputArtifacts[id]
			if !exists {
				add(itemKey, "build %q is not in input_artifacts", id)
				continue
			}
			if _, ok := validArtifacts[id]; !ok {
				continue
			}
			if art.IsFile() {
				if !in.AllowFiles {
					add(itemKey, "slot %q does not accept raw files", in.Key)
					continue
				}
				if err := ValidateFile(FieldSpec{
					Key:     in.Key,
					Type:    FieldFile,
					Accept:  in.AcceptFiles,
					MaxSize: in.MaxFileSize,
				}, BuildFile{Name: art.Filename, Size: art.Size, MediaType: art.MediaType}); err != nil {
					add(itemKey, "%v", err)
				}
				if in.Accepts != nil && len(in.Accepts.Platforms) > 0 && !onPlatforms(in.Accepts.Platforms, art.Platform) {
					add(itemKey, "platform %q does not match %s", art.Platform, strings.Join(in.Accepts.Platforms, ", "))
				}
				for mk, msg := range ValidateFieldValues(in.FileMetadata, art.Metadata) {
					add(itemKey+".metadata."+mk, "%s", msg)
				}
				if in.Accepts != nil {
					for _, mk := range in.Accepts.Metadata {
						if _, already := art.Metadata[mk]; already && !hasPresentMetadata(art.Metadata, mk) {
							add(itemKey+".metadata."+mk, "value is required")
						}
					}
				}
				continue
			}
			if err := in.Accepts.Matches(art.Artifact()); err != nil {
				add(itemKey, "%v", err)
			}
		}
	}
	if len(distinct) > MaxBuildTotalInputs {
		add("inputs", "at most %d distinct input builds (%d given)", MaxBuildTotalInputs, len(distinct))
	}
	for id := range r.InputArtifacts {
		if !distinct[id] {
			add("input_artifacts."+id, "not referenced by inputs")
		}
	}
	if t.IsBundle() && totalSupplied == 0 && len(t.Inputs) > 0 {
		// Only report top-level "inputs" when no specific required slot already
		// flagged the missing input.
		anyRequired := slices.ContainsFunc(t.Inputs, func(in BuildInput) bool { return in.Required })
		if !anyRequired {
			add("inputs", "a bundle build requires at least one input")
		}
	}
	if t.PlatformFrom != "" {
		if ids := r.Inputs[t.PlatformFrom]; len(ids) == 1 {
			if art, ok := validArtifacts[ids[0]]; ok && r.Platform != art.Platform {
				add("platform", "must match input %q platform %q (got %q)", t.PlatformFrom, art.Platform, r.Platform)
			}
		}
	}
}

// validateBundleRequestExclusions refuses minion-only fields on a BuildRequest
// targeting a bundle target.
func validateBundleRequestExclusions(r BuildRequest, add func(key, format string, args ...any)) {
	if len(r.Connections) > 0 {
		add("connections", "a bundle target takes no connections")
	}
	if len(r.Commands) > 0 {
		add("commands", "a bundle target takes no commands")
	}
	if r.Failover != nil {
		add("failover", "a bundle target takes no failover settings")
	}
	if r.Crypto != nil {
		add("crypto", "a bundle target takes no crypto")
	}
	if r.Envelope != "" {
		add("envelope", "a bundle target takes no envelope")
	}
	if r.SessionID != "" {
		add("session_id", "a bundle target claims no persisted session")
	}
	if r.MaxTasks != nil {
		add("max_tasks", "a bundle target takes no max_tasks")
	}
	if r.Compression != "" {
		add("compression", "a bundle target takes no compression")
	}
	if len(r.ErrorCodes) > 0 {
		add("error_codes", "a bundle target takes no error_codes")
	}
	if len(r.MinionConfig) > 0 {
		add("minion_config", "a bundle target takes no minion_config")
	}
	if r.CommandLoader {
		add("command_loader", "a bundle target takes no command_loader")
	}
}
