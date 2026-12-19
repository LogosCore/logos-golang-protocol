package protocol

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

// Build sidecars (docs: contracts/minion-build.md#build-sidecars). A factory
// may upload up to MaxBuildSidecars named companion files alongside a build's
// main artifact (for example a linker .map, debug symbols, or an obfuscation
// dictionary). Core verifies each sidecar's size and SHA-256 on
// factory.build.result, exposes them to operators in Build Details, and hands
// signed download links to the build's runtime factory hooks without requiring
// api_scopes.

const (
	// MaxBuildSidecars is the maximum number of sidecar files a single build
	// may emit.
	MaxBuildSidecars = 16
	// HeaderSidecarKey names the sidecar key on PUT /api/factory/builds/{build}/sidecars.
	HeaderSidecarKey = "Logos-Sidecar-Key"
)

var sidecarKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,62}$`)

// ValidSidecarKey reports whether key is a valid build sidecar key
// (^[a-z][a-z0-9_.-]{0,62}$).
func ValidSidecarKey(key string) bool {
	return sidecarKeyPattern.MatchString(key)
}

// BuildSidecar describes a companion file emitted alongside a build's main
// artifact. URL is omitted in factory.build.result and populated by core with
// a signed download link in runtime factory calls and build records.
type BuildSidecar struct {
	Filename  string `json:"filename"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256"` // lowercase hex
	MediaType string `json:"media_type,omitempty"`
	URL       string `json:"url,omitempty"`
}

// Validate checks a BuildSidecar's filename, size and SHA-256.
func (s BuildSidecar) Validate() error {
	if s.Filename == "" || s.Filename == "." || s.Filename == ".." ||
		len(s.Filename) > MaxArtifactFilenameLength ||
		strings.ContainsAny(s.Filename, `/\`) || strings.IndexFunc(s.Filename, unicode.IsControl) >= 0 {
		return fmt.Errorf("filename must be a plain file name of 1..%d bytes", MaxArtifactFilenameLength)
	}
	if s.Size < 0 {
		return fmt.Errorf("size must not be negative")
	}
	if !sha256Pattern.MatchString(s.SHA256) {
		return fmt.Errorf("sha256 must be 64 lowercase hex digits")
	}
	return nil
}

// ValidateLink checks a BuildSidecar including its signed download URL.
func (s BuildSidecar) ValidateLink() error {
	if err := s.Validate(); err != nil {
		return err
	}
	if !IsLink(s.URL) {
		return fmt.Errorf("url must be a path on core's address or an absolute URL")
	}
	return nil
}

// ValidateBuildSidecars checks a map of build sidecars (count, keys, and
// descriptors). When requireLinks is true, every entry must also carry a valid
// download URL.
func ValidateBuildSidecars(sidecars map[string]BuildSidecar, requireLinks bool) error {
	if len(sidecars) > MaxBuildSidecars {
		return fmt.Errorf("too many sidecars (%d > %d)", len(sidecars), MaxBuildSidecars)
	}
	for key, sc := range sidecars {
		if !ValidSidecarKey(key) {
			return fmt.Errorf("sidecars.%s: key must match %s", key, sidecarKeyPattern)
		}
		var err error
		if requireLinks {
			err = sc.ValidateLink()
		} else {
			err = sc.Validate()
		}
		if err != nil {
			return fmt.Errorf("sidecars.%s: %w", key, err)
		}
	}
	return nil
}
