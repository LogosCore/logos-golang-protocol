package protocol

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestValidateBuildSidecars(t *testing.T) {
	validHash := strings.Repeat("a", 64)
	good := BuildSidecar{
		Filename:  "minion.map",
		Size:      1024,
		SHA256:    validHash,
		MediaType: "text/plain",
	}
	goodLink := good
	goodLink.URL = "/api/factory/builds/5b0c4f6e-8a1d-4c2b-9e7f-3d2a1b0c9e8f/sidecars/link.map?expires=1&sig=ab"

	if err := ValidateBuildSidecars(map[string]BuildSidecar{"link.map": good}, false); err != nil {
		t.Fatalf("expected valid sidecar: %v", err)
	}
	if err := ValidateBuildSidecars(map[string]BuildSidecar{"link.map": good}, true); err == nil {
		t.Fatal("expected error when link required and url empty")
	}
	if err := ValidateBuildSidecars(map[string]BuildSidecar{"link.map": goodLink}, true); err != nil {
		t.Fatalf("expected valid sidecar link: %v", err)
	}

	badKeys := []string{"", "1map", "UPPER", "a/b", "a b", strings.Repeat("a", 64)}
	for _, k := range badKeys {
		if ValidSidecarKey(k) {
			t.Errorf("expected key %q to be invalid", k)
		}
		if err := ValidateBuildSidecars(map[string]BuildSidecar{k: good}, false); err == nil {
			t.Errorf("expected ValidateBuildSidecars error for key %q", k)
		}
	}

	badFiles := []BuildSidecar{
		{Filename: "", Size: 1, SHA256: validHash},
		{Filename: "../x", Size: 1, SHA256: validHash},
		{Filename: "a/b.map", Size: 1, SHA256: validHash},
		{Filename: "a.map", Size: -1, SHA256: validHash},
		{Filename: "a.map", Size: 1, SHA256: "not-a-hash"},
	}
	for i, bf := range badFiles {
		if err := bf.Validate(); err == nil {
			t.Errorf("badFiles[%d]: expected validation error", i)
		}
	}

	tooMany := make(map[string]BuildSidecar, MaxBuildSidecars+1)
	for i := 0; i <= MaxBuildSidecars; i++ {
		tooMany[fmt.Sprintf("s%d", i)] = good
	}
	if err := ValidateBuildSidecars(tooMany, false); err == nil {
		t.Fatal("expected error for > MaxBuildSidecars")
	}
}

func TestBuildResultSidecarsValidation(t *testing.T) {
	validHash := strings.Repeat("b", 64)
	buildID := "5b0c4f6e-8a1d-4c2b-9e7f-3d2a1b0c9e8f"
	res := BuildResult{
		BuildID: buildID,
		Status:  BuildSucceeded,
		Artifact: &BuildArtifact{
			Filename: "minion.exe",
			Size:     10,
			SHA256:   validHash,
		},
		Sidecars: map[string]BuildSidecar{
			"link.map": {
				Filename:  "minion.map",
				Size:      20,
				SHA256:    validHash,
				MediaType: "text/plain",
			},
		},
	}
	if err := res.Validate(); err != nil {
		t.Fatalf("expected valid BuildResult with sidecars: %v", err)
	}

	failed := BuildResult{
		BuildID:  buildID,
		Status:   BuildFailed,
		Error:    &BuildError{Code: "compile_failed", Message: "boom"},
		Sidecars: res.Sidecars,
	}
	if err := failed.Validate(); err == nil {
		t.Fatal("expected failed BuildResult with sidecars to fail validation")
	}
}

func TestHelloAndPrepareSidecarsValidation(t *testing.T) {
	validHash := strings.Repeat("c", 64)
	sc := BuildSidecar{
		Filename: "minion.map",
		Size:     42,
		SHA256:   validHash,
		URL:      "/api/factory/builds/5b0c4f6e-8a1d-4c2b-9e7f-3d2a1b0c9e8f/sidecars/link.map?expires=1&sig=ab",
	}

	helloReq := FactoryHelloRequest{
		CallID:       "3f8a9c12-61b4-4d90-9c71-2a4e8b01f5d3",
		OperationID:  "6a1f3c0e-2d4b-4e8f-9a7c-5b3d1e0f2a9c",
		SessionID:    "1b4e28ba-2fa1-41d2-883f-0016d3cca427",
		BuildID:      "5b0c4f6e-8a1d-4c2b-9e7f-3d2a1b0c9e8f",
		Deadline:     time.Now().Add(5 * time.Second),
		Event:        HelloHookEventOpen,
		Target:       "windows-exe",
		Platform:     "windows/amd64",
		MaxDataBytes: 1024,
		Hello:        FactoryHelloInfo{OS: "windows", Arch: "amd64"},
		Build:        FactoryHelloBuild{Sidecars: map[string]BuildSidecar{"link.map": sc}},
	}
	if err := helloReq.Validate(); err != nil {
		t.Fatalf("expected valid FactoryHelloRequest with sidecars: %v", err)
	}

	helloReq.Build.Sidecars["link.map"] = BuildSidecar{Filename: "minion.map", Size: 42, SHA256: validHash}
	if err := helloReq.Validate(); err == nil {
		t.Fatal("expected FactoryHelloRequest with missing sidecar url to fail")
	}
}
