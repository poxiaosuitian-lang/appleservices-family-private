package buildinfo

import (
	"encoding/json"
	"runtime/debug"
	"strings"
	"testing"
)

func TestBuildInfoIncludesOnlyValidatedPublicMetadata(t *testing.T) {
	info := &debug.BuildInfo{GoVersion: "go1.26.3", Settings: []debug.BuildSetting{
		{Key: "vcs.revision", Value: strings.Repeat("a", 40)},
		{Key: "vcs.modified", Value: "true"},
		{Key: "-ldflags", Value: "private-token"},
	}}
	value := fromBuildInfo(info)
	data, _ := json.Marshal(value)
	if value.Revision != strings.Repeat("a", 40) || !value.Modified || value.GoVersion != "go1.26.3" || strings.Contains(string(data), "private") {
		t.Fatal("build metadata was incomplete or included other build settings")
	}
	info.GoVersion = "private-token"
	info.Settings[0].Value = "private-token"
	value = fromBuildInfo(info)
	if value.Revision != "unknown" || value.GoVersion != "unknown" {
		t.Fatal("invalid metadata was exposed")
	}
}
