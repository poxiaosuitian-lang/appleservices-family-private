// Package buildinfo exposes only the build metadata needed to identify a process.
package buildinfo

import (
	"regexp"
	"runtime/debug"
)

type Info struct {
	Revision  string `json:"revision"`
	Modified  bool   `json:"modified"`
	GoVersion string `json:"go_version"`
}

var process = read()

func Current() Info { return process }

func read() Info {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return Info{Revision: "unknown", GoVersion: "unknown"}
	}
	return fromBuildInfo(info)
}

func fromBuildInfo(info *debug.BuildInfo) Info {
	result := Info{Revision: "unknown", GoVersion: "unknown"}
	if regexp.MustCompile(`^go[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[a-z]+[0-9]+)?$`).MatchString(info.GoVersion) {
		result.GoVersion = info.GoVersion
	}
	for _, setting := range info.Settings {
		switch setting.Key {
		case "vcs.revision":
			if regexp.MustCompile(`^[a-f0-9]{40,64}$`).MatchString(setting.Value) {
				result.Revision = setting.Value
			}
		case "vcs.modified":
			result.Modified = setting.Value == "true"
		}
	}
	return result
}
