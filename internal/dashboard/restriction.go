package dashboard

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/Laky-64/appleservices/internal/accountstate"
)

// Legacy workers merged inactive and disabled, then wrote "stopped" on
// shutdown. Logs are truncated on each start. Only consider a GSA rejection
// from that run, never a device/transport error or a UI message.
var restrictionCode = regexp.MustCompile(`\b(?:ec|code)=(-[0-9]+)(?:[), ]|$)`)

func restrictionFromLine(line string) string {
	if !strings.Contains(line, "gsa:") && !strings.Contains(line, "error=gsa ") {
		return ""
	}
	if match := restrictionCode.FindStringSubmatch(line); match != nil {
		code, _ := strconv.ParseInt(match[1], 10, 64)
		return accountstate.FromCode(code)
	}
	switch {
	case strings.Contains(line, "This Apple Account is not active"):
		return accountstate.Inactive
	case strings.Contains(line, "Your account is disabled"):
		return accountstate.Disabled
	case strings.Contains(line, "locked for security"):
		return accountstate.Locked
	}
	return ""
}

func legacyRestriction(path string) string {
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	size, err := file.Seek(0, io.SeekEnd)
	if err != nil {
		return ""
	}
	const limit = 32 << 10
	data, err := io.ReadAll(io.NewSectionReader(file, max(0, size-limit), limit))
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if strings.Contains(line, "Worker starting") || strings.Contains(line, "Session restored") {
			break
		}
		if strings.Contains(line, "Renewal state=") || strings.Contains(line, "Login state=") {
			return restrictionFromLine(line)
		}
		if i == len(lines)-1 && strings.Contains(line, "gsa:") {
			return restrictionFromLine(line)
		}
	}
	return ""
}

func readWorkerStatus(dir string) Status {
	var st Status
	data, err := os.ReadFile(filepath.Join(dir, "runtime.json"))
	if err != nil || json.Unmarshal(data, &st) != nil {
		return Status{}
	}
	switch st.State {
	case "failed", "stopped", accountstate.Disabled:
		if restricted := legacyRestriction(filepath.Join(dir, "daemon.err.log")); restricted != "" {
			st.State = restricted
		}
	}
	if accountstate.Restricted(st.State) {
		st.Authenticated, st.VerificationRequired = false, false
	}
	return st
}
