package atomicfile

import (
	"os"
	"time"
)

var renameRetryDelays = []time.Duration{
	15 * time.Millisecond,
	30 * time.Millisecond,
	50 * time.Millisecond,
	75 * time.Millisecond,
	100 * time.Millisecond,
	150 * time.Millisecond,
	200 * time.Millisecond,
	250 * time.Millisecond,
}

// Replace atomically renames src over dst, retrying brief transient locking
// collisions (such as concurrent readers or antivirus scans on Windows).
func Replace(src, dst string) error {
	return replaceWith(os.Rename, src, dst)
}

func replaceWith(rename func(string, string) error, src, dst string) error {
	err := rename(src, dst)
	if err == nil || !isTransientReplaceError(err) {
		return err
	}
	for _, delay := range renameRetryDelays {
		time.Sleep(delay)
		err = rename(src, dst)
		if err == nil || !isTransientReplaceError(err) {
			return err
		}
	}
	return err
}
