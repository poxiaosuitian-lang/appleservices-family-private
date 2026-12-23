//go:build !windows

package atomicfile

func isTransientReplaceError(error) bool {
	return false
}
