//go:build windows && !amd64 && !arm64

package unicorn

func prepareArchitectureLibrary(peImage) error {
	return nil
}
