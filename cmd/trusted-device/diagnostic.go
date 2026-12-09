package main

import (
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/Laky-64/appleservices/internal/netdiag"
)

func writeRuntimeDiagnostic(output io.Writer, at time.Time, message string) {
	fmt.Fprintf(output, "%s %s\n", at.UTC().Format(time.RFC3339Nano), message)
}

func pushFailureKind(err error) string {
	var classified interface{ TransportFailureKind() string }
	if errors.As(err, &classified) {
		switch kind := classified.TransportFailureKind(); kind {
		case "canceled", "timeout", "dns", "tls", "eof", "closed", "dial", "read", "write", "network":
			return kind
		default:
			return "unknown"
		}
	}
	return netdiag.Kind(err)
}
