package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Laky-64/appleservices/gsa"
)

type unsafeDiagnosticError struct{}

func (unsafeDiagnosticError) Error() string                { return "token=private" }
func (unsafeDiagnosticError) TransportFailureKind() string { return "token=private" }

func TestRuntimeDiagnosticRecordsUTCAndSafeTransportReason(t *testing.T) {
	var output bytes.Buffer
	at := time.Date(2026, 1, 2, 8, 3, 4, 0, time.FixedZone("UTC+8", 8*60*60))
	writeRuntimeDiagnostic(&output, at, "Push connection ended reason="+pushFailureKind(fmt.Errorf("private: %w", context.DeadlineExceeded)))
	if output.String() != "2026-01-02T00:03:04Z Push connection ended reason=timeout\n" {
		t.Fatal("diagnostic timestamp or classification is incorrect")
	}
	if pushFailureKind(errors.New("token=private")) != "unknown" || pushFailureKind(unsafeDiagnosticError{}) != "unknown" {
		t.Fatal("diagnostic exposed untrusted error text")
	}
	got := renewalDiagnostic(&gsa.DeviceRequestError{Transport: true})
	if got != "devices transport=unknown" || strings.Contains(got, "http=0") {
		t.Fatal("transport failure was reported as an Apple HTTP response")
	}
}
