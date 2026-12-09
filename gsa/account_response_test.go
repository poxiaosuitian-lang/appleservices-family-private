package gsa

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type interruptedAccountBody struct{}

func (interruptedAccountBody) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (interruptedAccountBody) Close() error             { return nil }

func TestAccountResponseInterruptionRetainsSafeTransportClassification(t *testing.T) {
	client := NewClient(deviceTestAnisette{})
	for _, tc := range []struct {
		name     string
		response *http.Response
		failure  error
		kind     string
	}{
		{"timeout", nil, context.DeadlineExceeded, "timeout"},
		{"body-interruption", &http.Response{StatusCode: 200, Header: http.Header{}, Body: interruptedAccountBody{}}, nil, "eof"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client.transport = roundTripFunc(func(*http.Request) (*http.Response, error) { return tc.response, tc.failure })
			_, err := client.accountRequest("GET", "https://private.test/?token=private-token", nil, nil)
			var transport *DeviceRequestError
			if !errors.As(err, &transport) || !transport.Transport || transport.TransportFailureKind() != tc.kind {
				t.Fatalf("transport failure was not classified: %v", err)
			}
			if strings.Contains(err.Error(), "private") {
				t.Fatal("transport error exposed a request URL or credential")
			}
		})
	}
	response := &http.Response{Body: io.NopCloser(strings.NewReader(strings.Repeat("x", (2<<20)+1)))}
	_, err := readAccountResponse(response)
	var transport *DeviceRequestError
	if err == nil || errors.As(err, &transport) {
		t.Fatal("an oversized response must not become a retryable transport failure")
	}
}
