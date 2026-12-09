package netdiag

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"testing"
)

func TestKindClassifiesWrappedErrorsWithoutMessages(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{nil, "none"}, {context.Canceled, "canceled"}, {context.DeadlineExceeded, "timeout"},
		{&net.DNSError{Err: "private-error", Name: "private-host"}, "dns"},
		{x509.UnknownAuthorityError{}, "tls"}, {io.EOF, "eof"}, {io.ErrUnexpectedEOF, "eof"},
		{net.ErrClosed, "closed"}, {&net.OpError{Op: "dial", Err: errors.New("private")}, "dial"},
		{&net.OpError{Op: "private-operation", Err: errors.New("private")}, "network"},
		{errors.New("token=private-cookie; password=private"), "unknown"},
	} {
		if got := Kind(tc.err); got != tc.want {
			t.Fatalf("kind=%q want=%q for %T", got, tc.want, tc.err)
		}
		if tc.err != nil {
			wrapped := &url.Error{Op: "POST", URL: "https://private.test/?token=private", Err: fmt.Errorf("wrapped: %w", tc.err)}
			if got := Kind(wrapped); got != tc.want {
				t.Fatalf("wrapped kind=%q want=%q", got, tc.want)
			}
		}
	}
}
