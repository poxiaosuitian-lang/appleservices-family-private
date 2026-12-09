// Package netdiag classifies network errors without retaining URLs or messages.
package netdiag

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
)

// Kind returns only fixed labels, never text from an upstream error.
func Kind(err error) string {
	if err == nil {
		return "none"
	}
	var network net.Error
	var dns *net.DNSError
	var operation *net.OpError
	var unknownAuthority x509.UnknownAuthorityError
	var invalidCertificate x509.CertificateInvalidError
	var hostname x509.HostnameError
	var record tls.RecordHeaderError
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &network) && network.Timeout():
		return "timeout"
	case errors.As(err, &dns):
		return "dns"
	case errors.As(err, &unknownAuthority), errors.As(err, &invalidCertificate), errors.As(err, &hostname), errors.As(err, &record):
		return "tls"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "eof"
	case errors.Is(err, net.ErrClosed):
		return "closed"
	case errors.As(err, &operation):
		switch operation.Op {
		case "dial", "read", "write":
			return operation.Op
		}
		return "network"
	default:
		return "unknown"
	}
}
