package gsa

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

func AppleRootTransport() http.RoundTripper {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	pool.AppendCertsFromPEM([]byte(AppleRootCAPEM))
	pool.AppendCertsFromPEM([]byte(AppleRootCAG3PEM))
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// Match ApplyGlobalProxy's 25s dial timeout so slow residential proxies
	// do not fail TLS handshakes at Go's 10s default.
	transport.TLSHandshakeTimeout = 25 * time.Second
	transport.Proxy = http.ProxyFromEnvironment
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{}
	} else {
		transport.TLSClientConfig = transport.TLSClientConfig.Clone()
	}
	transport.TLSClientConfig.RootCAs = pool
	applySOCKS5Proxy(transport)
	return transport
}

// Apple PKI: https://www.apple.com/certificateauthority/AppleRootCA-G3.cer
// DER SHA-256: 63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179.
// The NAC certificate endpoint chains to G3 rather than the legacy Apple root.
//
//go:embed apple_root_ca_g3.pem
var AppleRootCAG3PEM string

// ParseProxyURL parses user-supplied proxy strings into a canonical URL.
// Supported forms:
//   - socks5://[user:pass@]host:port or socks5h://[user:pass@]host:port
//   - http://[user:pass@]host:port or https://[user:pass@]host:port
//   - host:port:username:password (1024proxy / residential proxy list format)
//   - host:port (defaults to socks5://host:port)
func ParseProxyURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	if strings.ContainsAny(trimmed, "\r\n\t ") {
		return nil, errors.New("代理地址不能包含空白或换行")
	}
	if !strings.Contains(trimmed, "://") {
		parts := strings.SplitN(trimmed, ":", 4)
		switch len(parts) {
		case 2:
			u := &url.URL{Scheme: "socks5", Host: net.JoinHostPort(parts[0], parts[1])}
			if err := validateProxyURL(u); err != nil {
				return nil, err
			}
			return u, nil
		case 4:
			if parts[2] == "" {
				return nil, errors.New("代理用户名不能为空")
			}
			u := &url.URL{
				Scheme: "socks5",
				User:   url.UserPassword(parts[2], parts[3]),
				Host:   net.JoinHostPort(parts[0], parts[1]),
			}
			if err := validateProxyURL(u); err != nil {
				return nil, err
			}
			return u, nil
		default:
			return nil, errors.New("代理格式无效，请使用 socks5://账号:密码@主机:端口 或 主机:端口:账号:密码")
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, errors.New("代理地址格式无效")
	}
	if err := validateProxyURL(u); err != nil {
		return nil, err
	}
	return u, nil
}

func validateProxyURL(u *url.URL) error {
	if u == nil {
		return errors.New("代理地址不能为空")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "socks5", "socks5h", "http", "https":
		u.Scheme = scheme
	default:
		return errors.New("仅支持 socks5、socks5h、http、https 代理协议")
	}
	host := strings.TrimSpace(u.Hostname())
	portStr := strings.TrimSpace(u.Port())
	if host == "" || portStr == "" {
		return errors.New("代理地址必须包含主机名和端口")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return errors.New("代理端口必须在 1 到 65535 之间")
	}
	u.Path, u.RawPath, u.RawQuery, u.Fragment = "", "", "", ""
	return nil
}

type proxyContextKey struct{}

// WithProxyURL attaches an explicit proxy URL to ctx so AppleRootTransport and
// ApplyGlobalProxy can route a single request through a per-account proxy
// without mutating process-wide environment variables.
func WithProxyURL(ctx context.Context, raw string) context.Context {
	trimmed := strings.TrimSpace(raw)
	if ctx == nil || trimmed == "" {
		return ctx
	}
	return context.WithValue(ctx, proxyContextKey{}, trimmed)
}

func effectiveProxyForContext(ctx context.Context) string {
	if ctx != nil {
		if raw, ok := ctx.Value(proxyContextKey{}).(string); ok && strings.TrimSpace(raw) != "" {
			return strings.TrimSpace(raw)
		}
	}
	return strings.TrimSpace(os.Getenv("APPLESERVICES_SOCKS_PROXY"))
}

// ApplyGlobalProxy configures transport to dynamically obey either a per-request
// context proxy (WithProxyURL) or the process's APPLESERVICES_SOCKS_PROXY
// setting (with SOCKS5 authentication and remote DNS resolution, or HTTP/HTTPS
// proxy). Clearing APPLESERVICES_SOCKS_PROXY reverts immediately to
// direct/system routing without recreating the transport.
func ApplyGlobalProxy(transport *http.Transport) {
	if transport == nil {
		return
	}
	baseDialer := &net.Dialer{Timeout: 25 * time.Second, KeepAlive: 30 * time.Second}
	transport.Proxy = func(req *http.Request) (*url.URL, error) {
		raw := effectiveProxyForContext(req.Context())
		if raw == "" {
			return http.ProxyFromEnvironment(req)
		}
		u, err := ParseProxyURL(raw)
		if err != nil || u == nil {
			return nil, err
		}
		if u.Scheme == "http" || u.Scheme == "https" {
			return u, nil
		}
		return nil, nil
	}
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		raw := effectiveProxyForContext(ctx)
		if raw != "" {
			u, err := ParseProxyURL(raw)
			if err != nil {
				return nil, err
			}
			if u != nil && (u.Scheme == "socks5" || u.Scheme == "socks5h") {
				dialer, err := proxy.FromURL(u, baseDialer)
				if err != nil {
					return nil, err
				}
				if cd, ok := dialer.(proxy.ContextDialer); ok {
					return cd.DialContext(ctx, network, addr)
				}
				return dialer.Dial(network, addr)
			}
		}
		return baseDialer.DialContext(ctx, network, addr)
	}
}

func applySOCKS5Proxy(transport *http.Transport) {
	ApplyGlobalProxy(transport)
}

const AppleRootCAPEM = `-----BEGIN CERTIFICATE-----
MIIEuzCCA6OgAwIBAgIBAjANBgkqhkiG9w0BAQUFADBiMQswCQYDVQQGEwJVUzET
MBEGA1UEChMKQXBwbGUgSW5jLjEmMCQGA1UECxMdQXBwbGUgQ2VydGlmaWNhdGlv
biBBdXRob3JpdHkxFjAUBgNVBAMTDUFwcGxlIFJvb3QgQ0EwHhcNMDYwNDI1MjE0
MDM2WhcNMzUwMjA5MjE0MDM2WjBiMQswCQYDVQQGEwJVUzETMBEGA1UEChMKQXBw
bGUgSW5jLjEmMCQGA1UECxMdQXBwbGUgQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkx
FjAUBgNVBAMTDUFwcGxlIFJvb3QgQ0EwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAw
ggEKAoIBAQDkkakJH5HbHkdQ6wXtXnmELes2oldMVeyLGYne+Uts9QerIjAC6Bg+
+FAJ039BqJj50cpmnCRrEdCju+QbKsMflZ56DKRHi1vUFjczy8QPTc4UadHJGXL1
XQ7Vf1+b8iUDulWPTV0N8WQ1IxVLFVkds5T39pyez1C6wVhQZ48ItCD3y6wsIG9w
tj8BMIy3Q88PnT3zK0koGsj+zrW5DtleHNbLPbU6rfQPDgCSC7EhFi501TwN22IW
q6NxkkdTVcGvL0Gz+PvjcM3mo0xFfh9Ma1CWQYnEdGILEINBhzOKgbEwWOxaBDKM
aLOPHd5lc/9nXmW8Sdh2nzMUZaF3lMktAgMBAAGjggF6MIIBdjAOBgNVHQ8BAf8E
BAMCAQYwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUK9BpR5R2Cf70a40uQKb3
R01/CF4wHwYDVR0jBBgwFoAUK9BpR5R2Cf70a40uQKb3R01/CF4wggERBgNVHSAE
ggEIMIIBBDCCAQAGCSqGSIb3Y2QFATCB8jAqBggrBgEFBQcCARYeaHR0cHM6Ly93
d3cuYXBwbGUuY29tL2FwcGxlY2EvMIHDBggrBgEFBQcCAjCBthqBs1JlbGlhbmNl
IG9uIHRoaXMgY2VydGlmaWNhdGUgYnkgYW55IHBhcnR5IGFzc3VtZXMgYWNjZXB0
YW5jZSBvZiB0aGUgdGhlbiBhcHBsaWNhYmxlIHN0YW5kYXJkIHRlcm1zIGFuZCBj
b25kaXRpb25zIG9mIHVzZSwgY2VydGlmaWNhdGUgcG9saWN5IGFuZCBjZXJ0aWZp
Y2F0aW9uIHByYWN0aWNlIHN0YXRlbWVudHMuMA0GCSqGSIb3DQEBBQUAA4IBAQBc
NplMLXi37Yyb3PN3m/J20ncwT8EfhYOFG5k9RzfyqZtAjizUsZAS2L70c5vu0mQP
y3lPNNiiPvl4/2vIB+x9OYOLUyDTOMSxv5pPCmv/K/xZpwUJfBdAVhEedNO3iyM7
R6PVbyTi69G3cN8PReEnyvFteO3ntRcXqNx+IjXKJdXZD9Zr1KIkIxH3oayPc4Fg
xhtbCS+SsvhESPBgOJ4V9T0mZyCKM2r3DYLP3uujL/lTaltkwGMzd/c6ByxW69oP
IQ7aunMZT7XZNn/Bh1XZp5m5MkL72NVxnn6hUrcbvZNCJBIqxw8dtk2cXmPIS4AX
UKqK1drk/NAJBzewdXUh
-----END CERTIFICATE-----
`
