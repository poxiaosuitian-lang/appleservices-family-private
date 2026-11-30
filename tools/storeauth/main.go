// storeauth exchanges credentials only over its parent's private pipes. It
// authenticates with the Store; it never submits a purchase or writes a keychain.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/majd/ipatool/v2/pkg/appstore"
	storehttp "github.com/majd/ipatool/v2/pkg/http"
	"github.com/majd/ipatool/v2/pkg/util/operatingsystem"
	"golang.org/x/net/proxy"
)

const appleRootCAPEM = `-----BEGIN CERTIFICATE-----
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
-----END CERTIFICATE-----`

type loginClient interface {
	Login(appstore.LoginInput) (appstore.LoginOutput, error)
}

type loginFactory func(*memoryKeys, *trackingJar, fixedMachine) loginClient

func newLoginClient(keys *memoryKeys, jar *trackingJar, machine fixedMachine) loginClient {
	return appstore.NewAppStore(appstore.Args{
		Keychain: keys, CookieJar: jar, Machine: machine,
		OperatingSystem: operatingsystem.New(),
	})
}

func main() { os.Exit(runMain(os.Args[1:], os.Stdin, os.Stdout)) }

func runMain(args []string, input io.Reader, output io.Writer) (status int) {
	wire := newWire(input, output)
	defer func() {
		if recover() != nil {
			_ = wire.result(failure(stageInternal, nil))
			status = 1
		}
	}()
	// A helper has its own process, so this does not change its parent's proxy.
	// Also remove environment proxies used by the upstream root-certificate client.
	directTransport()
	if len(args) == 1 && args[0] == "--prepare" {
		if err := appstore.Prepare(context.Background()); err != nil {
			_ = wire.result(failure(stagePrepare, err))
			return 1
		}
		if wire.result(loginResult{OK: true}) != nil {
			return 1
		}
		return 0
	}
	if len(args) != 0 {
		_ = wire.result(failure(stageInput, nil))
		return 1
	}
	return runLogin(wire, newLoginClient)
}

func parseStoreAuthProxy(raw string) *url.URL {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if !strings.Contains(trimmed, "://") {
		parts := strings.SplitN(trimmed, ":", 4)
		if len(parts) == 2 {
			trimmed = "socks5://" + net.JoinHostPort(parts[0], parts[1])
		} else if len(parts) == 4 && parts[2] != "" {
			u := &url.URL{Scheme: "socks5", User: url.UserPassword(parts[2], parts[3]), Host: net.JoinHostPort(parts[0], parts[1])}
			return u
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Hostname() == "" || u.Port() == "" {
		return nil
	}
	return u
}

func directTransport() {
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		switch strings.ToUpper(key) {
		case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY":
			_ = os.Unsetenv(key)
		}
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	pool.AppendCertsFromPEM([]byte(appleRootCAPEM))
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	baseDialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	proxyURL := parseStoreAuthProxy(os.Getenv("APPLESERVICES_SOCKS_PROXY"))
	if proxyURL != nil && (proxyURL.Scheme == "http" || proxyURL.Scheme == "https") {
		transport.Proxy = http.ProxyURL(proxyURL)
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
	} else {
		transport.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, _ := net.SplitHostPort(addr)
			tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: host}
			if proxyURL != nil && (proxyURL.Scheme == "socks5" || proxyURL.Scheme == "socks5h") {
				pd, err := proxy.FromURL(proxyURL, baseDialer)
				if err != nil {
					return nil, err
				}
				var rawConn net.Conn
				if cd, ok := pd.(proxy.ContextDialer); ok {
					rawConn, err = cd.DialContext(ctx, network, addr)
				} else {
					rawConn, err = pd.Dial(network, addr)
				}
				if err != nil {
					return nil, err
				}
				tlsConn := tls.Client(rawConn, tlsCfg)
				if err := tlsConn.HandshakeContext(ctx); err != nil {
					rawConn.Close()
					return nil, err
				}
				return tlsConn, nil
			}
			dialer := &tls.Dialer{NetDialer: baseDialer, Config: tlsCfg}
			return dialer.DialContext(ctx, network, addr)
		}
	}
	http.DefaultTransport = transport
}

func runLogin(wire *wire, factory loginFactory) int {
	finish := func(result loginResult) int {
		if wire.result(result) != nil || !result.OK {
			return 1
		}
		return 0
	}
	var request loginRequest
	if wire.read(&request) != nil {
		return finish(failure(stageProtocol, nil))
	}
	machine, stage := validateLogin(request)
	if stage != "" {
		return finish(failure(stage, nil))
	}
	keys := newMemoryKeys()
	defer keys.clear()
	if len(request.State) != 0 {
		if keys.Set(anisetteKey, request.State) != nil {
			return finish(failure(stageState, nil))
		}
	}
	jar, err := newTrackingJar()
	if err != nil {
		return finish(failure(stageInternal, nil))
	}
	client := factory(keys, jar, machine)
	login := appstore.LoginInput{Email: request.Email, Password: request.Password}
	result, err := client.Login(login)
	if jar.failure() != nil {
		return finish(failure(stageCookies, nil))
	}
	if errors.Is(err, appstore.ErrAuthCodeRequired) {
		if wire.challenge() != nil {
			return 1
		}
		var reply codeRequest
		if wire.read(&reply) != nil {
			return finish(failure(stageCodeRequired, nil))
		}
		code, ok := validateCode(reply)
		if !ok {
			return finish(failure(stageCodeInvalid, nil))
		}
		login.AuthCode = code
		result, err = client.Login(login)
		login.AuthCode, reply.Code = "", ""
		if errors.Is(err, appstore.ErrAuthCodeRequired) {
			return finish(failure(stageCodeInvalid, nil))
		}
	}
	login.Password, request.Password = "", ""
	if jar.failure() != nil {
		return finish(failure(stageCookies, nil))
	}
	if errors.Is(err, errMemoryState) {
		return finish(failure(stageState, nil))
	}
	if err != nil {
		return finish(failure(stageAuthentication, err))
	}
	response, stage := validatedResult(request, machine, result.Account)
	if stage != "" {
		return finish(failure(stage, nil))
	}
	response.Cookies = jar.snapshot()
	response.State, err = keys.Get(anisetteKey)
	if err != nil && !errors.Is(err, errKeyNotFound) {
		return finish(failure(stageState, nil))
	}
	if len(response.State) != 0 && !validState(response.State) {
		return finish(failure(stageState, nil))
	}
	return finish(response)
}

func failure(stage string, err error) loginResult {
	result := loginResult{Stage: stage}
	var upstream *storehttp.UnexpectedResponseError
	if errors.As(err, &upstream) && upstream.StatusCode >= 100 && upstream.StatusCode <= 599 {
		result.HTTPStatus = upstream.StatusCode
	}
	return result
}
