package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Laky-64/appleservices"
	"github.com/Laky-64/appleservices/gsa"
	"github.com/Laky-64/appleservices/icloud"
	"github.com/Laky-64/appleservices/internal/accountstate"
)

type loginPasswordStore interface {
	LoadLoginPassword(string) (string, error)
	SaveLoginPassword(string, string) error
}

type startupLogin interface {
	NeedsTwoFactor() bool
	Client() (*appleservices.Client, error)
	AccountDevices() ([]appleservices.AccountDevice, error)
	StorageInfo(context.Context) (*appleservices.StorageInfo, error)
}

// A non-nil check belongs to the saved session whose iCloud access was
// verified. A fresh login must read its own device list after registration.
type startupCheck struct {
	devices   []appleservices.AccountDevice
	deviceErr error
	quota     *appleservices.StorageInfo
}

// A 401 from the generic quota URL alone does not establish that the
// account session expired. Retain an independent device rejection, if any.
func quotaCheckError(deviceErr, quotaErr error) error {
	var storage *icloud.StorageError
	var device *gsa.DeviceRequestError
	if errors.As(quotaErr, &storage) && storage.Stage == "quota-default" && storage.HTTPStatus == 401 &&
		errors.As(deviceErr, &device) && deviceAuthenticationExpired(deviceErr) {
		return errors.Join(deviceErr, quotaErr)
	}
	return quotaErr
}

func resumeWithReconnect[T startupLogin](ctx context.Context, resume, fresh func() (T, error), password string, gate *reconnectGate) (login T, check *startupCheck, err error) {
	var zero T
	check = &startupCheck{}
	login, err = resume()
	if err == nil {
		_, err = login.Client()
		if err == nil {
			check.devices, check.deviceErr = login.AccountDevices()
			if check.deviceErr != nil && !deviceAuthenticationExpired(check.deviceErr) {
				err = check.deviceErr
			}
		}
		if err == nil {
			check.quota, err = login.StorageInfo(ctx)
			err = quotaCheckError(check.deviceErr, err)
		}
	}
	reconnectErr := err
	if reconnectErr == nil && deviceAuthenticationExpired(check.deviceErr) {
		if !errors.Is(check.deviceErr, appleservices.ErrDeviceIdentityRefreshRequired) {
			if ctx.Err() != nil {
				return zero, nil, ctx.Err()
			}
			// Confirm an isolated device-list 401 with one more read-only check
			// before spending a saved-password login on startup.
			devices, confirmErr := login.AccountDevices()
			if confirmErr == nil {
				check.devices, check.deviceErr = devices, nil
				return login, check, nil
			}
			check.devices, check.deviceErr = nil, confirmErr
			if accountTerminalState(confirmErr) != "" {
				return zero, nil, confirmErr
			}
			if !deviceAuthenticationExpired(confirmErr) {
				return login, check, nil
			}
		}
		reconnectErr = errDeviceSessionExpired
	}
	if !gate.allow(reconnectErr, password) {
		if err != nil {
			return zero, nil, err
		}
		if deviceAuthenticationExpired(check.deviceErr) {
			gate.deviceRefused = true
		}
		return login, check, nil
	}
	gate.fallbackReason = renewalDiagnostic(reconnectErr)
	candidate, freshErr := fresh()
	if freshErr == nil {
		if err != nil || !candidate.NeedsTwoFactor() {
			return candidate, nil, nil
		}
		// Keep the verified iCloud session online instead of stalling background
		// startup on an interactive 2FA prompt; gate.blocked prevents retries.
		gate.deviceRefused = true
		return login, check, nil
	}
	// A successful iCloud check cannot override a restriction returned by
	// the separate device authentication attempt.
	if err != nil || accountTerminalState(freshErr) != "" {
		return zero, nil, freshErr
	}
	if transientLoginFailure(freshErr) {
		gate.blocked = false
		gate.deviceRefused = true
	}
	return login, check, nil
}

type renewalMode uint8

const (
	checkSessionOnly renewalMode = iota // network recovery has no authority to start a login
	renewNormally
	adoptVerifiedLogin
)

func renewWithReconnect(begin, fresh func() (maintainedLogin, error), accountID string, registration appleservices.DeviceRegistration, mode renewalMode, password string, gate *reconnectGate) (maintainedLogin, []appleservices.AccountDevice, error) {
	gate.fallbackReason = ""
	login, devices, err := renewSessionMode(begin, accountID, registration, mode == adoptVerifiedLogin)
	// A single device-list 401 can coexist with a working iCloud session.
	// A push check only records it; regular renewal confirms it immediately
	// with one read-only check so an expired GsIdmsToken does not leave the
	// account stuck in device verification for an entire 2-hour cycle.
	previousRefusal := gate.deviceRefused
	gate.deviceRefused = errors.Is(err, errDeviceSessionExpired)
	if mode == renewNormally && gate.deviceRefused && !previousRefusal && login != nil {
		confirmDevices, confirmErr := login.AccountDevices()
		if confirmErr == nil {
			devices, err = confirmDevices, nil
			gate.deviceRefused = false
		} else if accountTerminalState(confirmErr) != "" {
			return nil, nil, confirmErr
		} else if deviceAuthenticationExpired(confirmErr) {
			previousRefusal = true
		} else {
			gate.deviceRefused = false
			return nil, nil, confirmErr
		}
	}
	if mode == renewNormally && (!gate.deviceRefused || previousRefusal) && gate.allow(err, password) {
		gate.fallbackReason = renewalDiagnostic(err)
		gate.recovering = true
		candidate, loginErr := fresh()
		if loginErr != nil {
			// Only a transient login failure can allow another attempt on a
			// later regular tick. A lost readback must never replay a login.
			gate.blocked = !transientLoginFailure(loginErr)
			err = loginErr
		} else {
			login, devices, err = renewSession(func() (maintainedLogin, error) { return candidate, nil }, accountID, registration)
		}
	}
	if err == nil {
		*gate = reconnectGate{}
	}
	return login, devices, err
}

// firstRenewalDelay staggers each worker's first periodic renewal tick so
// accounts launched together by the dashboard do not send simultaneous GSA
// password logins from the same exit IP every refresh interval.
func firstRenewalDelay(interval time.Duration, dir, accountID string) time.Duration {
	if interval < 10*time.Minute {
		return interval
	}
	spread := interval / 2
	if spread > 60*time.Minute {
		spread = 60 * time.Minute
	}
	seed := accountID
	if seed == "" {
		seed = filepath.Base(filepath.Clean(dir))
	}
	sum := sha256.Sum256([]byte("renewal-stagger\x00" + seed))
	var offset time.Duration
	if slot, ok := accountDirectorySlot(dir); ok && spread >= 5*time.Minute {
		step := 5 * time.Minute
		slots := int(spread / step)
		jitter := time.Duration(binary.BigEndian.Uint64(sum[:8])%60) * time.Second
		offset = time.Duration((slot-1)%slots)*step + jitter
	} else {
		offsetSec := binary.BigEndian.Uint64(sum[:8]) % uint64(spread/time.Second)
		offset = time.Duration(offsetSec) * time.Second
	}
	delay := interval - offset
	if delay < time.Minute {
		return time.Minute
	}
	return delay
}

func accountDirectorySlot(dir string) (int, bool) {
	base := filepath.Base(filepath.Clean(dir))
	prefix, _, found := strings.Cut(base, "-")
	if !found || prefix == "" {
		return 0, false
	}
	slot, err := strconv.Atoi(prefix)
	if err != nil || slot <= 0 {
		return 0, false
	}
	return slot, true
}

// postPushRecoveryDelay spreads post-outage session recovery across workers
// whose APS connections reconnect simultaneously when the network returns, so
// multiple accounts do not trigger GSA password logins in the same second.
func postPushRecoveryDelay(dir, accountID string) time.Duration {
	seed := accountID
	if seed == "" {
		seed = filepath.Base(filepath.Clean(dir))
	}
	sum := sha256.Sum256([]byte("post-push-recovery\x00" + seed))
	jitter := time.Duration(binary.BigEndian.Uint64(sum[:8])%10) * time.Second
	if slot, ok := accountDirectorySlot(dir); ok {
		return 5*time.Second + time.Duration((slot-1)%12)*20*time.Second + jitter
	}
	return 5*time.Second + time.Duration(binary.BigEndian.Uint64(sum[8:16])%120)*time.Second
}

func shouldFinishInterruptedRenewal(resultOK bool, resultStage, statusState string, verificationRequired, blocked bool, password string) bool {
	if strings.TrimSpace(password) == "" || verificationRequired || blocked || accountstate.Restricted(statusState) {
		return false
	}
	if resultOK && resultStage == "device_identity_refresh_required" {
		return true
	}
	return !resultOK && statusState == "reconnect_required"
}

func transientLoginFailure(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, errVerificationRequired) {
		return false
	}
	if status := loginHTTPStatus(err); status != 0 {
		return status/100 == 5
	}
	var temporary interface{ Temporary() bool }
	return interruptedTransport(err) || (errors.As(err, &temporary) && temporary.Temporary())
}

func interruptedTransport(err error) bool {
	if loginHTTPStatus(err) != 0 {
		return false
	}
	var network net.Error
	if errors.As(err, &network) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var storage *icloud.StorageError
	if errors.As(err, &storage) {
		return storage.Stage == "transport" || storage.Stage == "settings-transport"
	}
	var device *gsa.DeviceRequestError
	if errors.As(err, &device) {
		return device.Transport
	}
	var delegate *icloud.DelegateError
	return errors.As(err, &delegate) && delegate.Transport
}

// The retry timer is inactive while the session is healthy.
type renewalRetry struct {
	timer       *time.Timer
	delay       time.Duration
	interrupted bool
	pushUsed    bool
}

func (r *renewalRetry) channel() <-chan time.Time {
	if r.timer == nil {
		return nil
	}
	return r.timer.C
}

func (r *renewalRetry) stop() {
	if r.timer != nil {
		r.timer.Stop()
	}
	*r = renewalRetry{}
}

func (r *renewalRetry) schedule() {
	if r.timer != nil {
		r.timer.Stop()
	}
	if r.delay >= 2*time.Minute {
		// Three short read retries per normal maintenance interval. A long
		// outage must not leave every worker polling every few minutes.
		r.timer = nil
		return
	}
	if r.delay == 0 {
		r.delay = 30 * time.Second
	} else {
		r.delay *= 2
	}
	r.timer = time.NewTimer(r.delay)
}

func (r *renewalRetry) onPushRestored() bool {
	// Only interrupted checks can be expedited. Never replay a rejection,
	// rate limit, unknown failure or pending handshake on an APS event.
	if !r.interrupted || r.pushUsed {
		return false
	}
	r.pushUsed = true
	r.interrupted = false
	r.delay = 0
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
	return true
}

func (r *renewalRetry) schedulePostPush(delay time.Duration) bool {
	if !r.onPushRestored() {
		return false
	}
	if delay < time.Second {
		delay = time.Second
	}
	r.timer = time.NewTimer(delay)
	return true
}

func (r *renewalRetry) afterFailure(err error) {
	if transientLoginFailure(err) {
		r.interrupted = interruptedTransport(err)
		r.schedule()
	} else {
		r.stop()
	}
}

func savedLoginPassword(store any, appleID string) string {
	if protected, ok := store.(loginPasswordStore); ok {
		password, _ := protected.LoadLoginPassword(appleID)
		return password
	}
	return ""
}

func loginHTTPStatus(err error) int {
	var auth *gsa.AuthenticationError
	var device *gsa.DeviceRequestError
	var storage *icloud.StorageError
	var delegate *icloud.DelegateError
	var response interface{ HTTPStatusCode() int }
	switch {
	case errors.As(err, &auth):
		return auth.HTTPStatus
	case errors.As(err, &device):
		return device.HTTPStatus
	case errors.As(err, &storage):
		return storage.HTTPStatus
	case errors.As(err, &delegate):
		return delegate.HTTPStatus
	case errors.As(err, &response):
		return response.HTTPStatusCode()
	}
	return 0
}

// Only an expired session can justify password fallback. A 403 may be a
// permission denial, and a GSA rejection is already a login result.
func sessionAuthenticationRejected(err error) bool {
	var auth *gsa.AuthenticationError
	if errors.As(err, &auth) {
		return false
	}
	var device *gsa.DeviceRequestError
	var storage *icloud.StorageError
	var delegate *icloud.DelegateError
	switch {
	case errors.Is(err, appleservices.ErrDeviceIdentityRefreshRequired):
		return true
	case errors.As(err, &device):
		return !device.Transport && device.HTTPStatus == 401
	case errors.As(err, &storage):
		return storage.HTTPStatus == 401 && storage.Stage != "transport" &&
			storage.Stage != "settings-transport" && storage.Stage != "quota-default"
	case errors.As(err, &delegate):
		return !delegate.Transport && delegate.HTTPStatus == 401
	}
	return false
}

type reconnectGate struct {
	fallbackReason string
	blocked        bool
	recovering     bool
	deviceRefused  bool
}

// Ambiguous login results leave the gate closed. Only a successful full
// session check or a subsequent explicit login can clear a rejected attempt.
func (g *reconnectGate) allow(err error, password string) bool {
	if g.blocked || password == "" || accountTerminalState(err) != "" || transientLoginFailure(err) {
		return false
	}
	if !sessionAuthenticationRejected(err) && !errors.Is(err, errDeviceSessionExpired) {
		return false
	}
	g.blocked = true
	return true
}

// Terminal for this worker, not necessarily permanent for the account.
func accountTerminalState(err error) string {
	var auth *gsa.AuthenticationError
	if errors.As(err, &auth) {
		return accountstate.FromCode(auth.Code)
	}
	var device *gsa.DeviceRequestError
	if errors.As(err, &device) && !device.Transport {
		return accountstate.FromCode(device.Code)
	}
	return ""
}

// Log only error classes and numeric response codes, including wrapped GSA errors.
func renewalDiagnostic(err error) string {
	var response interface{ HTTPStatusCode() int }
	var auth *gsa.AuthenticationError
	var device *gsa.DeviceRequestError
	var storage *icloud.StorageError
	var delegate *icloud.DelegateError
	switch {
	case errors.As(err, &auth):
		return fmt.Sprintf("gsa http=%d code=%d", auth.HTTPStatus, auth.Code)
	case errors.Is(err, errDeviceSessionExpired), errors.Is(err, appleservices.ErrDeviceIdentityRefreshRequired):
		return "device_session_expired"
	case errors.As(err, &device):
		if device.Transport {
			return "devices transport=" + device.TransportFailureKind()
		}
		return fmt.Sprintf("devices http=%d code=%d", device.HTTPStatus, device.Code)
	case errors.As(err, &storage):
		if storage.Stage == "quota-default" {
			return fmt.Sprintf("storage default_quota http=%d", storage.HTTPStatus)
		}
		return fmt.Sprintf("storage http=%d", storage.HTTPStatus)
	case errors.As(err, &delegate):
		return fmt.Sprintf("delegate http=%d", delegate.HTTPStatus)
	case errors.As(err, &response):
		return fmt.Sprintf("handshake http=%d", response.HTTPStatusCode())
	default:
		return fmt.Sprintf("%T", err)
	}
}
