package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/Laky-64/appleservices"
	"github.com/Laky-64/appleservices/gsa"
	"github.com/Laky-64/appleservices/icloud"
)

func TestReconnectOnlyAfterExplicitAppleAuthenticationRejection(t *testing.T) {
	for _, test := range []struct {
		err   error
		allow bool
	}{
		{nil, false}, {errors.New("network timed out"), false}, {errors.New("different account"), false},
		{&gsa.DeviceRequestError{HTTPStatus: 401}, true},
		{&gsa.DeviceRequestError{HTTPStatus: 401, Transport: true}, false},
		{&gsa.DeviceRequestError{HTTPStatus: 401, Code: -20755}, false},
		{&gsa.AuthenticationError{HTTPStatus: 401}, false},
		{&icloud.DelegateError{HTTPStatus: 403}, false},
		{&gsa.DeviceRequestError{HTTPStatus: 403}, false},
		{appleservices.ErrDeviceIdentityRefreshRequired, true},
		{fmt.Errorf("wrapped: %w", &icloud.StorageError{HTTPStatus: 403}), false},
		{&icloud.DelegateError{HTTPStatus: 401}, true},
		{errDeviceSessionExpired, true},
		{&icloud.StorageError{HTTPStatus: 429}, false}, {&gsa.DeviceRequestError{HTTPStatus: 503}, false},
		{errVerificationRequired, false},
	} {
		gate := reconnectGate{}
		if gate.allow(test.err, "") {
			t.Fatal("reconnect without password")
		}
		if gate.allow(test.err, "synthetic") != test.allow {
			t.Fatal("wrong reconnect decision")
		}
		if test.allow && gate.allow(test.err, "synthetic") {
			t.Fatal("failed authentication would be repeated")
		}
	}
}

func TestNetworkFailureDuringPasswordFallbackDoesNotRequireOTP(t *testing.T) {
	gate := reconnectGate{}
	calls := 0
	begin := func() (maintainedLogin, error) { return nil, &icloud.StorageError{HTTPStatus: 401} }
	fresh := func() (maintainedLogin, error) {
		calls++
		if calls == 1 {
			return nil, fmt.Errorf("transport: %w", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("disconnected")})
		}
		return &fakeMaintainedLogin{account: "owner"}, nil
	}
	_, _, err := renewWithReconnect(begin, fresh, "owner", appleservices.DeviceRegistration{}, renewNormally, "fixture", &gate)
	if !transientLoginFailure(err) || gate.blocked {
		t.Fatal("network failure became an authentication block")
	}
	login, _, err := renewWithReconnect(begin, fresh, "owner", appleservices.DeviceRegistration{}, renewNormally, "fixture", &gate)
	if err != nil || login == nil || gate.blocked || calls != 2 {
		t.Fatal("network restoration did not recover session")
	}
}

func TestUnknownHandshakeFailureDoesNotReplayPassword(t *testing.T) {
	var gate reconnectGate
	var retry renewalRetry
	defer retry.stop()
	begin := func() (maintainedLogin, error) { return nil, &icloud.StorageError{HTTPStatus: 401} }
	attempts := 0
	fresh := func() (maintainedLogin, error) {
		attempts++
		return nil, errors.New("incomplete handshake")
	}
	for range 3 {
		_, _, err := renewWithReconnect(begin, fresh, "owner", appleservices.DeviceRegistration{}, renewNormally, "fixture", &gate)
		retry.afterFailure(err)
		if attempts != 1 || !gate.blocked || retry.channel() != nil || retry.onPushRestored() {
			t.Fatal("ambiguous response triggered another login")
		}
	}
}

func TestRejectedPasswordRemainsBlocked(t *testing.T) {
	var gate reconnectGate
	denied := &gsa.AuthenticationError{Code: -20101, ServerMessage: "private"}
	begin := func() (maintainedLogin, error) { return nil, &icloud.StorageError{HTTPStatus: 401} }
	fresh := func() (maintainedLogin, error) { return nil, errors.Join(denied, nil) }
	_, _, err := renewWithReconnect(begin, fresh, "owner", appleservices.DeviceRegistration{}, renewNormally, "fixture", &gate)
	if !gate.blocked || renewalDiagnostic(err) != "gsa http=0 code=-20101" {
		t.Fatal("explicit authentication rejection must stop retries and log only numeric codes")
	}
}

func TestReadbackFailureNeverReplaysPasswordOrRegistration(t *testing.T) {
	var gate reconnectGate
	session := &fakeMaintainedLogin{account: "owner", listErr: io.EOF}
	begin := func() (maintainedLogin, error) { return nil, &icloud.StorageError{HTTPStatus: 401} }
	calls := 0
	fresh := func() (maintainedLogin, error) { calls++; return session, nil }
	for _, mode := range []renewalMode{renewNormally, checkSessionOnly, renewNormally} {
		_, _, err := renewWithReconnect(begin, fresh, "owner", appleservices.DeviceRegistration{}, mode, "fixture", &gate)
		if err == nil || !gate.blocked || calls != 1 || session.registered != 1 || session.saved != 0 {
			t.Fatal("readback failure replayed authentication or registration")
		}
	}
}

func TestPendingRenewalResumesVerifiedCandidateWithoutAnotherPasswordLogin(t *testing.T) {
	gate := reconnectGate{}
	candidate := &fakeMaintainedLogin{account: "owner", challenge: true}
	freshCalls := 0
	fresh := func() (maintainedLogin, error) { freshCalls++; return candidate, nil }
	begin := func() (maintainedLogin, error) { return nil, &icloud.StorageError{HTTPStatus: 401} }
	_, _, err := renewWithReconnect(begin, fresh, "owner", appleservices.DeviceRegistration{}, renewNormally, "fixture", &gate)
	if !errors.Is(err, errVerificationRequired) || !gate.blocked || candidate.saved != 0 {
		t.Fatal("challenge not retained as unverified")
	}
	// Verification completes on the existing challenge. Adoption still needs
	// same-account identity, registration and a successful readback.
	candidate.challenge = false
	resume := func() (maintainedLogin, error) { return candidate, nil }
	got, _, err := renewWithReconnect(resume, fresh, "owner", appleservices.DeviceRegistration{}, adoptVerifiedLogin, "fixture", &gate)
	if err != nil || got != candidate || gate.blocked || freshCalls != 1 || candidate.saved != 1 || candidate.registered != 1 {
		t.Fatal("verified candidate was not adopted without restarting login")
	}
}

func TestTransientLoginFailureClassification(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{nil, false}, {context.Canceled, false}, {context.DeadlineExceeded, true}, {io.EOF, true},
		{&icloud.StorageError{Stage: "transport"}, true}, {&icloud.StorageError{Stage: "settings-transport"}, true},
		{&icloud.StorageError{Stage: "authentication"}, false}, {&icloud.StorageError{HTTPStatus: 403}, false},
		{&gsa.AuthenticationError{HTTPStatus: 503}, true}, {&gsa.AuthenticationError{Code: -22406}, true}, {&gsa.AuthenticationError{Code: -22421}, true}, {&gsa.AuthenticationError{Code: -20101}, false},
		{&gsa.DeviceRequestError{HTTPStatus: 429}, false}, {&gsa.DeviceRequestError{Transport: true}, true},
		{&icloud.DelegateError{Transport: true}, true}, {&icloud.DelegateError{Stage: "mobileme delegate refused status=1"}, true}, {errVerificationRequired, false},
		{errors.New("different account"), false},
	} {
		if transientLoginFailure(tc.err) != tc.want {
			t.Fatalf("classification mismatch for %T", tc.err)
		}
	}
}

func TestRenewalRetryIsInactiveUntilFailureAndStopsAfterRecovery(t *testing.T) {
	var retry renewalRetry
	defer retry.stop()
	if retry.channel() != nil {
		t.Fatal("healthy session has a retry timer")
	}
	for _, want := range renewalRetryDelays {
		retry.afterFailure(io.EOF)
		if retry.delay != want || retry.channel() == nil {
			t.Fatal("incorrect retry backoff")
		}
	}
	retry.afterFailure(io.EOF)
	if retry.channel() != nil {
		t.Fatal("long outage kept polling after bounded retries")
	}
	retry.stop()
	if retry.channel() != nil || retry.delay != 0 || retry.onPushRestored() {
		t.Fatal("recovery retained timer")
	}
}

func TestPushRecoveryOnlyExpeditesInterruptedTransportOnce(t *testing.T) {
	for _, failure := range []error{
		&gsa.DeviceRequestError{HTTPStatus: 403}, &icloud.StorageError{HTTPStatus: 429},
		&icloud.DelegateError{HTTPStatus: 503}, &gsa.AuthenticationError{Code: -20755},
		errVerificationRequired, errors.New("invalid response"),
	} {
		var retry renewalRetry
		retry.afterFailure(failure)
		if retry.onPushRestored() {
			t.Fatalf("push bypassed a rejection or service failure: %T", failure)
		}
		retry.stop()
	}
	var retry renewalRetry
	defer retry.stop()
	retry.afterFailure(io.EOF)
	if !retry.onPushRestored() || retry.channel() != nil {
		t.Fatal("push recovery did not replace the pending timer")
	}
	retry.afterFailure(io.EOF)
	if retry.onPushRestored() || retry.channel() == nil {
		t.Fatal("flapping push connection repeatedly expedited the same failure")
	}
}

func TestOutageThenPushThenSessionRejection(t *testing.T) {
	for _, deviceOnly := range []bool{false, true} {
		var gate reconnectGate
		var retry renewalRetry
		session := &quotaCheckedLogin{fakeMaintainedLogin: fakeMaintainedLogin{account: "owner", listErr: &gsa.DeviceRequestError{Transport: true}}}
		passwords, reads := 0, 0
		begin := func() (maintainedLogin, error) { reads++; return session, nil }
		fresh := func() (maintainedLogin, error) { passwords++; return nil, &gsa.AuthenticationError{Code: -20755} }
		run := func(mode renewalMode) error {
			_, _, err := renewWithReconnect(begin, fresh, "owner", appleservices.DeviceRegistration{}, mode, "fixture", &gate)
			retry.afterFailure(err)
			return err
		}
		// Two maintenance intervals without a working network, then push comes back.
		for range 2 {
			retry.stop()
			run(renewNormally)
			for range len(renewalRetryDelays) {
				if retry.channel() == nil {
					t.Fatal("interrupted check was not retried")
				}
				run(checkSessionOnly)
			}
			if retry.channel() != nil || passwords != 0 {
				t.Fatal("outage caused unbounded polling or a password login")
			}
		}
		if !retry.onPushRestored() {
			t.Fatal("missed recovery after a long outage")
		}
		session.listErr = &gsa.DeviceRequestError{HTTPStatus: 401}
		if !deviceOnly {
			session.quotaErr = &icloud.StorageError{HTTPStatus: 401}
		}
		err := run(checkSessionOnly)
		wantReads := 2*(1+len(renewalRetryDelays)) + 1
		if err == nil || errors.Is(err, errDeviceSessionExpired) != deviceOnly || reads != wantReads || passwords != 0 || session.registered != 0 || retry.onPushRestored() || retry.channel() != nil {
			t.Fatal("push recovery initiated a login, scheduled a replay or lost the session state")
		}
		err = run(renewNormally)
		if accountTerminalState(err) != "account_inactive" || passwords != 1 || !gate.blocked || retry.channel() != nil {
			t.Fatal("regular renewal failed to stop on an explicit account restriction")
		}
		run(renewNormally)
		if passwords != 1 || !gate.blocked {
			t.Fatal("partial iCloud access cleared a rejection")
		}
		retry.stop()
	}
}

func TestRestrictedDeviceResponseStopsBeforePasswordOrStorage(t *testing.T) {
	session := &quotaCheckedLogin{fakeMaintainedLogin: fakeMaintainedLogin{account: "owner", listErr: &gsa.DeviceRequestError{HTTPStatus: 401, Code: -20755}}}
	begin := func() (maintainedLogin, error) { return session, nil }
	fresh := func() (maintainedLogin, error) { t.Fatal("replayed restricted account"); return nil, nil }
	_, _, err := renewWithReconnect(begin, fresh, "owner", appleservices.DeviceRegistration{}, renewNormally, "fixture", &reconnectGate{})
	if accountTerminalState(err) != "account_inactive" || session.saved != 0 || session.quotaCalls != 0 {
		t.Fatal("device restriction was treated as an expired session")
	}
}

func TestStartupReusesSavedSessionChecks(t *testing.T) {
	session := &quotaCheckedLogin{fakeMaintainedLogin: fakeMaintainedLogin{account: "owner"}}
	got, check, err := resumeWithReconnect(context.Background(),
		func() (*quotaCheckedLogin, error) { return session, nil },
		func() (*quotaCheckedLogin, error) { t.Fatal("replayed login"); return nil, nil },
		"fixture", &reconnectGate{})
	if err != nil || got != session || check == nil || len(check.devices) != 1 || check.deviceErr != nil || session.listCalls != 1 || session.quotaCalls != 1 || session.registered != 0 {
		t.Fatal("saved login did not retain the verified device list")
	}
}

func TestExpiredSessionReconnectsOnceAndAdoptsOnlyVerifiedAccount(t *testing.T) {
	for _, test := range []struct {
		name    string
		fresh   fakeMaintainedLogin
		success bool
	}{
		{"accepted", fakeMaintainedLogin{account: "owner"}, true},
		{"challenge", fakeMaintainedLogin{account: "owner", challenge: true}, false},
		{"different-account", fakeMaintainedLogin{account: "other"}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			gate := reconnectGate{}
			begin := func() (maintainedLogin, error) {
				return &fakeMaintainedLogin{account: "owner", listErr: &gsa.DeviceRequestError{HTTPStatus: 401}}, nil
			}
			fresh := func() (maintainedLogin, error) { calls++; return &test.fresh, nil }
			got, _, err := renewWithReconnect(begin, fresh, "owner", appleservices.DeviceRegistration{}, renewNormally, "synthetic", &gate)
			if (err == nil) != test.success || calls != 1 {
				t.Fatal("expired-session fallback did not run exactly once")
			}
			if test.success && (got != &test.fresh || test.fresh.saved != 1 || gate.blocked) {
				t.Fatal("verified reconnect not adopted")
			}
			if !test.success {
				if got != nil || test.fresh.saved != 0 || !gate.blocked {
					t.Fatal("unsafe reconnect was adopted")
				}
				renewWithReconnect(begin, fresh, "owner", appleservices.DeviceRegistration{}, renewNormally, "synthetic", &gate)
				if calls != 1 {
					t.Fatal("rejected credentials or 2FA were retried automatically")
				}
			}
		})
	}
}

type automaticRenewalLogin struct {
	fakeMaintainedLogin
	verificationErr error
}

func (l *automaticRenewalLogin) CompleteLocalTwoFactor(code func() (string, error)) (bool, error) {
	if _, err := code(); err != nil {
		return true, err
	}
	if l.verificationErr != nil {
		return true, l.verificationErr
	}
	l.challenge = false
	return true, nil
}

type sequenceDeviceLogin struct {
	quotaCheckedLogin
	listErrs []error
}

func (l *sequenceDeviceLogin) AccountDevices() ([]appleservices.AccountDevice, error) {
	index := l.listCalls
	l.listCalls++
	var err error
	if index < len(l.listErrs) {
		err = l.listErrs[index]
	} else {
		err = l.listErr
	}
	if err != nil {
		return nil, err
	}
	return []appleservices.AccountDevice{{Name: "test-installation"}}, nil
}

func TestIsolatedDeviceRefusalRecoversWithoutPassword(t *testing.T) {
	session := &sequenceDeviceLogin{
		quotaCheckedLogin: quotaCheckedLogin{fakeMaintainedLogin: fakeMaintainedLogin{account: "owner"}},
		listErrs:          []error{&gsa.DeviceRequestError{HTTPStatus: 401}, nil},
	}
	var gate reconnectGate
	got, checked, err := resumeWithReconnect(context.Background(),
		func() (*sequenceDeviceLogin, error) { return session, nil },
		func() (*sequenceDeviceLogin, error) { t.Fatal("isolated refusal caused startup login"); return nil, nil },
		"fixture", &gate)
	if err != nil || got != session || checked == nil || checked.quota == nil || checked.deviceErr != nil || len(checked.devices) != 1 || session.listCalls != 2 || gate.deviceRefused || gate.blocked {
		t.Fatal("startup did not confirm and recover from isolated device refusal without password")
	}
	renewalSession := &sequenceDeviceLogin{
		quotaCheckedLogin: quotaCheckedLogin{fakeMaintainedLogin: fakeMaintainedLogin{account: "owner"}},
		listErrs:          []error{nil, &gsa.DeviceRequestError{HTTPStatus: 401}, nil},
	}
	begin := func() (maintainedLogin, error) { return renewalSession, nil }
	fresh := func() (maintainedLogin, error) { t.Fatal("isolated renewal refusal triggered a login"); return nil, nil }
	for range 2 {
		gotLogin, devices, err := renewWithReconnect(begin, fresh, "owner", appleservices.DeviceRegistration{}, renewNormally, "fixture", &gate)
		if err != nil || gotLogin != renewalSession || len(devices) != 1 || gate.deviceRefused || gate.blocked {
			t.Fatalf("isolated renewal refusal did not recover without password: err=%v devs=%d gate=%+v", err, len(devices), gate)
		}
	}
	if renewalSession.listCalls != 3 {
		t.Fatalf("expected 1 normal read + 2 reads for isolated refusal confirmation, got %d", renewalSession.listCalls)
	}
}

func TestRenewalConfirmFailureHandlesTransportAndRestrictionWithoutPassword(t *testing.T) {
	t.Run("transient-confirm-failure-skips-password-login", func(t *testing.T) {
		session := &sequenceDeviceLogin{
			quotaCheckedLogin: quotaCheckedLogin{fakeMaintainedLogin: fakeMaintainedLogin{account: "owner"}},
			listErrs:          []error{&gsa.DeviceRequestError{HTTPStatus: 401}, &gsa.DeviceRequestError{Transport: true}},
		}
		var gate reconnectGate
		_, _, err := renewWithReconnect(
			func() (maintainedLogin, error) { return session, nil },
			func() (maintainedLogin, error) { t.Fatal("unconfirmed refusal triggered login"); return nil, nil },
			"owner", appleservices.DeviceRegistration{}, renewNormally, "fixture", &gate)
		if !transientLoginFailure(err) || session.listCalls != 2 || gate.blocked || gate.deviceRefused {
			t.Fatalf("transient renewal confirmation did not preserve safe state: err=%v calls=%d gate=%+v", err, session.listCalls, gate)
		}
	})

	t.Run("restricted-confirm-response-stops-without-password-login", func(t *testing.T) {
		restricted := &gsa.DeviceRequestError{HTTPStatus: 401, Code: -20755}
		session := &sequenceDeviceLogin{
			quotaCheckedLogin: quotaCheckedLogin{fakeMaintainedLogin: fakeMaintainedLogin{account: "owner"}},
			listErrs:          []error{&gsa.DeviceRequestError{HTTPStatus: 401}, restricted},
		}
		var gate reconnectGate
		_, _, err := renewWithReconnect(
			func() (maintainedLogin, error) { return session, nil },
			func() (maintainedLogin, error) { t.Fatal("restricted account triggered login"); return nil, nil },
			"owner", appleservices.DeviceRegistration{}, renewNormally, "fixture", &gate)
		if !errors.Is(err, restricted) || accountTerminalState(err) != "account_inactive" || session.listCalls != 2 {
			t.Fatalf("restricted confirmation was not surfaced terminally: err=%v calls=%d", err, session.listCalls)
		}
	})
}

func TestDefaultQuotaRefusalDoesNotAuthorizePasswordLogin(t *testing.T) {
	var gate reconnectGate
	session := &quotaCheckedLogin{fakeMaintainedLogin: fakeMaintainedLogin{account: "owner"},
		quotaErr: &icloud.StorageError{HTTPStatus: 401, Stage: "quota-default"}}
	calls := 0
	begin := func() (maintainedLogin, error) { return session, nil }
	fresh := func() (maintainedLogin, error) { calls++; return nil, &gsa.AuthenticationError{Code: -20755} }
	for range 3 {
		_, _, err := renewWithReconnect(begin, fresh, "owner", appleservices.DeviceRegistration{}, renewNormally, "fixture", &gate)
		if err == nil || calls != 0 || gate.blocked || renewalDiagnostic(err) != "storage default_quota http=401" {
			t.Fatal("fallback quota URL prompted password login or hid the failed read")
		}
	}
	session.listErr = &gsa.DeviceRequestError{HTTPStatus: 401}
	_, _, err := renewWithReconnect(begin, fresh, "owner", appleservices.DeviceRegistration{}, renewNormally, "fixture", &gate)
	if calls != 1 || accountTerminalState(err) != "account_inactive" || !gate.blocked {
		t.Fatal("independent device rejection lost or restriction ignored")
	}
}

func TestDeviceExpirationAutomaticallyVerifiesBeforeAdoptingRenewal(t *testing.T) {
	for _, rejected := range []bool{false, true} {
		t.Run(fmt.Sprintf("rejected=%t", rejected), func(t *testing.T) {
			old := &quotaCheckedLogin{fakeMaintainedLogin: fakeMaintainedLogin{
				account: "owner", listErr: &gsa.DeviceRequestError{HTTPStatus: 401},
			}}
			candidate := &automaticRenewalLogin{fakeMaintainedLogin: fakeMaintainedLogin{account: "owner", challenge: true}}
			if rejected {
				candidate.verificationErr = errors.New("local verification rejected")
			}
			passwordLogins, generated := 0, 0
			begin := func() (maintainedLogin, error) { return old, nil }
			fresh := func() (maintainedLogin, error) {
				passwordLogins++
				method := renewalVerificationMethod("sms", true)
				completeLocalVerification(method, true, candidate, func() (string, error) {
					generated++
					return "123456", nil
				})
				return candidate, nil
			}
			gate := reconnectGate{}
			got, devices, err := renewWithReconnect(begin, fresh, "owner", appleservices.DeviceRegistration{}, renewNormally, "fixture", &gate)
			if old.listCalls != 2 || passwordLogins != 1 || generated != 1 {
				t.Fatalf("expired device identity did not confirm and trigger automatic verification: listCalls=%d logins=%d codes=%d", old.listCalls, passwordLogins, generated)
			}
			if rejected {
				if !errors.Is(err, errVerificationRequired) || got != nil || candidate.saved != 0 {
					t.Fatal("rejected verification was adopted")
				}
				renewWithReconnect(begin, fresh, "owner", appleservices.DeviceRegistration{}, renewNormally, "fixture", &gate)
				if passwordLogins != 1 || generated != 1 {
					t.Fatal("rejected verification was automatically replayed")
				}
			} else if err != nil || got != candidate || len(devices) == 0 || candidate.saved != 1 || candidate.registered != 1 {
				t.Fatal("automatically verified renewal did not complete registration and checkpoint")
			}
		})
	}
}

func TestStartupResumeAutomaticallyReauthenticatesExpiredDeviceSession(t *testing.T) {
	ctx := context.Background()

	t.Run("saved-password-upgrades-expired-device-session-immediately", func(t *testing.T) {
		for _, tc := range []struct {
			name          string
			deviceErr     error
			wantListCalls int
		}{
			{"confirmed-401", &gsa.DeviceRequestError{HTTPStatus: 401}, 2},
			{"missing-device-credential", appleservices.ErrDeviceIdentityRefreshRequired, 1},
		} {
			t.Run(tc.name, func(t *testing.T) {
				resumed := &quotaCheckedLogin{fakeMaintainedLogin: fakeMaintainedLogin{
					account: "owner", listErr: tc.deviceErr,
				}}
				freshCandidate := &quotaCheckedLogin{fakeMaintainedLogin: fakeMaintainedLogin{
					account: "owner", challenge: true,
				}}
				freshCalls, localCodes := 0, 0
				var gate reconnectGate
				got, check, err := resumeWithReconnect(ctx,
					func() (*quotaCheckedLogin, error) { return resumed, nil },
					func() (*quotaCheckedLogin, error) {
						freshCalls++
						localCodes++
						freshCandidate.challenge = false
						return freshCandidate, nil
					},
					"saved-secret", &gate)
				if err != nil || check != nil || got != freshCandidate || freshCalls != 1 || localCodes != 1 || resumed.listCalls != tc.wantListCalls {
					t.Fatalf("startup resume did not auto-relogin expired device session (%v): err=%v stillResumed=%t freshCalls=%d listCalls=%d", tc.deviceErr, err, check != nil, freshCalls, resumed.listCalls)
				}
			})
		}
	})

	t.Run("transient-confirm-failure-skips-password-login", func(t *testing.T) {
		resumed := &sequenceDeviceLogin{
			quotaCheckedLogin: quotaCheckedLogin{fakeMaintainedLogin: fakeMaintainedLogin{account: "owner"}},
			listErrs:          []error{&gsa.DeviceRequestError{HTTPStatus: 401}, &gsa.DeviceRequestError{Transport: true}},
		}
		var gate reconnectGate
		got, check, err := resumeWithReconnect(ctx,
			func() (*sequenceDeviceLogin, error) { return resumed, nil },
			func() (*sequenceDeviceLogin, error) { t.Fatal("unconfirmed refusal triggered login"); return nil, nil },
			"saved-secret", &gate)
		if err != nil || check == nil || got != resumed || resumed.listCalls != 2 || deviceAuthenticationExpired(check.deviceErr) || gate.blocked {
			t.Fatalf("transient confirmation check did not preserve iCloud session without login: err=%v check=%+v blocked=%t", err, check, gate.blocked)
		}
	})

	t.Run("restricted-confirm-response-stops-without-password-login", func(t *testing.T) {
		restricted := &gsa.DeviceRequestError{HTTPStatus: 401, Code: -20755}
		resumed := &sequenceDeviceLogin{
			quotaCheckedLogin: quotaCheckedLogin{fakeMaintainedLogin: fakeMaintainedLogin{account: "owner"}},
			listErrs:          []error{&gsa.DeviceRequestError{HTTPStatus: 401}, restricted},
		}
		var gate reconnectGate
		got, check, err := resumeWithReconnect(ctx,
			func() (*sequenceDeviceLogin, error) { return resumed, nil },
			func() (*sequenceDeviceLogin, error) { t.Fatal("restricted account triggered login"); return nil, nil },
			"saved-secret", &gate)
		if got != nil || check != nil || !errors.Is(err, restricted) || accountTerminalState(err) != "account_inactive" {
			t.Fatalf("restricted confirmation response was not returned terminally: err=%v", err)
		}
	})

	t.Run("passwordless-retains-valid-icloud-session", func(t *testing.T) {
		resumed := &quotaCheckedLogin{fakeMaintainedLogin: fakeMaintainedLogin{
			account: "owner", listErr: &gsa.DeviceRequestError{HTTPStatus: 401},
		}}
		freshCalls := 0
		var gate reconnectGate
		got, check, err := resumeWithReconnect(ctx,
			func() (*quotaCheckedLogin, error) { return resumed, nil },
			func() (*quotaCheckedLogin, error) { freshCalls++; return nil, nil },
			"", &gate)
		if err != nil || check == nil || !deviceAuthenticationExpired(check.deviceErr) || got != resumed || freshCalls != 0 || !gate.deviceRefused {
			t.Fatalf("passwordless startup lost valid iCloud session: err=%v stillResumed=%t freshCalls=%d", err, check != nil, freshCalls)
		}
	})

	t.Run("unverified-2fa-retains-valid-icloud-session-without-loop", func(t *testing.T) {
		resumed := &quotaCheckedLogin{fakeMaintainedLogin: fakeMaintainedLogin{
			account: "owner", listErr: &gsa.DeviceRequestError{HTTPStatus: 401},
		}}
		challenged := &quotaCheckedLogin{fakeMaintainedLogin: fakeMaintainedLogin{
			account: "owner", challenge: true,
		}}
		var gate reconnectGate
		got, check, err := resumeWithReconnect(ctx,
			func() (*quotaCheckedLogin, error) { return resumed, nil },
			func() (*quotaCheckedLogin, error) { return challenged, nil },
			"saved-secret", &gate)
		if err != nil || check == nil || got != resumed || !gate.blocked || !gate.deviceRefused {
			t.Fatalf("unverified startup fallback broke valid iCloud session or left gate open: err=%v stillResumed=%t blocked=%t", err, check != nil, gate.blocked)
		}
	})

	t.Run("transient-login-failure-retains-valid-icloud-and-unblocks-retry", func(t *testing.T) {
		resumed := &quotaCheckedLogin{fakeMaintainedLogin: fakeMaintainedLogin{
			account: "owner", listErr: &gsa.DeviceRequestError{HTTPStatus: 401},
		}}
		var gate reconnectGate
		got, check, err := resumeWithReconnect(ctx,
			func() (*quotaCheckedLogin, error) { return resumed, nil },
			func() (*quotaCheckedLogin, error) {
				return nil, &gsa.AuthenticationError{HTTPStatus: 503}
			},
			"saved-secret", &gate)
		if err != nil || check == nil || got != resumed || gate.blocked || !gate.deviceRefused {
			t.Fatalf("transient startup fallback broke valid iCloud session or blocked retry: err=%v stillResumed=%t blocked=%t", err, check != nil, gate.blocked)
		}
	})
}

func TestAccountTerminalStateClassifiesInactiveDisabledAndLocked(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{nil, ""},
		{errors.New("network timeout"), ""},
		{&gsa.AuthenticationError{Code: -20101}, ""},
		{&gsa.AuthenticationError{HTTPStatus: 503}, ""},
		{&gsa.AuthenticationError{Code: -20755}, "account_inactive"},
		{fmt.Errorf("wrapped: %w", &gsa.AuthenticationError{Code: -20970}), "account_disabled"},
		{&gsa.AuthenticationError{Code: -20209}, "account_locked"},
	} {
		if got := accountTerminalState(tc.err); got != tc.want {
			t.Fatalf("accountTerminalState(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
}

func TestRestrictionOverridesValidStorageDuringResume(t *testing.T) {
	for _, code := range []int64{-20755, -20970, -20209} {
		rejection := &gsa.AuthenticationError{Code: code, ServerMessage: "private"}
		saved := &quotaCheckedLogin{fakeMaintainedLogin: fakeMaintainedLogin{
			account: "owner", listErr: appleservices.ErrDeviceIdentityRefreshRequired,
		}}
		var gate reconnectGate
		got, resumed, err := resumeWithReconnect(context.Background(),
			func() (*quotaCheckedLogin, error) { return saved, nil },
			func() (*quotaCheckedLogin, error) { return nil, fmt.Errorf("authentication: %w", rejection) },
			"fixture", &gate)
		if got != nil || resumed != nil || !errors.Is(err, rejection) || !gate.blocked {
			t.Fatal("a restricted account was resumed or scheduled for retry")
		}
	}
}

func TestInterruptedRenewalThenInactiveAccount(t *testing.T) {
	var gate reconnectGate
	var calls int
	rejected := &gsa.AuthenticationError{Code: -20755, ServerMessage: "private"}
	fresh := func() (maintainedLogin, error) { calls++; return nil, rejected }
	failure := &gsa.DeviceRequestError{Transport: true}
	begin := func() (maintainedLogin, error) { return nil, failure }
	_, _, err := renewWithReconnect(begin, fresh, "owner", appleservices.DeviceRegistration{}, renewNormally, "fixture", &gate)
	if !transientLoginFailure(err) || calls != 0 || gate.fallbackReason != "" {
		t.Fatal("interrupted transport triggered password authentication")
	}
	failure = &gsa.DeviceRequestError{HTTPStatus: 401}
	_, _, err = renewWithReconnect(begin, fresh, "owner", appleservices.DeviceRegistration{}, renewNormally, "fixture", &gate)
	if accountTerminalState(err) != "account_inactive" || calls != 1 || gate.fallbackReason != "devices http=401 code=0" || !gate.blocked {
		t.Fatal("lost the explicit authentication failure or its trigger")
	}
	if gate.allow(failure, "fixture") || (&reconnectGate{}).allow(errors.Join(failure, rejected), "fixture") {
		t.Fatal("a terminal rejection permitted another automatic attempt")
	}
}

func TestWorkerShutdownPreservesRestrictionAndClearsLiveFlags(t *testing.T) {
	for _, test := range []struct {
		state string
		err   error
		want  string
	}{
		{"signing_in", &gsa.AuthenticationError{Code: -20755}, "account_inactive"},
		{"account_inactive", nil, "account_inactive"},
		{"account_locked", io.EOF, "account_locked"},
		{"account_disabled", nil, "account_disabled"},
		{"online", nil, "stopped"},
		{"signing_in", io.EOF, "failed"},
		{"verification_required", nil, "verification_required"},
	} {
		st := runtimeStatus{State: test.state, Running: true, PushConnected: true, Authenticated: true, VerificationRequired: true}
		st.finish(test.err)
		if st.State != test.want || st.Running || st.Authenticated || st.PushConnected || st.VerificationRequired != (test.want == "verification_required") {
			t.Errorf("shutdown from %q produced invalid state %q", test.state, st.State)
		}
	}
}

func TestFirstRenewalDelayStaggersNumberedAccountsWithoutOverlap(t *testing.T) {
	if got := firstRenewalDelay(5*time.Minute, "state/accounts/01-account", "adsid-1"); got != 5*time.Minute {
		t.Fatalf("short interval was altered: %v", got)
	}
	interval := 2 * time.Hour
	dirs := []string{
		"state/accounts/01-account", "state/accounts/02-account", "state/accounts/03-account",
		"state/accounts/04-account", "state/accounts/05-account", "state/accounts/06-account",
		"state/accounts/09-account",
	}
	delays := make([]time.Duration, len(dirs))
	for i, dir := range dirs {
		d := firstRenewalDelay(interval, dir, fmt.Sprintf("adsid-%d", i+1))
		if d < time.Hour || d > interval {
			t.Fatalf("delay out of bounds for %s: %v", dir, d)
		}
		if again := firstRenewalDelay(interval, dir, fmt.Sprintf("adsid-%d", i+1)); again != d {
			t.Fatalf("delay not deterministic for %s: %v != %v", dir, again, d)
		}
		delays[i] = d
	}
	for i := range delays {
		for j := i + 1; j < len(delays); j++ {
			diff := delays[i] - delays[j]
			if diff < 0 {
				diff = -diff
			}
			if diff < 4*time.Minute {
				t.Fatalf("accounts %s (%v) and %s (%v) renewed too close together (%v)", dirs[i], delays[i], dirs[j], delays[j], diff)
			}
		}
	}
	unnumbered := firstRenewalDelay(interval, "state/custom", "adsid-custom")
	if unnumbered < time.Hour || unnumbered > interval {
		t.Fatalf("unnumbered fallback delay out of bounds: %v", unnumbered)
	}
}

func TestPostPushRecoveryStaggersAndAllowsFinishingInterruptedRenewal(t *testing.T) {
	// Even when workers restore APS at staggered wall-clock times (like 04 at
	// 09:41:05Z and 01 at 09:42:06Z), wall-clock slotting keeps all scheduled
	// recovery times at least 20s apart so GSA logins never collide.
	baseTime := time.Date(2026, 12, 15, 9, 41, 0, 0, time.UTC)
	entries := []struct {
		dir       string
		adsid     string
		restoreAt time.Time
	}{
		{"state/accounts/01-account", "adsid-1", baseTime.Add(66 * time.Second)},
		{"state/accounts/02-account", "adsid-2", baseTime.Add(0 * time.Second)},
		{"state/accounts/03-account", "adsid-3", baseTime.Add(13 * time.Second)},
		{"state/accounts/04-account", "adsid-4", baseTime.Add(5 * time.Second)},
		{"state/accounts/05-account", "adsid-5", baseTime.Add(12 * time.Second)},
		{"state/accounts/06-account", "adsid-6", baseTime.Add(2 * time.Second)},
		{"state/accounts/09-account", "adsid-9", baseTime.Add(3 * time.Second)},
	}
	fireTimes := make([]time.Time, len(entries))
	for i, e := range entries {
		d := postPushRecoveryDelayAt(e.restoreAt, e.dir, e.adsid)
		if d < 5*time.Second || d > 4*time.Minute+5*time.Second {
			t.Fatalf("postPushRecoveryDelayAt(%s) = %v out of bounds", e.dir, d)
		}
		fireTimes[i] = e.restoreAt.Add(d)
	}
	for i := range fireTimes {
		for j := i + 1; j < len(fireTimes); j++ {
			diff := fireTimes[i].Sub(fireTimes[j])
			if diff < 0 {
				diff = -diff
			}
			// Modulo 240s cycle separation must also stay >= 15s.
			modDiff := diff % (240 * time.Second)
			if modDiff > 120*time.Second {
				modDiff = 240*time.Second - modDiff
			}
			if modDiff < 15*time.Second {
				t.Fatalf("post-push fire times too close: %s=%v %s=%v (modDiff=%v)", entries[i].dir, fireTimes[i], entries[j].dir, fireTimes[j], modDiff)
			}
		}
	}

	// Simulate a long outage that exhausts all bounded retries before push returns.
	var retry renewalRetry
	defer retry.stop()
	for range len(renewalRetryDelays) + 1 {
		retry.afterFailure(io.EOF)
	}
	if retry.channel() != nil {
		t.Fatal("expected retry timer to stop after exhausting bounded retries")
	}
	if !retry.schedulePostPush(15 * time.Second) {
		t.Fatal("schedulePostPush did not arm recovery after long outage")
	}
	if retry.channel() == nil || retry.delay != 0 {
		t.Fatalf("schedulePostPush did not reset backoff or arm timer: delay=%v chan=%v", retry.delay, retry.channel())
	}
	// A brief transport error right after push reconnect must get fresh short retries,
	// while flapping push cannot re-arm on the same failure cycle.
	retry.afterFailure(io.EOF)
	if retry.channel() == nil || retry.delay != 30*time.Second {
		t.Fatalf("post-push transient error did not get fresh 30s retry: delay=%v", retry.delay)
	}
	if retry.schedulePostPush(15 * time.Second) {
		t.Fatal("flapping push re-armed recovery in same failure cycle")
	}

	// Decision matrix for finishing interrupted renewal after network recovers.
	cases := []struct {
		name     string
		ok       bool
		stage    string
		state    string
		verify   bool
		blocked  bool
		password string
		want     bool
	}{
		{"device-expired-with-password", true, "device_identity_refresh_required", "device_identity_refresh_required", false, false, "pw", true},
		{"full-session-expired-with-password", false, "", "reconnect_required", false, false, "pw", true},
		{"already-online", true, "", "online", false, false, "pw", false},
		{"still-transport-failing", false, "", "refresh_failed", false, false, "pw", false},
		{"missing-password", true, "device_identity_refresh_required", "device_identity_refresh_required", false, false, "", false},
		{"blocked-gate", true, "device_identity_refresh_required", "device_identity_refresh_required", false, true, "pw", false},
		{"verification-required", true, "device_identity_refresh_required", "device_identity_refresh_required", true, false, "pw", false},
		{"account-locked", false, "", "account_locked", false, false, "pw", false},
		{"account-disabled", false, "", "account_disabled", false, false, "pw", false},
	}
	for _, tc := range cases {
		if got := shouldFinishInterruptedRenewal(tc.ok, tc.stage, tc.state, tc.verify, tc.blocked, tc.password); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestTransientGSARateLimitAllowsCalmRetryWithoutPermanentBlock(t *testing.T) {
	rateErr := &gsa.AuthenticationError{Code: -22406}
	var gate reconnectGate
	var retry renewalRetry
	defer retry.stop()

	begin := func() (maintainedLogin, error) {
		return &fakeMaintainedLogin{account: "owner", listErr: &gsa.DeviceRequestError{HTTPStatus: 401}}, nil
	}
	calls := 0
	fresh := func() (maintainedLogin, error) {
		calls++
		if calls == 1 {
			return nil, rateErr
		}
		return &fakeMaintainedLogin{account: "owner"}, nil
	}

	_, _, err := renewWithReconnect(begin, fresh, "owner", appleservices.DeviceRegistration{}, renewNormally, "fixture", &gate)
	if !errors.Is(err, rateErr) || gate.blocked {
		t.Fatalf("GSA -22406 permanently blocked reconnectGate: err=%v blocked=%v", err, gate.blocked)
	}
	retry.afterFailure(err)
	if retry.channel() == nil || retry.delay != 2*time.Minute || retry.onPushRestored() {
		t.Fatalf("GSA -22406 did not schedule initial calm 2m retry: delay=%v chan=%v", retry.delay, retry.channel())
	}
	// A second consecutive -22406 backs off calmly to 10m, then stops instead of looping.
	retry.afterFailure(rateErr)
	if retry.channel() == nil || retry.delay != 10*time.Minute || retry.onPushRestored() {
		t.Fatalf("second GSA -22406 did not back off to 10m: delay=%v chan=%v", retry.delay, retry.channel())
	}
	retry.afterFailure(rateErr)
	if retry.channel() != nil {
		t.Fatal("consecutive GSA -22406 kept scheduling retries after 10m cooldown")
	}

	// Next renewal recovers cleanly once Apple cools down.
	got, devices, err := renewWithReconnect(begin, fresh, "owner", appleservices.DeviceRegistration{}, renewNormally, "fixture", &gate)
	if err != nil || got == nil || len(devices) != 1 || gate.blocked || calls != 2 {
		t.Fatalf("did not recover after GSA -22406 cooldown: err=%v devs=%d blocked=%v calls=%d", err, len(devices), gate.blocked, calls)
	}
}

func TestFreshRenewalRetriesPostRegistrationDevice401WithoutReplayingLogin(t *testing.T) {
	savedDelays := postRegisterReadbackDelays
	postRegisterReadbackDelays = []time.Duration{0, 0, 0}
	defer func() { postRegisterReadbackDelays = savedDelays }()

	t.Run("recovers-after-transient-401-propagation-lag", func(t *testing.T) {
		var gate reconnectGate
		begin := func() (maintainedLogin, error) {
			return &fakeMaintainedLogin{account: "owner", listErr: &gsa.DeviceRequestError{HTTPStatus: 401}}, nil
		}
		candidate := &sequenceDeviceLogin{
			quotaCheckedLogin: quotaCheckedLogin{fakeMaintainedLogin: fakeMaintainedLogin{account: "owner"}},
			listErrs: []error{
				&gsa.DeviceRequestError{HTTPStatus: 401},
				&gsa.DeviceRequestError{HTTPStatus: 401},
				nil,
			},
		}
		freshCalls := 0
		fresh := func() (maintainedLogin, error) {
			freshCalls++
			return candidate, nil
		}
		got, devices, err := renewWithReconnect(begin, fresh, "owner", appleservices.DeviceRegistration{}, renewNormally, "fixture", &gate)
		if err != nil || got != candidate || len(devices) != 1 || freshCalls != 1 || candidate.registered != 1 || candidate.saved != 1 || candidate.listCalls != 3 || gate.blocked {
			t.Fatalf("post-registration 401 lag did not recover cleanly: err=%v devs=%d fresh=%d reg=%d saved=%d lists=%d blocked=%v",
				err, len(devices), freshCalls, candidate.registered, candidate.saved, candidate.listCalls, gate.blocked)
		}
	})

	t.Run("stops-on-terminal-restriction-without-retrying", func(t *testing.T) {
		var gate reconnectGate
		begin := func() (maintainedLogin, error) {
			return &fakeMaintainedLogin{account: "owner", listErr: &gsa.DeviceRequestError{HTTPStatus: 401}}, nil
		}
		restricted := &gsa.DeviceRequestError{HTTPStatus: 401, Code: -20755}
		candidate := &sequenceDeviceLogin{
			quotaCheckedLogin: quotaCheckedLogin{fakeMaintainedLogin: fakeMaintainedLogin{account: "owner"}},
			listErrs:          []error{restricted},
		}
		freshCalls := 0
		fresh := func() (maintainedLogin, error) {
			freshCalls++
			return candidate, nil
		}
		_, _, err := renewWithReconnect(begin, fresh, "owner", appleservices.DeviceRegistration{}, renewNormally, "fixture", &gate)
		if !errors.Is(err, restricted) || freshCalls != 1 || candidate.registered != 1 || candidate.saved != 0 || candidate.listCalls != 1 || !gate.blocked {
			t.Fatalf("terminal restriction on fresh readback was retried or saved: err=%v fresh=%d reg=%d saved=%d lists=%d blocked=%v",
				err, freshCalls, candidate.registered, candidate.saved, candidate.listCalls, gate.blocked)
		}
	})
}

func TestStartupTransientFallbackSchedulesRecoveryWithoutRetryingRejections(t *testing.T) {
	for _, tc := range []struct {
		name        string
		freshErr    error
		wantRecover bool
		wantDelay   time.Duration
	}{
		{"gsa-rate-limit-22406", &gsa.AuthenticationError{Code: -22406}, true, 2 * time.Minute},
		{"transport-eof", io.EOF, true, 30 * time.Second},
		{"wrong-password-20101", &gsa.AuthenticationError{Code: -20101}, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gate reconnectGate
			resumed := &quotaCheckedLogin{fakeMaintainedLogin: fakeMaintainedLogin{
				account: "owner",
				listErr: &gsa.DeviceRequestError{HTTPStatus: 401},
			}}
			got, checked, err := resumeWithReconnect(context.Background(),
				func() (*quotaCheckedLogin, error) { return resumed, nil },
				func() (*quotaCheckedLogin, error) { return nil, tc.freshErr },
				"saved-secret", &gate)
			if err != nil || got != resumed || checked == nil || !errors.Is(checked.fallbackErr, tc.freshErr) {
				t.Fatalf("unexpected startup fallback state: err=%v checked=%+v", err, checked)
			}
			recoveryErr := startupRecoveryError(checked, deviceAuthenticationExpired(checked.deviceErr), gate.blocked, "saved-secret")
			if (recoveryErr != nil) != tc.wantRecover {
				t.Fatalf("startupRecoveryError = %v, wantRecover=%v (blocked=%v)", recoveryErr, tc.wantRecover, gate.blocked)
			}
			if tc.wantRecover {
				var retry renewalRetry
				defer retry.stop()
				retry.afterFailure(recoveryErr)
				if retry.channel() == nil || retry.delay != tc.wantDelay {
					t.Fatalf("scheduled delay=%v chan=%v, want %v", retry.delay, retry.channel(), tc.wantDelay)
				}
			}
		})
	}
}

type delegateSequenceLogin struct {
	fakeMaintainedLogin
	clientErrs []error
}

func (l *delegateSequenceLogin) Client() (*appleservices.Client, error) {
	idx := l.clientCalls
	l.clientCalls++
	if idx < len(l.clientErrs) && l.clientErrs[idx] != nil {
		return nil, l.clientErrs[idx]
	}
	return &appleservices.Client{ADSID: l.account}, nil
}

func TestFreshRenewalHandlesTransientDelegateFailureWithoutPermanentBlock(t *testing.T) {
	savedDelay := postDelegateRetryDelay
	postDelegateRetryDelay = 0
	defer func() { postDelegateRetryDelay = savedDelay }()

	t.Run("retries-transient-delegate-once-on-same-candidate", func(t *testing.T) {
		var gate reconnectGate
		begin := func() (maintainedLogin, error) {
			return &fakeMaintainedLogin{account: "owner", listErr: &gsa.DeviceRequestError{HTTPStatus: 401}}, nil
		}
		candidate := &delegateSequenceLogin{
			fakeMaintainedLogin: fakeMaintainedLogin{account: "owner"},
			clientErrs:          []error{&icloud.DelegateError{Stage: "mobileme delegate refused status=1"}, nil},
		}
		freshCalls := 0
		got, devices, err := renewWithReconnect(begin, func() (maintainedLogin, error) {
			freshCalls++
			return candidate, nil
		}, "owner", appleservices.DeviceRegistration{}, renewNormally, "fixture", &gate)
		if err != nil || got != candidate || len(devices) != 1 || freshCalls != 1 || candidate.clientCalls != 2 || candidate.registered != 1 || candidate.saved != 1 || gate.blocked {
			t.Fatalf("transient delegate retry failed: err=%v fresh=%d client=%d reg=%d saved=%d blocked=%v",
				err, freshCalls, candidate.clientCalls, candidate.registered, candidate.saved, gate.blocked)
		}
	})

	t.Run("unblocks-gate-when-pre-registration-delegate-keeps-failing-transiently", func(t *testing.T) {
		var gate reconnectGate
		var retry renewalRetry
		defer retry.stop()
		begin := func() (maintainedLogin, error) {
			return &fakeMaintainedLogin{account: "owner", listErr: &gsa.DeviceRequestError{HTTPStatus: 401}}, nil
		}
		status1 := &icloud.DelegateError{Stage: "mobileme delegate refused status=1"}
		first := &delegateSequenceLogin{
			fakeMaintainedLogin: fakeMaintainedLogin{account: "owner"},
			clientErrs:          []error{status1, status1},
		}
		second := &fakeMaintainedLogin{account: "owner"}
		freshCalls := 0
		fresh := func() (maintainedLogin, error) {
			freshCalls++
			if freshCalls == 1 {
				return first, nil
			}
			return second, nil
		}
		_, _, err := renewWithReconnect(begin, fresh, "owner", appleservices.DeviceRegistration{}, renewNormally, "fixture", &gate)
		if !errors.Is(err, status1) || first.registered != 0 || first.saved != 0 || gate.blocked {
			t.Fatalf("pre-registration transient delegate failure blocked gate or registered: err=%v reg=%d saved=%d blocked=%v",
				err, first.registered, first.saved, gate.blocked)
		}
		retry.afterFailure(err)
		if retry.channel() == nil || retry.delay != 2*time.Minute || retry.onPushRestored() {
			t.Fatalf("mobileme status=1 did not schedule calm 2m retry: delay=%v chan=%v", retry.delay, retry.channel())
		}
		got, devices, err := renewWithReconnect(begin, fresh, "owner", appleservices.DeviceRegistration{}, renewNormally, "fixture", &gate)
		if err != nil || got != second || len(devices) != 1 || gate.blocked || freshCalls != 2 {
			t.Fatalf("next renewal did not recover after transient delegate failure: err=%v fresh=%d blocked=%v", err, freshCalls, gate.blocked)
		}
	})

	t.Run("non-transient-delegate-refusal-stays-blocked", func(t *testing.T) {
		var gate reconnectGate
		begin := func() (maintainedLogin, error) {
			return &fakeMaintainedLogin{account: "owner", listErr: &gsa.DeviceRequestError{HTTPStatus: 401}}, nil
		}
		forbidden := &icloud.DelegateError{HTTPStatus: 403, Stage: "loginDelegates refused"}
		candidate := &delegateSequenceLogin{
			fakeMaintainedLogin: fakeMaintainedLogin{account: "owner"},
			clientErrs:          []error{forbidden},
		}
		_, _, err := renewWithReconnect(begin, func() (maintainedLogin, error) { return candidate, nil }, "owner", appleservices.DeviceRegistration{}, renewNormally, "fixture", &gate)
		if !errors.Is(err, forbidden) || candidate.clientCalls != 1 || candidate.registered != 0 || !gate.blocked {
			t.Fatalf("non-transient delegate refusal was retried or left unblocked: err=%v client=%d reg=%d blocked=%v",
				err, candidate.clientCalls, candidate.registered, gate.blocked)
		}
		if diag := renewalDiagnostic(&icloud.DelegateError{Transport: true}); diag != "delegate transport" {
			t.Fatalf("delegate transport diagnostic = %q", diag)
		}
		if diag := renewalDiagnostic(&icloud.DelegateError{Stage: "mobileme delegate refused status=1", ErrorID: "E1"}); diag != "delegate http=0 stage=mobileme delegate refused status=1 error_id=E1" {
			t.Fatalf("delegate stage diagnostic = %q", diag)
		}
	})
}

type fakeHTTPStatusError int

func (e fakeHTTPStatusError) Error() string       { return fmt.Sprintf("http %d", int(e)) }
func (e fakeHTTPStatusError) HTTPStatusCode() int { return int(e) }

func TestHandshake503BacksOffAndStopsInsteadOfLoopingAt30s(t *testing.T) {
	var retry renewalRetry
	defer retry.stop()
	err503 := fakeHTTPStatusError(503)
	for _, want := range []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute, 10 * time.Minute, 15 * time.Minute} {
		retry.afterFailure(err503)
		if retry.channel() == nil || retry.delay != want || retry.onPushRestored() {
			t.Fatalf("503 backoff mismatch: delay=%v chan=%v want=%v", retry.delay, retry.channel(), want)
		}
	}
	retry.afterFailure(err503)
	if retry.channel() != nil {
		t.Fatal("503 kept looping after bounded exponential retries")
	}
}

func TestTransientGSA22421After503RecoversCalmlyWithoutBlocking(t *testing.T) {
	var gate reconnectGate
	var retry renewalRetry
	defer retry.stop()

	begin := func() (maintainedLogin, error) {
		return &fakeMaintainedLogin{account: "owner", listErr: &gsa.DeviceRequestError{HTTPStatus: 401}}, nil
	}
	err503 := fakeHTTPStatusError(503)
	err22421 := &gsa.AuthenticationError{Operation: "complete", Code: -22421}
	calls := 0
	fresh := func() (maintainedLogin, error) {
		calls++
		switch calls {
		case 1:
			return nil, err503
		case 2:
			return nil, err22421
		default:
			return &fakeMaintainedLogin{account: "owner"}, nil
		}
	}

	// First attempt hits GSA handshake HTTP 503 -> unblocked, schedules 30s retry.
	_, _, err := renewWithReconnect(begin, fresh, "owner", appleservices.DeviceRegistration{}, renewNormally, "fixture", &gate)
	if !errors.Is(err, err503) || gate.blocked {
		t.Fatalf("503 blocked reconnectGate: err=%v blocked=%v", err, gate.blocked)
	}
	retry.afterFailure(err)
	if retry.channel() == nil || retry.delay != 30*time.Second {
		t.Fatalf("503 did not schedule initial 30s retry: delay=%v chan=%v", retry.delay, retry.channel())
	}

	// Second attempt hits GSA ec=-22421 -> must stay unblocked and back off calmly to 2m.
	_, _, err = renewWithReconnect(begin, fresh, "owner", appleservices.DeviceRegistration{}, renewNormally, "fixture", &gate)
	if !errors.Is(err, err22421) || gate.blocked || renewalDiagnostic(err) != "gsa http=0 code=-22421" {
		t.Fatalf("GSA -22421 blocked gate or misreported diagnostic: err=%v blocked=%v diag=%q", err, gate.blocked, renewalDiagnostic(err))
	}
	retry.afterFailure(err)
	if retry.channel() == nil || retry.delay != 2*time.Minute || retry.onPushRestored() {
		t.Fatalf("GSA -22421 did not schedule calm 2m retry: delay=%v chan=%v", retry.delay, retry.channel())
	}

	// Third attempt recovers cleanly once Apple cools down.
	got, devices, err := renewWithReconnect(begin, fresh, "owner", appleservices.DeviceRegistration{}, renewNormally, "fixture", &gate)
	if err != nil || got == nil || len(devices) != 1 || gate.blocked || calls != 3 {
		t.Fatalf("did not recover after 503 -> -22421 sequence: err=%v devs=%d blocked=%v calls=%d", err, len(devices), gate.blocked, calls)
	}
}
