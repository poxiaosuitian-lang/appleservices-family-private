package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Laky-64/appleservices/icloud"
	"github.com/Laky-64/appleservices/internal/itunesstatus"
)

type fakeUSStoreOnboarder struct {
	checked   int
	onboarded int
	ready     bool
	lastAddr  icloud.USStoreBillingAddress
}

func (f *fakeUSStoreOnboarder) CheckUSStoreOnboarding(context.Context, func() (string, error)) (*icloud.StoreOnboardingInfo, error) {
	f.checked++
	if f.ready {
		return &icloud.StoreOnboardingInfo{Ready: true, State: "completed", CountryRegion: "United States", PaymentType: "None"}, nil
	}
	return &icloud.StoreOnboardingInfo{Ready: false, State: "missing"}, nil
}

func (f *fakeUSStoreOnboarder) OnboardUSStore(_ context.Context, addr icloud.USStoreBillingAddress, _ func() (string, error)) (*icloud.StoreOnboardingInfo, error) {
	f.onboarded++
	f.lastAddr = addr
	f.ready = true
	return &icloud.StoreOnboardingInfo{Ready: true, State: "completed", CountryRegion: "United States", PaymentType: "None", BillingState: addr.State, PostalCode: addr.PostalCode}, nil
}

func TestStoreRegionCheckLeavesNetworkSettingsUnchanged(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("APPLESERVICES_SOCKS_PROXY", "fixture")
	marker := filepath.Join(dir, onboardingProxyMarkerFile)
	if err := os.WriteFile(marker, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	fake := &fakeUSStoreOnboarder{ready: true}
	res := itunesOnboardingAction(context.Background(), dir, "owner@example.test", "", true, fake, nil)
	if !res.OK || fake.checked != 1 || fake.onboarded != 0 {
		t.Fatalf("unexpected check result: %+v", res)
	}
	if _, err := os.Stat(marker); err != nil || os.Getenv("APPLESERVICES_SOCKS_PROXY") != "fixture" {
		t.Fatal("read-only check changed network settings")
	}
}

func TestITunesOnboardingActionSkipsWhenAlreadyReady(t *testing.T) {
	dir := t.TempDir()
	fake := &fakeUSStoreOnboarder{ready: true}
	res := itunesOnboardingAction(context.Background(), dir, "owner@example.test", "", false, fake, nil)
	if !res.OK || fake.checked != 1 || fake.onboarded != 0 {
		t.Fatalf("expected skip when already ready: res=%+v checked=%d onboarded=%d", res, fake.checked, fake.onboarded)
	}
	st, err := itunesstatus.Load(dir, "owner@example.test")
	if err != nil || !st.Onboarded || st.Phase != "ready" {
		t.Fatalf("unexpected persisted state: %+v err=%v", st, err)
	}
}

func TestITunesOnboardingActionOnboardsWhenMissing(t *testing.T) {
	orig := resolveUSOnboardingAddress
	resolveUSOnboardingAddress = func(context.Context) (icloud.USStoreBillingAddress, error) {
		return icloud.GenerateAddrToolUSBillingAddress("")
	}
	defer func() { resolveUSOnboardingAddress = orig }()

	dirA := t.TempDir()
	fakeA := &fakeUSStoreOnboarder{ready: false}

	checkRes := itunesOnboardingAction(context.Background(), dirA, "owner@example.test", "", true, fakeA, nil)
	if !checkRes.OK || checkRes.Stage != "itunes-onboard-missing" || fakeA.onboarded != 0 {
		t.Fatalf("unexpected check-only result: %+v onboarded=%d", checkRes, fakeA.onboarded)
	}

	resA := itunesOnboardingAction(context.Background(), dirA, "owner@example.test", "", false, fakeA, nil)
	if !resA.OK || fakeA.onboarded != 1 || fakeA.lastAddr.Street1 == "" || len(fakeA.lastAddr.PostalCode) != 5 || len(fakeA.lastAddr.PhoneAreaCode) != 3 || len(fakeA.lastAddr.PhoneNumber) != 7 {
		t.Fatalf("unexpected onboard result A: %+v addr=%+v", resA, fakeA.lastAddr)
	}
	st, err := itunesstatus.Load(dirA, "owner@example.test")
	if err != nil || !st.Onboarded || st.Phase != "ready" {
		t.Fatalf("unexpected final persisted state: %+v err=%v", st, err)
	}

	dirB := t.TempDir()
	fakeB := &fakeUSStoreOnboarder{ready: false}
	resB := itunesOnboardingAction(context.Background(), dirB, "second@example.test", "", false, fakeB, nil)
	if !resB.OK || fakeB.onboarded != 1 {
		t.Fatalf("unexpected onboard result B: %+v", resB)
	}
	if fakeA.lastAddr.Street1 == fakeB.lastAddr.Street1 && fakeA.lastAddr.PhoneNumber == fakeB.lastAddr.PhoneNumber {
		t.Fatalf("two separate accounts received identical US address and phone: %+v", fakeA.lastAddr)
	}
}
