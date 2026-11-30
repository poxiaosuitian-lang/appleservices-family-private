package main

import (
	"context"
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
	dir := t.TempDir()
	_ = itunesstatus.Queue(dir, "owner@example.test")
	fake := &fakeUSStoreOnboarder{ready: false}

	checkRes := itunesOnboardingAction(context.Background(), dir, "owner@example.test", "", true, fake, nil)
	if !checkRes.OK || checkRes.Stage != "itunes-onboard-missing" || fake.onboarded != 0 {
		t.Fatalf("unexpected check-only result: %+v onboarded=%d", checkRes, fake.onboarded)
	}

	res := itunesOnboardingAction(context.Background(), dir, "owner@example.test", "", false, fake, nil)
	if !res.OK || fake.onboarded != 1 || fake.lastAddr.Street1 != "1818 Harvey Mitchell Pkwy S" || fake.lastAddr.PostalCode != "77845" {
		t.Fatalf("unexpected onboard result: %+v addr=%+v", res, fake.lastAddr)
	}
	st, err := itunesstatus.Load(dir, "owner@example.test")
	if err != nil || !st.Onboarded || st.AutoOnboard || st.Phase != "ready" {
		t.Fatalf("unexpected final persisted state: %+v err=%v", st, err)
	}
}
