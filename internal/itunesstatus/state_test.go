package itunesstatus

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestLegacyIntentIsIgnoredAndBindingPreserved(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, statusFileName)
	if err := os.WriteFile(path, []byte(`{"apple_id":"owner@example.test","phase":"pending","auto_onboard":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	state, err := Load(dir, "OWNER@example.test")
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if state.Onboarded || state.Phase != "pending" {
		t.Fatalf("unexpected initial state: %+v", state)
	}
	if _, err := Load(dir, "other@example.test"); err == nil {
		t.Fatal("mismatched account binding accepted")
	}

	state.Onboarded = true
	state.Phase = "ready"
	state.CountryRegion = "United States"
	state.PaymentType = "None"
	if err := state.Save(dir); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	if data, err := os.ReadFile(path); err != nil || bytes.Contains(data, []byte("auto_onboard")) {
		t.Fatal("legacy automatic onboarding flag was retained")
	}
	reloaded, err := Load(dir, "owner@example.test")
	if err != nil || !reloaded.Onboarded || reloaded.Phase != "ready" || reloaded.CountryRegion != "United States" {
		t.Fatalf("reloaded state corrupted: %+v %v", reloaded, err)
	}
}
