package itunesstatus

import (
	"testing"
)

func TestQueueLoadAndSaveBinding(t *testing.T) {
	dir := t.TempDir()
	if err := Queue(dir, "owner@example.test"); err != nil {
		t.Fatalf("Queue failed: %v", err)
	}
	state, err := Load(dir, "OWNER@example.test")
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if !state.AutoOnboard || state.Onboarded || state.Phase != "pending" {
		t.Fatalf("unexpected initial state: %+v", state)
	}
	if _, err := Load(dir, "other@example.test"); err == nil {
		t.Fatal("mismatched account binding accepted")
	}

	state.Onboarded = true
	state.AutoOnboard = false
	state.Phase = "ready"
	state.CountryRegion = "United States"
	state.PaymentType = "None"
	if err := state.Save(dir); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	// Re-queuing an existing ready state must not overwrite it.
	if err := Queue(dir, "owner@example.test"); err != nil {
		t.Fatalf("re-Queue failed: %v", err)
	}
	reloaded, err := Load(dir, "owner@example.test")
	if err != nil || !reloaded.Onboarded || reloaded.Phase != "ready" || reloaded.CountryRegion != "United States" {
		t.Fatalf("reloaded state corrupted: %+v %v", reloaded, err)
	}
}
