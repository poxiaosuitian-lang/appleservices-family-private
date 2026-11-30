// Package itunesstatus persists the redacted per-account US iTunes Store
// onboarding status without storing credentials, tokens, or raw Apple HTML.
package itunesstatus

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const statusFileName = "itunes-store-status.json"

type State struct {
	AppleID       string    `json:"apple_id"`
	AutoOnboard   bool      `json:"auto_onboard,omitempty"`
	Onboarded     bool      `json:"onboarded"`
	Phase         string    `json:"phase"`
	CountryRegion string    `json:"country_region,omitempty"`
	PaymentType   string    `json:"payment_type,omitempty"`
	Message       string    `json:"message,omitempty"`
	UpdatedAt     time.Time `json:"updated_at"`
}

func Load(dir, appleID string) (*State, error) {
	data, err := os.ReadFile(filepath.Join(dir, statusFileName))
	if err != nil {
		return nil, err
	}
	var s State
	if json.Unmarshal(data, &s) != nil || strings.TrimSpace(appleID) == "" || !strings.EqualFold(strings.TrimSpace(appleID), s.AppleID) {
		return nil, errors.New("iTunes Store 状态账号绑定无效")
	}
	switch s.Phase {
	case "pending", "checking", "ready", "missing", "blocked":
	default:
		return nil, errors.New("iTunes Store 状态无效")
	}
	return &s, nil
}

func Queue(dir, appleID string) error {
	if _, err := Load(dir, appleID); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	return (&State{
		AppleID:     strings.TrimSpace(appleID),
		AutoOnboard: true,
		Onboarded:   false,
		Phase:       "pending",
		Message:     "未开通",
	}).Save(dir)
}

func (s *State) Save(dir string) error {
	s.UpdatedAt = time.Now().UTC()
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, statusFileName)
	file, err := os.CreateTemp(dir, ".itunes-store-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err = file.Write(data); err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(file.Name(), path)
}
