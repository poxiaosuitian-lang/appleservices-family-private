package appleservices

import (
	"context"
	"errors"
	"testing"

	"github.com/Laky-64/appleservices/icloud"
)

func TestMissingQuotaConfigurationNeverExchangesDelegate(t *testing.T) {
	for _, tc := range []struct {
		status                  int
		wantSettings, wantReads int
	}{
		{0, 1, 2}, {401, 2, 2}, {404, 2, 2},
		{403, 2, 0}, {429, 2, 0}, {503, 2, 0},
	} {
		client := &Client{DSID: "owner", ADSID: "owner", MMEAuthToken: "fixture", serviceData: map[string]any{}}
		login := &Login{client: client, result: testResult(false), anisette: fakeAnisette{},
			fetchDelegate: func(map[string]string, string, string, string) (icloud.DelegateTokens, error) {
				t.Fatal("read-only quota query exchanged login credentials")
				return icloud.DelegateTokens{}, nil
			}}
		settingsCalls, reads := 0, 0
		settings := func(context.Context, string, string, string, map[string]string) (map[string]any, error) {
			settingsCalls++
			if tc.status != 0 {
				return nil, &icloud.StorageError{Stage: "settings", HTTPStatus: tc.status}
			}
			return map[string]any{"storageInfoURL": "https://p02-quota.icloud.com/usage"}, nil
		}
		quota := func(_ context.Context, data map[string]any, _, _, _, _ string, _ map[string]string) (*StorageInfo, error) {
			reads++
			if icloud.HasStorageInfoEndpoint(data) != (tc.status == 0) {
				t.Fatal("unexpected quota source")
			}
			return &StorageInfo{}, nil
		}
		for range 2 {
			_, err := login.readStorageInfo(context.Background(), nil, settings, quota)
			if (err == nil) != (tc.wantReads != 0) {
				t.Fatalf("settings HTTP %d lost the query result", tc.status)
			}
		}
		if settingsCalls != tc.wantSettings || reads != tc.wantReads || client.DSID != "owner" || client.MMEAuthToken != "fixture" {
			t.Fatalf("settings HTTP %d caused duplicate requests or replaced the active account", tc.status)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := login.StorageInfo(ctx); !errors.Is(err, context.Canceled) {
			t.Fatal("cancelled check was continued")
		}
	}
}
