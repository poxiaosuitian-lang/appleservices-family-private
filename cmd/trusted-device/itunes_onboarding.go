package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Laky-64/appleservices/icloud"
	"github.com/Laky-64/appleservices/internal/control"
	"github.com/Laky-64/appleservices/internal/itunesstatus"
)

type usStoreOnboarder interface {
	CheckUSStoreOnboarding(context.Context, func() (string, error)) (*icloud.StoreOnboardingInfo, error)
	OnboardUSStore(context.Context, icloud.USStoreBillingAddress, func() (string, error)) (*icloud.StoreOnboardingInfo, error)
}

var resolveUSOnboardingAddress = icloud.FetchAddrToolUSBillingAddress

const onboardingProxyMarkerFile = "onboarding-proxy.json"

// clearOnboardingProxyAfterITunes ends the new-account onboarding proxy phase
// as soon as US iTunes Store is confirmed ready, switching this worker back to
// direct / local Clash routing immediately.
func clearOnboardingProxyAfterITunes(dir string) bool {
	markerPath := filepath.Join(dir, onboardingProxyMarkerFile)
	hadMarker := false
	if _, err := os.Stat(markerPath); err == nil {
		hadMarker = true
		_ = os.Remove(markerPath)
	}
	hadEnv := strings.TrimSpace(os.Getenv("APPLESERVICES_SOCKS_PROXY")) != ""
	if hadMarker || hadEnv {
		_ = os.Unsetenv("APPLESERVICES_SOCKS_PROXY")
		return true
	}
	return false
}

func itunesOnboardingAction(ctx context.Context, dir, appleID, customJSON string, checkOnly bool, client usStoreOnboarder, code func() (string, error)) control.Result {
	state, err := itunesstatus.Load(dir, appleID)
	if err != nil {
		if !os.IsNotExist(err) {
			return control.Result{Message: "无法读取 iTunes Store 状态", Stage: "itunes-onboard-state"}
		}
		state = &itunesstatus.State{AppleID: appleID}
	}
	if !checkOnly {
		state.AutoOnboard = false
	}
	state.Phase = "checking"
	state.Message = "正在检查"
	_ = state.Save(dir)

	queryCtx, done := context.WithTimeout(ctx, 170*time.Second)
	defer done()

	info, err := client.CheckUSStoreOnboarding(queryCtx, code)
	if err != nil {
		state.Phase = "blocked"
		state.Message = "未开通"
		_ = state.Save(dir)
		return itunesOnboardingErrorResult("美区 iTunes Store 状态检查未完成", err)
	}
	if info != nil && info.Ready {
		state.Onboarded = true
		state.AutoOnboard = false
		state.Phase = "ready"
		state.CountryRegion = info.CountryRegion
		state.PaymentType = info.PaymentType
		state.Message = "已开通"
		_ = state.Save(dir)
		msg := "美区 iTunes Store 已开通"
		if clearOnboardingProxyAfterITunes(dir) {
			msg += "，已自动切回本机网络 / Clash"
		}
		return control.Result{OK: true, Stage: "itunes-onboard-completed", Message: msg, StoreOnboarding: info}
	}
	if checkOnly {
		state.Onboarded = false
		state.Phase = "missing"
		if info != nil {
			state.CountryRegion = info.CountryRegion
			state.PaymentType = info.PaymentType
		}
		state.Message = "未开通"
		_ = state.Save(dir)
		return control.Result{OK: true, Stage: "itunes-onboard-missing", Message: "美区 iTunes Store 未开通", StoreOnboarding: info}
	}

	addr, err := resolveUSOnboardingAddress(queryCtx)
	if err != nil {
		state.Phase = "blocked"
		state.Message = "未开通"
		_ = state.Save(dir)
		return itunesOnboardingErrorResult("无法从 addrtool.com 生成美区账单地址", err)
	}
	if strings.TrimSpace(customJSON) != "" {
		var custom icloud.USStoreBillingAddress
		if json.Unmarshal([]byte(customJSON), &custom) != nil {
			state.Phase = "blocked"
			state.Message = "未开通"
			_ = state.Save(dir)
			return control.Result{Stage: "itunes-onboard-address-input", Message: "美区账单地址参数格式无效"}
		}
		if custom.State != "" && custom.City == "" && custom.PostalCode == "" && custom.PhoneAreaCode == "" {
			if stateAddr, stateErr := icloud.GenerateAddrToolUSBillingAddress(custom.State); stateErr == nil {
				addr = stateAddr
			}
		}
		if custom.FirstName != "" {
			addr.FirstName = custom.FirstName
		}
		if custom.LastName != "" {
			addr.LastName = custom.LastName
		}
		if custom.Street1 != "" {
			addr.Street1 = custom.Street1
		}
		if custom.Street2 != "" {
			addr.Street2 = custom.Street2
		}
		if custom.City != "" {
			addr.City = custom.City
		}
		if custom.State != "" {
			addr.State = custom.State
		}
		if custom.PostalCode != "" {
			addr.PostalCode = custom.PostalCode
		}
		if custom.PhoneAreaCode != "" {
			addr.PhoneAreaCode = custom.PhoneAreaCode
		}
		if custom.PhoneNumber != "" {
			addr.PhoneNumber = custom.PhoneNumber
		}
	}

	info, err = client.OnboardUSStore(queryCtx, addr, code)
	if err != nil {
		state.Onboarded = false
		state.Phase = "blocked"
		state.Message = "未开通"
		_ = state.Save(dir)
		return itunesOnboardingErrorResult("美区 iTunes Store 开通未完成", err)
	}
	state.Onboarded = true
	state.AutoOnboard = false
	state.Phase = "ready"
	if info != nil {
		state.CountryRegion = info.CountryRegion
		state.PaymentType = info.PaymentType
	}
	state.Message = "已开通"
	_ = state.Save(dir)
	msg := "美区 iTunes Store 账单地址与无付款方式已核验开通"
	if clearOnboardingProxyAfterITunes(dir) {
		msg += "，已自动切回本机网络 / Clash"
	}
	return control.Result{OK: true, Stage: "itunes-onboard-completed", Message: msg, StoreOnboarding: info}
}

func itunesOnboardingErrorResult(message string, err error) control.Result {
	result := control.Result{Stage: "itunes-onboard-failed", Message: message}
	var failure *icloud.StorageError
	if errors.As(err, &failure) {
		result.Stage = failure.Stage
		result.HTTPStatus = failure.HTTPStatus
		result.AppleCode = failure.AppleCode
		result.AppleHint = failure.Hint
	}
	return result
}
