package main

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"github.com/Laky-64/appleservices/icloud"
	"github.com/Laky-64/appleservices/internal/netdiag"
)

type syncHMEClient interface {
	List(context.Context) (*icloud.HideMyEmailInfo, error)
	Authenticate(context.Context, string, func(context.Context) (string, error)) error
}

type syncHMERepairClient interface {
	AcceptPendingTerms(context.Context) error
	AuthenticateAndAcceptTerms(context.Context, string, func(context.Context) (string, error)) error
}

// Sync verifies actual Web access without requiring paid storage or a family
// cache. A successful empty alias list is valid; Apple errors still stop export.
func loadSyncHMESession(ctx context.Context, client syncHMEClient, password string, code func(context.Context) (string, error)) (*icloud.HideMyEmailInfo, error) {
	info, err := client.List(ctx)
	if errors.Is(err, icloud.ErrHMEAuthenticationRequired) {
		err = client.Authenticate(ctx, password, code)
		if err == nil {
			info, err = client.List(ctx)
		}
	}
	if errors.Is(err, icloud.ErrHMEWebRepairRequired) {
		if repair, ok := client.(syncHMERepairClient); ok {
			repairErr := repair.AcceptPendingTerms(ctx)
			if errors.Is(repairErr, icloud.ErrHMEWebRepairSessionUnavailable) {
				repairErr = repair.AuthenticateAndAcceptTerms(ctx, password, code)
			}
			if repairErr != nil {
				return nil, repairErr
			}
			return client.List(ctx)
		}
	}
	return info, err
}

func serverSyncMailbox(info *icloud.HideMyEmailInfo) (string, error) {
	mailbox := ownICloudForwardTarget(info)
	if mailbox == "" {
		return "", errors.New("无法唯一确定本账号的 iCloud 邮箱，请先检查邮箱状态")
	}
	// Accounts without active aliases have no forwarding to configure. Never
	// require creating a paid alias just to import their existing mailbox.
	for _, alias := range info.Aliases {
		if alias.Active {
			if !hmeForwardMatches(info, mailbox) {
				return "", errors.New("请先将隐私邮箱转发到本账号的 iCloud 邮箱")
			}
			break
		}
	}
	return mailbox, nil
}

// syncHMESessionSafeDetail returns a bounded, credential- and URL-free summary
// of an HME web-session error for user feedback and daemon diagnostics.
func syncHMESessionSafeDetail(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.Canceled) {
		return "操作已取消"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "请求超时（timeout）"
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return "网络连接中断（" + netdiag.Kind(err) + "）"
	}
	text := strings.TrimSpace(err.Error())
	if text == "" || strings.Contains(strings.ToLower(text), "http://") || strings.Contains(strings.ToLower(text), "https://") {
		return "网络连接异常（" + netdiag.Kind(err) + "）"
	}
	return text
}

func syncHMESessionFailureMessage(err error) string {
	detail := syncHMESessionSafeDetail(err)
	if detail == "" {
		return "iCloud 网页会话未通过核验，请重试"
	}
	return "iCloud 网页会话未通过核验：" + detail
}
