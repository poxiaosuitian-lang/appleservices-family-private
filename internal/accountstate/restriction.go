// Package accountstate describes Apple login restrictions shared by the worker
// and dashboard. A restriction is not evidence that the account was deleted.
package accountstate

const (
	Inactive = "account_inactive"
	Disabled = "account_disabled"
	Locked   = "account_locked"
)

func FromCode(code int64) string {
	switch code {
	case -20755:
		return Inactive
	case -20970:
		return Disabled
	case -20209:
		return Locked
	default:
		return ""
	}
}

func Restricted(state string) bool {
	return state == Inactive || state == Disabled || state == Locked
}

func Message(state string) string {
	switch state {
	case Inactive:
		return "Apple 账户当前处于非活跃状态，请前往 iforgot.apple.com 请求访问"
	case Disabled:
		return "Apple 账户已停用，请前往 iforgot.apple.com 检查账户状态"
	case Locked:
		return "Apple 账户已因安全原因被锁定，请前往 iforgot.apple.com 解锁"
	default:
		return ""
	}
}
