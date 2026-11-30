//go:build !windows

package dashboard

import "errors"

func protectGlobalProxy([]byte, bool) ([]byte, error) {
	return nil, errors.New("保存全局代理配置需要 Windows 本机加密支持")
}
