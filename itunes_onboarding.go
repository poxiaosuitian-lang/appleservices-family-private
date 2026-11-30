package appleservices

import (
	"context"

	"github.com/Laky-64/appleservices/icloud"
)

func (l *Login) CheckUSStoreOnboarding(ctx context.Context, codeProvider func() (string, error)) (*icloud.StoreOnboardingInfo, error) {
	if _, err := l.CheckSkillStoragePurchaseSession(ctx, codeProvider); err != nil {
		return nil, err
	}
	return l.storeCommerce.CheckUSStoreOnboarding(ctx)
}

func (l *Login) OnboardUSStore(ctx context.Context, addr icloud.USStoreBillingAddress, codeProvider func() (string, error)) (*icloud.StoreOnboardingInfo, error) {
	if _, err := l.CheckSkillStoragePurchaseSession(ctx, codeProvider); err != nil {
		return nil, err
	}
	return l.storeCommerce.OnboardUSStore(ctx, addr)
}
