package main

import (
	"context"
	"errors"
	"strings"
)

func familyActionErrorMessage(action, output string) string {
	detail := lastNonEmptyLine(output)
	lower := strings.ToLower(detail)
	if action == "family-add-self" &&
		(strings.Contains(lower, "country/region does not match") || strings.Contains(lower, "use itunes in the same")) {
		return "加入家庭失败：该账号与母号的 iTunes 商店国家/地区不一致；请先在“美区 iTunes”卡片点击开通美区商店，完成后再重新加入家庭"
	}
	return "家庭操作未完成：" + detail
}

type familyHelperRunner func(ctx context.Context, helper string, args, extraEnv []string) (string, error)

// ensureOrganizerFamilyReady checks the selected host account's live family
// state before adding a pool member. A standalone iCloud+ subscriber that has
// not created its family group yet will create the family (with purchase and
// location sharing disabled) and enable iCloud+ storage sharing automatically.
func ensureOrganizerFamilyReady(ctx context.Context, helper, organizerDir string, run familyHelperRunner) error {
	output, err := run(ctx, helper, []string{"-dir", organizerDir, "-safe-json"}, nil)
	if err != nil {
		return errors.New("母号家庭状态核验未完成：" + lastNonEmptyLine(output))
	}
	family, err := parseFamilyStatus(output)
	if err != nil {
		return errors.New("母号家庭状态回读无效")
	}
	if family.Member && !family.Organizer {
		return errors.New("所选账号已是其他家庭的成员，无法作为母号邀请")
	}
	if !family.Member {
		if !family.EligibilityKnown || !family.Eligible {
			return errors.New("所选母号当前不具备创建家庭资格")
		}
		output, err = run(ctx, helper, []string{"-dir", organizerDir, "-create-family", "-safe-json"}, nil)
		if err != nil {
			return errors.New("母号自动创建家庭未完成：" + lastNonEmptyLine(output))
		}
		family, err = parseFamilyStatus(output)
		if err != nil || !family.Member || !family.Organizer {
			return errors.New("母号创建家庭后未通过组织者回读")
		}
	}
	if !family.StorageEnabled {
		output, err = run(ctx, helper, []string{"-dir", organizerDir, "-share-icloud-storage", "-safe-json"}, nil)
		if err != nil {
			return errors.New("母号启用共享 iCloud+ 储存未完成：" + lastNonEmptyLine(output))
		}
		family, err = parseFamilyStatus(output)
		if err != nil || !family.StorageKnown || !family.StorageEnabled {
			return errors.New("母号共享 iCloud+ 储存尚未通过回读确认")
		}
	}
	return nil
}
