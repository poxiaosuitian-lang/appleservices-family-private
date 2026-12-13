package icloud

import (
	"regexp"
	"strings"

	"golang.org/x/text/language"
	"golang.org/x/text/language/display"
)

// Store account summaries include country names in addresses and footer links
// too. Only use the explicitly labelled account country, never a page-wide hit.
var storeCountryLabel = regexp.MustCompile(`(?i)(?:^|\s)(?:country\s*(?:/|or)\s*region|country\s*:|国家或地区|国家/地区|國家或地區|國家/地區)\s*[:：]?\s*`)

var storeCountries = func() map[string]language.Region {
	names := make(map[string]language.Region)
	for _, region := range language.Supported.Regions() {
		if !region.IsCountry() || region.Canonicalize() != region {
			continue
		}
		for _, dictionary := range []*display.Dictionary{display.English, display.Chinese, display.TraditionalChinese} {
			if name := dictionary.Regions().Name(region); name != "" {
				names[strings.ToLower(name)] = region
			}
		}
	}
	for name, code := range map[string]string{
		"china mainland": "CN", "mainland china": "CN", "中国大陆": "CN",
		"hong kong": "HK", "macao": "MO", "macau": "MO", "south korea": "KR",
		"united states of america": "US", "türkiye": "TR",
	} {
		names[name] = language.MustParseRegion(code)
	}
	return names
}()

func summaryCountry(text string) string {
	var country string
	for _, match := range storeCountryLabel.FindAllStringIndex(text, -1) {
		// The flattened text can include an Edit link after the name. Match
		// the longest known country first, without storing arbitrary page text.
		value := text[match[1]:]
		words := strings.SplitN(strings.ToLower(value[:min(len(value), 128)]), " ", 9)
		var name string
		for n := min(len(words), 8); n > 0; n-- {
			if region, ok := storeCountries[strings.Join(words[:n], " ")]; ok {
				name = display.English.Regions().Name(region)
				break
			}
		}
		if name != "" {
			if country != "" && country != name {
				return ""
			}
			country = name
		}
	}
	return country
}

// StoreRegionCode also handles country names cached by older workers.
func StoreRegionCode(country string) string {
	if region, ok := storeCountries[strings.ToLower(strings.TrimSpace(country))]; ok {
		return region.String()
	}
	return ""
}
