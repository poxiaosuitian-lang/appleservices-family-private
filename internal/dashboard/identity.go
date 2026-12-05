package dashboard

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/Laky-64/appleservices"
	"github.com/Laky-64/appleservices/anisette"
)

// macModel is one real Mac model used for per-account diagnostic Mac
// identities. BoardID is Apple's real board-id for that model. Codes lists
// real 4-character serial model codes observed for it, Location the real
// 3-character factory code observed on its serials, and Years the years that
// model was actually manufactured (capped at 2021, the tail of Apple's
// 12-character serial era). Every model is an Intel Mac that officially
// supports the pinned macOS 13.1 (build 22C65) diagnostic profile.
//
// Values cross-checked against the OpenCore macserial model database
// (Utilities/macserial/modelinfo_autogen.h: ApplePlatformData sample serials,
// AppleModelCode and AppleModelYear entries) and community board-id tables;
// MacBookPro15,1 is the long-standing in-repository value.
type macModel struct {
	Name     string
	BoardID  string
	Location string
	Codes    []string
	Years    []int
}

var macModels = []macModel{
	{Name: "MacBookPro14,1", BoardID: "Mac-B4831CEBD52A0C4C", Location: "C02",
		Codes: []string{"HV29", "HV22", "HV2F", "HV2J", "JJ3D", "J8F0", "J8F1", "J8F2"}, Years: []int{2017, 2018, 2019}},
	{Name: "MacBookPro14,2", BoardID: "Mac-CAD6701F7CEA0921", Location: "C02",
		Codes: []string{"HV2N", "HV2M", "HV2R", "JJ3H", "JJ3J", "JJ3G", "JJ3F", "JKXM"}, Years: []int{2017, 2018}},
	{Name: "MacBookPro14,3", BoardID: "Mac-551B86E5744E2388", Location: "C02",
		Codes: []string{"HTD5", "HTD6", "HTD8", "HTD9", "HTDF", "HTDH", "HTDD", "JD06"}, Years: []int{2017, 2018}},
	{Name: "MacBook10,1", BoardID: "Mac-EE2EBD4B90B839A8", Location: "C02",
		Codes: []string{"HH27", "HH25", "J9XD", "JPXQ", "JPXN", "J64G", "J64J", "J65G"}, Years: []int{2017, 2018, 2019}},
	{Name: "MacBookPro15,1", BoardID: "Mac-937A206F2EE63C01", Location: "C02",
		Codes: []string{"KGYG", "JG5H", "JG5J", "JG5K", "JG5M", "JGH5", "JGH6", "JGH7", "JGH8", "KGYF", "KGYH", "KWJ2", "LCM6", "MJLT", "L4HW", "KQCQ", "LC8K", "LC8J", "LC8L", "L539", "L53D", "L4HX", "L7GC", "MJLR"}, Years: []int{2018, 2019}},
	{Name: "MacBookPro15,2", BoardID: "Mac-827FB448E656EC26", Location: "C02",
		Codes: []string{"JHCC", "JHC8", "JHC9", "JHCD", "JHCF", "JHD2", "JHD3", "JHD4", "JHD5", "KK98", "KK99", "KK9C", "KQ1X", "KQ1Y", "LVDC", "LVDM", "L42X", "L4FF", "L4FG", "L4FD", "L4FC", "L4FJ", "L4JT", "LK8C", "L7GD", "MV9R", "MV9K", "LVDP", "LVDF", "LVDG", "LVDD", "LVDH", "LVDN", "LVDL", "NCLV", "NCM1", "NCM0", "N5T5", "NQM8", "NCLW", "NCLY", "NCLX", "NCM2", "P4G2", "P4G1"}, Years: []int{2018, 2019, 2020}},
	{Name: "MacBookPro15,3", BoardID: "Mac-1E7E29AD0135F9BC", Location: "C02",
		Codes: []string{"LVCG", "LVCJ", "LVDQ", "LVDR", "LVDV", "LVDT", "MVC0", "LVCL", "LVCF", "LVCK", "LVCH", "MV9T", "NQMC", "NCM6", "N6KF", "N6RJ", "NQM9", "NCM5", "NCM3", "N5T6", "NQMF", "NQMD", "NCM4"}, Years: []int{2019}},
	{Name: "MacBookPro15,4", BoardID: "Mac-53FDB3D8DB8CA971", Location: "FVF",
		Codes: []string{"L40Y", "L410", "L411", "L412", "L413", "L414", "L415", "L416", "NY19", "NY17", "NY1F", "NY18", "NY1H", "N71G", "NXJM", "NR4Y", "N71F", "N71D", "N71C", "NY1G", "NY1C", "P0LW", "P4LF"}, Years: []int{2019, 2020}},
	{Name: "MacBookPro16,1", BoardID: "Mac-E1008331FDC96864", Location: "C02",
		Codes: []string{"MD6N", "MD6M", "MD6X", "MD6Q", "MD6P", "MD6R", "MD6W", "MD6V", "PG8W", "PG8V", "PG8Y", "PG8X", "PG8T", "PG90", "PG91"}, Years: []int{2019, 2020, 2021}},
	{Name: "MacBookPro16,2", BoardID: "Mac-5F9802EFE386AA28", Location: "C02",
		Codes: []string{"ML7H", "ML7L", "ML7K", "ML87", "ML86", "ML85", "ML7M", "ML7J", "ML88", "0DHT"}, Years: []int{2020, 2021}},
	{Name: "MacBookPro16,3", BoardID: "Mac-E7203C0F68AA0004", Location: "C02",
		Codes: []string{"P3XY", "P3YV", "P3YX", "P3YY", "P3Y0", "P3Y1", "P3Y2", "P3YW", "049N", "0056"}, Years: []int{2020}},
	{Name: "MacBookPro16,4", BoardID: "Mac-A61BADE1FDAD7B05", Location: "C02",
		Codes: []string{"MD6T", "03T9", "0DH8", "0051", "05J5"}, Years: []int{2020, 2021}},
	{Name: "MacBookAir8,1", BoardID: "Mac-827FAC58A8FDFA22", Location: "C02",
		Codes: []string{"JK78", "JK77", "JK7C", "JK7D", "JK7F", "JK7G", "JK7L", "JK7M", "JK7P", "JK7Q", "JK7R", "JK7T", "LQDD", "LR0X", "LLDP", "LR0Y", "LLDQ", "LLDN", "MCKR", "MCKT", "LK88", "LK87", "LK86", "MCKP", "MCKQ", "LQDC"}, Years: []int{2018, 2019}},
	{Name: "MacBookAir8,2", BoardID: "Mac-226CB3C6A851A671", Location: "FVF",
		Codes: []string{"LYWM", "M6X5", "LYWG", "LYWT", "LYWV", "LYWP", "LYWQ", "LYWR", "M6X7", "LYWL", "LYWN", "LYWH", "LYWJ", "LYWK", "NY1J", "NY1K", "N797", "P0GX", "P0GW", "P4L9", "P4LD", "P4LC"}, Years: []int{2019, 2020}},
	{Name: "MacBookAir9,1", BoardID: "Mac-0CFF9C7C2B63DF8D", Location: "FVF",
		Codes: []string{"MNHP", "MNHY", "MNHX", "MNHR", "MNHQ", "M6KL", "M6KM", "M6KH", "M6KJ", "M6KK", "M6KG", "MNJ0", "MLVD", "MLVF", "Q72V"}, Years: []int{2020}},
	{Name: "Macmini8,1", BoardID: "Mac-7BA5B2DFE22DDD8C", Location: "C07",
		Codes: []string{"JYVX", "JYVW", "JYVY", "JYW0", "L960", "MCD6", "M7FV", "M7FT", "M99Q", "M99P", "MJHL", "MHGQ", "LVVM", "LVVN", "MKTR", "LVVL", "LVVJ", "LVVK", "LHPC", "M99N", "L95X", "L95Y", "N6VR", "PJH7", "PJH8"}, Years: []int{2018, 2019, 2020, 2021}},
	{Name: "iMac18,1", BoardID: "Mac-4B682C642B45593E", Location: "C02",
		Codes: []string{"H7JY", "H7VF", "JGDR", "MCD9", "MCD7", "KQFL", "MCD8", "H7K0"}, Years: []int{2017, 2018, 2019, 2020, 2021}},
	{Name: "iMac18,2", BoardID: "Mac-77F17D7DA9285301", Location: "C02",
		Codes: []string{"J1G5", "J9X5", "J9X4", "LQHG", "JGDT", "J1GC", "J1GF", "J1GD"}, Years: []int{2017, 2018, 2019}},
	{Name: "iMac18,3", BoardID: "Mac-BE088AF8C5EB4FA2", Location: "C02",
		Codes: []string{"J1GJ", "J1GQ", "J1GG", "J9XC", "J9X7", "J9X6", "J9X9", "JNGD"}, Years: []int{2017, 2018, 2019}},
	{Name: "iMac19,1", BoardID: "Mac-AA95B1DDAB278B95", Location: "C02",
		Codes: []string{"JV3Q", "JV3P", "JV40", "JV41", "JV42", "JV43", "MC9K", "MC9J", "MX7W", "JV3N", "JV3T", "JV3W", "JV3R", "JV3Y", "JV3X", "MW2R", "MW2P", "MW2Q", "MW2V", "MW2W", "MW2T", "MQQP", "NY2G", "P1WV", "MMTC", "0H1M", "0H1L", "0H1K", "0H1J"}, Years: []int{2019, 2020}},
	{Name: "iMac19,2", BoardID: "Mac-63001698E7A34814", Location: "C02",
		Codes: []string{"JWDW", "JWDX", "MQ87", "MC9M", "MC9L", "MRVM", "MPM0", "MW28", "JWDY", "MMTK", "MMTL", "MTML", "MCC1", "JWF3", "JWF2", "JWF1", "JWF0", "JWF4", "N6JT", "N9LN"}, Years: []int{2019, 2020, 2021}},
	{Name: "iMac20,1", BoardID: "Mac-CFF7D910A743CAAF", Location: "C02",
		Codes: []string{"PN5T", "PN5Y", "PN5X", "PN5W", "PN5V", "PN78", "PN7D", "PN77", "PN7C"}, Years: []int{2020, 2021}},
	{Name: "iMac20,2", BoardID: "Mac-AF89B6D9451A490B", Location: "C02",
		Codes: []string{"046M", "046N", "046L", "046T", "090Y", "08TD", "0LKK", "0LKJ", "0472", "0LCY", "07CK", "0D1R", "0D1T", "0LF2", "0LF3", "0LF0", "0LF1", "0LF4"}, Years: []int{2020, 2021}},
	{Name: "iMacPro1,1", BoardID: "Mac-7BA5B2D9E42DDD94", Location: "C02",
		Codes: []string{"HX87", "HX8F", "JL53", "JL54", "JL55", "JLCN", "JLCP", "JLCR"}, Years: []int{2017, 2018, 2019, 2020, 2021}},
	{Name: "MacPro7,1", BoardID: "Mac-27AD2F918AE68F61", Location: "F5K",
		Codes: []string{"P7QM", "PLXV", "PLXW", "PLXX", "PLXY", "P7QJ", "P7QK", "P7QL"}, Years: []int{2019, 2020, 2021}},
}

// Apple's modified base-34 alphabet (I and O excluded), used by the serial
// positions that are not fixed by the model.
const base34Alphabet = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ"

// Serial year letters, two per year: (C,D)=2010/2020, (F,G)=2011/2021 and so
// on; models released 2017 or later decode the table as 2020+. The second
// letter of each pair covers the second half of the year.
const serialYearLetters = "CDFGHJKLMNPQRSTVWXYZ"

// Serial week characters: digits 1-9 are weeks 1-9, then the letters in this
// order are weeks 10-29. A second-half year letter adds 27 to the value, so
// the pair covers weeks 1-52.
const serialWeekChars = "123456789CDFGHJKLMNPQRSTVWXYZ"

// macIdentityFor derives an account's complete diagnostic Mac identity from
// its identifier: one real model, a manufacture year from that model's real
// production span, a real serial model code, and the serial's week and line
// values. Every field stays consistent with the others, and the whole
// identity is stable for the account's lifetime.
func macIdentityFor(identifier []byte) (macModel, string) {
	sum := sha256.Sum256(append([]byte("appleservices-mac-identity-v1\x00"), identifier...))
	model := macModels[(int(sum[0])<<8|int(sum[1]))%len(macModels)]
	year := model.Years[int(sum[2])%len(model.Years)]
	code := model.Codes[int(sum[3])%len(model.Codes)]
	// Weeks 1-26 take the year's first-half letter, weeks 28-52 the
	// second-half one. Week 27 is skipped: the half-year boundary leaves its
	// encoding ambiguous between the two year letters.
	week := 1 + int(sum[4])%51
	if week >= 27 {
		week++
	}
	secondHalf := week >= 28
	weekIndex := week - 1
	if secondHalf {
		weekIndex = week - 28
	}
	// Line: three base-34 characters with positional weights 68/34/1 whose
	// weighted value stays within the single-copy range (<= 1155), so the
	// decoded copy number is valid for any leading value chosen here.
	line := (int(sum[5])<<8 | int(sum[6])) % 1156
	leading := line / 68
	if cap := int(sum[7]) % 17; leading > cap {
		leading = cap
	}
	rest := line - 68*leading
	serial := model.Location +
		string(serialYearLetters[((year-2010)%10)*2+boolIndex(secondHalf)]) +
		string(serialWeekChars[weekIndex]) +
		string(base34Alphabet[leading]) +
		string(base34Alphabet[rest/34]) +
		string(base34Alphabet[rest%34]) +
		code
	return model, serial
}

func boolIndex(value bool) int {
	if value {
		return 1
	}
	return 0
}

// provisionIdentity creates a device identity for a new account.
//
// Accounts use separate identities so one account's provisioning state cannot
// overwrite another's. An environment-mismatch error alone does not establish
// that sharing an identity permanently invalidates it.
//
// The identity is a random 16-byte identifier. The local ADI module provisions
// it on first use: it registers the identifier and derives the anisette headers
// from it, which is why a freshly generated identifier works without any
// registration step here. The serial follows Apple's real 12-character
// encoding and the model/board-id pair is real for that serial, so a large
// account set spreads across models, years and serial shapes the way a
// population of genuine Macs would.
func provisionIdentity(dir string) error {
	target := filepath.Join(dir, "device.json")
	if _, err := os.Stat(target); err == nil {
		return errors.New("该账号目录已有设备身份")
	}
	state := anisette.NewState()
	if len(state.Identifier) != 16 {
		return errors.New("无法生成设备身份")
	}
	model, serial := macIdentityFor(state.Identifier)
	device := appleservices.Device{
		Identifier:   state.Identifier,
		SerialNumber: serial,
		Model:        model.Name,
		BoardID:      model.BoardID,
	}
	data, err := json.MarshalIndent(device, "", "  ")
	if err != nil {
		return errors.New("无法序列化设备身份")
	}
	return os.WriteFile(target, data, 0o600)
}
