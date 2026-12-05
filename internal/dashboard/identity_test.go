package dashboard

import (
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Laky-64/appleservices"
)

// base34Value decodes one Apple base-34 character (I and O excluded).
func base34Value(t *testing.T, c byte) int {
	t.Helper()
	index := strings.IndexByte(base34Alphabet, c)
	if index < 0 {
		t.Fatalf("serial character %q is outside Apple's base-34 alphabet", string(c))
	}
	return index
}

// decodeAppleSerial applies the reverse of appleSerial's encoding: it returns
// the location, year letter, week, weighted line value and model code.
func decodeAppleSerial(t *testing.T, serial string) (location string, yearLetter byte, week, line int, code string) {
	t.Helper()
	if len(serial) != 12 {
		t.Fatalf("serial %q is not 12 characters", serial)
	}
	location = serial[:3]
	yearLetter = serial[3]
	weekValue := strings.IndexByte(serialWeekChars, serial[4]) + 1
	if weekValue <= 0 {
		t.Fatalf("serial %q has an invalid week character %q", serial, string(serial[4]))
	}
	// A second-half year letter (the pair's second entry) adds 27 weeks.
	pairIndex := strings.IndexByte(serialYearLetters, yearLetter)
	if pairIndex < 0 {
		t.Fatalf("serial %q has an invalid year letter %q", serial, string(yearLetter))
	}
	week = weekValue + 27*(pairIndex%2)
	line = base34Value(t, serial[5])*68 + base34Value(t, serial[6])*34 + base34Value(t, serial[7])
	code = serial[8:]
	return location, yearLetter, week, line, code
}

// realSampleSerials are genuine serials from OpenCore macserial's
// ApplePlatformData table, one per pool model. Decoding them must reproduce
// the model's recorded manufacture year and serial model code.
func realSampleSerials(t *testing.T) map[string]string {
	t.Helper()
	samples := map[string]string{}
	for _, model := range macModels {
		switch model.Name {
		case "MacBookPro14,1":
			samples[model.Name] = "C02TNHACHV29"
		case "MacBookPro14,2":
			samples[model.Name] = "C02TQHACHV2N"
		case "MacBookPro14,3":
			samples[model.Name] = "C02TQHACHTD5"
		case "MacBook10,1":
			samples[model.Name] = "C02TQHACHH27"
		case "MacBookPro15,1":
			samples[model.Name] = "C02X846JJG5J"
		case "MacBookPro15,2":
			samples[model.Name] = "C02X141CJHCC"
		case "MacBookPro15,3":
			samples[model.Name] = "C02YV0ECLVCG"
		case "MacBookPro15,4":
			samples[model.Name] = "FVFYV019L40Y"
		case "MacBookPro16,1":
			samples[model.Name] = "C02ZKJWAMD6N"
		case "MacBookPro16,2":
			samples[model.Name] = "C02CL0YYML7H"
		case "MacBookPro16,3":
			samples[model.Name] = "C02CJAATP3XY"
		case "MacBookPro16,4":
			samples[model.Name] = "C02CW3CTMD6T"
		case "MacBookAir8,1":
			samples[model.Name] = "C02XG1D8JK78"
		case "MacBookAir8,2":
			samples[model.Name] = "FVFYR22KLYWM"
		case "MacBookAir9,1":
			samples[model.Name] = "FVFCC20JMNHP"
		case "Macmini8,1":
			samples[model.Name] = "C07XL9WEJYVX"
		case "iMac18,1":
			samples[model.Name] = "C02TDHACH7JY"
		case "iMac18,2":
			samples[model.Name] = "C02TDHACJ1G5"
		case "iMac18,3":
			samples[model.Name] = "C02TDHACJ1GJ"
		case "iMac19,1":
			samples[model.Name] = "C02Y90H3JV3Q"
		case "iMac19,2":
			samples[model.Name] = "C02Y93YXJWDX"
		case "iMac20,1":
			samples[model.Name] = "C02D38RCPN5T"
		case "iMac20,2":
			samples[model.Name] = "C02D201H046M"
		case "iMacPro1,1":
			samples[model.Name] = "C02VV5RFHX87"
		case "MacPro7,1":
			samples[model.Name] = "F5KZN00HP7QM"
		}
	}
	return samples
}

// The encoder must be the inverse of a decoder that also accepts Apple's own
// sample serials, so generated serials decode exactly like real ones.
func TestAppleSerialDecodesLikeRealSamples(t *testing.T) {
	for _, model := range macModels {
		sample, ok := realSampleSerials(t)[model.Name]
		if !ok {
			t.Fatalf("no real sample serial recorded for %s", model.Name)
		}
		location, _, week, line, code := decodeAppleSerial(t, sample)
		if location != model.Location {
			t.Errorf("%s sample location %q does not match the pool entry %q", model.Name, location, model.Location)
		}
		if !containsString(model.Codes, code) {
			t.Errorf("%s sample code %q is not in the pool codes", model.Name, code)
		}
		if week < 1 || week > 52 {
			t.Errorf("%s sample week %d is out of range", model.Name, week)
		}
		if line < 0 || line > 3399 {
			t.Errorf("%s sample line %d is out of range", model.Name, line)
		}
		sampleYear := sampleYearOf(t, sample)
		if !containsInt(model.Years, sampleYear) && !containsInt(model.Years, sampleYear+10) {
			// The year letter is ambiguous between the 2010s and 2020s; the
			// model's own release year disambiguates. Samples must decode to a
			// year the model was really built.
			t.Errorf("%s sample year letter does not decode to a documented production year", model.Name)
		}
	}
}

func sampleYearOf(t *testing.T, serial string) int {
	t.Helper()
	_, yearLetter, _, _, _ := decodeAppleSerial(t, serial)
	return 2010 + strings.IndexByte(serialYearLetters, yearLetter)/2
}

func containsInt(values []int, want int) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func TestAppleSerialFormatAndConsistency(t *testing.T) {
	for index := 0; index < 2000; index++ {
		identifier := sha256.Sum256([]byte{byte(index), byte(index >> 8), 0xA5})
		model, serial := macIdentityFor(identifier[:])
		location, yearLetter, week, line, code := decodeAppleSerial(t, serial)
		if location != model.Location {
			t.Fatalf("serial %q location does not match model %s", serial, model.Name)
		}
		if !containsString(model.Codes, code) {
			t.Fatalf("serial %q model code %q is not a %s code", serial, code, model.Name)
		}
		// The year letter must decode to one of the model's documented production
		// years. The letter pair index only encodes the year modulo 10 (2010s
		// and 2020s share the table); the model's documented years disambiguate.
		pairIndex := strings.IndexByte(serialYearLetters, yearLetter)
		decodedYear := 2010 + pairIndex/2
		if !containsInt(model.Years, decodedYear) && !containsInt(model.Years, decodedYear+10) {
			t.Fatalf("serial %q year letter %q decodes to %d/%d, want one of %v",
				serial, string(yearLetter), decodedYear, decodedYear+10, model.Years)
		}
		if week < 1 || week > 52 {
			t.Fatalf("serial %q week %d is out of range", serial, week)
		}
		if line < 0 || line > 1155 {
			t.Fatalf("serial %q line %d exceeds the single-copy range", serial, line)
		}
		// Same identifier must always regenerate the identical identity.
		againModel, againSerial := macIdentityFor(identifier[:])
		if againSerial != serial || againModel.Name != model.Name || againModel.BoardID != model.BoardID {
			t.Fatalf("identity for the same identifier changed between runs")
		}
	}
}

func TestAppleSerialUniquenessAtScale(t *testing.T) {
	seen := make(map[string]string)
	for index := 0; index < 5000; index++ {
		identifier := sha256.Sum256([]byte{byte(index), byte(index >> 8), byte(index >> 16), 0x5A})
		_, serial := macIdentityFor(identifier[:])
		if owner, clash := seen[serial]; clash {
			t.Fatalf("serial %q generated for two identifiers (%s and #%d)", serial, owner, index)
		}
		seen[serial] = "seed"
	}
}

func TestAppleSerialSpreadsAcrossModels(t *testing.T) {
	counts := map[string]int{}
	for index := 0; index < 2500; index++ {
		identifier := sha256.Sum256([]byte{byte(index), byte(index >> 8), 0x3C})
		model, _ := macIdentityFor(identifier[:])
		counts[model.Name]++
	}
	if len(counts) < len(macModels) {
		t.Fatalf("only %d of %d pool models were selected across 2500 identities", len(counts), len(macModels))
	}
	for name, count := range counts {
		// Uniform selection over 25 models gives ~100 per model; a wide margin
		// still catches a broken hash or a duplicated pool entry.
		if count < 30 || count > 200 {
			t.Fatalf("model %s was selected %d times out of 2500, outside the expected spread", name, count)
		}
	}
}

func TestProvisionIdentityUsesAppleModelFields(t *testing.T) {
	dir := t.TempDir()
	if err := provisionIdentity(dir); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "device.json"))
	if err != nil {
		t.Fatal(err)
	}
	var device appleservices.Device
	if err := json.Unmarshal(data, &device); err != nil {
		t.Fatal(err)
	}
	if len(device.Identifier) != 16 || device.SerialNumber == "" || device.Model == "" || device.BoardID == "" {
		t.Fatal("new identity is missing its Mac model fields")
	}
	var poolModel *macModel
	for index := range macModels {
		if macModels[index].Name == device.Model && macModels[index].BoardID == device.BoardID {
			poolModel = &macModels[index]
			break
		}
	}
	if poolModel == nil {
		t.Fatalf("identity model %q/%q is not a real pool model", device.Model, device.BoardID)
	}
	_, serial := macIdentityFor(device.Identifier)
	if serial != device.SerialNumber {
		t.Fatalf("saved serial %q does not match the derivation %q", device.SerialNumber, serial)
	}
	if _, _, week, line, code := decodeAppleSerial(t, device.SerialNumber); !containsString(poolModel.Codes, code) || week < 1 || week > 52 || line > 1155 {
		t.Fatalf("saved serial %q does not follow the Apple encoding rules", device.SerialNumber)
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
