package licensekey_test

import (
	"errors"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fayseio/licensekey"
	"github.com/fayseio/licensekey/testkeys"
)

func TestAKeyCarriesItsLicenseAndItsSignersID(t *testing.T) {
	l := license("lic_round")
	l.Offline = true
	key, err := licensekey.Encode(l, testkeys.Current)
	if err != nil {
		t.Fatal(err)
	}
	got, err := licensekey.Decode("  "+key+"\n", testkeys.Public())
	l.Version, l.SignedBy = licensekey.Version, testkeys.Current.ID
	if err != nil || got != l {
		t.Errorf("decoded %+v, %v; want %+v", got, err, l)
	}
	// Only the key that signed it verifies it.
	if _, err := licensekey.Decode(key, []licensekey.PublicKey{{ID: "test-1", Key: testkeys.Next.Public().Key}}); !errors.Is(err, licensekey.ErrSignature) {
		t.Errorf("another key under its ID: %v", err)
	}
}

type failing struct{}

func (failing) KeyID() string               { return "kms-1" }
func (failing) Sign([]byte) ([]byte, error) { return nil, errors.New("the key service didn't answer") }

func TestASignerThatFailsMakesNoKey(t *testing.T) {
	if key, err := licensekey.Encode(license("lic_kms"), failing{}); err == nil || key != "" || !strings.Contains(err.Error(), "the key service didn't answer") {
		t.Errorf("%q, %v", key, err)
	}
}

// The package imports the standard library alone, so anything can import
// it as it is: fayse and the website both do (FAYS-108, FAYS-561).
func TestThePackageUsesTheStandardLibraryAlone(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), f, src, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range parsed.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			if first, _, _ := strings.Cut(path, "/"); strings.Contains(first, ".") {
				t.Errorf("%s imports %s", f, path)
			}
		}
	}
}
