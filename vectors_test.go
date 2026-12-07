package licensekey_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fayseio/licensekey"
	"github.com/fayseio/licensekey/testkeys"
)

// The test vectors (FAYS-108) are testdata/vectors.json: keys this package
// made, and what a verifier must make of each. The website's repository
// checks itself against the same file. `go test -run TestVectors -update`
// writes it again.

var update = flag.Bool("update", false, "write testdata/vectors.json again")

type vectors struct {
	// Keys are the public keys a verifier trusts, by ID, in hex.
	Keys  map[string]string `json:"keys"`
	Cases []vector          `json:"cases"`
}

type vector struct {
	Name string `json:"name"`
	Key  string `json:"key"`
	// Server and Now are what the key is checked against.
	Server string    `json:"server"`
	Now    time.Time `json:"now"`
	// Error is "" for a key that works, or why it doesn't: malformed,
	// unknown-key, signature, newer-format, expired or wrong-server.
	Error   string              `json:"error"`
	License *licensekey.License `json:"license,omitempty"`
}

var errorNames = map[error]string{
	licensekey.ErrMalformed: "malformed", licensekey.ErrUnknownKey: "unknown-key", licensekey.ErrSignature: "signature",
	licensekey.ErrNewerFormat: "newer-format", licensekey.ErrExpired: "expired", licensekey.ErrWrongServer: "wrong-server",
}

func nameOf(err error) string {
	for e, name := range errorNames {
		if errors.Is(err, e) {
			return name
		}
	}
	if err != nil {
		return err.Error()
	}
	return ""
}

var (
	issued = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	now    = time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	server = "srv_vectorsvectorsvectorsvec"
)

func license(id string) licensekey.License {
	return licensekey.License{
		ID: id, Licensee: "Acme GmbH", Edition: "pro", Server: server, Support: "email",
		Issued: issued, Expires: issued.AddDate(1, 0, 0),
	}
}

// untrusted is a key no verifier trusts.
func untrusted() licensekey.KeySigner {
	seed := sha256.Sum256([]byte("fayse license untrusted key"))
	return licensekey.KeySigner{ID: "test-9", Key: ed25519.NewKeyFromSeed(seed[:])}
}

// rawKey signs a payload as it's written, as a later release's website
// would, through a key Encode makes with the same signer.
func rawKey(t *testing.T, payload string, s licensekey.Signer) string {
	t.Helper()
	key, err := licensekey.EncodeRaw([]byte(payload), s)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func makeVectors(t *testing.T) vectors {
	t.Helper()
	enc := func(l licensekey.License, s licensekey.Signer) string {
		key, err := licensekey.Encode(l, s)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	valid := enc(license("lic_valid"), testkeys.Current)
	expired := license("lic_expired")
	expired.Expires = issued.AddDate(0, 1, 0)
	offline := license("lic_offline")
	offline.Offline = true
	// One character of the payload changed, as an edited key would be.
	body := strings.TrimPrefix(valid, licensekey.Prefix+"v4.public.")
	tampered := licensekey.Prefix + "v4.public." + string(body[0]^1) + body[1:]

	keys := map[string]string{}
	for _, k := range testkeys.Public() {
		keys[k.ID] = hex.EncodeToString(k.Key)
	}
	at := func(name, key, srv, want string) vector {
		return vector{Name: name, Key: key, Server: srv, Now: now, Error: want}
	}
	return vectors{Keys: keys, Cases: []vector{
		at("valid", valid, server, ""),
		at("valid, without its display prefix", strings.TrimPrefix(valid, licensekey.Prefix), server, ""),
		at("offline", enc(offline, testkeys.Current), server, ""),
		at("signed with the next key", enc(license("lic_next"), testkeys.Next), server, ""),
		at("expired", enc(expired, testkeys.Current), server, "expired"),
		at("for another server", valid, "srv_anotheranotheranotheran", "wrong-server"),
		at("tampered", tampered, server, "signature"),
		at("signed by a key no one trusts", enc(license("lic_untrusted"), untrusted()), server, "unknown-key"),
		at("a field this version doesn't know", rawKey(t, `{"v":1,"id":"lic_more","licensee":"Acme GmbH","edition":"pro","server":"`+server+
			`","support":"email","issued":"2026-12-01T00:00:00Z","expires":"2027-12-01T00:00:00Z","offline":false,"nodes":3}`, testkeys.Current), server, ""),
		at("a field missing, which gets its default", rawKey(t, `{"v":1,"id":"lic_less","licensee":"Acme GmbH","server":"`+server+
			`","issued":"2026-12-01T00:00:00Z","expires":"2027-12-01T00:00:00Z"}`, testkeys.Current), server, ""),
		at("a newer major version", rawKey(t, `{"v":2,"id":"lic_v2","server":"`+server+`","expires":"2027-12-01T00:00:00Z"}`, testkeys.Current), server, "newer-format"),
		at("not a key", "FYS-PRO-hello", server, "malformed"),
	}}
}

// check is what a verifier makes of each vector's key.
func check(t *testing.T, v vectors) {
	t.Helper()
	var trusted []licensekey.PublicKey
	for id, h := range v.Keys {
		k, err := hex.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		trusted = append(trusted, licensekey.PublicKey{ID: id, Key: k})
	}
	for i := range v.Cases {
		c := &v.Cases[i]
		l, err := licensekey.Decode(c.Key, trusted)
		if err == nil {
			err = l.Check(c.Server, c.Now)
		}
		if got := nameOf(err); got != c.Error {
			t.Errorf("%s: %q, want %q", c.Name, got, c.Error)
		}
		if err == nil {
			c.License = &l
		}
	}
}

func TestVectors(t *testing.T) {
	path := filepath.Join("testdata", "vectors.json")
	if *update {
		v := makeVectors(t)
		check(t, v)
		data, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	want := map[string]*licensekey.License{}
	for _, c := range v.Cases {
		want[c.Name] = c.License
	}
	check(t, v)
	for _, c := range v.Cases {
		if got, w := c.License, want[c.Name]; (got == nil) != (w == nil) || (got != nil && *got != *w) {
			t.Errorf("%s: license %+v, the file says %+v", c.Name, got, w)
		}
	}
	// The file is what this package makes today: a change to the format
	// changes it, and the website's repository has to follow.
	if made := makeVectors(t); len(made.Cases) != len(v.Cases) {
		t.Errorf("the file has %d cases, the package makes %d: run go test -run TestVectors -update", len(v.Cases), len(made.Cases))
	} else {
		for i := range made.Cases {
			if made.Cases[i].Key != v.Cases[i].Key {
				t.Errorf("%s: the package makes another key than the file's: run go test -run TestVectors -update", made.Cases[i].Name)
			}
		}
	}
}
