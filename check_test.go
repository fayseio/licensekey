package licensekey_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/fayseio/licensekey"
	"github.com/fayseio/licensekey/testkeys"
)

// The check's helpers, which the test vectors use too.

// checkRequest is a server's request for lic_valid.
func checkRequest() licensekey.CheckRequest {
	return licensekey.CheckRequest{License: "lic_valid", Server: server, Version: "1.0.0", Nonce: "bm9uY2Utbm9uY2Utbm9uY2Utbm9uY2Utbm9uY2Utbm8"}
}

// says is the website's answer to checkRequest(), at now.
func says(status string) licensekey.Answer {
	r := checkRequest()
	return licensekey.Answer{Status: status, License: r.License, Server: r.Server, Nonce: r.Nonce, Time: now}
}

func encodeAnswer(t *testing.T, a licensekey.Answer, s licensekey.Signer) string {
	t.Helper()
	token, err := licensekey.EncodeAnswer(a, s)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// rawAnswer signs a payload as an answer as it's written, as a later
// release's website would.
func rawAnswer(t *testing.T, payload string) string {
	t.Helper()
	token, err := licensekey.EncodeAnswerRaw([]byte(payload), testkeys.Current)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// tampered is a token, a key's or an answer's, with one character of its
// payload changed, as an edited one would be.
func tampered(token string) string {
	i := strings.Index(token, "v4.public.") + len("v4.public.")
	return token[:i] + string(token[i]^1) + token[i+1:]
}

func TestAnAnswerCarriesWhatTheCheckSaid(t *testing.T) {
	key, err := licensekey.Encode(license("lic_valid"), testkeys.Current)
	if err != nil {
		t.Fatal(err)
	}
	renewed := says(licensekey.Renewed)
	renewed.Key = key
	for _, a := range []licensekey.Answer{says(licensekey.Valid), renewed, says(licensekey.Revoked)} {
		got, err := licensekey.DecodeAnswer(" "+encodeAnswer(t, a, testkeys.Current)+"\n", testkeys.Public())
		a.Version = licensekey.AnswerVersion
		if err != nil || got != a {
			t.Errorf("%s: decoded %+v, %v; want %+v", a.Status, got, err, a)
		}
		if err := got.Check(checkRequest(), now.Add(time.Minute)); err != nil {
			t.Errorf("%s: %v", a.Status, err)
		}
	}
}

// The request and the response are JSON, with ADR 0031's names (decision
// 10), which the website and fayse both read.
func TestTheCheckSpeaksTheADRsJSON(t *testing.T) {
	for _, tc := range []struct {
		v    any
		want string
	}{
		{checkRequest(), `{"licenseId":"lic_valid","serverId":"` + server + `","version":"1.0.0","nonce":"bm9uY2Utbm9uY2Utbm9uY2Utbm9uY2Utbm9uY2Utbm8"}`},
		{licensekey.CheckResponse{Answer: "v4.public.x.y"}, `{"answer":"v4.public.x.y"}`},
	} {
		got, err := json.Marshal(tc.v)
		if err != nil || string(got) != tc.want {
			t.Errorf("%s, %v; want %s", got, err, tc.want)
		}
	}
}

func TestAnAnswerAnswersItsRequestAlone(t *testing.T) {
	a, err := licensekey.DecodeAnswer(encodeAnswer(t, says(licensekey.Valid), testkeys.Current), testkeys.Public())
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		change func(*licensekey.CheckRequest)
		at     time.Time
		want   error
	}{
		"its request":                         {func(*licensekey.CheckRequest) {}, now, nil},
		"its request, the clocks 5 min apart": {func(*licensekey.CheckRequest) {}, now.Add(-licensekey.MaxAge), nil},
		"another request's nonce":             {func(r *licensekey.CheckRequest) { r.Nonce = "another" }, now, licensekey.ErrWrongNonce},
		"another server":                      {func(r *licensekey.CheckRequest) { r.Server = "srv_another" }, now, licensekey.ErrWrongServer},
		"another license":                     {func(r *licensekey.CheckRequest) { r.License = "lic_another" }, now, licensekey.ErrWrongLicense},
		"answered 6 minutes ago":              {func(*licensekey.CheckRequest) {}, now.Add(6 * time.Minute), licensekey.ErrStale},
		"answered 6 minutes ahead":            {func(*licensekey.CheckRequest) {}, now.Add(-6 * time.Minute), licensekey.ErrStale},
	} {
		r := checkRequest()
		tc.change(&r)
		err := a.Check(r, tc.at)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
		if err != nil && !strings.Contains(err.Error(), "answer") {
			t.Errorf("%s: %q doesn't say it's the answer", name, err)
		}
	}
}

// One key signs keys and answers, and neither passes for the other.
func TestAKeyIsNoAnswerAndAnAnswerNoKey(t *testing.T) {
	key, err := licensekey.Encode(license("lic_valid"), testkeys.Current)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := licensekey.DecodeAnswer(strings.TrimPrefix(key, licensekey.Prefix), testkeys.Public()); !errors.Is(err, licensekey.ErrSignature) {
		t.Errorf("a key's token as an answer: %v", err)
	}
	if _, err := licensekey.DecodeAnswer(key, testkeys.Public()); !errors.Is(err, licensekey.ErrMalformed) {
		t.Errorf("a key as an answer: %v", err)
	}
	a := encodeAnswer(t, says(licensekey.Valid), testkeys.Current)
	for _, k := range []string{a, licensekey.Prefix + a} {
		if _, err := licensekey.Decode(k, testkeys.Public()); !errors.Is(err, licensekey.ErrSignature) {
			t.Errorf("an answer as a key: %v", err)
		}
	}
}

func TestAnswersThatAreNotTaken(t *testing.T) {
	for name, tc := range map[string]struct {
		answer string
		want   error
	}{
		"signed by a key no one trusts": {encodeAnswer(t, says(licensekey.Valid), untrusted()), licensekey.ErrUnknownKey},
		"tampered":                      {tampered(encodeAnswer(t, says(licensekey.Valid), testkeys.Current)), licensekey.ErrSignature},
		"renewed without a key":         {encodeAnswer(t, says(licensekey.Renewed), testkeys.Current), licensekey.ErrMalformed},
		"a newer major version":         {rawAnswer(t, `{"v":2,"status":"valid"}`), licensekey.ErrNewerFormat},
		"without its nonce":             {rawAnswer(t, `{"v":1,"status":"valid","license":"lic_valid","server":"`+server+`","time":"2027-03-01T00:00:00Z"}`), licensekey.ErrMalformed},
		"without its time":              {rawAnswer(t, `{"v":1,"status":"valid","license":"lic_valid","server":"`+server+`","nonce":"n"}`), licensekey.ErrMalformed},
		"not JSON":                      {rawAnswer(t, `valid`), licensekey.ErrMalformed},
		"not an answer":                 {"hello", licensekey.ErrMalformed},
	} {
		_, err := licensekey.DecodeAnswer(tc.answer, testkeys.Public())
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
		// It says the answer's at fault, not a key, though errors.Is finds
		// the error keys have.
		if err != nil && !strings.Contains(err.Error(), "answer") {
			t.Errorf("%s: %q doesn't say it's the answer", name, err)
		}
	}

	// A status this version doesn't know is returned as it is, for the
	// server to count as a failed check.
	a, err := licensekey.DecodeAnswer(rawAnswer(t, `{"v":1,"status":"moved","license":"lic_valid","server":"`+server+
		`","nonce":"n","time":"2027-03-01T00:00:00Z","installId":"ins_1"}`), testkeys.Public())
	if err != nil || a.Status != "moved" {
		t.Errorf("a later status: %+v, %v", a, err)
	}
}

func TestEachRequestHasANonceOfItsOwn(t *testing.T) {
	seen := map[string]bool{}
	for range 100 {
		n, err := licensekey.NewNonce()
		if err != nil {
			t.Fatal(err)
		}
		if b, err := base64.RawURLEncoding.DecodeString(n); err != nil || len(b) != 32 {
			t.Fatalf("nonce %q: %d bytes, %v", n, len(b), err)
		}
		if seen[n] {
			t.Fatalf("nonce %q twice", n)
		}
		seen[n] = true
	}
}
