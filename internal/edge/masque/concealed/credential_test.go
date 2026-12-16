// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package concealed

import (
	"bytes"
	"encoding/base64"
	"reflect"
	"strings"
	"testing"
)

func testCredential() Credential {
	return Credential{
		KeyID:           bytes.Repeat([]byte{0xab}, 32),
		PublicKey:       append([]byte{0x04}, bytes.Repeat([]byte{0x01}, 64)...),
		Proof:           bytes.Repeat([]byte{0x30}, 70),
		Verification:    bytes.Repeat([]byte{0x07}, verificationLength),
		SignatureScheme: ECDSAP256SHA256,
	}
}

func TestACredentialRoundTrips(t *testing.T) {
	for _, c := range []Credential{testCredential(), func() Credential {
		c := testCredential()
		c.Realm = "devices"
		return c
	}()} {
		got, ok := Parse(c.Header())
		if !ok || !reflect.DeepEqual(got, c) {
			t.Fatalf("Parse(%q) = %+v, %v; want %+v", c.Header(), got, ok, c)
		}
	}
	// The scheme and the parameter names are case-insensitive, and spaces
	// around = and , are allowed.
	loose := strings.NewReplacer("Concealed k=", "concealed K = ", ", a=", " ,A=", "s=1027", "S= 1027").
		Replace(testCredential().Header())
	if _, ok := Parse(loose); !ok {
		t.Fatalf("Parse(%q) refused", loose)
	}
	// Empty list elements are ignored (RFC 9110, section 5.6.1.2).
	if _, ok := Parse(strings.Replace(testCredential().Header(), ", a=", ", , a=", 1) + ","); !ok {
		t.Fatal("Parse refused empty list elements")
	}
}

func TestParseRefusesMalformedCredentials(t *testing.T) {
	good := testCredential().Header()
	keyID := "k=" + base64.RawURLEncoding.EncodeToString(testCredential().KeyID)
	for name, value := range map[string]string{
		"NonZeroPaddingBits":  strings.Replace(good, keyID, "k=AB", 1),
		"QuotedByteSequence":  strings.Replace(good, keyID, `k="`+keyID[2:]+`"`, 1),
		"QuoteInRealm":        good + `, realm="a\"b"`,
		"BackslashInRealm":    good + `, realm="a\\b"`,
		"AnotherScheme":       strings.Replace(good, "Concealed", "Bearer", 1),
		"Empty":               "",
		"MissingParameter":    strings.Replace(good, ", s=1027", "", 1),
		"DuplicateParameter":  good + ", s=1027",
		"NoValue":             good + ", x",
		"Padding":             strings.Replace(good, ", v=", ", v==", 1),
		"StandardBase64":      strings.Replace(good, ", p=", ", p=+/", 1),
		"LineBreakInValue":    strings.Replace(good, ", p=", ", p=AA\nAA", 1),
		"LeadingZero":         strings.Replace(good, "s=1027", "s=01027", 1),
		"SchemeTooLarge":      strings.Replace(good, "s=1027", "s=65536", 1),
		"SchemeNotANumber":    strings.Replace(good, "s=1027", "s=-1", 1),
		"VerificationLength":  strings.Replace(good, ", v=", ", v=AAAA", 1),
		"UnquotedRealm":       good + ", realm=devices",
		"EmptyByteSequence":   strings.Replace(good, " k=", " k=, x=", 1),
		"OnlyTheSchemeName":   "Concealed",
		"SchemeWithoutParams": "Concealed ",
	} {
		t.Run(name, func(t *testing.T) {
			if c, ok := Parse(value); ok {
				t.Fatalf("Parse(%q) accepted %+v", value, c)
			}
		})
	}
}
