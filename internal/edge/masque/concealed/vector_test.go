// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package concealed

import (
	"encoding/base64"
	"testing"
)

// independentProof holds two proofs made by an independent implementation of
// RFC 9729's client side, with its own signed content and header encoding,
// over one stand-in exporter output: one made on that connection, and one
// made on another. A mistake Present and Frontend share would fail here.
var independentProof = struct {
	exporter, onItsConnection, onAnotherConnection string
}{
	exporter: "_eVXf9xNiP5mSZGzaRSd4JdVZYworD_fGl1ZtbnbYP0vMGDxhhdPu1zSTrK2w5q_",
	onItsConnection: "Concealed k=cVPpO-Mkymk3hzDZIbLgIU-roaM48CrWGQh2pPVUXZY, " +
		"a=BFxjABG7CljN8VnNwyV2Eb6e0U5JtwW77i1ZJboVsHhYRQoxFVHnLlQgxYhW6OeazDALmCnEDN9sh4Vh7sOCldw, " +
		"p=MEYCIQC3whBanKQQCx7mnxoTQ_hfZMpCIMUcuRcuhpayeIB4SgIhAPgi8e-6EasJQHweX6mhel3qa7RM8GBzHIZiW0gAEhwB, " +
		"s=1027, v=LzBg8YYXT7tc0k6ytsOavw",
	onAnotherConnection: "Concealed k=cVPpO-Mkymk3hzDZIbLgIU-roaM48CrWGQh2pPVUXZY, " +
		"a=BFxjABG7CljN8VnNwyV2Eb6e0U5JtwW77i1ZJboVsHhYRQoxFVHnLlQgxYhW6OeazDALmCnEDN9sh4Vh7sOCldw, " +
		"p=MEYCIQD0zL37WzPXbyq4YteZ3kZ4tww50xXCHtXjTc3UrmNZMwIhANSn7U8p6Pz_kVhltzm6CKdVeSNJ6xH1AZ8z7NoKaIW5, " +
		"s=1027, v=to5y5KZeAUEk2AFzoYg_iw",
}

// TestAProofFromAnIndependentImplementationVerifies parses and verifies the
// independent proofs: the one made on the connection verifies, the other
// doesn't.
func TestAProofFromAnIndependentImplementationVerifies(t *testing.T) {
	exporter, err := base64.RawURLEncoding.DecodeString(independentProof.exporter)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		header   string
		verifies bool
	}{
		"OnItsConnection":     {independentProof.onItsConnection, true},
		"OnAnotherConnection": {independentProof.onAnotherConnection, false},
	} {
		t.Run(name, func(t *testing.T) {
			c, ok := Parse(tc.header)
			if !ok {
				t.Fatalf("Parse refused %q", tc.header)
			}
			err := (&Presented{Credential: c, Exporter: exporter}).Verify()
			if (err == nil) != tc.verifies {
				t.Fatalf("Verify = %v, want it to verify: %v", err, tc.verifies)
			}
		})
	}
}
