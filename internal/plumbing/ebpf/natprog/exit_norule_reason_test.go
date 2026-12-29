// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package natprog

import (
	"os"
	"regexp"
	"testing"
)

// A flow refused because its dedicated rule went inactive counts the same drop
// reason for IPv4 and IPv6. The refusal needs the rule to change between the
// source selection and the admission, which a program test run cannot do, so
// this reads the two admission loops in the source.
func TestExitNoRuleRefusalCountsOneReasonForBothFamilies(t *testing.T) {
	src, err := os.ReadFile("nat.c")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`result == NAT_EXIT_ADMIT_NO_RULE\) \{\s*count_drop\((DROP_REASON_\w+)\)`)
	m := re.FindAllStringSubmatch(string(src), -1)
	if len(m) != 2 {
		t.Fatalf("found %d NO_RULE drop counts in nat.c, want one each in exit_session_port and exit_session_port6",
			len(m))
	}
	if m[0][1] != m[1][1] {
		t.Errorf("IPv4 counts %s and IPv6 counts %s for an inactive rule; want one reason", m[0][1], m[1][1])
	}
}
