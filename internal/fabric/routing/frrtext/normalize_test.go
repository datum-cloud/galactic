// Copyright 2026 Datum Cloud, Inc.
// SPDX-License-Identifier: AGPL-3.0-or-later

package frrtext

import (
	"strings"
	"testing"
)

const config = `! comment
frr defaults traditional
router bgp 64500
 neighbor PG peer-group
 address-family ipv6 unicast
  network 2001:db8:010c::/48 route-map R
  neighbor PG activate
 exit-address-family
 bmp targets t
  bmp connect 127.0.0.1 port 1
 exit
route-map R permit 10
 set community 64500:1
exit
`

// TestNormalizeIgnoresWhatFRRIgnores: order, comments, blank lines and
// leading zeros in prefixes do not change a configuration.
func TestNormalizeIgnoresWhatFRRIgnores(t *testing.T) {
	reordered := `route-map R permit 10
 set community 64500:1
exit

router bgp 64500
 bmp targets t
  bmp connect 127.0.0.1 port 1
 exit
 address-family ipv6 unicast
  neighbor PG activate
  network 2001:db8:10c::/48 route-map R
 exit-address-family
 neighbor PG peer-group
frr defaults traditional
`
	if diff := Diff(Normalize(config), Normalize(reordered)); len(diff) > 0 {
		t.Errorf("equivalent configurations differ:\n%s", strings.Join(diff, "\n"))
	}
}

// TestNormalizeAppliesDisplayRules: lines the pinned FRR hides or shortens
// compare equal to what it displays.
func TestNormalizeAppliesDisplayRules(t *testing.T) {
	written := "# hash comment\nip forwarding\nlog syslog debugging\n" + strings.Replace(config,
		" neighbor PG peer-group\n", " # indented hash comment\n bgp ebgp-requires-policy\n neighbor PG peer-group\n", 1)
	displayed := "log syslog\n" + config
	if diff := Diff(Normalize(written), Normalize(displayed)); len(diff) > 0 {
		t.Errorf("display rules not applied:\n%s", strings.Join(diff, "\n"))
	}
	turnedOff := strings.Replace(config, " neighbor PG peer-group\n",
		" no bgp ebgp-requires-policy\n neighbor PG peer-group\n", 1)
	if diff := Diff(Normalize(config), Normalize(turnedOff)); len(diff) == 0 {
		t.Error("turning ebgp-requires-policy off compares equal")
	}
}

// TestNormalizeHidesDefaultMaximumPaths: FRR hides maximum-paths at its
// default of 64, and displays every other value.
func TestNormalizeHidesDefaultMaximumPaths(t *testing.T) {
	withPaths := func(n string) string {
		return strings.Replace(config, "  neighbor PG activate\n", "  neighbor PG activate\n  maximum-paths "+n+"\n", 1)
	}
	if diff := Diff(Normalize(withPaths("64")), Normalize(config)); len(diff) > 0 {
		t.Errorf("maximum-paths 64 is not hidden:\n%s", strings.Join(diff, "\n"))
	}
	if diff := Diff(Normalize(withPaths("8")), Normalize(config)); len(diff) == 0 {
		t.Error("maximum-paths 8 compares equal to the default")
	}
}

// TestNormalizeKeepsContexts: the same line in a different context, or a
// changed line, is a difference.
func TestNormalizeKeepsContexts(t *testing.T) {
	for name, changed := range map[string]string{
		"line moved to the other family": strings.Replace(config, "ipv6 unicast", "ipv4 unicast", 1),
		"set changed":                    strings.Replace(config, "64500:1", "64500:2", 1),
		"bmp line dropped":               strings.Replace(config, "  bmp connect 127.0.0.1 port 1\n", "", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if diff := Diff(Normalize(config), Normalize(changed)); len(diff) == 0 {
				t.Error("a changed configuration compares equal")
			}
		})
	}
}

// bfdWritten is a BFD profile and neighbor as an operator writes them.
const bfdWritten = `bfd
 profile fabric
  detect-multiplier 3
  receive-interval 300
  transmit-interval 150
!
router bgp 64500
 neighbor 2001:db8::1 bfd profile fabric
`

// bfdDisplayed is how FRR shows bfdWritten.
const bfdDisplayed = `router bgp 64500
 neighbor 2001:db8::1 bfd
 neighbor 2001:db8::1 bfd profile fabric
exit
!
bfd
 profile fabric
  transmit-interval 150
 exit
 !
exit
`

// TestNormalizeBFD: the bfd block is a context with a nested context per
// profile, default timers and the implied bare neighbor line compare equal,
// and a changed timer or profile does not.
func TestNormalizeBFD(t *testing.T) {
	if diff := Diff(Normalize(bfdWritten), Normalize(bfdDisplayed)); len(diff) > 0 {
		t.Errorf("BFD display rules not applied:\n%s", strings.Join(diff, "\n"))
	}
	cfg := Normalize(bfdDisplayed)
	if cfg["bfd / profile fabric"]["transmit-interval 150"] != 1 {
		t.Errorf("profile line not in its context: %v", cfg)
	}
	for name, changed := range map[string]string{
		"timer changed":         strings.Replace(bfdDisplayed, "transmit-interval 150", "transmit-interval 200", 1),
		"timer moved":           strings.Replace(bfdDisplayed, "transmit-interval 150", "receive-interval 150", 1),
		"profile renamed":       strings.Replace(bfdDisplayed, " profile fabric\n ", " profile other\n ", 1),
		"neighbor profile gone": strings.Replace(bfdDisplayed, " neighbor 2001:db8::1 bfd profile fabric\n", "", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if changed == bfdDisplayed {
				t.Fatal("replacement did not apply")
			}
			if diff := Diff(Normalize(bfdDisplayed), Normalize(changed)); len(diff) == 0 {
				t.Error("a changed configuration compares equal")
			}
		})
	}
}
