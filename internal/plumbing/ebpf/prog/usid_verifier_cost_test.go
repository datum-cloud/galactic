// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package prog

import (
	"errors"
	"regexp"
	"strconv"
	"testing"

	"github.com/cilium/ebpf"
)

// verifierCostBudget is the most instructions the verifier may process for
// either program. The kernel's own limit is 1,000,000, but crossing it is a
// cliff, not a slope: clamp_tcp_mss's option walk cost about 4,000 at 20 steps
// and over 1,000,000 at 40, which failed every load on every node. This budget
// leaves modest headroom above today's largest program, usid_ingress, which
// costs between about 21,800 and 24,300 instructions depending on the kernel.
// It remains 35 times below the kernel limit, so a change that starts
// multiplying verifier states fails here, in a unit test, long before it
// reaches the cliff.
//
// Raising it is fine when a change genuinely needs the room. Measure first:
// this test logs each program's cost.
//
// Interface traffic policy raised it from 20,000 to 24,000. Each program that
// calls tp_capture and tp_decide verifies both global functions once, about
// 2,900 instructions whatever the rule count: usid_ingress went from 18,255 to
// about 21,100 and usid_egress from 9,701 to about 12,500 (clang 21).
//
// Kernel 7.0's verifier raised it from 24,000 to 28,000. With the same source
// and clang 18, usid_ingress costs 21,840 on kernel 6.17 and 24,292 on 7.0.
//
// Translating ICMP errors about VIP flows for their backends raised it from
// 28,000 to 32,000. usid_ingress verifies two more global functions,
// vip_icmp_ingress and vip_siit_icmp_ingress, once each: on the same CI
// runner it went from 22,615 to 28,703 instructions, and usid_egress stayed
// at 25,967.
//
// VLAN transport together with Galactic Worker's Local handoffs, measured
// before the ICMP translation, cost usid_ingress 27,718 with VLAN transport
// alone, 27,573 with the Worker handoffs alone, and 28,238 with both. Each
// adds a fixed number of instructions rather than multiplying verifier
// states.
//
// Answering a packet too big for its tenant interface with an ICMP error
// raised it from 32,000 to 36,000. usid_ingress verifies one more global
// function, send_too_big_inbound, once, and usid_egress calls
// listener_icmp_error for any tenant's ICMPv6 error. On the same CI runner
// usid_ingress went from 29,071 to 33,820 instructions and usid_egress from
// 27,871 to 29,579.
const verifierCostBudget = 36000

var processedInsns = regexp.MustCompile(`processed (\d+) insns`)

// TestUsid_VerifierCostStaysFarBelowLimit loads both programs with verifier
// statistics on and fails if either one's processed-instruction count passes
// verifierCostBudget.
func TestUsid_VerifierCostStaysFarBelowLimit(t *testing.T) {
	requireRoot(t)
	spec, err := LoadUsid()
	if err != nil {
		t.Fatalf("load spec: %v", err)
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
		Programs: ebpf.ProgramOptions{LogLevel: ebpf.LogLevelStats},
	})
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			t.Fatalf("verifier rejected the datapath:\n%+v", ve)
		}
		t.Fatalf("load collection: %v", err)
	}
	defer coll.Close() //nolint:errcheck // test cleanup

	for _, name := range []string{"usid_ingress", "usid_egress"} {
		p := coll.Programs[name]
		if p == nil {
			t.Fatalf("program %q missing from the collection", name)
		}
		m := processedInsns.FindStringSubmatch(p.VerifierLog)
		if m == nil {
			t.Fatalf("%s: no processed-instruction count in the verifier log:\n%s", name, p.VerifierLog)
		}
		n, err := strconv.Atoi(m[1])
		if err != nil {
			t.Fatalf("%s: parse count %q: %v", name, m[1], err)
		}
		t.Logf("%s: verifier processed %d instructions (budget %d)", name, n, verifierCostBudget)
		if n > verifierCostBudget {
			t.Errorf("%s: verifier processed %d instructions, over the %d budget", name, n, verifierCostBudget)
		}
	}
}
