// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package xdpmode

import (
	"slices"
	"strings"
	"testing"
)

func TestParseSetting(t *testing.T) {
	for _, tt := range []struct {
		value string
		want  Setting
	}{
		{"", SettingAuto},
		{"auto", SettingAuto},
		{SettingNativeValue, SettingNative},
		{SettingGenericValue, SettingGeneric},
	} {
		got, err := ParseSetting(tt.value)
		if err != nil {
			t.Errorf("ParseSetting(%q): %v", tt.value, err)
			continue
		}
		if got != tt.want {
			t.Errorf("ParseSetting(%q) = %s, want %s", tt.value, got, tt.want)
		}
		if tt.value != "" && got.String() != tt.value {
			t.Errorf("%s.String() = %q, want %q", got, got.String(), tt.value)
		}
	}
}

func TestParseSetting_RejectsAnInvalidValue(t *testing.T) {
	for _, value := range []string{"skb", "drv", "Generic", " native", "auto,generic"} {
		_, err := ParseSetting(value)
		if err == nil {
			t.Errorf("ParseSetting(%q): want an error", value)
			continue
		}
		for _, want := range []string{SettingEnv, `"auto"`, `"native"`, `"generic"`, value} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("ParseSetting(%q) error %q does not mention %q", value, err, want)
			}
		}
	}
}

// TestSelect_Forced covers every forced decision, with and without a NIC
// whose driver selects generic mode on its own.
func TestSelect_Forced(t *testing.T) {
	tests := []struct {
		name            string
		build           func(f *fakeSysfs)
		setting         Setting
		want            Mode
		wantReason      string
		wantForcedOver  []string
		wantDriversSeen int
	}{
		{
			name:            "generic on a host without bnxt_en",
			build:           func(f *fakeSysfs) { f.physical(testNIC1, "igb"); f.virtual("veth0") },
			setting:         SettingGeneric,
			want:            Generic,
			wantReason:      "forced by GALACTIC_XDP_MODE=generic; the drivers alone would select native",
			wantDriversSeen: 1,
		},
		{
			name:            "generic on a bnxt_en host agrees with the drivers",
			build:           func(f *fakeSysfs) { f.physical("ens3", "bnxt_en") },
			setting:         SettingGeneric,
			want:            Generic,
			wantReason:      "forced by GALACTIC_XDP_MODE=generic; the drivers alone would select generic",
			wantDriversSeen: 1,
		},
		{
			name:            "native on a host without bnxt_en",
			build:           func(f *fakeSysfs) { f.physical(testNIC1, "igb") },
			setting:         SettingNative,
			want:            Native,
			wantReason:      "forced by GALACTIC_XDP_MODE=native; the drivers alone would select native",
			wantDriversSeen: 1,
		},
		{
			name: "native on a bnxt_en host names the NICs it runs over",
			build: func(f *fakeSysfs) {
				f.physical(testNIC1, "igb")
				f.physical("ens3", "bnxt_en")
				f.physical("ens7", "bnxt_en")
			},
			setting:         SettingNative,
			want:            Native,
			wantReason:      "forced by GALACTIC_XDP_MODE=native; the drivers alone would select generic",
			wantForcedOver:  []string{testBnxt3, "ens7=bnxt_en"},
			wantDriversSeen: 3,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeSysfs(t)
			tt.build(f)
			got, err := Select(tt.setting)
			if err != nil {
				t.Fatalf("Select: %v", err)
			}
			if got.Mode != tt.want || got.Source != SourceForced {
				t.Errorf("Mode, Source = %s, %q; want %s, %q", got.Mode, got.Source, tt.want, SourceForced)
			}
			if got.Reason != tt.wantReason {
				t.Errorf("Reason = %q, want %q", got.Reason, tt.wantReason)
			}
			if !slices.Equal(got.ForcedOverDrivers, tt.wantForcedOver) {
				t.Errorf("ForcedOverDrivers = %v, want %v", got.ForcedOverDrivers, tt.wantForcedOver)
			}
			if len(got.Drivers) != tt.wantDriversSeen {
				t.Errorf("Drivers = %v, want %d", got.Drivers, tt.wantDriversSeen)
			}
		})
	}
}

// TestSelect_ForcedStillChecksTargets shows that forcing a mode skips none of
// the checks a driver-based decision makes.
func TestSelect_ForcedStillChecksTargets(t *testing.T) {
	f := newFakeSysfs(t)
	f.physical(testNIC1, "igb")
	f.unbound("eno3")
	for _, setting := range []Setting{SettingNative, SettingGeneric} {
		_, err := Select(setting, "eno3", "eno9")
		if err == nil {
			t.Fatalf("Select(%s): want an error", setting)
		}
		for _, want := range []string{"read driver of eno3", "interface eno9 does not exist"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("Select(%s) error %q does not mention %q", setting, err, want)
			}
		}
	}
}

func TestSelect_RejectsAnUnknownSetting(t *testing.T) {
	newFakeSysfs(t)
	if _, err := Select(Setting(7)); err == nil {
		t.Fatal("Select with an unknown setting: want an error")
	}
}
