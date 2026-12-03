// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

func TestRetryDeadline(t *testing.T) {
	t0 := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	stamp := func(d time.Duration) string { return t0.Add(d).Format(time.RFC3339Nano) }
	for name, tc := range map[string]struct {
		issued, retired string
		want            time.Time
	}{
		"neither recorded":                  {want: time.Time{}},
		"issued before issue time recorded": {retired: stamp(0), want: t0.Add(RetryWindow)},
		"retired right after issue": {issued: stamp(0), retired: stamp(time.Second),
			want: t0.Add(time.Second + RetryWindow)},
		"retired long after issue": {issued: stamp(0), retired: stamp(time.Minute),
			want: t0.Add(RetryWindow + maxCallerSkew)},
		"issued, not retired": {issued: stamp(0), want: t0.Add(RetryWindow + maxCallerSkew)},
	} {
		t.Run(name, func(t *testing.T) {
			s := &galacticv1alpha1.EdgeService{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{}}}
			if tc.issued != "" {
				s.Annotations[AnnotationIssuedAt] = tc.issued
			}
			if tc.retired != "" {
				s.Annotations[AnnotationRetiredAt] = tc.retired
			}
			if got := retryDeadline(s); !got.Equal(tc.want) {
				t.Fatalf("retryDeadline = %v, want %v", got, tc.want)
			}
		})
	}
}
