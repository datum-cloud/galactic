// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package worker

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// probeReplay feeds awaitDatagram a script: each send is recorded, and each
// receive returns the next scripted result, or nothing once the script is out.
type probeReplay struct {
	sends int
	got   []struct {
		data []byte
		err  error
	}
	// onSend, when set, runs at each send and may add to the script.
	onSend func(r *probeReplay)
}

func (r *probeReplay) send() error {
	r.sends++
	if r.onSend != nil {
		r.onSend(r)
	}
	return nil
}

func (r *probeReplay) recv() ([]byte, error) {
	if len(r.got) == 0 {
		return nil, errNoDatagram
	}
	g := r.got[0]
	r.got = r.got[1:]
	return g.data, g.err
}

func (r *probeReplay) deliver(data string) {
	r.got = append(r.got, struct {
		data []byte
		err  error
	}{data: []byte(data)})
}

func TestAwaitDatagramSendsAgainAfterALostSend(t *testing.T) {
	r := &probeReplay{}
	r.onSend = func(r *probeReplay) {
		if r.sends == 3 { // the first two sends are lost
			r.deliver("step/vpcA")
		}
	}
	sends, err := awaitDatagram(r.send, r.recv, "vpcA", []byte("step/vpcA"), time.Millisecond, time.Second)
	if err != nil {
		t.Fatalf("awaitDatagram = %v, want the third send to arrive", err)
	}
	if r.sends != 3 || sends != 3 {
		t.Errorf("sent %d times and reported %d, want 3 and 3", r.sends, sends)
	}
}

func TestAwaitDatagramSkipsAnEarlierStepsRepeat(t *testing.T) {
	r := &probeReplay{}
	r.deliver("earlier/vpcA")
	r.deliver("step/vpcA")
	if _, err := awaitDatagram(r.send, r.recv, "vpcA", []byte("step/vpcA"), time.Second, time.Second); err != nil {
		t.Fatalf("awaitDatagram = %v, want the repeat skipped and the step's message accepted", err)
	}
}

func TestAwaitDatagramRefusesAnotherVPCsDatagram(t *testing.T) {
	r := &probeReplay{}
	r.deliver("step/vpcB")
	_, err := awaitDatagram(r.send, r.recv, "vpcA", []byte("step/vpcA"), time.Second, time.Second)
	if err == nil || !strings.Contains(err.Error(), `"step/vpcB"`) {
		t.Fatalf("awaitDatagram = %v, want an error naming the other VPC's datagram", err)
	}
}

func TestAwaitDatagramReportsTheSendsWhenNothingArrives(t *testing.T) {
	r := &probeReplay{}
	_, err := awaitDatagram(r.send, r.recv, "vpcA", []byte("step/vpcA"), 5*time.Millisecond, 60*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "received nothing after") {
		t.Fatalf("awaitDatagram = %v, want a timeout", err)
	}
	if r.sends < 3 {
		t.Errorf("sent %d times in 60ms at a 5ms interval, want at least 3", r.sends)
	}
}

func TestAwaitDatagramStopsOnAReceiveError(t *testing.T) {
	boom := errors.New("boom")
	r := &probeReplay{}
	r.got = append(r.got, struct {
		data []byte
		err  error
	}{err: boom})
	_, err := awaitDatagram(r.send, r.recv, "vpcA", []byte("step/vpcA"), time.Second, time.Second)
	if !errors.Is(err, boom) {
		t.Fatalf("awaitDatagram = %v, want the receive error", err)
	}
}

func TestAwaitDatagramReportsASendError(t *testing.T) {
	boom := errors.New("boom")
	sends, err := awaitDatagram(func() error { return boom }, func() ([]byte, error) { return nil, errNoDatagram },
		"vpcA", []byte("step/vpcA"), time.Second, time.Second)
	if !errors.Is(err, boom) || sends != 0 {
		t.Fatalf("awaitDatagram = %d, %v; want 0 sends and the send error", sends, err)
	}
}
