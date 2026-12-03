// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"flag"
	"io"
	"net"
	"time"
)

// tcpSink accepts one TCP connection on -listen, reads it until the peer
// closes it or -timeout passes, and prints {"t","from","bytes"}, with "error"
// when the read ended on anything but the peer's close. It prints
// {"t","listening"} once it accepts connections.
func tcpSink(args []string) error {
	fs := flag.NewFlagSet("tcpsink", flag.ExitOnError)
	listen := fs.String("listen", "", "[address]:port to accept one connection on")
	timeout := fs.Duration("timeout", time.Minute, "how long to wait for the connection and its data")
	_ = fs.Parse(args)
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", *listen)
	if err != nil {
		return err
	}
	defer func() { _ = ln.Close() }()
	deadline := time.Now().Add(*timeout)
	if err := ln.(*net.TCPListener).SetDeadline(deadline); err != nil {
		return err
	}
	if err := out.Encode(map[string]any{"t": boottime(), "listening": ln.Addr().String()}); err != nil {
		return err
	}
	c, err := ln.Accept()
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if err := c.SetDeadline(deadline); err != nil {
		return err
	}
	n, err := io.Copy(io.Discard, c)
	event := map[string]any{"t": boottime(), "from": c.RemoteAddr().String(), "bytes": n}
	if err != nil {
		event["error"] = err.Error()
	}
	return out.Encode(event)
}
