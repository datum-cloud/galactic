// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"go.datum.net/galactic/internal/metadata"
)

const (
	appName = "galactic-connectip"

	appDesc = `Galactic CONNECT-IP client

 Joins a VPC through a MASQUE provider with one CONNECT-IP (RFC 9484)
 request over HTTP/3, then sends ICMPv6 echo requests (ping) or opens a
 TCP connection (tcp) from the address the provider assigns. Packets go
 through a userspace network stack, so it needs no TUN device and no
 CAP_NET_ADMIN. Ships in the galactic-debug image.

 The credential file holds the bearer credential: a grant from the MASQUE
 grant authority, or a dck1 device key token.

 Find more information at: https://www.datum.net/docs`
)

func newRootCommand() *cobra.Command {
	opts := &options{}
	cmd := &cobra.Command{
		Use:           appName,
		Short:         strings.Split(appDesc, "\n")[0],
		Long:          appDesc,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}
	f := cmd.PersistentFlags()
	f.StringVar(&opts.endpoint, "endpoint", "", "provider host:port; the host is the TLS server name")
	f.StringVar(&opts.server, "server", "", "[address]:port to dial instead of --endpoint's")
	f.StringVar(&opts.credentialFile, "credential-file", "", "file holding the bearer credential")
	f.StringVar(&opts.vpc, "vpc", "", "VPC to join, sent as the Galactic-VPC header")
	f.StringVar(&opts.caFile, "ca", "",
		"PEM file of the CA that signed the provider's certificate (default: system roots)")
	f.StringVar(&opts.src, "src", "", "source address inside the assigned prefix (default: its first address)")
	f.Uint32Var(&opts.mtu, "mtu", 1280, "largest IPv6 packet the userspace stack sends")
	f.DurationVar(&opts.connectTimeout, "connect-timeout", 15*time.Second,
		"time allowed to join the VPC, and then to open a TCP connection")
	f.Bool("build-info", false, "Print build information and exit")
	f.BoolP("version", "V", false, "Print version and exit")
	cmd.PersistentPreRunE = func(cmd *cobra.Command, _ []string) error {
		if ok, _ := cmd.Flags().GetBool("build-info"); ok {
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), metadata.BuildInfo(appName))
			os.Exit(0)
		}
		if ok, _ := cmd.Flags().GetBool("version"); ok {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s version %s\n", appName, metadata.Version)
			os.Exit(0)
		}
		return nil
	}
	cmd.AddCommand(newPingCommand(opts), newTCPCommand(opts))
	return cmd
}

func newPingCommand(opts *options) *cobra.Command {
	p := pingOptions{}
	cmd := &cobra.Command{
		Use:   "ping <ipv6-address>",
		Short: "Send ICMPv6 echo requests through the tunnel",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dst, err := parseIPv6(args[0])
			if err != nil {
				return err
			}
			switch {
			case p.count < 1:
				return fmt.Errorf("--count %d: want at least 1", p.count)
			case p.interval <= 0:
				return fmt.Errorf("--interval %s: want more than 0", p.interval)
			case p.size < minEchoSize:
				return fmt.Errorf("--size %d: want at least %d", p.size, minEchoSize)
			}
			s, err := opts.open(cmd.Context(), cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			defer s.close()
			return ping(cmd.Context(), s, dst, p, cmd.OutOrStdout())
		},
	}
	cmd.Flags().IntVarP(&p.count, "count", "c", 4, "echo requests to send")
	cmd.Flags().DurationVarP(&p.interval, "interval", "i", time.Second, "time between echo requests")
	cmd.Flags().DurationVarP(&p.wait, "wait", "W", 2*time.Second, "time to wait for replies after the last request")
	cmd.Flags().IntVarP(&p.size, "size", "s", 64, "IPv6 packet size in bytes")
	cmd.Flags().IntVar(&p.id, "id", os.Getpid()&0xffff, "ICMPv6 echo identifier")
	return cmd
}

func newTCPCommand(opts *options) *cobra.Command {
	return &cobra.Command{
		Use:   "tcp <[ipv6-address]:port>",
		Short: "Open a TCP connection through the tunnel and copy stdin and stdout over it",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dst, err := netip.ParseAddrPort(args[0])
			if err != nil {
				return err
			}
			if _, err := parseIPv6(dst.Addr().String()); err != nil {
				return err
			}
			s, err := opts.open(cmd.Context(), cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			defer s.close()
			return tcpConnect(cmd.Context(), s, dst, opts.mtu, opts.connectTimeout,
				cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr())
		},
	}
}

// minEchoSize is the smallest echo request: the IPv6 and ICMPv6 echo
// headers.
const minEchoSize = 48

// parseIPv6 parses s as an IPv6 address, refusing IPv4 and IPv4-mapped
// addresses.
func parseIPv6(s string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, err
	}
	if !addr.Is6() || addr.Is4In6() {
		return netip.Addr{}, fmt.Errorf("destination %s is not IPv6", addr)
	}
	return addr, nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := newRootCommand().ExecuteContext(ctx)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, appName+":", err)
		os.Exit(1)
	}
}
