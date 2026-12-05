// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package control is the tailnet coordination server. It speaks the
// Tailscale control protocol to stock clients and to tailnet provider pods:
// the Noise (ts2021) upgrade, registration and the map long-poll. One server
// serves every tailnet; the auth key a client presents picks its tailnet.
//
// Devices register with a TailnetAuthKey and get a TailnetDevice holding
// their /128. Provider pods register with their projected ServiceAccount
// token, checked through TokenReview, as the node of their EdgeInstance in
// one tailnet. Netmaps pair each device with the accepted holder of its
// shard's EdgeRoute and nothing else.
//
// Durable state lives in the API: devices, key use, and each provider
// node's keys in an annotation on the tailnet's EdgeService. Live session
// state (disco keys, endpoints, open polls) is in memory, so one replica
// serves at a time.
package control
