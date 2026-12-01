// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package listener is core's half of the Galactic Edge public listener, run
// by galactic-controller --role=cell --edge. It keeps one ingress gVPC per
// provider that may hold a listener, in the gateway namespace, with a fabric
// identity and a /64 the operator configures. It admits each EdgeListener,
// reports which of its listener attachments serve, publishes the /128 of
// each serving attachment, and writes one gateway NetworkService per port of
// each accepted listener. A listener's NetworkServices go before its /128s.
package listener
