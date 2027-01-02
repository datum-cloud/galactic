// Copyright 2025 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package hash provides deterministic hashing of DesiredRouter values.
package hash

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"

	"go.datum.net/galactic/internal/model"
)

// sortableRouter is a copy of DesiredRouter with all slices sorted for
// deterministic serialization.
type sortableRouter struct {
	Namespace       string
	Name            string
	LocalASN        int64
	RouterID        string
	AddressFamilies []model.AddressFamily
	ListenPort      *int32
	Peers           []sortablePeer
	VRFInstances    []sortableVRFInstance
	Advertisements  []sortableAdvertisement
	Policies        []sortablePolicy
}

type sortablePeer struct {
	Name            string
	PeerASN         int64
	Address         string
	AddressFamilies []model.AddressFamily
	HoldTime        int64
	KeepaliveTime   int64
	AuthPassword    string
}

type sortableVRFInstance struct {
	Name               string
	VRFID              int32
	ImportRouteTargets []string
	ExportRouteTargets []string
}

type sortableAdvertisement struct {
	Name            string
	AddressFamily   model.AddressFamily
	Prefixes        []string
	Communities     []string
	LocalPreference *uint32
	MED             *uint32
	NextHop         string
	SRv6SID         string
	VRFID           *int32
}

type sortablePolicy struct {
	Name      string
	Direction model.BGPPolicyDirection
	Terms     []sortablePolicyTerm
}

type sortablePolicyTerm struct {
	Sequence int32
	Match    sortablePolicyMatch
	Action   model.BGPPolicyAction
	Set      *model.DesiredPolicySetActions
}

type sortablePolicyMatch struct {
	Any             bool
	AddressFamilies []model.AddressFamily
}

// DesiredRouter computes a deterministic hex-encoded SHA-256 hash of r.
// Slices are sorted before marshaling so field order does not affect the hash.
func DesiredRouter(r model.DesiredRouter) (string, error) {
	sr := toSortable(r)
	b, err := json.Marshal(sr)
	if err != nil {
		return "", fmt.Errorf("marshal desired router: %w", err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func toSortable(r model.DesiredRouter) sortableRouter {
	sr := sortableRouter{
		Namespace:  r.Namespace,
		Name:       r.Name,
		LocalASN:   r.LocalASN,
		RouterID:   r.RouterID,
		ListenPort: r.ListenPort,
	}

	// Sort address families by AFI+SAFI string.
	sr.AddressFamilies = sortAFs(r.AddressFamilies)

	// Sort peers by Address.
	peers := make([]sortablePeer, len(r.Peers))
	for i, p := range r.Peers {
		peers[i] = sortablePeer{
			Name:            p.Name,
			PeerASN:         p.PeerASN,
			Address:         p.Address,
			AddressFamilies: sortAFs(p.AddressFamilies),
			HoldTime:        int64(p.HoldTime),
			KeepaliveTime:   int64(p.KeepaliveTime),
			AuthPassword:    p.AuthPassword,
		}
	}
	sort.Slice(peers, func(i, j int) bool { return peers[i].Address < peers[j].Address })
	sr.Peers = peers

	// Sort VRF instances by Name, so adding, removing or changing one moves
	// the hash and is applied.
	vrfs := make([]sortableVRFInstance, len(r.VRFInstances))
	for i, v := range r.VRFInstances {
		vrfs[i] = sortableVRFInstance{
			Name:               v.Name,
			VRFID:              v.VRFID,
			ImportRouteTargets: sorted(v.ImportRouteTargets),
			ExportRouteTargets: sorted(v.ExportRouteTargets),
		}
	}
	sort.Slice(vrfs, func(i, j int) bool { return vrfs[i].Name < vrfs[j].Name })
	sr.VRFInstances = vrfs

	// Sort advertisements by Name.
	advs := make([]sortableAdvertisement, len(r.Advertisements))
	for i, a := range r.Advertisements {
		advs[i] = sortableAdvertisement{
			Name:            a.Name,
			AddressFamily:   a.AddressFamily,
			Prefixes:        sorted(a.Prefixes),
			Communities:     sorted(a.Communities),
			LocalPreference: a.LocalPreference,
			MED:             a.MED,
			NextHop:         a.NextHop,
			SRv6SID:         a.SRv6SID,
			VRFID:           a.VRFID,
		}
	}
	sort.Slice(advs, func(i, j int) bool { return advs[i].Name < advs[j].Name })
	sr.Advertisements = advs

	// Sort policies by Direction+Name.
	policies := make([]sortablePolicy, len(r.Policies))
	for i, p := range r.Policies {
		terms := make([]sortablePolicyTerm, len(p.Terms))
		for j, t := range p.Terms {
			terms[j] = sortablePolicyTerm{
				Sequence: t.Sequence,
				Match: sortablePolicyMatch{
					Any:             t.Match.Any,
					AddressFamilies: sortAFs(t.Match.AddressFamilies),
				},
				Action: t.Action,
				Set:    t.Set,
			}
		}
		sort.Slice(terms, func(a, b int) bool { return terms[a].Sequence < terms[b].Sequence })
		policies[i] = sortablePolicy{
			Name:      p.Name,
			Direction: p.Direction,
			Terms:     terms,
		}
	}
	sort.Slice(policies, func(i, j int) bool {
		di := string(policies[i].Direction) + "/" + policies[i].Name
		dj := string(policies[j].Direction) + "/" + policies[j].Name
		return di < dj
	})
	sr.Policies = policies

	return sr
}

// sortAFs sorts address families by their AFI+SAFI string representation.
func sortAFs(afs []model.AddressFamily) []model.AddressFamily {
	if len(afs) == 0 {
		return afs
	}
	out := make([]model.AddressFamily, len(afs))
	copy(out, afs)
	sort.Slice(out, func(i, j int) bool {
		ki := string(out[i].AFI) + "/" + string(out[i].SAFI)
		kj := string(out[j].AFI) + "/" + string(out[j].SAFI)
		return ki < kj
	})
	return out
}

// sorted returns a sorted copy of s.
func sorted(s []string) []string {
	if len(s) == 0 {
		return s
	}
	out := make([]string, len(s))
	copy(out, s)
	sort.Strings(out)
	return out
}
