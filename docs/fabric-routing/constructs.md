# FRR constructs the typed API covers

`frrimport` turns a fabric `frr.conf` into typed BGP resources, and the compiler renders those resources back into `frr.conf`. Both cover the FRR lines below and nothing else. The importer refuses any other line by name, with `not a construct the fabric conformance matrix covers`, so a configuration never loses a line silently. `TestImportCompileParity` imports each synthetic fixture in `internal/fabric/routing/testdata/` and checks that it compiles back to the same configuration.

Fields are written as `<Kind>.<path>`. `FRRRouterParameters` applies to every router of a class; `BGPRouter` applies to one router.

## Top level

| FRR line                                                    | Typed field                                                    |
| ----------------------------------------------------------- | -------------------------------------------------------------- |
| `frr defaults traditional`                                  | `FRRRouterParameters.spec.defaultsProfile`; only `traditional` |
| `hostname <node><suffix>`                                   | `FRRRouterParameters.spec.hostnameSuffix`                      |
| `log file <path> <level>`                                   | `FRRRouterParameters.spec.logFile`                             |
| `log syslog [<level>]`                                      | `FRRRouterParameters.spec.logSyslog`                           |
| `ip forwarding`, `ipv6 forwarding`                          | none; host configuration, which the importer skips             |
| `ip route`, `ipv6 route` `<prefix> Null0\|<address>`        | `BGPStaticRoute`                                               |
| `ip\|ipv6 prefix-list <name> seq <n> permit\|deny <prefix>` | `BGPPrefixList.spec.entries`, with optional `ge` and `le`      |
| `bgp [large-]community-list standard <name> permit <value>` | `BGPCommunitySet.spec.entries`                                 |
| `route-map <name> permit\|deny <seq>`                       | `BGPPolicy.spec.terms`                                         |

## `router bgp`

| FRR line                                     | Typed field                                             |
| -------------------------------------------- | ------------------------------------------------------- |
| `router bgp <asn>`                           | `BGPRouter.spec.localASN`                               |
| `bgp router-id <id>`                         | `BGPRouter.spec.routerID`                               |
| `bgp log-neighbor-changes`                   | `FRRRouterParameters.spec.logNeighborChanges`           |
| `[no] bgp ebgp-requires-policy`              | `FRRRouterParameters.spec.ebgpRequiresPolicy`           |
| `no bgp default ipv4-unicast`                | `FRRRouterParameters.spec.ipv4UnicastDefault: false`    |
| `bgp allow-martian-nexthop`                  | `FRRRouterParameters.spec.allowMartianNexthop`          |
| `bgp bestpath as-path multipath-relax`       | `FRRRouterParameters.spec.asPathMultipathRelax`         |
| `neighbor <group> peer-group`                | `BGPPeerProfile`                                        |
| `neighbor <who> remote-as <asn>`             | `BGPPeer.spec.peerASN` or `BGPPeerProfile.spec.peerASN` |
| `neighbor <address> peer-group <group>`      | `BGPPeer.spec.peerProfileRef`                           |
| `neighbor <address> description <text>`      | `BGPPeer.spec.description`                              |
| `neighbor <address> update-source <source>`  | `BGPPeer.spec.updateSource`                             |
| `neighbor <who> ebgp-multihop <ttl>`         | `transport.ebgpMultihopTTL`                             |
| `neighbor <who> advertisement-interval <s>`  | `transport.advertisementIntervalSeconds`                |
| `neighbor <who> timers connect <s>`          | `transport.connectRetrySeconds`                         |
| `neighbor <who> capability extended-nexthop` | `transport.extendedNextHop`                             |
| `neighbor <who> bfd profile <profile>`       | `transport.bfdProfile`; FRR also displays a bare `bfd`  |

`<who>` is a peer address or a peer group. `transport` is `BGPPeer.spec.transport` for a peer and `BGPPeerProfile.spec.transport` for a group; a peer's field overrides its profile's.

A peer whose address is IPv6 and that is active in `ipv4 unicast` needs `extendedNextHop` (RFC 8950) on itself or its profile. Without it, its IPv4 routes carry no usable next hop over an IPv6-only link, so the compiler refuses the router. A peer-group member cannot turn off its group's capability.

## `address-family ipv4 unicast` and `address-family ipv6 unicast`

| FRR line                                                                | Typed field                                            |
| ----------------------------------------------------------------------- | ------------------------------------------------------ |
| `address-family <afi> unicast`                                          | `BGPRouter.spec.addressFamilies`                       |
| `network <prefix> [route-map <policy>]`                                 | `BGPAdvertisement.spec.prefixes` and `spec.policyRef`  |
| `aggregate-address <prefix> [summary-only] [as-set] [route-map]`        | `BGPAdvertisement.spec.aggregation`                    |
| `redistribute connected\|static\|kernel route-map <policy>`             | `BGPAdvertisement.spec.redistribute`                   |
| `maximum-paths <n>`                                                     | `BGPRouter.spec.familySettings.maximumPaths`           |
| `neighbor <who> activate`                                               | `BGPPeer.spec.addressFamilies` or the profile's family |
| `neighbor <who> soft-reconfiguration inbound`                           | family `softReconfigurationInbound`                    |
| `neighbor <who> maximum-prefix <n> [<pct>] [warning-only\|restart <m>]` | family `prefixLimit`                                   |
| `no neighbor <who> send-community <type>`                               | family `sendCommunity`                                 |
| `neighbor <who> allowas-in <n>`                                         | family `allowASIn`                                     |
| `neighbor <who> route-map <policy> in\|out`                             | family `importPolicyRef` or `exportPolicyRef`          |
| `neighbor <who> next-hop-self [force]`                                  | family `nextHopMode`                                   |
| `neighbor <who> route-reflector-client`                                 | family `routeReflectorClient`                          |
| `neighbor <who> weight <n>`                                             | family `frr.weight`                                    |

A family field lives in `BGPPeer.spec.familySettings` for a peer and in `BGPPeerProfile.spec.addressFamilies` for a group.

The controller reports each `BGPAdvertisement` that names a fabric router in the advertisement's own status. While the router is `Accepted` and `Ready`, `Advertised` and `Ready` are True and `status.advertisedPrefixes` counts `spec.prefixes` plus one for an aggregation; a redistribution adds none. Otherwise both conditions are False with reason `RouterNotAccepted` or `RouterNotReady`, and `advertisedPrefixes` is 0.

`maximum-paths` sets the eBGP multipath width. The pinned FRR allows at most 64, which is also its default; it never displays `maximum-paths 64`, so the compiler leaves that value out. Equal-length paths from different neighbor ASNs share a multipath set only with `asPathMultipathRelax`. `maximum-paths ibgp` is not covered.

## `bmp targets`

| FRR line                                                                       | Typed field                            |
| ------------------------------------------------------------------------------ | -------------------------------------- |
| `bmp targets <name>`                                                           | `FRRRouterParameters.spec.bmpTargets`  |
| `bmp connect <address> port <port> [min-retry] [max-retry] [source-interface]` | `bmpTargets.connect`                   |
| `bmp stats interval <ms>`                                                      | `bmpTargets.statsIntervalMilliseconds` |
| `bmp monitor <afi> unicast loc-rib\|pre-policy\|post-policy`                   | `bmpTargets.monitors`                  |

## `bfd`

| FRR line                     | Typed field                                |
| ---------------------------- | ------------------------------------------ |
| `bfd`, then `profile <name>` | `FRRRouterParameters.spec.bfdProfiles`     |
| `detect-multiplier <n>`      | `bfdProfiles.detectMultiplier`             |
| `receive-interval <ms>`      | `bfdProfiles.receiveIntervalMilliseconds`  |
| `transmit-interval <ms>`     | `bfdProfiles.transmitIntervalMilliseconds` |

[BFD on fabric sessions](operations.md#bfd-on-fabric-sessions) covers turning it on.

## Route-map entry

| FRR line                                    | Typed field                           |
| ------------------------------------------- | ------------------------------------- |
| `description <text>`                        | term `description`                    |
| `match ip\|ipv6 address prefix-list <name>` | term `match.prefixListRef`            |
| `match community <name>`                    | term `match.communitySetRef`          |
| `match large-community <name>`              | term `match.largeCommunitySetRef`     |
| `match interface <name>`                    | term `match.interface`                |
| `set community <values> [additive]`         | term `set.standardCommunities`        |
| `set large-community <values> [additive]`   | term `set.largeCommunities`           |
| `set comm-list <name> delete`               | term `set.deleteCommunitySetRef`      |
| `set large-comm-list <name> delete`         | term `set.deleteLargeCommunitySetRef` |
| `set as-path prepend <asn> ...`             | term `set.asPath`                     |
| `set local-preference <n>`                  | term `set.localPreference`            |
| `set src <address>`                         | term `set.source`                     |
