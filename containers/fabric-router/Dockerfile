# Fabric router image: the upstream FRR image used for the eBGP fabric/transit
# roles in deploy/containerlab, layered with common network debugging tools
# so issues can be triaged from inside the container without a separate
# toolbox image, plus fabric-config-agent, which installs and live-reloads
# each node's own frr.conf from its fabric-router.<nodename> ConfigMap.
ARG FRR_VERSION=10.7.1


# Build fabric-config-agent. It imports no eBPF packages, so unlike the other
# Go images this needs no clang or go generate step.
FROM --platform=$BUILDPLATFORM golang:1.26 AS builder
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG GIT_COMMIT=unknown
ARG GIT_TREE_STATE=unknown
ARG BUILD_DATE=unknown
ARG SPDX_LICENSE=AGPL-3.0-or-later
ARG GIT_URL=https://github.com/datum-cloud/galactic

WORKDIR /workspace
COPY go.mod go.mod
COPY go.sum go.sum
RUN go mod download

COPY cmd/ cmd/
COPY api/ api/
COPY internal/ internal/
COPY pkg/ pkg/

RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build \
    -ldflags "-s -w \
      -X go.datum.net/galactic/internal/metadata.Version=${VERSION} \
      -X go.datum.net/galactic/internal/metadata.GitCommit=${GIT_COMMIT} \
      -X go.datum.net/galactic/internal/metadata.GitTreeState=${GIT_TREE_STATE} \
      -X go.datum.net/galactic/internal/metadata.BuildDate=${BUILD_DATE} \
      -X go.datum.net/galactic/internal/metadata.SPDXLicense=${SPDX_LICENSE} \
      -X go.datum.net/galactic/internal/metadata.GitURL=${GIT_URL}" \
    -o fabric-config-agent ./cmd/fabric-config-agent

# Build FRR's BMP module with the patches in containers/fabric-router/patches.
# FRR 10.7.1 loses a session's received OPEN when a connection collision is
# resolved in favor of its own outgoing connection and the other connection
# had sent its OPEN without receiving one (FRR keeps the placeholder OPEN for
# every later Peer Up, which BMP collectors reject). Fixed on FRR master by
# FRRouting/frr#23456, which no release contains yet; drop this stage and its
# COPY below once the pinned FRR_VERSION does.
#
# It builds in the base image, with the base image's own configure options, so
# the module matches the bgpd that loads it.
FROM quay.io/frrouting/frr:${FRR_VERSION} AS frr-bmp-build
ARG FRR_VERSION
RUN apk add --no-cache \
      autoconf automake libtool bison flex gawk patch make build-base \
      pkgconf python3-dev py3-sphinx texinfo perl linux-headers \
      json-c-dev c-ares-dev libcap-dev readline-dev ncurses-dev \
      pcre2-dev libyang-dev rtrlib-dev elfutils-dev protobuf-c-dev \
      protobuf-c-compiler lua5.3-dev net-snmp-dev libedit-dev \
      openssl-dev git
ADD --checksum=sha256:6aaf9d89deb94eeda6acceaa6fe48d8cd365d0908231e58f628538ff49696fc4 \
    https://github.com/FRRouting/frr/archive/refs/tags/frr-${FRR_VERSION}.tar.gz /frr.tar.gz
RUN mkdir /frr && tar -xzf /frr.tar.gz -C /frr --strip-components=1
COPY containers/fabric-router/patches/ /patches/
WORKDIR /frr
RUN for p in /patches/*.patch; do patch -p1 < "$p"; done
RUN ./bootstrap.sh \
 && ./configure \
      --prefix=/usr --sysconfdir=/etc --localstatedir=/var \
      --sbindir=/usr/lib/frr --libdir=/usr/lib \
      --enable-rpki --enable-vtysh --enable-multipath=64 \
      --enable-vty-group=frrvty --enable-user=frr --enable-group=frr \
      --enable-pcre2posix --enable-scripting \
 && make -j"$(nproc)" bgpd/bgpd_bmp.la

# The upstream image with the patched BMP module. The FRR parity tests build
# this target.
FROM quay.io/frrouting/frr:${FRR_VERSION} AS frr-patched
COPY --from=frr-bmp-build /frr/bgpd/.libs/bgpd_bmp.so /usr/lib/frr/modules/bgpd_bmp.so

FROM frr-patched

RUN apk add --no-cache --upgrade 'ca-certificates>=20261020-r0'
RUN ! grep -q MIICTjCCAdOgAwIBAgIKPPYHqWhwDtqLhDAKBggqhkjOPQQDAzBrMQswCQYDVQQG /etc/ssl/certs/ca-certificates.crt

RUN apk add --no-cache \
      tcpdump \
      mtr \
      busybox-extras \
      bind-tools \
      curl

# Static FRR config common to every fabric/transit role. Copied to a
# non-standard path (rather than /etc/frr directly) because /etc/frr is an
# emptyDir in the fabric DaemonSet, populated at pod start by
# fabric-config-agent's init container: it seeds /etc/frr from here, then
# layers the node's own frr.conf (and any daemons/vtysh.conf override) from
# its ConfigMap on top.
COPY containers/fabric-router/daemons containers/fabric-router/vtysh.conf /etc/frr-defaults/

COPY --from=builder /workspace/fabric-config-agent /usr/bin/fabric-config-agent
