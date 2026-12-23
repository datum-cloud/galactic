# galactic-debug: an incident-response toolbox for `kubectl debug`, built on
# top of nicolaka/netshoot (already the org's convention -- see
# deploy/containerlab/resources/tenants/base/pod.yaml) rather than
# reimplementing its curated tool set from a stock base. See
# containers/galactic-debug/README.md for how the two `kubectl debug` modes
# below are meant to be used.

# Build galactic-usid (base62<->hex uSID codec CLI), galactic-connectip
# (CONNECT-IP client over a userspace netstack) and the gobgp CLI,
# pinned to the same major version galactic-router embeds (see go.mod's
# github.com/osrg/gobgp/v4 line) so RIB queries against a live GoBGP
# instance speak a protocol version it actually understands.
FROM --platform=$BUILDPLATFORM golang:1.26 AS builder
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG GIT_COMMIT=unknown
ARG GIT_TREE_STATE=unknown
ARG BUILD_DATE=unknown
ARG SPDX_LICENSE=AGPL-3.0-or-later
ARG GIT_URL=https://github.com/datum-cloud/galactic
# Keep in sync with go.mod's github.com/osrg/gobgp/v4 version. This CLI is
# not built from this module's go.sum, so Renovate bumps it through a custom
# manager grouped with the go.mod update (see .github/renovate.json).
# renovate: datasource=go depName=github.com/osrg/gobgp/v4
ARG GOBGP_VERSION=v4.11.0

WORKDIR /workspace

COPY go.mod go.mod
COPY go.sum go.sum
RUN go mod download

COPY cmd/galactic-usid/ cmd/galactic-usid/
COPY cmd/galactic-connectip/ cmd/galactic-connectip/
COPY internal/metadata/ internal/metadata/
COPY internal/plumbing/intf/ internal/plumbing/intf/

RUN for cmd in galactic-usid galactic-connectip; do \
      CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build \
        -ldflags "-s -w \
          -X go.datum.net/galactic/internal/metadata.Version=${VERSION} \
          -X go.datum.net/galactic/internal/metadata.GitCommit=${GIT_COMMIT} \
          -X go.datum.net/galactic/internal/metadata.GitTreeState=${GIT_TREE_STATE} \
          -X go.datum.net/galactic/internal/metadata.BuildDate=${BUILD_DATE} \
          -X go.datum.net/galactic/internal/metadata.SPDXLicense=${SPDX_LICENSE} \
          -X go.datum.net/galactic/internal/metadata.GitURL=${GIT_URL}" \
        -o "$cmd" "./cmd/$cmd" || exit 1; \
    done

# gobgp's CLI lives in its own module outside this project's go.sum, so it
# is cross-compiled independently rather than via `go build ./cmd/...`.
# GOBIN can't be set for a cross-compiled `go install` when TARGETARCH
# differs from the builder's native arch -- same constraint documented in
# containers/galactic-cni/Dockerfile for host-device -- so let it install
# to its default (arch-suffixed when cross-compiling) location and copy it
# out from there.
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} \
      go install "github.com/osrg/gobgp/v4/cmd/gobgp@${GOBGP_VERSION}" \
    && find "$(go env GOPATH)/bin" -name gobgp -exec cp {} /workspace/gobgp \;

# curl with HTTP/3. netshoot's curl, like Alpine's own package, is built
# without QUIC, so `curl --http3-only` is unavailable. Build a pinned curl
# release with ngtcp2 and nghttp3 on the Alpine release the netshoot base
# uses, so its runtime libraries come from that release's packages. Alpine's
# ngtcp2 ships only the GnuTLS crypto backend, so this curl uses GnuTLS.
# libcurl is linked statically, leaving the base's libcurl untouched.
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS curl
# Bump CURL_VERSION and CURL_SHA256 together; the checksum is the release
# tarball's, verified against its signature when it was pinned.
ARG CURL_VERSION=8.24.0
ARG CURL_SHA256=fc2186817a3966cc99567da5d7284bcd5ed0538d654a634f666ebeeeebe4b174
RUN apk add --no-cache \
      build-base \
      gnutls-dev \
      nghttp2-dev \
      nghttp3-dev \
      ngtcp2-dev \
      zlib-dev
WORKDIR /src
RUN wget -q "https://curl.se/download/curl-${CURL_VERSION}.tar.xz" \
    && echo "${CURL_SHA256}  curl-${CURL_VERSION}.tar.xz" | sha256sum -c - \
    && tar xJf "curl-${CURL_VERSION}.tar.xz"
WORKDIR /src/curl-${CURL_VERSION}
RUN ./configure \
      --prefix=/usr/local \
      --disable-shared \
      --enable-static \
      --disable-docs \
      --disable-manual \
      --with-gnutls \
      --with-ngtcp2 \
      --with-nghttp3 \
      --with-nghttp2 \
      --with-zlib \
      --without-libpsl \
      --without-libidn2 \
      --with-ca-bundle=/etc/ssl/certs/ca-certificates.crt \
    && make -j"$(nproc)" \
    && make install-strip

FROM nicolaka/netshoot:v0.16@sha256:b09d9b21381f47a79b3cbcb30da25266dc17186ea00ae65e99fdc51396f48e70
ARG TARGETARCH
ARG CRICTL_VERSION=v1.34.0
ARG YQ_VERSION=v4.44.3

# bpftool: eBPF map/prog introspection, which nodes do not otherwise
# provide, for dumping galactic-cni's usid_egress and egress_route_table
# maps directly.
# frr: ships vtysh, for querying fabric-router's FRR instance directly.
# gnutls, nghttp2-libs, nghttp3, ngtcp2 and ngtcp2-gnutls: the runtime
# libraries of the HTTP/3 curl built above.
RUN apk add --no-cache \
      bpftool \
      frr \
      gnutls \
      nghttp2-libs \
      nghttp3 \
      ngtcp2 \
      ngtcp2-gnutls

# crictl: CRI-level container/pod inspection.
RUN curl -fsSL "https://github.com/kubernetes-sigs/cri-tools/releases/download/${CRICTL_VERSION}/crictl-${CRICTL_VERSION}-linux-${TARGETARCH}.tar.gz" \
    | tar xz -C /usr/local/bin

# yq: YAML counterpart to netshoot's existing jq, for CRDs and kustomize
# output.
RUN curl -fsSL "https://github.com/mikefarah/yq/releases/download/${YQ_VERSION}/yq_linux_${TARGETARCH}" \
      -o /usr/local/bin/yq \
    && chmod +x /usr/local/bin/yq

COPY --from=builder /workspace/galactic-usid /usr/local/bin/galactic-usid
COPY --from=builder /workspace/galactic-connectip /usr/local/bin/galactic-connectip
COPY --from=builder /workspace/gobgp /usr/local/bin/gobgp

# /usr/local/bin comes before /usr/bin on PATH, so this curl replaces the
# base's. The check fails the build unless it was built with HTTP/3: curl -V
# must list HTTP3, and --http3-only must be accepted. A curl without HTTP/3
# refuses that option and exits 2; this one tries a QUIC handshake with a
# port nothing listens on, which fails with another code.
COPY --from=curl /usr/local/bin/curl /usr/local/bin/curl
RUN [ "$(command -v curl)" = /usr/local/bin/curl ] \
    && curl -V | grep -qw HTTP3 \
    && { curl --http3-only -sS -o /dev/null --max-time 5 https://127.0.0.1:9/; [ "$?" -ne 2 ]; } \
    && galactic-connectip --version

COPY containers/galactic-debug/README.md /README.md

ENTRYPOINT ["/bin/bash"]
