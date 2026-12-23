# Shared address for several data-plane nodes (ADR-0021, L-047): keepalived (VRRP, GPL-2.0-or-later,
# Debian package, run as its own process; nothing links it) moves one service address to a healthy
# node. A node is healthy when its proxy runs a signed bundle (waf-ready = healthcheck -bundle).
# Build context: dataplane/.
ARG GO_IMAGE=golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c
ARG BASE_IMAGE=debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979

FROM ${GO_IMAGE} AS build
WORKDIR /src
COPY go.mod ./
COPY cmd/healthcheck cmd/healthcheck
RUN CGO_ENABLED=0 go build -trimpath -o /out/waf-ready ./cmd/healthcheck

FROM ${BASE_IMAGE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends keepalived iproute2 \
 && rm -rf /var/lib/apt/lists/* \
 && dpkg-query -W keepalived iproute2 > /versions.txt
COPY --from=build /out/waf-ready /usr/local/bin/waf-ready
COPY --chmod=0755 ha/waf-ha.sh /usr/local/bin/waf-ha
ENTRYPOINT ["/usr/local/bin/waf-ha"]
