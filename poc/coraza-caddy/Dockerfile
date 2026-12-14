# Phase 0 PoC — adopted data-plane build (ADR-0002, ADR-0008). NOT production code.
# Caddy + coraza-caddy + CRS 4.25.2 + own modules: rxengine (RE2 @rx operator), inspectlimit.
#   RX_BUILD=cgo  (default): RE2 linked natively through cgo (Debian libre2, distroless/cc + libre2)
#   RX_BUILD=wasm          : go-re2 WebAssembly fallback (pure Go); not the adopted configuration
# The engine is chosen at run time with WAF_RX_ENGINE=re2 (default) | go (rollback to Coraza's Go regexp).
# Base images are pinned by digest (L-016). The pre-optimisation PoC is tag phase0-poc-baseline.
ARG GO_IMAGE=golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f
FROM ${GO_IMAGE} AS build
ARG CADDY_VERSION=v2.11.9
ARG CORAZA_CADDY_VERSION=v2.6.2
ARG XCADDY_VERSION=v0.4.7
ARG RX_BUILD=cgo
RUN if [ "$RX_BUILD" = cgo ]; then apt-get -qq update && apt-get -qq install -y libre2-dev pkg-config >/dev/null; fi
RUN go install github.com/caddyserver/xcaddy/cmd/xcaddy@${XCADDY_VERSION}
COPY rxengine /src/rxengine
COPY inspectlimit /src/inspectlimit
RUN if [ "$RX_BUILD" = cgo ]; then export CGO_ENABLED=1 XCADDY_GO_BUILD_FLAGS="-tags=re2_cgo"; else export CGO_ENABLED=0; fi \
 && xcaddy build ${CADDY_VERSION} \
      --with github.com/corazawaf/coraza-caddy/v2@${CORAZA_CADDY_VERSION} \
      --with github.com/davielsant/waf_teledata/poc/coraza-caddy/rxengine=/src/rxengine \
      --with github.com/davielsant/waf_teledata/poc/coraza-caddy/inspectlimit=/src/inspectlimit \
      --output /out/caddy
RUN { go version; echo "rx build: ${RX_BUILD}"; /out/caddy version; /out/caddy build-info; } > /out/versions.txt
RUN mkdir -p /out/lib && if [ "$RX_BUILD" = cgo ]; then cp /usr/lib/x86_64-linux-gnu/libre2.so.9* /out/lib/; fi

ARG CRS_VERSION=4.25.2
ARG CRS_SHA256=a2d4b2a5bb4f397f7e40d4e22d0346350706a5f17c1cfefc09e8b9740e00d87e
ADD --checksum=sha256:${CRS_SHA256} \
    https://github.com/coreruleset/coreruleset/releases/download/v${CRS_VERSION}/coreruleset-${CRS_VERSION}-minimal.tar.gz /tmp/crs.tgz
RUN mkdir -p /out/crs && tar -xzf /tmp/crs.tgz -C /out/crs --strip-components 1 \
 && echo "crs v${CRS_VERSION} sha256:${CRS_SHA256}" >> /out/versions.txt

# distroless/cc carries libc and libstdc++ for the cgo build; the wasm build is static and runs on it too.
FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
COPY --from=build /out/lib/ /usr/lib/x86_64-linux-gnu/
COPY --from=build /out/caddy /caddy
COPY --from=build /out/versions.txt /versions.txt
COPY --from=build /out/crs /etc/caddy/crs
COPY coraza.conf-recommended /etc/caddy/coraza.conf-recommended
COPY Caddyfile /etc/caddy/Caddyfile
COPY teledata-rules.conf /etc/caddy/teledata-rules.conf
ENV XDG_DATA_HOME=/tmp/data XDG_CONFIG_HOME=/tmp/config PL=1 WAF_RX_ENGINE=re2
EXPOSE 8080 8443/tcp 8443/udp
ENTRYPOINT ["/caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
