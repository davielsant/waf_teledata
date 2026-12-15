# waf-proxy image: Caddy + coraza-caddy + CRS 4.25.2 + own modules (rxengine: RE2 @rx, inspectlimit,
# wafevents: redacted security events to the /spool volume, wafintel: threat-intel snapshot lookup, wafbehavior: rate limits, login protection, bot scoring).
# Data-plane build adopted in Phase 0 (ADR-0002, ADR-0008). Build context: dataplane/.
# Starts on the fail-closed bootstrap configuration; real configuration arrives only as signed bundles
# applied by waf-agent through the admin Unix socket (ADR-0003). Base images are pinned by digest.
ARG GO_IMAGE=golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f
FROM ${GO_IMAGE} AS build
ARG CADDY_VERSION=v2.11.9
ARG CORAZA_CADDY_VERSION=v2.6.2
ARG XCADDY_VERSION=v0.4.7
RUN apt-get -qq update && apt-get -qq install -y libre2-dev pkg-config >/dev/null
RUN go install github.com/caddyserver/xcaddy/cmd/xcaddy@${XCADDY_VERSION}
COPY caddy/rxengine /src/rxengine
COPY caddy/inspectlimit /src/inspectlimit
COPY caddy/wafevents /src/wafevents
# wafintel imports the dataplane module's intel package; keep the repository layout so its replace
# directives resolve, and pass the dataplane module with --replace (a library, not a Caddy plugin).
COPY go.mod /src/dataplane/go.mod
COPY intel /src/dataplane/intel
COPY behavior /src/dataplane/behavior
COPY apischema /src/dataplane/apischema
COPY caddy/wafintel /src/dataplane/caddy/wafintel
COPY caddy/wafbehavior /src/dataplane/caddy/wafbehavior
RUN CGO_ENABLED=1 XCADDY_GO_BUILD_FLAGS="-tags=re2_cgo" xcaddy build ${CADDY_VERSION} \
      --with github.com/corazawaf/coraza-caddy/v2@${CORAZA_CADDY_VERSION} \
      --with github.com/davielsant/waf_teledata/dataplane/caddy/rxengine=/src/rxengine \
      --with github.com/davielsant/waf_teledata/dataplane/caddy/inspectlimit=/src/inspectlimit \
      --with github.com/davielsant/waf_teledata/dataplane/caddy/wafevents=/src/wafevents \
      --with github.com/davielsant/waf_teledata/dataplane/caddy/wafintel=/src/dataplane/caddy/wafintel \
      --with github.com/davielsant/waf_teledata/dataplane/caddy/wafbehavior=/src/dataplane/caddy/wafbehavior \
      --replace github.com/davielsant/waf_teledata/dataplane=/src/dataplane \
      --output /out/caddy
COPY go.mod /src/dp/go.mod
COPY cmd/healthcheck /src/dp/cmd/healthcheck
RUN cd /src/dp && CGO_ENABLED=0 go build -trimpath -o /out/healthcheck ./cmd/healthcheck
RUN { go version; /out/caddy version; /out/caddy build-info; dpkg-query -W libre2-9; } > /out/versions.txt
RUN mkdir -p /out/lib && cp /usr/lib/x86_64-linux-gnu/libre2.so.9* /out/lib/ \
 && mkdir -p /out/copyright/libre2-9 && cp /usr/share/doc/libre2-9/copyright /out/copyright/libre2-9/
ARG CRS_VERSION=4.25.2
ARG CRS_SHA256=a2d4b2a5bb4f397f7e40d4e22d0346350706a5f17c1cfefc09e8b9740e00d87e
ADD --checksum=sha256:${CRS_SHA256} \
    https://github.com/coreruleset/coreruleset/releases/download/v${CRS_VERSION}/coreruleset-${CRS_VERSION}-minimal.tar.gz /tmp/crs.tgz
RUN mkdir -p /out/crs && tar -xzf /tmp/crs.tgz -C /out/crs --strip-components 1 \
 && echo "crs v${CRS_VERSION} sha256:${CRS_SHA256}" >> /out/versions.txt
# Mount points owned by the runtime user, so fresh named volumes inherit the ownership.
RUN mkdir -p /out/dirs/run/caddy /out/dirs/data /out/dirs/config /out/dirs/bundles /out/dirs/spool

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
COPY --from=build /out/lib/ /usr/lib/x86_64-linux-gnu/
COPY --from=build /out/copyright/ /usr/share/doc/
COPY --from=build /out/caddy /caddy
COPY --from=build /out/healthcheck /healthcheck
COPY --from=build /out/versions.txt /versions.txt
COPY --from=build /out/crs /etc/caddy/crs
COPY --from=build --chown=65532:65532 /out/dirs/ /
COPY caddy/coraza.conf-recommended /etc/caddy/coraza.conf-recommended
COPY agent/bootstrap.Caddyfile /etc/caddy/Caddyfile
ENV XDG_DATA_HOME=/data XDG_CONFIG_HOME=/config WAF_RX_ENGINE=re2
USER 65532:65532
EXPOSE 80 443/tcp 443/udp
HEALTHCHECK --interval=10s --timeout=4s --retries=3 CMD ["/healthcheck"]
ENTRYPOINT ["/caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
