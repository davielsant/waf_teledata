# Phase 0 PoC — Caddy + coraza-caddy build. NOT production code.
# Versions are passed in by test.sh (resolved and recorded in out/versions.txt).
ARG GO_IMAGE=golang:bookworm
FROM ${GO_IMAGE} AS build
ARG CADDY_VERSION
ARG CORAZA_CADDY_VERSION
ARG XCADDY_VERSION
ENV CGO_ENABLED=0
RUN go install github.com/caddyserver/xcaddy/cmd/xcaddy@${XCADDY_VERSION}
RUN xcaddy build ${CADDY_VERSION} \
      --with github.com/corazawaf/coraza-caddy/v2@${CORAZA_CADDY_VERSION} \
      --output /out/caddy
RUN { go version; /out/caddy version; /out/caddy build-info; } > /out/versions.txt

# CRS from the pinned upstream release, NOT the copy embedded in coraza-coreruleset
# (that one lags behind CRS security fixes). Checksum = GitHub release asset digest.
ARG CRS_VERSION=4.25.2
ARG CRS_SHA256=a2d4b2a5bb4f397f7e40d4e22d0346350706a5f17c1cfefc09e8b9740e00d87e
ADD --checksum=sha256:${CRS_SHA256} \
    https://github.com/coreruleset/coreruleset/releases/download/v${CRS_VERSION}/coreruleset-${CRS_VERSION}-minimal.tar.gz /tmp/crs.tgz
RUN mkdir -p /out/crs && tar -xzf /tmp/crs.tgz -C /out/crs --strip-components 1 \
 && echo "crs v${CRS_VERSION} sha256:${CRS_SHA256}" >> /out/versions.txt

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/caddy /caddy
COPY --from=build /out/versions.txt /versions.txt
COPY --from=build /out/crs /etc/caddy/crs
COPY coraza.conf-recommended /etc/caddy/coraza.conf-recommended
COPY Caddyfile /etc/caddy/Caddyfile
COPY teledata-rules.conf /etc/caddy/teledata-rules.conf
ENV XDG_DATA_HOME=/tmp/data XDG_CONFIG_HOME=/tmp/config PL=1
EXPOSE 8080 8443/tcp 8443/udp
ENTRYPOINT ["/caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
