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

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/caddy /caddy
COPY --from=build /out/versions.txt /versions.txt
COPY Caddyfile /etc/caddy/Caddyfile
ENV XDG_DATA_HOME=/tmp/data XDG_CONFIG_HOME=/tmp/config PL=1
EXPOSE 8080
ENTRYPOINT ["/caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
