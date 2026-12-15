# Learning engine image (ADR-0007, ADR-0013): waf-learn with the RE2 @rx engine, plus the same CRS
# release (checksum-verified), Coraza recommended configuration and own rules as the proxy, so the
# replay evaluates exactly what the data plane loads. No signing key, no bundles, no API credentials.
# Build context: repository root.
#   docker build -f learning/Dockerfile -t waf-teledata/learning .
ARG GO_IMAGE=golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f
FROM ${GO_IMAGE} AS build
RUN apt-get -qq update && apt-get -qq install -y libre2-dev pkg-config >/dev/null
WORKDIR /repo
COPY dataplane/ dataplane/
COPY learning/ learning/
RUN cd learning && CGO_ENABLED=1 go build -trimpath -tags re2_cgo -o /out/waf-learn ./cmd/waf-learn
RUN mkdir -p /out/lib && cp /usr/lib/x86_64-linux-gnu/libre2.so.9* /out/lib/ \
 && mkdir -p /out/copyright/libre2-9 && cp /usr/share/doc/libre2-9/copyright /out/copyright/libre2-9/
ARG CRS_VERSION=4.25.2
ARG CRS_SHA256=a2d4b2a5bb4f397f7e40d4e22d0346350706a5f17c1cfefc09e8b9740e00d87e
ADD --checksum=sha256:${CRS_SHA256} \
    https://github.com/coreruleset/coreruleset/releases/download/v${CRS_VERSION}/coreruleset-${CRS_VERSION}-minimal.tar.gz /tmp/crs.tgz
RUN mkdir -p /out/crs && tar -xzf /tmp/crs.tgz -C /out/crs --strip-components 1

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
ARG CRS_VERSION=4.25.2
COPY --from=build /out/lib/ /usr/lib/x86_64-linux-gnu/
COPY --from=build /out/copyright/ /usr/share/doc/
COPY --from=build /out/waf-learn /usr/local/bin/waf-learn
COPY --from=build /out/crs /etc/waf/crs
COPY dataplane/caddy/coraza.conf-recommended /etc/waf/coraza.conf-recommended
COPY rules/custom /etc/waf/rules
ENV WAF_RX_ENGINE=re2 CRS_DIR=/etc/waf/crs CRS_VERSION=${CRS_VERSION} CORAZA_RECOMMENDED=/etc/waf/coraza.conf-recommended \
    CUSTOM_RULES_DIR=/etc/waf/rules WORK_DIR=/tmp
USER 65532:65532
HEALTHCHECK --interval=30s --timeout=4s --retries=3 CMD ["/usr/local/bin/waf-learn", "health"]
ENTRYPOINT ["/usr/local/bin/waf-learn"]
CMD ["run"]
