# Learning engine image (ADR-0007, ADR-0013): waf-learn with the RE2 @rx engine, plus the same CRS
# release (checksum-verified), Coraza recommended configuration and own rules as the proxy, so the
# replay evaluates exactly what the data plane loads. No signing key, no bundles, no API credentials.
# Build context: repository root.
#   docker build -f learning/Dockerfile -t waf-teledata/learning .
ARG GO_IMAGE=golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c
FROM ${GO_IMAGE} AS build
RUN apt-get -qq update && apt-get -qq install -y libre2-dev pkg-config >/dev/null
WORKDIR /repo
COPY dataplane/ dataplane/
COPY learning/ learning/
RUN cd learning && CGO_ENABLED=1 go build -trimpath -tags re2_cgo -o /out/waf-learn ./cmd/waf-learn
# libre2 and the libraries it links that the distroless base lacks (Debian 13: Abseil), with their
# copyright files. The list comes from ldd, so a new dependency cannot be missed silently.
RUN mkdir -p /out/lib /out/copyright  && ldd /usr/lib/x86_64-linux-gnu/libre2.so.11 | awk '/=> \//{print $3}' | grep -E '/lib(re2|absl_)' | xargs -I{} cp -L {} /out/lib/  && cp -L /usr/lib/x86_64-linux-gnu/libre2.so.11 /out/lib/  && for pkg in libre2-11 $(dpkg -S /usr/lib/x86_64-linux-gnu/libabsl_base.so.* | cut -d: -f1 | sort -u); do       mkdir -p /out/copyright/$pkg && cp /usr/share/doc/$pkg/copyright /out/copyright/$pkg/; done
ARG CRS_VERSION=4.25.2
ARG CRS_SHA256=a2d4b2a5bb4f397f7e40d4e22d0346350706a5f17c1cfefc09e8b9740e00d87e
ADD --checksum=sha256:${CRS_SHA256} \
    https://github.com/coreruleset/coreruleset/releases/download/v${CRS_VERSION}/coreruleset-${CRS_VERSION}-minimal.tar.gz /tmp/crs.tgz
RUN mkdir -p /out/crs && tar -xzf /tmp/crs.tgz -C /out/crs --strip-components 1

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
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
