# Control-plane image: ingestor and intel-worker. Build context: repository root (controlplane/go.mod replaces the
# dataplane module with ../dataplane).
#   docker build -f controlplane/Dockerfile -t waf-teledata/control .
ARG GO_IMAGE=golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f
FROM ${GO_IMAGE} AS build
WORKDIR /repo
COPY dataplane/ dataplane/
COPY controlplane/ controlplane/
RUN cd controlplane && CGO_ENABLED=0 go build -trimpath -o /out/ingestor ./cmd/ingestor \
 && CGO_ENABLED=0 go build -trimpath -o /out/intel-worker ./cmd/intel-worker && mkdir -p /out/dirs/spool

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/ingestor /out/intel-worker /usr/local/bin/
COPY --from=build --chown=65532:65532 /out/dirs/ /
USER 65532:65532
HEALTHCHECK --interval=10s --timeout=4s --retries=3 CMD ["/usr/local/bin/ingestor", "health"]
ENTRYPOINT ["/usr/local/bin/ingestor"]
CMD ["run"]
