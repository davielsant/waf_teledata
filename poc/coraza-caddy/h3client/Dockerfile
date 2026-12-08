# PoC test client (HTTP/1.1, HTTP/2, HTTP/3). quic-go is MIT-licensed.
FROM golang:bookworm AS build
ARG QUIC_GO_VERSION=latest
WORKDIR /src
COPY main.go .
ENV CGO_ENABLED=0
RUN go mod init h3client && go get github.com/quic-go/quic-go@${QUIC_GO_VERSION} && go mod tidy \
 && go build -o /out/h3client . && go list -m github.com/quic-go/quic-go > /out/version.txt

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/ /
ENTRYPOINT ["/h3client"]
