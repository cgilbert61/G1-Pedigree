FROM golang:1.25-alpine AS builder
WORKDIR /src
RUN apk add --no-cache ca-certificates && mkdir -p /data && chown 65532:65532 /data
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY pkg/ ./pkg/
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/g1-pedigree-core ./cmd/g1-pedigree-core

FROM scratch
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder --chown=65532:65532 /data /data
COPY --from=builder /out/g1-pedigree-core /usr/local/bin/g1-pedigree-core
USER 65532:65532
VOLUME ["/data"]
EXPOSE 8090
HEALTHCHECK --interval=5s --timeout=3s --start-period=5s --retries=10 \
  CMD ["/usr/local/bin/g1-pedigree-core", "--healthcheck"]
ENTRYPOINT ["/usr/local/bin/g1-pedigree-core"]
CMD ["--listen", ":8090", "--data-dir", "/data"]
