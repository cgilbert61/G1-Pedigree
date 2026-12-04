FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY pkg/ ./pkg/
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/g1-pedigree-core ./cmd/g1-pedigree-core

FROM alpine:3.21
RUN apk add --no-cache ca-certificates wget \
    && addgroup -S pedigree && adduser -S -G pedigree pedigree \
    && mkdir -p /data && chown -R pedigree:pedigree /data
COPY --from=builder /out/g1-pedigree-core /usr/local/bin/g1-pedigree-core
USER pedigree
VOLUME ["/data"]
EXPOSE 8090
HEALTHCHECK --interval=5s --timeout=3s --start-period=5s --retries=10 \
  CMD wget -qO- http://127.0.0.1:8090/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/g1-pedigree-core"]
CMD ["--listen", ":8090", "--data-dir", "/data"]
