# Both stages sit on branches their upstreams still patch: Go supports a major
# release until two newer ones exist, and Alpine a branch for about two years.
# They were golang:1.22 and alpine:3.20 long after both had left support, and
# rebuilding an image from an unsupported tag picks up no security fixes.
# tests/go-processor-builds-on-supported-branches.test.ts holds the versions
# here, in go.mod and in CI together, and goes red when their support ends.
FROM golang:1.27-alpine3.24@sha256:f1ef89abc78421e7cf93adc301a92692c46fa5e082b4fdc5b6ca3088661ead33 AS builder

WORKDIR /src

# Download dependencies first (layer cache)
COPY go.mod go.sum* ./
RUN go mod download

# Build
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -ldflags="-s -w" -trimpath -o /exsiem-processor . \
    && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -ldflags="-s -w" -trimpath -o /exsiem-loadgen ./cmd/loadgen

# ── Minimal runtime image ──────────────────────────────────────────────────
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

RUN apk add --no-cache ca-certificates wget \
    && addgroup -S exsiem && adduser -S -G exsiem exsiem \
    && mkdir -p /var/lib/exsiem-processor/spool \
    && chown -R exsiem:exsiem /var/lib/exsiem-processor \
    && chmod 0700 /var/lib/exsiem-processor/spool

# The disk spool (a batch whose ClickHouse insert exhausted its retries is
# written here, fsynced, and replayed). It must be an absolute directory the
# non-root user owns: the old relative default resolved to "/" in this image,
# where user exsiem cannot create anything, and the writer ran with no spool
# at all (2.1402.0 audit AGT-09). The processor now refuses to start when the
# spool directory is not writable. Mount a volume here so a spooled backlog
# survives the container: a named volume is initialised from this directory,
# ownership included.
ENV PROCESSOR_SPOOL_DIR=/var/lib/exsiem-processor/spool
VOLUME ["/var/lib/exsiem-processor/spool"]
WORKDIR /var/lib/exsiem-processor

COPY --from=builder /exsiem-processor /exsiem-processor
# Benchmark load generator (bench/pb-harness) — same image, alternate entrypoint.
COPY --from=builder /exsiem-loadgen /exsiem-loadgen

# Run as a non-root user — a processor RCE shouldn't land as root in-container.
USER exsiem

EXPOSE 8090

ENTRYPOINT ["/exsiem-processor"]
