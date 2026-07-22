FROM golang:1.22-alpine AS builder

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
FROM alpine:3.20

RUN apk add --no-cache ca-certificates wget \
    && addgroup -S exsiem && adduser -S -G exsiem exsiem

COPY --from=builder /exsiem-processor /exsiem-processor
# Benchmark load generator (bench/pb-harness) — same image, alternate entrypoint.
COPY --from=builder /exsiem-loadgen /exsiem-loadgen

# Run as a non-root user — a processor RCE shouldn't land as root in-container.
USER exsiem

EXPOSE 8090

ENTRYPOINT ["/exsiem-processor"]
