FROM golang:1.22-alpine AS builder

WORKDIR /src

# Download dependencies first (layer cache)
COPY go.mod go.sum* ./
RUN go mod download

# Build
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -ldflags="-s -w" -trimpath -o /exsiem-processor .

# ── Minimal runtime image ──────────────────────────────────────────────────
FROM alpine:3.20

RUN apk add --no-cache ca-certificates wget

COPY --from=builder /exsiem-processor /exsiem-processor

EXPOSE 8090

ENTRYPOINT ["/exsiem-processor"]
