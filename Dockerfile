# Multi-stage zero-CGO build for Struggle Tracker central server.
FROM golang:1.26-alpine AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/struggle-server ./cmd/server

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata && adduser -D -u 10001 struggle
USER struggle
WORKDIR /app

COPY --from=builder /out/struggle-server /usr/local/bin/struggle-server
RUN mkdir -p /app/data/audits

ENV LISTEN_ADDR=:8080 \
    AUDIT_STORAGE_DIR=/app/data/audits

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --retries=3 CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/struggle-server"]
