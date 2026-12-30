# Multi-stage static Go build -> ~15 MB Alpine runtime image (ultra-low Apify CU cost)
FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY main.go ./
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o /out/sbom-auditor .

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=builder /out/sbom-auditor /app/sbom-auditor
EXPOSE 8080
ENTRYPOINT ["/app/sbom-auditor"]
