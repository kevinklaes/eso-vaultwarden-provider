# syntax=docker/dockerfile:1

# Build on the builder's own platform and cross-compile, so multi-platform
# images do not need emulation.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" \
    -o /out/eso-vaultwarden-provider ./cmd/eso-vaultwarden-provider

# Distroless static: no shell, no package manager, CA certificates included.
FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.source="https://github.com/kevinklaes/eso-vaultwarden-provider" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.description="Serves Vaultwarden vault items to the External Secrets Operator through its webhook provider"
COPY --from=build /out/eso-vaultwarden-provider /eso-vaultwarden-provider
USER 65532:65532
EXPOSE 8080 8081
ENTRYPOINT ["/eso-vaultwarden-provider"]
