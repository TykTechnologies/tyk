# Test-only gateway image with the /tyk/remote_config endpoint compiled in.
#
# It takes an existing Tyk Gateway EE image and replaces its binary with one
# built from this checkout with the remoteconfig build tag. Everything else
# (templates, apps, middleware, user, entrypoint) comes from the base image.
#
# Never publish this image as a release: the endpoint lets anyone with the
# gateway secret change the running configuration.
#
#   docker buildx build -f ci/images/remoteconfig/Dockerfile \
#     --build-arg BASE_IMAGE=<registry>/tyk-ee:master \
#     -t tyk-ee:remoteconfig .
#
# Run it from the repository root (the build context is the whole repo).

ARG GO_VERSION=1.26.5
ARG BASE_IMAGE=tykio/tyk-gateway-ee:latest

FROM golang:${GO_VERSION}-trixie AS build

WORKDIR /src

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY . .

ARG VERSION=remoteconfig
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=1 go build -trimpath \
      -tags "goplugin ee remoteconfig" \
      -ldflags "-X github.com/TykTechnologies/tyk/internal/build.Version=${VERSION} -X github.com/TykTechnologies/tyk/internal/build.BuiltBy=remoteconfig-image" \
      -o /out/tyk .

FROM ${BASE_IMAGE}

COPY --from=build /out/tyk /opt/tyk-gateway/tyk

# The endpoint is off unless this is set. The overrides file must be writable
# by the image user (distroless nonroot), so it lives in /tmp.
ENV TYK_GW_REMOTECONFIG_ENABLED=true \
    TYK_GW_REMOTECONFIG_OVERRIDESPATH=/tmp/tyk-remote-config.json
