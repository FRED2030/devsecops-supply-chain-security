# syntax=docker/dockerfile:1
# Base images are pinned by digest, so a re-tagged upstream image can never
# change what we ship without a reviewed commit.

FROM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY cmd ./cmd
ARG VERSION=dev
ARG COMMIT=none
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" \
      -o /out/secureship ./cmd/secureship

# Distroless: no shell, no package manager, runs as non-root (65532).
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/secureship /secureship
USER 65532:65532
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --retries=3 CMD ["/secureship", "-healthcheck"]
ENTRYPOINT ["/secureship"]
