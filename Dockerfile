# Feste Versionen, damit ein Build nachvollziehbar ist. Zum Aktualisieren die
# Versionen hier (und in .github/workflows/linux.yml) anheben, siehe INSTALL.md.
# Optional zusätzlich mit Digest pinnen, z. B. golang:1.27.4-alpine@sha256:…
ARG GO_IMAGE=golang:1.27.4-alpine
ARG RUNTIME_IMAGE=alpine:3.24.4

FROM ${GO_IMAGE} AS build
ARG COMMIT=""
WORKDIR /src
COPY . .
# Abhängigkeiten kommen aus vendor/, der Build braucht kein Internet.
RUN go version && CGO_ENABLED=0 go test ./... && CGO_ENABLED=0 go build -mod=vendor -trimpath -buildvcs=false -ldflags "-s -w -X main.commit=${COMMIT}" -o /osint-check .

FROM ${RUNTIME_IMAGE}
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
RUN adduser -D -H osint && mkdir -m 0700 /data && chown osint /data
COPY --from=build /osint-check /usr/local/bin/osint-check
USER osint
ENTRYPOINT ["osint-check"]
