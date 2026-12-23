# Exact version tag by operator policy; upgrade deliberately after validation.
FROM golang:1.27.4-alpine AS controlplane-build

# Janitor's SMTP STARTTLS client verifies the mail server certificate.
RUN apk add --no-cache ca-certificates

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/janitor ./cmd/janitor
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/plan ./cmd/plan

# Public Plan and scheduled Janitor share a minimal runtime with CA certificates.
# GitHub Actions publishes the policy separately as a standalone module for stock Synapse.
FROM scratch AS controlplane
LABEL org.opencontainers.image.source="https://github.com/TeleCrypt-io/control-plane"
LABEL org.opencontainers.image.licenses="BUSL-1.1"
LABEL org.opencontainers.image.title="TeleCrypt Controlplane"
LABEL org.opencontainers.image.description="TeleCrypt Janitor and Plan services"
LABEL org.opencontainers.image.vendor="TeleCrypt.io"
LABEL io.telecrypt.config-contract="1"
COPY --from=controlplane-build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY LICENSE /LICENSE
COPY NOTICE /NOTICE
COPY --from=controlplane-build /out/janitor /janitor
COPY --from=controlplane-build /out/plan /plan
USER 991:991
CMD ["/plan"]
