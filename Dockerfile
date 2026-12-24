# Exact version tag by operator policy; upgrade deliberately after validation.
FROM golang:1.27.4-alpine AS controlplane-build

# Cashier calls Dodo HTTPS API and Janitor verifies SMTP STARTTLS certificates.
RUN apk add --no-cache ca-certificates

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/cashier ./cmd/cashier
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/janitor ./cmd/janitor

# Zero-DB webhook-only Cashier and scheduled Janitor share one minimal scratch runtime.
# GitHub Actions publishes tc_controller separately as a standalone module for stock Synapse.
FROM scratch AS controlplane
LABEL org.opencontainers.image.source="https://github.com/TeleCrypt-io/control-plane"
LABEL org.opencontainers.image.licenses="BUSL-1.1"
LABEL org.opencontainers.image.title="TeleCrypt Controlplane"
LABEL org.opencontainers.image.description="TeleCrypt Cashier and Janitor services"
LABEL org.opencontainers.image.vendor="TeleCrypt.io"
LABEL io.telecrypt.config-contract="2"
COPY --from=controlplane-build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY LICENSE /LICENSE
COPY NOTICE /NOTICE
COPY --from=controlplane-build /out/cashier /cashier
COPY --from=controlplane-build /out/janitor /janitor
USER 991:991
CMD ["/cashier"]
