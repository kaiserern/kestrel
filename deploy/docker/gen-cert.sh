#!/usr/bin/env bash
# Generate a self-signed certificate for the compose nginx service.
#   bash deploy/docker/gen-cert.sh fleet.office.internal [extra SAN, e.g. IP:192.168.1.10]
# Writes deploy/docker/tls/fleet.crt + fleet.key (key mode 0600). Replace both files with a
# real internal-CA certificate to drop browser/agent trust warnings.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DOMAIN="${1:-}"
EXTRA="${2:-}"
if [[ -z "$DOMAIN" ]]; then
  echo "usage: $0 <domain-or-ip> [extra SAN, e.g. IP:192.168.1.10]" >&2
  exit 2
fi

LAN_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
SAN="DNS:${DOMAIN}"
[[ "$DOMAIN" =~ ^[0-9.]+$ ]] && SAN="IP:${DOMAIN}"
[[ -n "$LAN_IP" && "$LAN_IP" != "$DOMAIN" ]] && SAN="${SAN},IP:${LAN_IP}"
[[ -n "$EXTRA" ]] && SAN="${SAN},${EXTRA}"

install -d -m 0750 "$DIR/tls"
openssl req -x509 -newkey rsa:2048 -sha256 -days 825 -nodes \
  -keyout "$DIR/tls/fleet.key" -out "$DIR/tls/fleet.crt" \
  -subj "/CN=${DOMAIN}" -addext "subjectAltName=${SAN}" 2>/dev/null
chmod 600 "$DIR/tls/fleet.key"
chmod 644 "$DIR/tls/fleet.crt"
echo "wrote $DIR/tls/fleet.crt and fleet.key (SAN ${SAN}, valid 825 days)"
echo "agents verify TLS: copy fleet.crt to each agent VM and pass --ca-bundle, or install it in their trust store."
