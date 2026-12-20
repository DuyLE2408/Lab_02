#!/usr/bin/env bash
# Sinh self-signed Root CA va chung chi Server TLS 1.3 cho localhost / LAN (TV2).
# Chay trong MSYS2 UCRT64 shell hoac Linux/macOS.
set -euo pipefail

OUT_DIR="${1:-certs}"
EXTRA_SAN="${2:-}"   # vi du: IP:192.168.1.10
mkdir -p "$OUT_DIR"

SAN="DNS:localhost,IP:127.0.0.1"
if [[ -n "$EXTRA_SAN" ]]; then
  SAN="${SAN},${EXTRA_SAN}"
fi

# 1. Sinh Root CA (ECDSA P-256)
openssl ecparam -name prime256v1 -genkey -noout -out "$OUT_DIR/ca.key"
openssl req -x509 -new -key "$OUT_DIR/ca.key" -sha256 -days 365 \
  -subj "/CN=SecNote Local Root CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out "$OUT_DIR/ca.crt"

# 2. Sinh Server key + CSR + ky boi Root CA voi SAN
openssl ecparam -name prime256v1 -genkey -noout -out "$OUT_DIR/server.key"
openssl req -new -key "$OUT_DIR/server.key" \
  -subj "/CN=localhost" \
  -out "$OUT_DIR/server.csr"

cat > "$OUT_DIR/server_ext.cnf" <<EOF
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=${SAN}
EOF

openssl x509 -req -in "$OUT_DIR/server.csr" \
  -CA "$OUT_DIR/ca.crt" -CAkey "$OUT_DIR/ca.key" -CAcreateserial \
  -out "$OUT_DIR/server.crt" -days 365 -sha256 \
  -extfile "$OUT_DIR/server_ext.cnf"

rm -f "$OUT_DIR/server.csr" "$OUT_DIR/server_ext.cnf" "$OUT_DIR/ca.srl"
echo "Generated TLS certs in $OUT_DIR/ (ca.crt, server.crt, server.key) with SAN: $SAN"
