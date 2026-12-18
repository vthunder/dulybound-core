#!/bin/sh
# Starts litewitness with its key agent.
#
#   WITNESS_NAME   the witness's name, URL-like (witness.dulybound.org/w). Required.
#   WITNESS_LOGS   the logs it signs for, one per line or separated by ';':
#                  "<origin> <the log's verifier key>".
#   WITNESS_DATA   where the key and the database live (default /data).
#
# The key (ML-DSA-44) is made on first start and kept in $WITNESS_DATA.
set -eu
: "${WITNESS_NAME:?WITNESS_NAME is not set}"
D="${WITNESS_DATA:-/data}"
DB="$D/witness.db"

if [ ! -f "$D/witness.pem" ]; then
  witnessctl gen-witness-key -name "$WITNESS_NAME" -key-file "$D/witness.pem" > "$D/keygen.log" 2>&1
  chmod 600 "$D/witness.pem"
fi
FP="$(grep -o 'SHA256:[A-Za-z0-9+/]*' "$D/keygen.log" | head -1)"
[ -n "$FP" ] || { echo "no key fingerprint in $D/keygen.log" >&2; exit 1; }

printf '%s\n' "${WITNESS_LOGS:-}" | tr ';' '\n' | while read -r origin vkey; do
  [ -n "$origin" ] || continue
  witnessctl add-log -db "$DB" -origin "$origin" 2>&1 | grep -v 'UNIQUE\|exists' || true
  witnessctl add-key -db "$DB" -origin "$origin" -key "$vkey" 2>&1 | grep -v 'UNIQUE\|exists' | cut -c1-120 || true
done

rm -f /tmp/witness-agent.sock
liteagent -key-file "$D/witness.pem" -listen /tmp/witness-agent.sock &
i=0
while [ ! -S /tmp/witness-agent.sock ] && [ "$i" -lt 50 ]; do i=$((i + 1)); sleep 0.1; done

exec litewitness -name "$WITNESS_NAME" -db "$DB" -ssh-agent /tmp/witness-agent.sock \
  -key "$FP" -listen "0.0.0.0:${PORT:-5000}"
