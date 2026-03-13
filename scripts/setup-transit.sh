#!/usr/bin/env bash
# setup-transit.sh — Bootstrap HashiCorp Vault Transit for the AWS Enc SDK POC
# Uses "vault" CLI inside the running container via docker exec.
# Idempotent: safe to re-run.
#
# Usage (env vars from poc/.env):
#   export $(grep -v '^#' poc/.env | xargs) && bash scripts/setup-transit.sh

set -euo pipefail

VAULT_ADDR="${VAULT_ADDR:-http://127.0.0.1:8200}"
VAULT_TOKEN="${VAULT_TOKEN:-}"
CONTAINER="${VAULT_CONTAINER:-vault}"

if [ -z "$VAULT_TOKEN" ]; then
  echo "❌ VAULT_TOKEN is required. Copy poc/.env.example → poc/.env and fill it in."
  exit 1
fi

# Run vault CLI inside the container
v() {
  sudo docker exec \
    -e VAULT_ADDR="$VAULT_ADDR" \
    -e VAULT_TOKEN="$VAULT_TOKEN" \
    "$CONTAINER" vault "$@"
}

echo "🔐 Vault Transit Setup"
echo "   VAULT_ADDR = $VAULT_ADDR"
echo "   Container  = $CONTAINER"
echo ""

# ── 1. Enable Transit secrets engine ──────────────────────────────────────────
echo "▶ Enabling Transit secrets engine ..."
if v secrets list -format=json 2>/dev/null | grep -q '"transit/"'; then
  echo "  ℹ️  Transit already enabled — skipping"
else
  v secrets enable transit
  echo "  ✅ Transit enabled"
fi

# ── 2. Create master keys ──────────────────────────────────────────────────────
create_key() {
  local name="$1"
  echo "▶ Creating Transit key: $name ..."
  if v read -format=json "transit/keys/$name" > /dev/null 2>&1; then
    echo "  ℹ️  Key already exists: $name — skipping"
  else
    v write -f "transit/keys/$name" type=aes256-gcm96
    echo "  ✅ Key created: $name"
  fi
}

create_key "poker-prod"
create_key "poker-dev"
create_key "store-prod"

# ── 3. Smoke test — generate a data key ───────────────────────────────────────
echo ""
echo "▶ Smoke test — generating a data key from poker-prod ..."
OUTPUT=$(v write -format=json transit/datakey/plaintext/poker-prod bits=256)
KEY_VERSION=$(echo "$OUTPUT" | grep -o '"key_version":[0-9]*' | grep -o '[0-9]*')
echo "  ✅ Data key generated (key_version: $KEY_VERSION)"

echo ""
echo "🎉 Vault Transit setup complete!"
echo ""
echo "Keys created:"
echo "  • transit/keys/poker-prod  (production poker encryption)"
echo "  • transit/keys/poker-dev   (dev/local poker encryption)"
echo "  • transit/keys/store-prod  (production store encryption)"
echo ""
echo "Next steps:"
echo "  cd poc"
echo "  npm run encrypt   # encrypt a secret → output/encrypted.bin"
echo "  npm run decrypt   # decrypt it back"
echo "  npm run rotate    # demonstrate key rotation"
