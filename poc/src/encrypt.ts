/**
 * encrypt.ts — POC script: encrypt a secret string using the AWS Encryption SDK
 * backed by HashiCorp Vault Transit.
 *
 * Usage:
 *   VAULT_ADDR=http://127.0.0.1:8200 VAULT_TOKEN=<token> npx ts-node src/encrypt.ts
 *   or: npm run encrypt  (with poc/.env populated)
 */

import "dotenv/config";
import * as fs from "fs";
import * as path from "path";
import { buildClient, CommitmentPolicy } from "@aws-crypto/client-node";
import { VaultTransitKeyring } from "./vault-keyring";

// ── Config ────────────────────────────────────────────────────────────────────

const VAULT_ADDR = process.env.VAULT_ADDR ?? "http://127.0.0.1:8200";
const VAULT_TOKEN = process.env.VAULT_TOKEN ?? "";
const KEY_NAME = process.env.VAULT_KEY_NAME ?? "poker/prod";
const OUTPUT_FILE = path.resolve(__dirname, "../output/encrypted.bin");

if (!VAULT_TOKEN) throw new Error("VAULT_TOKEN env var is required");

// ── Plaintext to encrypt ───────────────────────────────────────────────────
// In production this would be a column value, API key, etc.
const SECRET = "super secret poker API key: sk_poker_abc123xyz";

// ── Encryption context ─────────────────────────────────────────────────────
// This is authenticated (AEAD AAD) but NOT encrypted — stored in the message.
// During decryption we verify it matches exactly (tamper detection).
const ENCRYPTION_CONTEXT: Record<string, string> = {
    environment: "poker-prod",
    purpose: "column-level-encryption-demo",
    service: "key-manager-poc",
};

// ── Main ──────────────────────────────────────────────────────────────────────

async function main() {
    console.log("🔐 AWS Encryption SDK + Vault Transit POC — Encrypt");
    console.log("   Key:    ", KEY_NAME);
    console.log("   Vault:  ", VAULT_ADDR);
    console.log("   Secret: ", SECRET);
    console.log("");

    // Build the AWS Encryption SDK client (commitment = always)
    const { encrypt } = buildClient(CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT);

    // Build our custom Vault keyring
    const keyring = new VaultTransitKeyring({
        vaultAddr: VAULT_ADDR,
        vaultToken: VAULT_TOKEN,
        keyName: KEY_NAME,
    });

    console.log("▶ Encrypting ...");
    const { result } = await encrypt(keyring, SECRET, {
        encryptionContext: ENCRYPTION_CONTEXT,
    });

    // Ensure output dir exists
    fs.mkdirSync(path.dirname(OUTPUT_FILE), { recursive: true });
    fs.writeFileSync(OUTPUT_FILE, result);

    console.log(`✅ Encrypted ${Buffer.byteLength(SECRET)} bytes → ${OUTPUT_FILE}`);
    console.log(`   Ciphertext size: ${result.byteLength} bytes`);
    console.log("");
    console.log("   The encrypted message contains:");
    console.log("     • AES-256-GCM ciphertext of the secret");
    console.log("     • Vault-encrypted data key  (only Vault can unwrap it)");
    console.log("     • Encryption context        (authenticated, not encrypted)");
    console.log("     • Algorithm suite ID + commitment tag");
}

main().catch((err) => {
    console.error("❌ Encrypt failed:", err.message);
    process.exit(1);
});
