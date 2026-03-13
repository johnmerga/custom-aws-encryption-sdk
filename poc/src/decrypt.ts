/**
 * decrypt.ts — POC script: decrypt a message produced by encrypt.ts.
 *
 * Usage:
 *   VAULT_ADDR=http://127.0.0.1:8200 VAULT_TOKEN=<token> npx ts-node src/decrypt.ts
 *   or: npm run decrypt  (with poc/.env populated)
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
const INPUT_FILE = path.resolve(__dirname, "../output/encrypted.bin");

if (!VAULT_TOKEN) throw new Error("VAULT_TOKEN env var is required");

// ── Expected encryption context (must match exactly what was used during encrypt) ──
const EXPECTED_CONTEXT: Record<string, string> = {
    environment: "poker-prod",
    purpose: "column-level-encryption-demo",
    service: "key-manager-poc",
};

// ── Main ──────────────────────────────────────────────────────────────────────

async function main() {
    console.log("🔓 AWS Encryption SDK + Vault Transit POC — Decrypt");
    console.log("   Key:   ", KEY_NAME);
    console.log("   Vault: ", VAULT_ADDR);
    console.log("   Input: ", INPUT_FILE);
    console.log("");

    if (!fs.existsSync(INPUT_FILE)) {
        throw new Error(`Encrypted file not found: ${INPUT_FILE}\nRun npm run encrypt first.`);
    }

    const { decrypt } = buildClient(CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT);

    const keyring = new VaultTransitKeyring({
        vaultAddr: VAULT_ADDR,
        vaultToken: VAULT_TOKEN,
        keyName: KEY_NAME,
    });

    const ciphertext = fs.readFileSync(INPUT_FILE);

    console.log("▶ Decrypting ...");
    const { plaintext, messageHeader } = await decrypt(keyring, ciphertext);

    // ── Verify encryption context (tamper detection) ──────────────────────────
    console.log("▶ Verifying encryption context ...");
    const ctx = messageHeader.encryptionContext;
    for (const [key, expected] of Object.entries(EXPECTED_CONTEXT)) {
        if (ctx[key] !== expected) {
            throw new Error(
                `Encryption context mismatch for key "${key}": got "${ctx[key]}", expected "${expected}"`,
            );
        }
    }

    const result = plaintext.toString("utf-8");

    console.log("");
    console.log("✅ Decrypted successfully!");
    console.log("   Plaintext:          ", result);
    console.log("   Algorithm suite:    ", messageHeader.suiteId);
    console.log("   Encryption context: ", ctx);
}

main().catch((err) => {
    console.error("❌ Decrypt failed:", err.message);
    process.exit(1);
});
