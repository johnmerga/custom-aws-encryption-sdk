/**
 * client-example.ts — Demo: how any other service sends and receives via IPC.
 *
 * This simulates a service (e.g. NestJS, a legacy Node app, a script) that:
 *   1. Connects to the Key Manager IPC socket
 *   2. Encrypts sensitive data
 *   3. Stores the ciphertext blob (would normally go to DB)
 *   4. Later, retrieves and decrypts it
 *   5. Sends multiple concurrent requests to show multiplexing
 *
 * Start the server first:
 *   VAULT_KEY_NAME=poker-prod npm run ipc:server
 *
 * Then in another terminal:
 *   VAULT_KEY_NAME=poker-prod npm run ipc:demo
 */

import { writeFileSync } from "node:fs";
import "dotenv/config";
import { IpcClient } from "./client";

// ── Helpers ───────────────────────────────────────────────────────────────────

function separator(title: string) {
  console.log("\n" + "─".repeat(55));
  console.log(`  ${title}`);
  console.log("─".repeat(55));
}

// ── Main ──────────────────────────────────────────────────────────────────────

async function main() {
  console.log("🔌 Key Manager IPC — Client Demo");

  const client = new IpcClient();

  console.log("▶ Connecting to Key Manager socket ...");
  await client.connect();
  console.log("  ✅ Connected\n");

  // ── Demo 1: Basic encrypt → decrypt round-trip ────────────────────────────
  separator("Demo 1: Basic encrypt → decrypt");

  const secret = "postgresql://user:S3cr3tP@ss@db.internal:5432/poker";
  console.log("  Plaintext:  ", secret);

  const ciphertext = await client.encrypt(secret, {
    service: "poker-api",
    field: "db.connection_string",
  });
  console.log("  Ciphertext: ", ciphertext.slice(0, 60) + "…");
  console.log("  (store this in your DB/config — it's safe)");

  const decrypted = await client.decrypt(ciphertext);
  console.log("  Decrypted:  ", decrypted.toString("utf-8"));
  console.log(
    "  ✅ Round-trip OK —",
    secret === decrypted.toString("utf-8") ? "matches" : "MISMATCH ❌",
  );

  // ── Demo 2: Encrypt a Buffer (binary data) ────────────────────────────────
  separator("Demo 2: Encrypt binary data (Buffer)");

  const binaryPayload = Buffer.from([
    0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe,
  ]);
  console.log("  Input (hex):", binaryPayload.toString("hex"));

  const binaryCipher = await client.encrypt(binaryPayload, {
    type: "binary-demo",
  });
  const binaryBack = await client.decrypt(binaryCipher);
  console.log("  Output (hex):", binaryBack.toString("hex"));
  console.log(
    "  ✅ Binary round-trip OK —",
    binaryPayload.equals(binaryBack) ? "matches" : "MISMATCH ❌",
  );

  // ── Demo 3: Concurrent requests (multiplexing on a single connection) ─────
  separator("Demo 3: 5 concurrent encrypt requests");

  const secrets = [
    "api_key_service_A=sk-aaaa",
    "api_key_service_B=sk-bbbb",
    "api_key_service_C=sk-cccc",
    "api_key_service_D=sk-dddd",
    "api_key_service_E=sk-eeee",
  ];

  const start = Date.now();

  // Fire all 5 encrypts simultaneously
  const ciphertexts = await Promise.all(
    secrets.map((s) => client.encrypt(s, { batch: "concurrent-demo" })),
  );

  // Decrypt them all simultaneously
  const plaintexts = await Promise.all(
    ciphertexts.map((c) => client.decrypt(c)),
  );

  const elapsed = Date.now() - start;

  for (let i = 0; i < secrets.length; i++) {
    const match = plaintexts[i].toString("utf-8") === secrets[i];
    console.log(`  [${i + 1}] ${match ? "✅" : "❌"} ${secrets[i]}`);
  }
  console.log(
    `\n  All 5 encrypt+decrypt pairs done in ${elapsed}ms on a single socket connection`,
  );

  // ── Cleanup ────────────────────────────────────────────────────────────────
  client.close();
  console.log("\n✅ Demo complete!\n");
}

main().catch((err) => {
  console.error("❌ Demo failed:", err.message);
  process.exit(1);
});
