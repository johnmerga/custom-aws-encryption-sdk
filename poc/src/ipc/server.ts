/**
 * server.ts — Key Manager IPC Server
 *
 * Exposes encrypt & decrypt over a Unix Domain Socket so any process on the
 * same machine can call them without HTTP overhead.
 *
 * Usage:
 *   VAULT_KEY_NAME=poker-prod npm run ipc:server
 *
 * Socket path: /tmp/key-manager.sock  (override with KEY_MANAGER_SOCK env var)
 */

import "dotenv/config";
import * as net from "net";
import * as fs from "fs";
import * as crypto from "crypto";
import { buildClient, CommitmentPolicy } from "@aws-crypto/client-node";
import { VaultTransitKeyring } from "../vault-keyring";
import {
  SOCKET_PATH,
  IpcRequest,
  IpcResponse,
  encode,
  decodeAll,
} from "./protocol";

// ── Config ────────────────────────────────────────────────────────────────────

const VAULT_ADDR = process.env.VAULT_ADDR ?? "http://127.0.0.1:8200";
// const VAULT_ADDR = process.env.VAULT_ADDR ?? "http://192.168.0.124:8200";
const VAULT_TOKEN = process.env.VAULT_TOKEN ?? "";
const KEY_NAME = process.env.VAULT_KEY_NAME ?? "poker-prod";

if (!VAULT_TOKEN) throw new Error("VAULT_TOKEN env var is required");

// ── SDK + Keyring (shared across all connections) ────────────────────────────

const { encrypt, decrypt } = buildClient(
  CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT,
);

const keyring = new VaultTransitKeyring({
  vaultAddr: VAULT_ADDR,
  vaultToken: VAULT_TOKEN,
  keyName: KEY_NAME,
});

// ── Handlers ──────────────────────────────────────────────────────────────────

async function handleRequest(req: IpcRequest): Promise<IpcResponse> {
  try {
    if (req.op === "encrypt") {
      // data is base64-encoded plaintext
      const plaintext = Buffer.from(req.data, "base64");
      const { result } = await encrypt(keyring, plaintext, {
        encryptionContext: req.context ?? {},
      });
      return {
        id: req.id,
        ok: true,
        data: Buffer.from(result).toString("base64"),
      };
    } else if (req.op === "decrypt") {
      // data is base64-encoded ciphertext blob
      const ciphertext = Buffer.from(req.data, "base64");
      const { plaintext } = await decrypt(keyring, ciphertext);
      return {
        id: req.id,
        ok: true,
        data: Buffer.from(plaintext).toString("base64"),
      };
    } else {
      return {
        id: req.id,
        ok: false,
        error: `Unknown operation: ${(req as IpcRequest).op}`,
      };
    }
  } catch (err) {
    return { id: req.id, ok: false, error: (err as Error).message };
  }
}

// ── Server ────────────────────────────────────────────────────────────────────

// Clean up stale socket file from a previous run
if (fs.existsSync(SOCKET_PATH)) {
  fs.unlinkSync(SOCKET_PATH);
  console.log(`[server] Removed stale socket: ${SOCKET_PATH}`);
}

const server = net.createServer((socket) => {
  const remoteId = `conn-${crypto.randomBytes(4).toString("hex")}`;
  console.log(`[server] Client connected (${remoteId})`);

  let leftover = "";

  socket.on("data", async (chunk) => {
    const { messages, leftover: remaining } = decodeAll(chunk, leftover);
    leftover = remaining;

    for (const msg of messages) {
      const req = msg as IpcRequest;
      console.log(`[server] → op=${req.op} id=${req.id}`);

      const res = await handleRequest(req);
      console.log(`[server] ← id=${res.id} ok=${res.ok}`);

      if (!socket.destroyed) {
        socket.write(encode(res));
      }
    }
  });

  socket.on("end", () =>
    console.log(`[server] Client disconnected (${remoteId})`),
  );
  socket.on("error", (err) =>
    console.error(`[server] Socket error (${remoteId}):`, err.message),
  );
});

server.listen(SOCKET_PATH, () => {
  console.log("─".repeat(55));
  console.log("🔐 Key Manager IPC Server");
  console.log(`   Socket:  ${SOCKET_PATH}`);
  console.log(`   Vault:   ${VAULT_ADDR}`);
  console.log(`   Key:     ${KEY_NAME}`);
  console.log("─".repeat(55));
  console.log("Waiting for connections ...\n");
});

// ── Graceful shutdown ─────────────────────────────────────────────────────────

function shutdown() {
  console.log("\n[server] Shutting down ...");
  server.close(() => {
    if (fs.existsSync(SOCKET_PATH)) fs.unlinkSync(SOCKET_PATH);
    console.log("[server] Socket removed. Bye!");
    process.exit(0);
  });
}

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
