/**
 * protocol.ts — Shared types and framing for the Key Manager IPC protocol.
 *
 * Transport:  Unix Domain Socket  (/tmp/key-manager.sock)
 * Framing:    Newline-delimited JSON (one JSON object per line, \n terminated)
 *
 * ── Request ──────────────────────────────────────────────────────────────────
 * {
 *   "id":      "<uuid>",        // correlation ID — echoed back in the response
 *   "op":      "encrypt" | "decrypt",
 *   "data":    "<base64>",      // plaintext (encrypt) or ciphertext (decrypt)
 *   "context": { ... }          // optional encryption context (encrypt only)
 * }
 *
 * ── Response ─────────────────────────────────────────────────────────────────
 * success: { "id": "<uuid>", "ok": true,  "data": "<base64>" }
 * error:   { "id": "<uuid>", "ok": false, "error": "<message>" }
 */

// ── Socket path ───────────────────────────────────────────────────────────────

export const SOCKET_PATH =
  process.env.KEY_MANAGER_SOCK ?? "/tmp/key-manager.sock";

// ── Request / Response types ──────────────────────────────────────────────────

export type Operation = "encrypt" | "decrypt";

export interface IpcRequest {
  id: string;
  op: Operation;
  /** base64-encoded plaintext (encrypt) or ciphertext blob (decrypt) */
  data: string;
  /** Optional encryption context key-value pairs (used during encrypt) */
  context?: Record<string, string>;
}

export type IpcResponse =
  | { id: string; ok: true; data: string }
  | { id: string; ok: false; error: string };

// ── Framing helpers ───────────────────────────────────────────────────────────

/** Serialize a message as a newline-terminated JSON line. */
export function encode(obj: IpcRequest | IpcResponse): Buffer {
  return Buffer.from(JSON.stringify(obj) + "\n", "utf-8");
}

/**
 * Parse a raw buffer (may contain multiple lines) and return all complete
 * JSON messages found, plus any trailing incomplete fragment.
 */
export function decodeAll(
  raw: Buffer,
  leftover: string,
): { messages: Array<IpcRequest | IpcResponse>; leftover: string } {
  const text = leftover + raw.toString("utf-8");
  const lines = text.split("\n");
  const leftover2 = lines.pop() ?? ""; // last element = incomplete fragment
  const messages: Array<IpcRequest | IpcResponse> = [];

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      messages.push(JSON.parse(trimmed) as IpcRequest | IpcResponse);
    } catch {
      // malformed line — skipping it; server will respond with an error
    }
  }

  return { messages, leftover: leftover2 };
}
