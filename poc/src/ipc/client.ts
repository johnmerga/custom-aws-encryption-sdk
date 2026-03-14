/**
 * client.ts — Reusable IPC client for the Key Manager Unix socket server.
 *
 * Drop this file into any Node.js service that needs to encrypt/decrypt.
 * No HTTP, no gRPC — raw Unix socket, sub-millisecond on the same machine.
 *
 * Usage:
 *   const client = new IpcClient();
 *   await client.connect();
 *
 *   const cipher  = await client.encrypt("my secret", { env: "prod" });
 *   const plain   = await client.decrypt(cipher);
 *
 *   client.close();
 */

import * as net from "net";
import * as crypto from "crypto";
import { SOCKET_PATH, IpcResponse, IpcRequest, encode, decodeAll } from "./protocol";

type PendingReq = {
    resolve: (res: IpcResponse) => void;
    reject: (err: Error) => void;
};

export class IpcClient {
    private socket: net.Socket | null = null;
    private pending: Map<string, PendingReq> = new Map();
    private leftover: string = "";
    private socketPath: string;

    constructor(socketPath = SOCKET_PATH) {
        this.socketPath = socketPath;
    }

    // ── Connection ─────────────────────────────────────────────────────────────

    connect(): Promise<void> {
        return new Promise((resolve, reject) => {
            const sock = net.createConnection({ path: this.socketPath });

            sock.on("connect", () => {
                this.socket = sock;
                resolve();
            });

            sock.on("data", (chunk) => {
                const { messages, leftover } = decodeAll(chunk, this.leftover);
                this.leftover = leftover;

                for (const msg of messages) {
                    const res = msg as IpcResponse;
                    const pending = this.pending.get(res.id);
                    if (!pending) continue;
                    this.pending.delete(res.id);
                    pending.resolve(res);
                }
            });

            sock.on("error", (err) => {
                // Reject all pending requests on error
                for (const [, p] of this.pending) p.reject(err);
                this.pending.clear();
                if (!this.socket) reject(err);
            });

            sock.on("close", () => {
                this.socket = null;
                for (const [, p] of this.pending) {
                    p.reject(new Error("IPC socket closed unexpectedly"));
                }
                this.pending.clear();
            });
        });
    }

    close() {
        this.socket?.destroy();
        this.socket = null;
    }

    // ── Core request/response ─────────────────────────────────────────────────

    private send(req: IpcRequest): Promise<IpcResponse> {
        return new Promise((resolve, reject) => {
            if (!this.socket) return reject(new Error("Not connected. Call connect() first."));
            this.pending.set(req.id, { resolve, reject });
            this.socket.write(encode(req));
        });
    }

    // ── Public API ────────────────────────────────────────────────────────────

    /**
     * Encrypt plaintext using the Key Manager.
     * @param plaintext  The string or Buffer to encrypt.
     * @param context    Optional key-value pairs (authenticated, not encrypted).
     * @returns          Base64-encoded encrypted blob (safe to store in DB).
     */
    async encrypt(
        plaintext: string | Buffer,
        context: Record<string, string> = {},
    ): Promise<string> {
        const data = Buffer.isBuffer(plaintext)
            ? plaintext.toString("base64")
            : Buffer.from(plaintext, "utf-8").toString("base64");

        const res = await this.send({
            id: crypto.randomUUID(),
            op: "encrypt",
            data,
            context,
        });

        if (!res.ok) throw new Error(`[IpcClient] encrypt failed: ${res.error}`);
        return res.data; // base64 ciphertext
    }

    /**
     * Decrypt a base64 ciphertext blob produced by encrypt().
     * @param ciphertext  Base64 string (as returned by encrypt()).
     * @returns           Decrypted plaintext as a Buffer.
     */
    async decrypt(ciphertext: string): Promise<Buffer> {
        const res = await this.send({
            id: crypto.randomUUID(),
            op: "decrypt",
            data: ciphertext,
        });

        if (!res.ok) throw new Error(`[IpcClient] decrypt failed: ${res.error}`);
        return Buffer.from(res.data, "base64"); // plaintext Buffer
    }
}
