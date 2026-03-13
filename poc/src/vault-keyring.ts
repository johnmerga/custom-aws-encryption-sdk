/**
 * VaultTransitKeyring — Custom AWS Encryption SDK keyring backed by
 * HashiCorp Vault's Transit secrets engine.
 *
 * Envelope Encryption:
 *   Encrypt: Vault generates a data key (plaintext + encrypted copy).
 *            SDK uses the plaintext key for AES-GCM, then discards it.
 *            Encrypted copy is stored inside the SDK's encrypted message.
 *   Decrypt: SDK extracts the encrypted data key from the message.
 *            Vault decrypts it → SDK uses the plaintext key to decrypt data.
 *
 * The plaintext data key NEVER touches disk and is discarded from memory
 * as soon as the SDK has finished the encrypt/decrypt operation.
 */

import {
    KeyringNode,
    NodeEncryptionMaterial,
    NodeDecryptionMaterial,
    EncryptedDataKey,
    KeyringTraceFlag,
} from "@aws-crypto/material-management";
import axios, { AxiosInstance } from "axios";

export const PROVIDER_ID = "vault-transit";

// ── Vault API response types ──────────────────────────────────────────────────

interface VaultDataKeyResponse {
    data: {
        plaintext: string; // base64 — the plaintext data key
        ciphertext: string; // "vault:vN:..." — the encrypted data key
        key_version: number;
    };
}

interface VaultEncryptResponse {
    data: {
        ciphertext: string; // "vault:vN:..."
        key_version: number;
    };
}

interface VaultDecryptResponse {
    data: {
        plaintext: string; // base64 — the plaintext data key
    };
}

// ── Keyring ───────────────────────────────────────────────────────────────────

export interface VaultTransitKeyringOptions {
    /** e.g. "http://127.0.0.1:8200" */
    vaultAddr: string;
    /** Root token or AppRole-issued token */
    vaultToken: string;
    /** Transit key path, e.g. "poker/prod" */
    keyName: string;
}

export class VaultTransitKeyring extends KeyringNode {
    readonly keyNamespace = PROVIDER_ID;
    readonly keyName: string;

    private readonly http: AxiosInstance;

    constructor({ vaultAddr, vaultToken, keyName }: VaultTransitKeyringOptions) {
        super();
        this.keyName = keyName;

        this.http = axios.create({
            baseURL: vaultAddr,
            headers: {
                "X-Vault-Token": vaultToken,
                "Content-Type": "application/json",
            },
        });
    }

    // ── Encrypt ────────────────────────────────────────────────────────────────

    async _onEncrypt(
        material: NodeEncryptionMaterial,
    ): Promise<NodeEncryptionMaterial> {

        if (!material.hasUnencryptedDataKey) {
            // ── Case 1: No data key yet — let Vault generate one ──────────────────
            // POST /v1/transit/datakey/plaintext/<key>
            // Returns both the plaintext AND encrypted versions in one round-trip.
            const res = await this.http.post<VaultDataKeyResponse>(
                `/v1/transit/datakey/plaintext/${this.keyName}`,
                { bits: 256 },
            );

            const { plaintext, ciphertext, key_version } = res.data.data;
            // Uint8Array.from() creates its own ArrayBuffer (no Node.js pool sharing)
            // This is required by the SDK: buffer.buffer.byteLength === buffer.byteLength
            const plaintextKey = Uint8Array.from(Buffer.from(plaintext, "base64"));

            // Hand the plaintext key to the SDK (it will use it for AES-GCM)
            material.setUnencryptedDataKey(plaintextKey, {
                keyNamespace: this.keyNamespace,
                keyName: this.keyName,
                flags: KeyringTraceFlag.WRAPPING_KEY_GENERATED_DATA_KEY,
            });

            // Store the Vault ciphertext ("vault:v1:...") as the encrypted data key
            material.addEncryptedDataKey(
                new EncryptedDataKey({
                    providerId: PROVIDER_ID,
                    providerInfo: `${this.keyName}@v${key_version}`,
                    encryptedDataKey: Buffer.from(ciphertext, "utf-8"),
                }),
                KeyringTraceFlag.WRAPPING_KEY_ENCRYPTED_DATA_KEY,
            );

        } else {
            // ── Case 2: Data key already set (multi-keyring) — just wrap it ───────
            // POST /v1/transit/encrypt/<key>  with the plaintext key as base64
            const plaintextKey = material.getUnencryptedDataKey() as Uint8Array;
            const plaintextB64 = Buffer.from(plaintextKey).toString("base64");

            const res = await this.http.post<VaultEncryptResponse>(
                `/v1/transit/encrypt/${this.keyName}`,
                { plaintext: plaintextB64 },
            );

            const { ciphertext, key_version } = res.data.data;

            material.addEncryptedDataKey(
                new EncryptedDataKey({
                    providerId: PROVIDER_ID,
                    providerInfo: `${this.keyName}@v${key_version}`,
                    encryptedDataKey: Buffer.from(ciphertext, "utf-8"),
                }),
                KeyringTraceFlag.WRAPPING_KEY_ENCRYPTED_DATA_KEY,
            );
        }

        return material;
    }

    // ── Decrypt ────────────────────────────────────────────────────────────────

    async _onDecrypt(
        material: NodeDecryptionMaterial,
        encryptedDataKeys: EncryptedDataKey[],
    ): Promise<NodeDecryptionMaterial> {

        // Filter for keys that belong to this keyring instance
        const mine = encryptedDataKeys.filter(
            (edk) =>
                edk.providerId === PROVIDER_ID &&
                edk.providerInfo.startsWith(this.keyName),
        );

        for (const edk of mine) {
            try {
                const vaultCiphertext = Buffer.from(edk.encryptedDataKey).toString("utf-8");

                // POST /v1/transit/decrypt/<key>
                const res = await this.http.post<VaultDecryptResponse>(
                    `/v1/transit/decrypt/${this.keyName}`,
                    { ciphertext: vaultCiphertext },
                );

                const plaintextKey = Uint8Array.from(Buffer.from(res.data.data.plaintext, "base64"));

                material.setUnencryptedDataKey(plaintextKey, {
                    keyNamespace: this.keyNamespace,
                    keyName: this.keyName,
                    flags: KeyringTraceFlag.WRAPPING_KEY_DECRYPTED_DATA_KEY,
                });

                return material; // ✅ decrypted — return immediately

            } catch (err) {
                // This key version may have been deleted/revoked — try next
                console.warn(
                    `[VaultKeyring] Could not decrypt with ${edk.providerInfo}:`,
                    (err as Error).message,
                );
            }
        }

        // If we reach here no key could decrypt → the SDK will throw a clear error
        return material;
    }

    // ── Utilities (used by rotate-demo) ──────────────────────────────────────

    /** Rotate the Transit key to a new version. Future encrypts use the new version.
     *  Existing ciphertext data keys are still decryptable (Vault keeps all versions). */
    async rotateKey(): Promise<void> {
        await this.http.post(`/v1/transit/keys/${this.keyName}/rotate`);
    }

    /** Get the current key metadata (version, type, creation time). */
    async getKeyInfo(): Promise<Record<string, unknown>> {
        const res = await this.http.get(`/v1/transit/keys/${this.keyName}`);
        return res.data.data as Record<string, unknown>;
    }
}
