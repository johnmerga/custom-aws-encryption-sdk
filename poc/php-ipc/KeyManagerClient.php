<?php
/**
 * KeyManagerClient.php — PHP IPC client for the Key Manager Unix socket server.
 *
 * Connects to the Key Manager's Unix domain socket and exposes two methods:
 *   encrypt($plaintext, $context)  → base64 ciphertext string (store in DB)
 *   decrypt($ciphertext)           → plaintext string
 *
 * Compatible with PHP 5.3 and PHP 7.3+.
 * Requires: json extension (on by default), stream support (always available).
 *
 * The Key Manager server must be running:
 *   VAULT_KEY_NAME=poker-prod npm run ipc:server
 */

class KeyManagerClient
{
    /** @var string */
    private $socketPath;

    /** @var float */
    private $timeout;

    /**
     * @param string $socketPath Path to the Unix domain socket
     * @param float  $timeout    Connect + read timeout in seconds
     */
    public function __construct($socketPath, $timeout)
    {
        if (!isset($socketPath)) {
            $socketPath = '/tmp/key-manager.sock';
        }
        if (!isset($timeout)) {
            $timeout = 5.0;
        }
        $this->socketPath = $socketPath;
        $this->timeout    = $timeout;
    }

    // ── Public API ─────────────────────────────────────────────────────────────

    /**
     * Encrypt a plaintext string.
     *
     * @param  string $plaintext  The value to encrypt (e.g. an API key, password).
     * @param  array  $context    Optional key-value metadata (authenticated but NOT
     *                            encrypted — stored in the message, used for auditing).
     * @return string             Base64-encoded ciphertext blob. Safe to store in DB.
     * @throws RuntimeException   If the connection or encryption fails.
     */
    public function encrypt($plaintext, $context = array())
    {
        // Encode plaintext as base64 so it's safe to embed in JSON
        $data     = base64_encode($plaintext);
        $response = $this->sendRequest('encrypt', $data, $context);
        return $response['data']; // base64 ciphertext
    }

    /**
     * Decrypt a ciphertext blob produced by encrypt().
     *
     * @param  string $ciphertext  Base64 ciphertext as returned by encrypt().
     * @return string              Decrypted plaintext.
     * @throws RuntimeException    If the connection or decryption fails.
     */
    public function decrypt($ciphertext)
    {
        $response = $this->sendRequest('decrypt', $ciphertext);
        return base64_decode($response['data']); // plaintext
    }

    // ── Private ────────────────────────────────────────────────────────────────

    /**
     * Open a fresh connection, send one request, read the response, close.
     *
     * @param  string $op      "encrypt" or "decrypt"
     * @param  string $data    base64 payload
     * @param  array  $context optional key-value pairs
     * @return array           decoded JSON response array
     * @throws RuntimeException
     */
    private function sendRequest($op, $data, $context = array())
    {
        // --- Connect ---
        $errno   = 0;
        $errstr  = '';
        $fp = stream_socket_client(
            'unix://' . $this->socketPath,
            $errno,
            $errstr,
            $this->timeout
        );

        if ($fp === false) {
            throw new RuntimeException(
                'KeyManagerClient: Cannot connect to ' . $this->socketPath
                . ' — ' . $errstr . ' (errno ' . $errno . '). '
                . 'Is the Key Manager server running?'
            );
        }

        stream_set_timeout($fp, (int)ceil($this->timeout));

        // --- Build request ---
        // If context is empty array, cast to object so json_encode produces {} not []
        $contextObj = empty($context) ? new stdClass() : (object)$context;

        $request = array(
            'id'      => $this->generateId(),
            'op'      => $op,
            'data'    => $data,
            'context' => $contextObj,
        );

        $line = json_encode($request) . "\n";

        // --- Send ---
        $written = fwrite($fp, $line);
        if ($written === false) {
            fclose($fp);
            throw new RuntimeException('KeyManagerClient: Failed to write to socket.');
        }

        // --- Read response (single newline-terminated JSON line) ---
        $responseLine = fgets($fp);
        fclose($fp);

        if ($responseLine === false) {
            throw new RuntimeException(
                'KeyManagerClient: No response received (timeout or server closed connection).'
            );
        }

        $response = json_decode(trim($responseLine), true);
        if ($response === null) {
            throw new RuntimeException(
                'KeyManagerClient: Invalid JSON response: ' . $responseLine
            );
        }

        if (!$response['ok']) {
            throw new RuntimeException(
                'KeyManagerClient: ' . $op . ' failed — ' . $response['error']
            );
        }

        return $response;
    }

    /**
     * Generate a random correlation ID (UUID v4 format).
     * Uses mt_rand for PHP 5.3 compatibility (no random_bytes / openssl needed).
     *
     * @return string
     */
    private function generateId()
    {
        return sprintf(
            '%08x-%04x-4%03x-%04x-%012x',
            mt_rand(0, 0x7fffffff),
            mt_rand(0, 0xffff),
            mt_rand(0, 0x0fff),
            mt_rand(0x8000, 0xbfff),
            mt_rand(0, 0x7fffffffffff)
        );
    }
}
