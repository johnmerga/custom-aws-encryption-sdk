<?php
/**
 * example.php — Usage example for KeyManagerClient.
 *
 * Run with:   php example.php
 * (Key Manager server must be running first)
 */

require_once dirname(__FILE__) . '/KeyManagerClient.php';

$client = new KeyManagerClient('/tmp/key-manager.sock', 5.0);

// ── Example 1: Encrypt and decrypt a string ───────────────────────────────────
echo "--- Encrypt / Decrypt ---\n";

$secret = 'postgresql://user:S3cr3tP@ss@db.internal:5432/poker';
echo "Plaintext:  " . $secret . "\n";

$ciphertext = $client->encrypt($secret, array(
    'service' => 'poker-legacy',
    'field'   => 'db.connection_string',
));
echo "Ciphertext: " . substr($ciphertext, 0, 60) . "...\n";

$decrypted = $client->decrypt($ciphertext);
echo "Decrypted:  " . $decrypted . "\n";
echo "Match:      " . ($secret === $decrypted ? "YES ✅" : "NO ❌") . "\n\n";


// ── Example 2: Encrypt without context ───────────────────────────────────────
echo "--- Encrypt without context ---\n";

$apiKey = 'sk-live-poker-abc123xyz';
$enc    = $client->encrypt($apiKey);
$dec    = $client->decrypt($enc);
echo "Original:  " . $apiKey . "\n";
echo "Decrypted: " . $dec . "\n";
echo "Match:     " . ($apiKey === $dec ? "YES ✅" : "NO ❌") . "\n\n";


// ── Example 3: Error handling ─────────────────────────────────────────────────
echo "--- Error handling ---\n";
try {
    $client->decrypt('this-is-not-valid-ciphertext');
} catch (RuntimeException $e) {
    echo "Caught expected error: " . $e->getMessage() . "\n";
}
