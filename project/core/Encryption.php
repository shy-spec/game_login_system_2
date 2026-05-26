<?php
// Encryption.php — AES-256-CBC with HMAC-SHA256 integrity check

class Encryption {
    // In production, load from environment: getenv('ENCRYPTION_KEY')
    // Key MUST be exactly 32 bytes for AES-256.
    private static string $key    = "SuperSecretGameLoginKey123456789"; // 32 chars
    private static string $cipher = "aes-256-cbc";

    /**
     * Encrypt plaintext and return base64-encoded payload.
     * Format: base64( IV [16 bytes] + HMAC [32 bytes] + ciphertext )
     */
    public static function encrypt(string $data): string {
        $ivlen          = openssl_cipher_iv_length(self::$cipher);
        $iv             = openssl_random_pseudo_bytes($ivlen);
        $ciphertext_raw = openssl_encrypt(
            $data, self::$cipher, self::$key, OPENSSL_RAW_DATA, $iv
        );
        $hmac = hash_hmac('sha256', $ciphertext_raw, self::$key, true);
        return base64_encode($iv . $hmac . $ciphertext_raw);
    }

    /**
     * Decrypt and verify. Returns plaintext or false on failure/tamper.
     */
    public static function decrypt(string $ciphertext): string|false {
        $c              = base64_decode($ciphertext);
        $ivlen          = openssl_cipher_iv_length(self::$cipher);
        $iv             = substr($c, 0, $ivlen);
        $hmac           = substr($c, $ivlen, 32);
        $ciphertext_raw = substr($c, $ivlen + 32);

        $plaintext = openssl_decrypt(
            $ciphertext_raw, self::$cipher, self::$key, OPENSSL_RAW_DATA, $iv
        );
        $calcmac = hash_hmac('sha256', $ciphertext_raw, self::$key, true);

        return hash_equals($hmac, $calcmac) ? $plaintext : false;
    }
}
