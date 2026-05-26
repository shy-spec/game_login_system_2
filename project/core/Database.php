<?php
// Database.php — PDO connection with SSL support

class Database {
    // ── Credentials (move to .env in production) ──────────────
    private string $host     = '127.0.0.1';
    private string $port     = '3306';
    private string $db_name  = 'game_login_db';
    private string $username = 'root';
    private string $password = '';            // change in production

    // SSL certificate paths (optional; comment out if not using SSL locally)
    // private string $ssl_ca   = '/path/to/ca-cert.pem';
    // private string $ssl_cert = '/path/to/client-cert.pem';
    // private string $ssl_key  = '/path/to/client-key.pem';

    private ?PDO $connection = null;

    public function getConnection(): ?PDO {
        if ($this->connection !== null) {
            return $this->connection;
        }

        $dsn = "mysql:host={$this->host};port={$this->port};dbname={$this->db_name};charset=utf8mb4";

        $options = [
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES   => false,   // real prepared statements
            PDO::MYSQL_ATTR_INIT_COMMAND => "SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci",

            // ── SSL (uncomment when using a remote/production MySQL) ──
            // PDO::MYSQL_ATTR_SSL_CA      => $this->ssl_ca,
            // PDO::MYSQL_ATTR_SSL_CERT    => $this->ssl_cert,
            // PDO::MYSQL_ATTR_SSL_KEY     => $this->ssl_key,
            // PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT => true,
        ];

        try {
            $this->connection = new PDO($dsn, $this->username, $this->password, $options);
        } catch (PDOException $e) {
            // Never expose raw DB errors to the client
            error_log('[Database] Connection failed: ' . $e->getMessage());
            $this->connection = null;
        }

        return $this->connection;
    }
}
