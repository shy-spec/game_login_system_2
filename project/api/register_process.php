<?php
// register_process.php
header('Content-Type: application/json');
header('X-Content-Type-Options: nosniff');

require_once '../core/Database.php';
require_once '../core/Encryption.php';

// ── 1. Database connection ────────────────────────────────────
$db = (new Database())->getConnection();
if (!$db) {
    http_response_code(503);
    echo json_encode(['status' => 'error', 'message' => 'Service unavailable.']);
    exit;
}

// ── 2. Collect & sanitise input ───────────────────────────────
$email     = trim($_POST['email']     ?? '');
$username  = trim($_POST['username']  ?? '');
$password  = $_POST['password']       ?? '';
$country   = trim($_POST['country']   ?? '');
$birthdate = trim($_POST['birthdate'] ?? '');

// ── 3. Server-side validation ─────────────────────────────────
$errors = [];

if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
    $errors[] = 'Invalid email address.';
}
if (strlen($username) < 3 || strlen($username) > 30) {
    $errors[] = 'Username must be 3–30 characters.';
}
if (!preg_match('/^[a-zA-Z0-9_]+$/', $username)) {
    $errors[] = 'Username may only contain letters, numbers, and underscores.';
}
// Password policy: min 8 chars, 1 uppercase, 1 lowercase, 1 digit, 1 special
if (!preg_match('/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[\W_]).{8,}$/', $password)) {
    $errors[] = 'Password must be ≥8 chars with uppercase, lowercase, digit, and special character.';
}

if (!empty($errors)) {
    echo json_encode(['status' => 'error', 'message' => implode(' ', $errors)]);
    exit;
}

// ── 4. Secure hashing & encryption ───────────────────────────
$password_hash        = password_hash($password, PASSWORD_ARGON2ID, [
    'memory_cost' => 65536,   // 64 MB
    'time_cost'   => 4,
    'threads'     => 1,
]);
$encrypted_birthdate  = !empty($birthdate) ? Encryption::encrypt($birthdate) : null;
$app_key              = bin2hex(random_bytes(32));   // 64-char hex AppKey

// ── 5. Insert user ────────────────────────────────────────────
try {
    $stmt = $db->prepare("
        INSERT INTO users (email, username, password_hash, country, birthdate, app_key)
        VALUES (:email, :username, :password_hash, :country, :birthdate, :app_key)
    ");
    $stmt->execute([
        ':email'         => $email,
        ':username'      => $username,
        ':password_hash' => $password_hash,
        ':country'       => $country,
        ':birthdate'     => $encrypted_birthdate,
        ':app_key'       => $app_key,
    ]);

    // Audit log
    $db->prepare("
        INSERT INTO audit_log (user_id, event_type, ip_address, detail)
        VALUES (LAST_INSERT_ID(), 'register', :ip, :detail)
    ")->execute([
        ':ip'     => $_SERVER['REMOTE_ADDR'] ?? 'unknown',
        ':detail' => "New registration: $username",
    ]);

    echo json_encode([
        'status'  => 'success',
        'message' => 'Account created! Please log in.',
        'app_key' => $app_key,
    ]);

} catch (PDOException $e) {
    if ($e->getCode() === '23000') {
        echo json_encode(['status' => 'error', 'message' => 'Username or email already exists.']);
    } else {
        error_log('[register_process] ' . $e->getMessage());
        echo json_encode(['status' => 'error', 'message' => 'Registration failed. Please try again.']);
    }
}
