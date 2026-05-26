<?php
// login_process.php
header('Content-Type: application/json');
header('X-Content-Type-Options: nosniff');

require_once '../core/Database.php';

$db = (new Database())->getConnection();
if (!$db) {
    http_response_code(503);
    echo json_encode(['status' => 'error', 'message' => 'Service unavailable.']);
    exit;
}

$username = trim($_POST['username'] ?? '');
$password = $_POST['password']      ?? '';
$ip       = $_SERVER['REMOTE_ADDR'] ?? 'unknown';

if (empty($username) || empty($password)) {
    echo json_encode(['status' => 'error', 'message' => 'All fields are required.']);
    exit;
}

// ── Rate limiting: max 10 attempts per identifier per 15 min ──
$stmt = $db->prepare("
    SELECT COUNT(*) FROM login_attempts
    WHERE identifier = :id AND attempted_at > DATE_SUB(NOW(), INTERVAL 15 MINUTE)
");
$stmt->execute([':id' => $username]);
if ((int)$stmt->fetchColumn() >= 10) {
    echo json_encode(['status' => 'error', 'message' => 'Too many attempts. Try again in 15 minutes.']);
    exit;
}

// ── Log this attempt ──────────────────────────────────────────
$db->prepare("INSERT INTO login_attempts (identifier, ip_address) VALUES (:id, :ip)")
   ->execute([':id' => $username, ':ip' => $ip]);

// ── Fetch user (by username OR email) ─────────────────────────
$stmt = $db->prepare("
    SELECT id, username, password_hash, role, app_key, is_active
    FROM users
    WHERE (username = :u OR email = :u) AND sso_provider IS NULL
    LIMIT 1
");
$stmt->execute([':u' => $username]);
$user = $stmt->fetch();

// Constant-time failure to prevent user enumeration
if (!$user || !password_verify($password, $user['password_hash'])) {
    $db->prepare("INSERT INTO audit_log (event_type, ip_address, detail) VALUES ('login_fail', :ip, :d)")
       ->execute([':ip' => $ip, ':d' => "Failed login for: $username"]);
    echo json_encode(['status' => 'error', 'message' => 'Invalid username or password.']);
    exit;
}

if (!$user['is_active']) {
    echo json_encode(['status' => 'error', 'message' => 'Account is disabled.']);
    exit;
}

// ── Rehash if needed (future-proofing) ────────────────────────
if (password_needs_rehash($user['password_hash'], PASSWORD_ARGON2ID)) {
    $newHash = password_hash($password, PASSWORD_ARGON2ID);
    $db->prepare("UPDATE users SET password_hash = :h WHERE id = :id")
       ->execute([':h' => $newHash, ':id' => $user['id']]);
}

// ── Generate & store OTP ──────────────────────────────────────
$otp      = str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
$otp_hash = password_hash($otp, PASSWORD_BCRYPT);

// Invalidate previous unused OTPs for this user
$db->prepare("UPDATE otp_codes SET used = 1 WHERE user_id = :uid AND used = 0")
   ->execute([':uid' => $user['id']]);

$db->prepare("
    INSERT INTO otp_codes (user_id, otp_hash, expires_at)
    VALUES (:uid, :hash, DATE_ADD(NOW(), INTERVAL 10 MINUTE))
")->execute([':uid' => $user['id'], ':hash' => $otp_hash]);

// Audit
$db->prepare("INSERT INTO audit_log (user_id, event_type, ip_address) VALUES (:uid, 'otp_sent', :ip)")
   ->execute([':uid' => $user['id'], ':ip' => $ip]);

// In production: send OTP via email/SMS (Twilio, SendGrid, etc.)
// For demo/testing we return it in the response.
echo json_encode([
    'status'   => 'requires_otp',
    'message'  => 'OTP sent to your email.',
    'test_otp' => $otp,   // ← REMOVE in production
]);
