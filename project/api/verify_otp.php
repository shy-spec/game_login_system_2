<?php
// verify_otp.php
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
$otp_input = trim($_POST['otp']   ?? '');
$ip        = $_SERVER['REMOTE_ADDR'] ?? 'unknown';

if (empty($username) || empty($otp_input)) {
    echo json_encode(['status' => 'error', 'message' => 'Missing credentials.']);
    exit;
}

// ── Fetch user ────────────────────────────────────────────────
$stmt = $db->prepare("
    SELECT id, username, role, app_key
    FROM users WHERE (username = :u OR email = :u) LIMIT 1
");
$stmt->execute([':u' => $username]);
$user = $stmt->fetch();

if (!$user) {
    echo json_encode(['status' => 'error', 'message' => 'Invalid session.']);
    exit;
}

// ── Fetch latest valid OTP ────────────────────────────────────
$stmt = $db->prepare("
    SELECT id, otp_hash FROM otp_codes
    WHERE user_id = :uid AND used = 0 AND expires_at > NOW()
    ORDER BY created_at DESC LIMIT 1
");
$stmt->execute([':uid' => $user['id']]);
$otp_row = $stmt->fetch();

if (!$otp_row || !password_verify($otp_input, $otp_row['otp_hash'])) {
    $db->prepare("INSERT INTO audit_log (user_id, event_type, ip_address) VALUES (:uid, 'otp_fail', :ip)")
       ->execute([':uid' => $user['id'], ':ip' => $ip]);
    echo json_encode(['status' => 'error', 'message' => 'Invalid or expired OTP.']);
    exit;
}

// ── Mark OTP used ─────────────────────────────────────────────
$db->prepare("UPDATE otp_codes SET used = 1 WHERE id = :id")
   ->execute([':id' => $otp_row['id']]);

// ── Create session token ──────────────────────────────────────
$session_token = bin2hex(random_bytes(64));
$db->prepare("
    INSERT INTO sessions (user_id, session_token, ip_address, user_agent, expires_at)
    VALUES (:uid, :token, :ip, :ua, DATE_ADD(NOW(), INTERVAL 7 DAY))
")->execute([
    ':uid'   => $user['id'],
    ':token' => $session_token,
    ':ip'    => $ip,
    ':ua'    => substr($_SERVER['HTTP_USER_AGENT'] ?? '', 0, 255),
]);

// ── Audit ─────────────────────────────────────────────────────
$db->prepare("INSERT INTO audit_log (user_id, event_type, ip_address) VALUES (:uid, 'login_success', :ip)")
   ->execute([':uid' => $user['id'], ':ip' => $ip]);

// In production, set an HttpOnly, Secure, SameSite cookie instead of returning token.
echo json_encode([
    'status'        => 'success',
    'message'       => 'Login successful.',
    'role'          => $user['role'],
    'app_key'       => $user['app_key'],
    'session_token' => $session_token,
]);
