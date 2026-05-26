<?php
// sso_callback.php
// Handles OAuth 2.0 callback from Google / Facebook / Microsoft
// ── Requires: composer require league/oauth2-google league/oauth2-facebook
//              (or use raw curl as shown below for zero-dependency approach)

header('Content-Type: application/json');
require_once '../core/Database.php';

// ────────────────────────────────────────────────────────────
// OAuth App Credentials — store in .env in production
// ────────────────────────────────────────────────────────────
$providers = [
    'google' => [
        'client_id'     => 'YOUR_GOOGLE_CLIENT_ID',
        'client_secret' => 'YOUR_GOOGLE_CLIENT_SECRET',
        'token_url'     => 'https://oauth2.googleapis.com/token',
        'userinfo_url'  => 'https://www.googleapis.com/oauth2/v3/userinfo',
        'redirect_uri'  => 'https://yourdomain.com/sso_callback.php?provider=google',
    ],
    'facebook' => [
        'client_id'     => 'YOUR_FACEBOOK_APP_ID',
        'client_secret' => 'YOUR_FACEBOOK_APP_SECRET',
        'token_url'     => 'https://graph.facebook.com/v18.0/oauth/access_token',
        'userinfo_url'  => 'https://graph.facebook.com/me?fields=id,name,email,picture',
        'redirect_uri'  => 'https://yourdomain.com/sso_callback.php?provider=facebook',
    ],
    'microsoft' => [
        'client_id'     => 'YOUR_MICROSOFT_CLIENT_ID',
        'client_secret' => 'YOUR_MICROSOFT_CLIENT_SECRET',
        'token_url'     => 'https://login.microsoftonline.com/common/oauth2/v2.0/token',
        'userinfo_url'  => 'https://graph.microsoft.com/v1.0/me',
        'redirect_uri'  => 'https://yourdomain.com/sso_callback.php?provider=microsoft',
    ],
];

$provider_name = $_GET['provider'] ?? '';
$code          = $_GET['code']     ?? '';

if (!isset($providers[$provider_name]) || empty($code)) {
    echo json_encode(['status' => 'error', 'message' => 'Invalid SSO request.']);
    exit;
}

$provider = $providers[$provider_name];

// ── Step 1: Exchange code for access token ────────────────────
$token_response = curlPost($provider['token_url'], [
    'code'          => $code,
    'client_id'     => $provider['client_id'],
    'client_secret' => $provider['client_secret'],
    'redirect_uri'  => $provider['redirect_uri'],
    'grant_type'    => 'authorization_code',
]);

$access_token = $token_response['access_token'] ?? null;
if (!$access_token) {
    echo json_encode(['status' => 'error', 'message' => 'Failed to obtain access token.']);
    exit;
}

// ── Step 2: Fetch user profile ────────────────────────────────
$profile = curlGet($provider['userinfo_url'], $access_token);

$sso_id   = $profile['id']    ?? $profile['sub'] ?? null;
$email    = $profile['email'] ?? null;
$name     = $profile['name']  ?? ($profile['displayName'] ?? 'Player');

if (!$sso_id || !$email) {
    echo json_encode(['status' => 'error', 'message' => 'Could not retrieve profile from provider.']);
    exit;
}

// ── Step 3: Upsert user in database ──────────────────────────
$db = (new Database())->getConnection();
if (!$db) {
    echo json_encode(['status' => 'error', 'message' => 'Service unavailable.']);
    exit;
}

// Check if SSO user already exists
$stmt = $db->prepare("SELECT id, role, app_key FROM users WHERE sso_provider = :p AND sso_id = :sid LIMIT 1");
$stmt->execute([':p' => $provider_name, ':sid' => $sso_id]);
$user = $stmt->fetch();

if (!$user) {
    // New SSO user — register them automatically
    $username  = slugify($name) . '_' . substr($sso_id, 0, 6);
    $app_key   = bin2hex(random_bytes(32));
    $db->prepare("
        INSERT INTO users (email, username, password_hash, app_key, sso_provider, sso_id)
        VALUES (:email, :username, '', :app_key, :provider, :sso_id)
        ON DUPLICATE KEY UPDATE sso_provider = :provider, sso_id = :sso_id
    ")->execute([
        ':email'    => $email,
        ':username' => $username,
        ':app_key'  => $app_key,
        ':provider' => $provider_name,
        ':sso_id'   => $sso_id,
    ]);
    $stmt = $db->prepare("SELECT id, role, app_key FROM users WHERE sso_provider = :p AND sso_id = :sid LIMIT 1");
    $stmt->execute([':p' => $provider_name, ':sid' => $sso_id]);
    $user = $stmt->fetch();
}

// ── Step 4: Issue session ─────────────────────────────────────
$session_token = bin2hex(random_bytes(64));
$ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
$db->prepare("
    INSERT INTO sessions (user_id, session_token, ip_address, user_agent, expires_at)
    VALUES (:uid, :token, :ip, :ua, DATE_ADD(NOW(), INTERVAL 7 DAY))
")->execute([
    ':uid'   => $user['id'],
    ':token' => $session_token,
    ':ip'    => $ip,
    ':ua'    => substr($_SERVER['HTTP_USER_AGENT'] ?? '', 0, 255),
]);

$db->prepare("INSERT INTO audit_log (user_id, event_type, ip_address, detail) VALUES (:uid, 'sso_login', :ip, :d)")
   ->execute([':uid' => $user['id'], ':ip' => $ip, ':d' => "SSO via $provider_name"]);

echo json_encode([
    'status'        => 'success',
    'role'          => $user['role'],
    'app_key'       => $user['app_key'],
    'session_token' => $session_token,
]);

// ── Helpers ───────────────────────────────────────────────────
function curlPost(string $url, array $data): array {
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => http_build_query($data),
        CURLOPT_SSL_VERIFYPEER => true,
    ]);
    $res = curl_exec($ch);
    curl_close($ch);
    return json_decode($res, true) ?? [];
}

function curlGet(string $url, string $token): array {
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_HTTPHEADER     => ["Authorization: Bearer $token"],
        CURLOPT_SSL_VERIFYPEER => true,
    ]);
    $res = curl_exec($ch);
    curl_close($ch);
    return json_decode($res, true) ?? [];
}

function slugify(string $text): string {
    $text = strtolower(preg_replace('/[^a-zA-Z0-9]+/', '_', $text));
    return trim($text, '_');
}
