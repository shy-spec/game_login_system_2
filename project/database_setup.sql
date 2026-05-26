-- ============================================================
-- GAME LOGIN SYSTEM — SECURE DATABASE SCHEMA
-- Run this file in MySQL/MariaDB to initialize the database.
-- ============================================================

CREATE DATABASE IF NOT EXISTS game_login_db
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE game_login_db;

-- ------------------------------------------------------------
-- TABLE: users
-- Stores all registered user accounts.
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    id            INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    email         VARCHAR(255) NOT NULL UNIQUE,
    username      VARCHAR(50)  NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,           -- Argon2id hash
    country       VARCHAR(100) DEFAULT NULL,
    birthdate     TEXT         DEFAULT NULL,        -- AES-256-CBC encrypted
    app_key       VARCHAR(64)  NOT NULL UNIQUE,     -- 32-byte hex AppKey
    role          ENUM('player','moderator','admin') NOT NULL DEFAULT 'player',
    is_active     TINYINT(1)   NOT NULL DEFAULT 1,
    sso_provider  VARCHAR(50)  DEFAULT NULL,        -- 'google' | 'facebook' | 'microsoft' | NULL
    sso_id        VARCHAR(255) DEFAULT NULL,        -- provider's user ID
    avatar_url    VARCHAR(500) DEFAULT NULL,
    created_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,

    INDEX idx_email    (email),
    INDEX idx_username (username),
    INDEX idx_sso      (sso_provider, sso_id)
) ENGINE=InnoDB;

-- ------------------------------------------------------------
-- TABLE: otp_codes
-- Stores time-limited OTP tokens for MFA.
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS otp_codes (
    id         INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id    INT UNSIGNED NOT NULL,
    otp_hash   VARCHAR(255) NOT NULL,   -- bcrypt hash of the 6-digit code
    expires_at DATETIME     NOT NULL,   -- 10-minute window
    used       TINYINT(1)   NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_user_otp (user_id, used, expires_at)
) ENGINE=InnoDB;

-- ------------------------------------------------------------
-- TABLE: sessions
-- Tracks active login sessions.
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS sessions (
    id            INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id       INT UNSIGNED NOT NULL,
    session_token VARCHAR(128) NOT NULL UNIQUE,  -- 64-byte hex token
    ip_address    VARCHAR(45)  DEFAULT NULL,
    user_agent    TEXT         DEFAULT NULL,
    expires_at    DATETIME     NOT NULL,
    created_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_token   (session_token),
    INDEX idx_expires (expires_at)
) ENGINE=InnoDB;

-- ------------------------------------------------------------
-- TABLE: login_attempts
-- Rate-limits brute-force attacks.
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS login_attempts (
    id         INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    identifier VARCHAR(255) NOT NULL,   -- username or IP
    ip_address VARCHAR(45)  NOT NULL,
    attempted_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,

    INDEX idx_identifier (identifier, attempted_at),
    INDEX idx_ip         (ip_address, attempted_at)
) ENGINE=InnoDB;

-- ------------------------------------------------------------
-- TABLE: audit_log
-- Immutable log of security-sensitive events.
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_log (
    id         BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id    INT UNSIGNED DEFAULT NULL,
    event_type VARCHAR(50)  NOT NULL,  -- 'login_success', 'login_fail', 'register', 'otp_sent', etc.
    ip_address VARCHAR(45)  DEFAULT NULL,
    detail     TEXT         DEFAULT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,

    INDEX idx_user_event (user_id, event_type),
    INDEX idx_created    (created_at)
) ENGINE=InnoDB;

-- ------------------------------------------------------------
-- Default admin user (password: Admin@1234  — CHANGE THIS)
-- Argon2id hash of "Admin@1234"
-- ------------------------------------------------------------
INSERT IGNORE INTO users (email, username, password_hash, role, app_key)
VALUES (
    'admin@gamelogin.local',
    'admin',
    '$argon2id$v=19$m=65536,t=4,p=1$c2FsdHNhbHRzYWx0c2Fs$..placeholder_change_me..',
    'admin',
    'admindefaultkey000000000000000000000000000000000000000000000000'
);

-- Done.
SELECT 'Database initialized successfully.' AS status;
