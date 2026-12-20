-- WG TECH Authenticator — esquema inicial (MySQL 8+ / MariaDB 10.5+)
-- Todas as datas são gravadas em UTC pelo PHP.

CREATE TABLE IF NOT EXISTS wga_users (
  id                BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  username          VARCHAR(64)  NOT NULL,
  password_hash     VARCHAR(255) NOT NULL,
  display_name      VARCHAR(100) NOT NULL,
  phone_e164        VARCHAR(20)  NULL,
  phone_verified_at DATETIME     NULL,
  is_owner          TINYINT(1)   NOT NULL DEFAULT 0,
  external_user_id  VARCHAR(64)  NULL COMMENT 'ID do usuário no WG TECH Remote Pro',
  created_at        DATETIME     NOT NULL,
  UNIQUE KEY uq_wga_users_username (username),
  UNIQUE KEY uq_wga_users_external (external_user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS wga_auth_requests (
  id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  public_id           CHAR(43)     NOT NULL,
  user_id             BIGINT UNSIGNED NOT NULL,
  pre_session_hash    CHAR(64)     NOT NULL,
  purpose             VARCHAR(100) NOT NULL,
  ref                 CHAR(4)      NOT NULL,
  browser             VARCHAR(120) NOT NULL,
  ip                  VARCHAR(45)  NOT NULL,
  phone_masked        VARCHAR(32)  NOT NULL,
  status              ENUM('pending','approved','consumed','denied','expired','locked','cancelled') NOT NULL DEFAULT 'pending',
  code_hmac           CHAR(64)     NULL,
  code_generation     INT UNSIGNED NOT NULL DEFAULT 0,
  code_expires_at     DATETIME     NULL,
  attempts            INT UNSIGNED NOT NULL DEFAULT 0,
  send_count          INT UNSIGNED NOT NULL DEFAULT 0,
  last_sent_at        DATETIME     NULL,
  delivery_status     ENUM('none','accepted','failed','not_configured') NOT NULL DEFAULT 'none',
  delivery_message_id VARCHAR(128) NULL,
  delivery_error      VARCHAR(160) NULL,
  expires_at          DATETIME     NOT NULL,
  approved_at         DATETIME     NULL,
  approved_via        ENUM('browser_code','app_code','recovery') NULL,
  approved_device_id  BIGINT UNSIGNED NULL,
  closed_at           DATETIME     NULL,
  created_at          DATETIME     NOT NULL,
  UNIQUE KEY uq_wga_req_public (public_id),
  KEY ix_wga_req_user_status (user_id, status, created_at),
  CONSTRAINT fk_wga_req_user FOREIGN KEY (user_id) REFERENCES wga_users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS wga_devices (
  id               BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  public_id        CHAR(22)     NOT NULL,
  user_id          BIGINT UNSIGNED NOT NULL,
  name             VARCHAR(80)  NOT NULL,
  public_key_pem   TEXT         NOT NULL,
  key_fingerprint  CHAR(64)     NOT NULL,
  status           ENUM('pending','active','revoked') NOT NULL DEFAULT 'pending',
  created_at       DATETIME     NOT NULL,
  activated_at     DATETIME     NULL,
  revoked_at       DATETIME     NULL,
  revoked_reason   VARCHAR(80)  NULL,
  last_seen_at     DATETIME     NULL,
  UNIQUE KEY uq_wga_dev_public (public_id),
  UNIQUE KEY uq_wga_dev_fpr (key_fingerprint),
  KEY ix_wga_dev_user (user_id, status),
  CONSTRAINT fk_wga_dev_user FOREIGN KEY (user_id) REFERENCES wga_users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS wga_pairing_codes (
  id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  user_id     BIGINT UNSIGNED NOT NULL,
  code_hmac   CHAR(64) NOT NULL,
  expires_at  DATETIME NOT NULL,
  used_at     DATETIME NULL,
  device_id   BIGINT UNSIGNED NULL,
  created_at  DATETIME NOT NULL,
  UNIQUE KEY uq_wga_pair_code (code_hmac),
  CONSTRAINT fk_wga_pair_user FOREIGN KEY (user_id) REFERENCES wga_users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS wga_device_nonces (
  device_id  BIGINT UNSIGNED NOT NULL,
  nonce      VARCHAR(48) NOT NULL,
  created_at DATETIME NOT NULL,
  PRIMARY KEY (device_id, nonce),
  KEY ix_wga_nonce_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=ascii;

CREATE TABLE IF NOT EXISTS wga_recovery_codes (
  id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  user_id         BIGINT UNSIGNED NOT NULL,
  code_hmac       CHAR(64) NOT NULL,
  used_at         DATETIME NULL,
  used_request_id BIGINT UNSIGNED NULL,
  created_at      DATETIME NOT NULL,
  UNIQUE KEY uq_wga_rec_code (code_hmac),
  KEY ix_wga_rec_user (user_id, used_at),
  CONSTRAINT fk_wga_rec_user FOREIGN KEY (user_id) REFERENCES wga_users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS wga_rate_limits (
  bucket       VARCHAR(190) NOT NULL PRIMARY KEY,
  window_start DATETIME     NOT NULL,
  hits         INT UNSIGNED NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=ascii;

CREATE TABLE IF NOT EXISTS wga_audit (
  id           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  created_at   DATETIME     NOT NULL,
  user_id      BIGINT UNSIGNED NULL,
  request_id   BIGINT UNSIGNED NULL,
  request_ref  CHAR(4)      NULL,
  device_id    BIGINT UNSIGNED NULL,
  event        VARCHAR(48)  NOT NULL,
  result       VARCHAR(48)  NOT NULL,
  via          VARCHAR(32)  NULL,
  ip           VARCHAR(45)  NULL,
  phone_masked VARCHAR(32)  NULL,
  detail       VARCHAR(255) NULL,
  KEY ix_wga_audit_user (user_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
