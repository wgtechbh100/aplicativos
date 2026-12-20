-- Sessões do navegador (versão Node.js / ZentexNode).
CREATE TABLE IF NOT EXISTS wga_sessions (
  id         CHAR(64)  NOT NULL PRIMARY KEY COMMENT 'SHA-256 do cookie (o valor do cookie não é gravado)',
  data       TEXT      NOT NULL,
  updated_at DATETIME  NOT NULL,
  KEY ix_wga_sessions_updated (updated_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
