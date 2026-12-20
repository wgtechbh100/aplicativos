<?php
declare(strict_types=1);

namespace WgAuth;

final class Users
{
    private const DUMMY_HASH = '$2y$10$ZTY4z6rNydC/O.zsyD3nyeWbk9rF/vfYzLYZnX9E6UOAuQlq9tqy.';

    public static function find(int $id): ?array
    {
        return App::db()->one('SELECT * FROM wga_users WHERE id = ?', [$id]);
    }

    public static function findByUsername(string $username): ?array
    {
        return App::db()->one('SELECT * FROM wga_users WHERE username = ?', [$username]);
    }

    /** Valida usuário e senha (tempo constante mesmo para usuário inexistente). */
    public static function checkPassword(string $username, string $password): ?array
    {
        $user = self::findByUsername($username);
        $ok = password_verify($password, $user['password_hash'] ?? self::DUMMY_HASH);
        if (!$user || !$ok) {
            return null;
        }
        if (password_needs_rehash($user['password_hash'], PASSWORD_DEFAULT)) {
            App::db()->run('UPDATE wga_users SET password_hash = ? WHERE id = ?', [password_hash($password, PASSWORD_DEFAULT), $user['id']]);
        }
        return $user;
    }

    public static function create(string $username, string $password, string $displayName, bool $owner, ?string $externalId = null): int
    {
        return App::db()->insert(
            'INSERT INTO wga_users (username, password_hash, display_name, is_owner, external_user_id, created_at) VALUES (?,?,?,?,?,?)',
            [$username, password_hash($password, PASSWORD_DEFAULT), $displayName, $owner ? 1 : 0, $externalId, App::nowSql()]
        );
    }

    public static function setVerifiedPhone(int $userId, string $e164): void
    {
        App::db()->run('UPDATE wga_users SET phone_e164 = ?, phone_verified_at = ? WHERE id = ?', [$e164, App::nowSql(), $userId]);
    }
}
