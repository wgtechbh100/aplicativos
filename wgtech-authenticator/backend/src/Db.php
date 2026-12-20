<?php
declare(strict_types=1);

namespace WgAuth;

use PDO;

final class Db
{
    public readonly PDO $pdo;

    public function __construct(string $dsn, string $user, string $password)
    {
        $this->pdo = new PDO($dsn, $user, $password, [
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES   => false,
        ]);
        $this->pdo->exec("SET time_zone = '+00:00'");
    }

    public function run(string $sql, array $params = []): \PDOStatement
    {
        $st = $this->pdo->prepare($sql);
        $st->execute($params);
        return $st;
    }

    public function one(string $sql, array $params = []): ?array
    {
        $row = $this->run($sql, $params)->fetch();
        return $row === false ? null : $row;
    }

    public function all(string $sql, array $params = []): array
    {
        return $this->run($sql, $params)->fetchAll();
    }

    public function insert(string $sql, array $params = []): int
    {
        $this->run($sql, $params);
        return (int) $this->pdo->lastInsertId();
    }

    /**
     * Executa $fn dentro de uma transação. Em caso de deadlock, repete até 3 vezes.
     * @template T
     * @param callable():T $fn
     * @return T
     */
    public function tx(callable $fn): mixed
    {
        for ($try = 1; ; $try++) {
            $this->pdo->beginTransaction();
            try {
                $result = $fn();
                $this->pdo->commit();
                return $result;
            } catch (\Throwable $e) {
                if ($this->pdo->inTransaction()) {
                    $this->pdo->rollBack();
                }
                $deadlock = $e instanceof \PDOException && in_array($e->errorInfo[1] ?? 0, [1213, 1205], true);
                if (!$deadlock || $try >= 3) {
                    throw $e;
                }
                usleep(50000 * $try);
            }
        }
    }
}
