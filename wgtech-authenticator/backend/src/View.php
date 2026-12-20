<?php
declare(strict_types=1);

namespace WgAuth;

final class View
{
    public static function header(string $title, string $bodyClass = ''): void
    {
        Http::securityHeaders();
        header('Content-Type: text/html; charset=utf-8');
        $t = Util::e($title);
        $c = Util::e($bodyClass);
        echo <<<HTML
<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{$t} · WG TECH Remote Pro</title>
<link rel="icon" href="assets/favicon.png">
<link rel="stylesheet" href="assets/app.css">
</head>
<body class="{$c}">
<header class="topbar">
  <img src="assets/shield.png" alt="" width="36" height="36">
  <div class="brand"><strong>WG TECH</strong> <span>Remote Pro</span></div>
</header>
<main>
HTML;
    }

    public static function footer(array $scripts = []): void
    {
        foreach ($scripts as $s) {
            echo '<script src="' . Util::e($s) . '"></script>' . "\n";
        }
        echo "</main>\n<footer class=\"foot\">Protegido por WG TECH Authenticator</footer>\n</body>\n</html>\n";
    }

    public static function alert(?string $msg, string $kind = 'error'): void
    {
        if ($msg) {
            echo '<div class="alert alert-' . Util::e($kind) . '">' . Util::e($msg) . '</div>';
        }
    }
}
