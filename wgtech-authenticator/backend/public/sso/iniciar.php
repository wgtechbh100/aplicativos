<?php
declare(strict_types=1);
require __DIR__ . '/../_boot.php';

use WgAuth\{ApiError, Crypto, Http, Remote, Session, TwoFactor, Util};

// Login vindo do WG TECH Remote Pro: o Remote já conferiu usuário e senha.
Session::start();
try {
    $sso = Remote::validateStart($_GET);
    $ip = Util::clientIp();
    $preToken = Crypto::token(32);
    $req = TwoFactor::start($sso['user'], $preToken, (string) ($_SERVER['HTTP_USER_AGENT'] ?? ''), $ip);
    Session::beginPre((int) $sso['user']['id'], $req['public_id'], $preToken);
    $_SESSION['wga_sso'] = ['u' => $sso['u'], 'ret' => $sso['ret'], 'n' => $sso['n']];
    Http::redirect('../verificar.php');
} catch (ApiError $e) {
    http_response_code($e->httpStatus);
    Http::securityHeaders();
    header('Content-Type: text/html; charset=utf-8');
    $m = htmlspecialchars($e->getMessage(), ENT_QUOTES, 'UTF-8');
    echo '<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
        . '<title>WG TECH Authenticator</title><link rel="stylesheet" href="../assets/app.css"></head><body>'
        . '<header class="topbar"><img src="../assets/shield.png" alt="" width="36" height="36"><div class="brand"><strong>WG TECH</strong> <span>Authenticator</span></div></header>'
        . '<main><section class="card narrow"><h1>Não foi possível continuar</h1><div class="alert alert-error">' . $m . '</div>'
        . '<p class="muted">Volte ao WG TECH Remote e faça login de novo.</p></section></main></body></html>';
}
