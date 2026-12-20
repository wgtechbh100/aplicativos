<?php
declare(strict_types=1);
require __DIR__ . '/../_boot.php';

use WgAuth\{Audit, Http, Remote, Session};

// 2ª etapa concluída: devolve ao WG TECH Remote com a confirmação assinada.
Session::start();
$auth = Session::fullAuth();
$sso = $_SESSION['wga_sso'] ?? null;
if (!$auth || !is_array($sso)) {
    Http::redirect('../login.php');
}
unset($_SESSION['wga_sso']);
Audit::log('sso_return', 'ok', (int) $auth['user_id'], null, 'remote', null, 'ref ' . $auth['ref']);
Http::redirect(Remote::returnUrl($sso, (string) $auth['ref']));
