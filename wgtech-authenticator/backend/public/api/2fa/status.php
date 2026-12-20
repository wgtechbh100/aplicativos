<?php
declare(strict_types=1);
require __DIR__ . '/../../_boot.php';

use WgAuth\{Guard, Http, Session, TwoFactor};

Session::start();
Http::handle(function () {
    Http::requireMethod('GET');
    $pre = Guard::pre();
    // Consulta somente a solicitação desta pré-sessão (o ID nunca vem do navegador).
    return TwoFactor::statusForBrowser($pre['request_id'], $pre['token']);
});
