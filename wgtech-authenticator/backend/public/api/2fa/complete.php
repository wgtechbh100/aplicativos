<?php
declare(strict_types=1);
require __DIR__ . '/../../_boot.php';

use WgAuth\{App, Guard, Http, Session, TwoFactor, Users};

Session::start();
Http::handle(function () {
    Http::requireMethod('POST');
    Session::checkCsrf();
    $pre = Guard::pre();
    // Só a pré-sessão original pode concluir uma aprovação feita no APK.
    $row = TwoFactor::completeAfterApproval($pre['request_id'], $pre['token']);
    Session::completeLogin(Users::find((int) $row['user_id']), $row);
    return ['redirect' => (string) App::config('integration.after_login_url', 'painel.php')];
});
