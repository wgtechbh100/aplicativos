<?php
declare(strict_types=1);
require __DIR__ . '/../../_boot.php';

use WgAuth\{App, Guard, Http, Session, TwoFactor, Users, Util};

Session::start();
Http::handle(function () {
    Http::requireMethod('POST');
    Session::checkCsrf();
    $pre = Guard::pre();
    $body = Http::jsonBody();
    $row = TwoFactor::verifyFromBrowser($pre['request_id'], $pre['token'], (string) ($body['code'] ?? ''), Util::clientIp());
    Session::completeLogin(Users::find((int) $row['user_id']), $row);
    return ['redirect' => (string) App::config('integration.after_login_url', 'painel.php')];
});
