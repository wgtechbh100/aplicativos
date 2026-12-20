<?php
declare(strict_types=1);
require __DIR__ . '/../../_boot.php';

use WgAuth\{Guard, Http, Session, TwoFactor, Util};

Session::start();
Http::handle(function () {
    Http::requireMethod('POST');
    Session::checkCsrf();
    $pre = Guard::pre();
    return TwoFactor::resend($pre['request_id'], $pre['token'], Util::clientIp());
});
