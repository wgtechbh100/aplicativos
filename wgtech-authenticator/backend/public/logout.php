<?php
declare(strict_types=1);
require __DIR__ . '/_boot.php';

use WgAuth\{ApiError, App, Http, Session, TwoFactor};

Session::start();
$pre = Session::pre();
if ($pre) {
    try {
        TwoFactor::cancel($pre['request_id'], $pre['token']);
    } catch (ApiError) {
    }
}
Session::logout();
Http::redirect((string) App::config('integration.login_url', 'login.php'));
