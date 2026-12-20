<?php
declare(strict_types=1);
require __DIR__ . '/../../_boot.php';

use WgAuth\{Devices, Http, TwoFactor};

Http::handle(function () {
    Http::requireMethod('POST');
    $raw = (string) file_get_contents('php://input', false, null, 0, 16384);
    $d = Devices::authenticate($raw);
    $b = Http::jsonBody($raw);
    $req = TwoFactor::respondFromDevice($d, (string) ($b['request_id'] ?? ''), (string) ($b['action'] ?? ''), (string) ($b['code'] ?? ''));
    return ['request' => $req];
});
