<?php
declare(strict_types=1);
require __DIR__ . '/_boot.php';

WgAuth\Session::start();
WgAuth\Http::redirect(WgAuth\Session::fullAuth() ? 'painel.php' : 'login.php');
