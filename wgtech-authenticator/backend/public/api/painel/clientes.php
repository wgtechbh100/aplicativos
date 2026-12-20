<?php
declare(strict_types=1);
require __DIR__ . '/../../_boot.php';

use WgAuth\{Guard, Http, Session};

// DEMONSTRAÇÃO: exemplo de API do painel protegida pela segunda etapa.
// No Remote Pro real, coloque Guard::api() (ou o bridge) no topo de cada API.
Session::start();
$auth = Guard::api();
Http::json([
    'ok' => true,
    'tecnico' => $auth['name'],
    'clientes' => [
        ['nome' => 'Cliente Demonstração A', 'status' => 'online',  'permissao' => 'Solicitar autorização'],
        ['nome' => 'Cliente Demonstração B', 'status' => 'offline', 'permissao' => 'Solicitar autorização'],
    ],
]);
