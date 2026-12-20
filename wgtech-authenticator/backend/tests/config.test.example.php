<?php
return [
  'app' => ['env' => 'development', 'base_url' => 'http://127.0.0.1:8088', 'purpose' => 'Acesso ao painel de suporte', 'timezone' => 'America/Sao_Paulo', 'session_idle' => 28800, 'trusted_proxies' => []],
  'db' => ['dsn' => 'mysql:host=127.0.0.1;port=3306;dbname=wgtech_auth_test;charset=utf8mb4', 'user' => 'wgauth', 'password' => 'devpass'],
  'secrets' => ['hmac_key' => 'COLE_AQUI_php_bin_wgtech.php_key:generate'],
  'session' => ['name' => 'WGTECHSESS', 'secure' => true],
  'whatsapp' => ['mode' => 'http', 'base_url' => 'http://127.0.0.1:8099', 'endpoint' => '/api/send', 'token' => 'token-de-teste', 'timeout' => 5, 'contract_confirmed' => true,
     'request' => ['phone_field' => 'number', 'message_field' => 'message', 'phone_format' => 'digits', 'extra' => []],
     'response' => ['success_path' => 'success', 'success_value' => true, 'id_path' => 'id']],
  'integration' => ['after_login_url' => 'painel.php', 'login_url' => 'login.php', 'on_complete' => null],
];
