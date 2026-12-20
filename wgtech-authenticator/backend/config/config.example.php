<?php
/**
 * WG TECH Authenticator — configuração PRIVADA.
 *
 * Copie este arquivo para config/config.php (fora da pasta pública) e preencha.
 * NUNCA coloque este arquivo dentro de public/ ou public_html/.
 * Gere as chaves com:  php bin/wgtech.php key:generate
 */
return [
    'app' => [
        // 'production' em produção. 'development' habilita o modo simulado do WhatsApp.
        'env'          => 'production',
        // URL pública do painel (usada no QR Code de vinculação). Em produção, HTTPS obrigatório.
        'base_url'     => 'https://painel.seudominio.com.br',
        'purpose'      => 'Acesso ao painel de suporte',
        'timezone'     => 'America/Sao_Paulo',
        // Depois de concluir o 2FA, a sessão completa expira após este tempo ocioso (segundos).
        'session_idle' => 8 * 3600,
        // Se estiver atrás de proxy reverso confiável (Cloudflare/Nginx), informe os IPs do proxy.
        'trusted_proxies' => [],
    ],

    'db' => [
        'dsn'      => 'mysql:host=127.0.0.1;port=3306;dbname=wgtech_auth;charset=utf8mb4',
        'user'     => 'wgauth',
        'password' => '',
    ],

    'secrets' => [
        // 32 bytes em base64. Usada para o HMAC dos códigos, recuperação e vinculação.
        // Trocar esta chave invalida códigos de recuperação e vinculações pendentes.
        'hmac_key' => '',
    ],

    'session' => [
        // Para integrar ao Remote Pro, use o MESMO nome de sessão do Remote Pro.
        'name'   => 'WGTECHSESS',
        'secure' => true,   // exige HTTPS para o cookie
    ],

    'whatsapp' => [
        // 'simulated' (somente com app.env = development) ou 'http'
        'mode'     => 'http',
        'base_url' => 'https://api.seudominio.com.br',   // sem barra no final
        'endpoint' => '/api/send',
        'token'    => '',                                 // enviado no cabeçalho X-API-Token
        'timeout'  => 10,
        // Só mude para true depois de conferir o contrato real da sua API (veja MANUAL.md, seção 6).
        'contract_confirmed' => false,
        'request' => [
            'phone_field'   => 'number',     // nome do campo do telefone no JSON
            'message_field' => 'message',    // nome do campo do texto no JSON
            'phone_format'  => 'digits',     // 'digits' = 5511999998888 | 'e164' = +5511999998888
            'extra'         => [],           // campos fixos adicionais, ex.: ['instance' => 'principal']
        ],
        'response' => [
            // Caminho (com pontos) do campo que indica aceite e o valor esperado.
            'success_path'  => 'success',
            'success_value' => true,
            // Caminho do ID da mensagem (opcional), ex.: 'data.id'
            'id_path'       => 'id',
        ],
    ],

    // Integração com o WG TECH Remote Pro (veja integration/INTEGRACAO.md).
    'integration' => [
        // Para onde ir depois de concluir o 2FA.
        'after_login_url' => 'painel.php',
        'login_url'       => 'login.php',
        'verify_url'      => 'verificar.php',
        // Função chamada ao liberar o painel, para criar a sessão definitiva do Remote Pro.
        // Exemplo: function (array $user) { $_SESSION['user_id'] = (int)$user['external_user_id']; }
        'on_complete'     => null,
    ],
];
