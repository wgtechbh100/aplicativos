# Integração com o WG TECH Remote Pro

Os arquivos do Remote Pro não foram enviados, então a integração abaixo está **pronta, mas não testada no sistema real**. O painel demonstrativo (`public/painel.php`) foi testado de ponta a ponta.

## Onde encaixar

Procure no Remote Pro o ponto em que o login, **depois de conferir usuário e senha**, grava a sessão definitiva. Normalmente é algo assim:

```php
// login.php do Remote Pro (exemplo do padrão comum)
if ($usuario && password_verify($_POST['senha'], $usuario['senha_hash'])) {
    session_regenerate_id(true);
    $_SESSION['user_id'] = $usuario['id'];      // ← sessão definitiva
    header('Location: painel.php');
    exit;
}
```

Troque as linhas da sessão definitiva por:

```php
require_once '/home/usuario/wgtech-auth/integration/remote_pro_bridge.php';
if ($usuario && password_verify($_POST['senha'], $usuario['senha_hash'])) {
    wga_begin_second_factor($usuario['id']);    // cria a pré-sessão, envia o WhatsApp e vai para a verificação
}
```

E em `config/config.php` do Authenticator, grave a sessão definitiva só depois da segunda etapa:

```php
'integration' => [
    'after_login_url' => '/painel.php',
    'login_url'       => '/login.php',
    'verify_url'      => '/2fa/verificar.php',
    'on_complete'     => function (array $user) {
        $_SESSION['user_id'] = (int) $user['external_user_id'];
    },
],
```

## Proteger páginas e APIs

No arquivo que o Remote Pro inclui no topo das páginas protegidas (ex.: `includes/auth.php`):

```php
require_once '/home/usuario/wgtech-auth/integration/remote_pro_bridge.php';
wga_require_full_auth();          // páginas: redireciona para login ou verificação
```

Nas APIs do painel (respostas JSON):

```php
wga_require_full_auth(true);      // responde 401 JSON se a 2ª etapa não foi concluída
```

Isso garante que abrir uma URL protegida diretamente ou chamar a API do painel exige a segunda etapa. No logout do Remote Pro, chame `wga_logout()`.

## Requisitos

1. **Mesmo domínio e mesma sessão.** Publique a pasta `public/` do Authenticator como subpasta do site (ex.: `https://painel.seudominio.com.br/2fa/`) e use em `session.name` o mesmo nome de sessão do Remote Pro (veja `session_name()` no código dele; o padrão do PHP é `PHPSESSID`).
2. **Vincule cada técnico ao usuário do Remote Pro** com `--external=ID`:
   `php bin/wgtech.php user:create wagner "Wagner" --owner --external=17`
3. **Um único caminho de login.** Depois de integrar, apague `public/login.php` e `public/painel.php` (demonstração) ou bloqueie-os no `.htaccess`.
4. **Permissões dos clientes ficam como estão.** O Authenticator só libera o login do técnico; a autorização para iniciar uma conexão remota continua no fluxo atual do Remote Pro.

## O que eu preciso para fechar a integração

Envie (sem senhas/tokens): o arquivo de login do Remote Pro, o include de autenticação das páginas, um exemplo de API do painel e o nome da tabela/campos de usuários. Com isso eu aplico as alterações exatas e testo.
