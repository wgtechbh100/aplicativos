<?php
declare(strict_types=1);
require __DIR__ . '/_boot.php';

use WgAuth\{ApiError, App, Audit, Crypto, Http, RateLimiter, Session, TwoFactor, Users, Util, View};

Session::start();
if (Session::fullAuth()) {
    Http::redirect((string) App::config('integration.after_login_url', 'painel.php'));
}

$error = null;
$username = '';
if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    $username = trim((string) ($_POST['username'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');
    $ip = Util::clientIp();
    try {
        Session::checkCsrf();
        RateLimiter::enforce('login:ip:' . $ip, 20, 900, 'Muitas tentativas de login deste IP. Aguarde 15 minutos.');
        RateLimiter::enforce('login:user:' . mb_strtolower($username), 10, 900, 'Muitas tentativas para este usuário. Aguarde 15 minutos.');
        $user = ($username !== '' && $password !== '') ? Users::checkPassword($username, $password) : null;
        if (!$user) {
            $known = $username !== '' ? Users::findByUsername($username) : null;
            Audit::log('login_password', 'invalid', $known ? (int) $known['id'] : null, null, 'password', null, null, $ip);
            throw new ApiError(401, 'invalid', 'Usuário ou senha inválidos.');
        }
        // Senha correta: cria pré-sessão vinculada a uma nova solicitação.
        $preToken = Crypto::token(32);
        $req = TwoFactor::start($user, $preToken, (string) ($_SERVER['HTTP_USER_AGENT'] ?? ''), $ip);
        Session::beginPre((int) $user['id'], $req['public_id'], $preToken);
        Http::redirect('verificar.php');
    } catch (ApiError $e) {
        $error = $e->getMessage();
    }
}

View::header('Entrar', 'page-login');
?>
<section class="card narrow">
  <h1>Entrar no painel</h1>
  <p class="muted">Após a senha, você receberá um código no WhatsApp.</p>
  <?php View::alert($error); ?>
  <form method="post" action="login.php" autocomplete="on">
    <input type="hidden" name="csrf" value="<?= Util::e(Session::csrfToken()) ?>">
    <label for="username">Usuário</label>
    <input id="username" name="username" required maxlength="64" autocomplete="username" value="<?= Util::e($username) ?>">
    <label for="password">Senha</label>
    <input id="password" name="password" type="password" required autocomplete="current-password">
    <button class="btn btn-primary" type="submit">Continuar</button>
  </form>
</section>
<?php View::footer();
