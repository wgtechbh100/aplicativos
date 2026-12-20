<?php
declare(strict_types=1);
require __DIR__ . '/_boot.php';

use WgAuth\{ApiError, App, Http, Session, TwoFactor, Util, View};

Session::start();
if (Session::fullAuth()) {
    Http::redirect((string) App::config('integration.after_login_url', 'painel.php'));
}
$pre = Session::pre();
if (!$pre) {
    Http::redirect((string) App::config('integration.login_url', 'login.php'));
}
try {
    $st = TwoFactor::statusForBrowser($pre['request_id'], $pre['token']);
} catch (ApiError $e) {
    Session::logout();
    Http::redirect((string) App::config('integration.login_url', 'login.php'));
}

View::header('Verificação', 'page-verify');
?>
<section class="card narrow" id="verify"
  data-csrf="<?= Util::e(Session::csrfToken()) ?>"
  data-next="<?= Util::e((string) App::config('integration.after_login_url', 'painel.php')) ?>"
  data-login="<?= Util::e((string) App::config('integration.login_url', 'login.php')) ?>">
  <h1>Verificação em duas etapas</h1>
  <div class="ref-box">
    <span>Solicitação</span>
    <strong id="ref"><?= Util::e($st['ref']) ?></strong>
  </div>
  <p>Enviamos um código de 6 dígitos para o WhatsApp <strong id="phone"><?= Util::e($st['phone_masked']) ?></strong>.</p>
  <p class="muted">Digite-o abaixo <em>ou</em> confirme no aplicativo WG TECH Authenticator. Esta tela libera o acesso sozinha quando o aplicativo aprovar.</p>

  <div id="delivery" class="alert alert-info" role="status"><?= Util::e($st['delivery_message']) ?></div>
  <div id="msg" class="alert" hidden role="alert"></div>

  <form id="codeForm" autocomplete="off">
    <label for="code">Código de acesso</label>
    <input id="code" name="code" class="code-input" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" required autofocus>
    <div class="timer-row">
      <span>Código vale por <strong id="timer">--:--</strong></span>
      <span id="attempts" class="muted"></span>
    </div>
    <button class="btn btn-primary" type="submit" id="btnVerify">Confirmar</button>
  </form>

  <button class="btn btn-ghost" type="button" id="btnResend" disabled>Reenviar código</button>

  <details class="recovery">
    <summary>Perdi o celular ou o WhatsApp está fora do ar</summary>
    <form id="recoveryForm" autocomplete="off">
      <label for="rcode">Código de recuperação</label>
      <input id="rcode" maxlength="11" placeholder="ABCDE-FGHJK" autocapitalize="characters">
      <button class="btn btn-ghost" type="submit">Usar código de recuperação</button>
    </form>
  </details>

  <p class="center"><a href="logout.php" id="cancel">Cancelar e voltar ao login</a></p>
</section>
<?php View::footer(['assets/verify.js']);
