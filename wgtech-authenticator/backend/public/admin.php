<?php
declare(strict_types=1);
require __DIR__ . '/_boot.php';

use WgAuth\{ApiError, Devices, Guard, Http, RecoveryCodes, Session, TwoFactor, Users, Util, View};

// Área administrativa: exige login completo (senha + 2ª etapa) e perfil de proprietário.
$auth = Guard::page(true);
$uid = (int) $auth['user_id'];
$user = Users::find($uid);

$flash = $_SESSION['wga_flash'] ?? null;
unset($_SESSION['wga_flash']);
$pairing = null;
$newCodes = null;
$newSecret = null;
$error = null;

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    try {
        Session::checkCsrf();
        $action = (string) ($_POST['action'] ?? '');
        $deviceId = (int) ($_POST['device_id'] ?? 0);
        switch ($action) {
            case 'pair_new':
                $pairing = Devices::createPairingCode($uid);
                break;
            case 'activate':
                Devices::activate($deviceId, $uid);
                $_SESSION['wga_flash'] = 'Celular ativado.';
                Http::redirect('admin.php');
            case 'revoke':
                Devices::revoke($deviceId, $uid, 'revogado pelo proprietário');
                $_SESSION['wga_flash'] = 'Celular revogado. Ele não consegue mais aprovar acessos.';
                Http::redirect('admin.php');
            case 'remote_save':
                $ret = trim((string) ($_POST['return_url'] ?? ''));
                if (!preg_match('#^https?://[^\s]+$#', $ret)) {
                    throw new ApiError(422, 'bad_url', 'Informe o endereço de retorno completo, começando com https://');
                }
                $gen = !empty($_POST['gen_secret']) || !\WgAuth\Remote::configured();
                $newSecret = $gen ? rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=') : null;
                \WgAuth\Remote::saveSettings($ret, $newSecret, trim((string) ($_POST['external_user'] ?? '')), $uid);
                $user = Users::find($uid);
                if (!$newSecret) {
                    $_SESSION['wga_flash'] = 'Integração com o WG TECH Remote salva.';
                    Http::redirect('admin.php');
                }
                break;
            case 'recovery_new':
                $newCodes = RecoveryCodes::regenerate($uid);
                break;
            default:
                throw new ApiError(400, 'bad_action', 'Ação inválida.');
        }
    } catch (ApiError $e) {
        $error = $e->getMessage();
    }
}

$devices = Devices::listForUser($uid);
$history = TwoFactor::history($uid, 30);
$csrf = Session::csrfToken();
$statusLabel = ['pending' => 'Aguardando ativação', 'active' => 'Ativo', 'revoked' => 'Revogado'];

View::header('Segurança');
?>
<section class="card">
  <div class="row-between">
    <h1>Segurança da conta</h1>
    <a class="btn btn-ghost btn-sm" href="painel.php">Voltar ao painel</a>
  </div>
  <?php View::alert($flash, 'ok'); View::alert($error); ?>
  <p>Técnico: <strong><?= Util::e($user['display_name']) ?></strong> · WhatsApp verificado: <strong><?= Util::e(Util::maskPhone($user['phone_e164'])) ?></strong></p>
</section>

<section class="card">
  <h2>Vincular celular</h2>
  <?php if ($pairing): ?>
    <div class="pairing" id="pairing" data-payload="<?= Util::e($pairing['qr_payload']) ?>">
      <div id="qr" class="qr" aria-label="QR Code de vinculação"></div>
      <div>
        <p>No app WG TECH Authenticator, toque em <strong>Ler QR Code</strong>.</p>
        <p class="muted">Ou use a vinculação manual:</p>
        <p>Servidor: <code><?= Util::e($pairing['server']) ?></code></p>
        <p>Código: <code class="big"><?= Util::e($pairing['code']) ?></code></p>
        <p class="muted">Uso único. Vence em <span id="pairTimer" data-seconds="<?= (int) $pairing['expires_in'] ?>">5:00</span>.</p>
        <p class="muted">Depois de ler, o celular aparece abaixo como “Aguardando ativação”. Confira se a impressão digital é igual à mostrada no celular e toque em <strong>Ativar</strong>.</p>
      </div>
    </div>
  <?php else: ?>
    <form method="post">
      <input type="hidden" name="csrf" value="<?= Util::e($csrf) ?>">
      <input type="hidden" name="action" value="pair_new">
      <button class="btn btn-primary">Gerar QR Code de vinculação</button>
    </form>
  <?php endif; ?>

  <h3>Celulares</h3>
  <?php if (!$devices): ?><p class="muted">Nenhum celular vinculado.</p><?php endif; ?>
  <ul class="list">
  <?php foreach ($devices as $d): ?>
    <li>
      <div>
        <strong><?= Util::e($d['name']) ?></strong>
        <span class="badge badge-<?= Util::e($d['status']) ?>"><?= Util::e($statusLabel[$d['status']] ?? $d['status']) ?></span><br>
        <span class="muted">Impressão digital <code><?= Util::e(Devices::shortFingerprint($d['key_fingerprint'])) ?></code> · vinculado em <?= Util::e(Util::localTime($d['created_at'])) ?>
        <?= $d['last_seen_at'] ? ' · último uso ' . Util::e(Util::localTime($d['last_seen_at'])) : '' ?>
        <?= $d['revoked_reason'] ? ' · ' . Util::e($d['revoked_reason']) : '' ?></span>
      </div>
      <div class="actions">
        <?php if ($d['status'] === 'pending'): ?>
          <form method="post"><input type="hidden" name="csrf" value="<?= Util::e($csrf) ?>"><input type="hidden" name="action" value="activate"><input type="hidden" name="device_id" value="<?= (int) $d['id'] ?>"><button class="btn btn-primary btn-sm">Ativar</button></form>
        <?php endif; ?>
        <?php if ($d['status'] !== 'revoked'): ?>
          <form method="post" class="confirm" data-confirm="Revogar este celular? Ele deixará de aprovar acessos."><input type="hidden" name="csrf" value="<?= Util::e($csrf) ?>"><input type="hidden" name="action" value="revoke"><input type="hidden" name="device_id" value="<?= (int) $d['id'] ?>"><button class="btn btn-danger btn-sm">Revogar</button></form>
        <?php endif; ?>
      </div>
    </li>
  <?php endforeach; ?>
  </ul>
</section>

<section class="card">
  <h2>Integração com o WG TECH Remote Pro</h2>
  <?php if ($newSecret): ?>
    <div class="alert alert-warn">Copie a chave abaixo para a configuração do WG TECH Remote (WGAUTH_SECRET). Ela <strong>não aparece de novo</strong>. Não mande por chat.</div>
    <p><code class="big wrap"><?= Util::e($newSecret) ?></code></p>
  <?php endif; ?>
  <?php $remoteOn = \WgAuth\Remote::configured(); ?>
  <p>Situação: <strong><?= $remoteOn ? 'ativada' : 'desativada' ?></strong>. Endereço deste Authenticator para o Remote: <code><?= Util::e((string) \WgAuth\App::config('app.base_url')) ?></code></p>
  <form method="post">
    <input type="hidden" name="csrf" value="<?= Util::e($csrf) ?>">
    <input type="hidden" name="action" value="remote_save">
    <label for="return_url">Endereço de retorno no Remote (rota que recebe a confirmação)</label>
    <input id="return_url" name="return_url" placeholder="https://remote.seudominio.com.br/auth/wgauth/retorno" value="<?= Util::e((string) \WgAuth\App::config('remote.return_url', '')) ?>">
    <label for="external_user">Seu nome de usuário no Remote (se for diferente de "<?= Util::e($user['username']) ?>")</label>
    <input id="external_user" name="external_user" value="<?= Util::e((string) ($user['external_user_id'] ?? '')) ?>">
    <?php if ($remoteOn): ?><label><input type="checkbox" name="gen_secret" value="1" class="inline"> Gerar uma chave nova (a antiga para de funcionar)</label><?php endif; ?>
    <button class="btn btn-primary"><?= $remoteOn ? 'Salvar' : 'Ativar e gerar a chave' ?></button>
  </form>
</section>

<section class="card">
  <h2>Códigos de recuperação</h2>
  <?php if ($newCodes): ?>
    <div class="alert alert-warn">Anote ou imprima agora. Eles <strong>não serão mostrados de novo</strong>. Cada um funciona uma única vez.</div>
    <ol class="codes"><?php foreach ($newCodes as $c): ?><li><code><?= Util::e($c) ?></code></li><?php endforeach; ?></ol>
  <?php else: ?>
    <p>Disponíveis: <strong><?= RecoveryCodes::remaining($uid) ?></strong> de <?= RecoveryCodes::COUNT ?>.</p>
    <form method="post" class="confirm" data-confirm="Gerar novos códigos? Os códigos antigos não usados deixarão de funcionar.">
      <input type="hidden" name="csrf" value="<?= Util::e($csrf) ?>">
      <input type="hidden" name="action" value="recovery_new">
      <button class="btn btn-ghost">Gerar novos códigos de recuperação</button>
    </form>
  <?php endif; ?>
</section>

<section class="card">
  <h2>Histórico recente</h2>
  <div class="table-wrap">
  <table>
    <thead><tr><th>Data</th><th>Ref.</th><th>Resultado</th><th>Como</th><th>Navegador</th><th>IP</th><th>WhatsApp</th></tr></thead>
    <tbody>
    <?php foreach ($history as $h): ?>
      <tr>
        <td><?= Util::e(Util::localTime(gmdate('Y-m-d H:i:s', strtotime($h['created_at'])))) ?></td>
        <td><code><?= Util::e($h['ref']) ?></code></td>
        <td><?= Util::e($h['status_label']) ?></td>
        <td><?= Util::e($h['via_label'] ?? '—') ?></td>
        <td><?= Util::e($h['browser']) ?></td>
        <td><?= Util::e($h['ip']) ?></td>
        <td><?= Util::e($h['phone_masked']) ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  </div>
</section>
<?php View::footer(['assets/qrcode.js', 'assets/admin.js']);
