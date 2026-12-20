<?php
declare(strict_types=1);
require __DIR__ . '/_boot.php';

use WgAuth\{Guard, Util, View};

// PAINEL DEMONSTRATIVO. No Remote Pro real, a linha abaixo (ou o bridge de integração)
// vai no topo de cada página protegida.
$auth = Guard::page();

View::header('Painel');
?>
<section class="card">
  <div class="row-between">
    <h1>Painel de suporte <small class="badge">demonstração</small></h1>
    <a class="btn btn-ghost btn-sm" href="logout.php">Sair</a>
  </div>
  <p>Olá, <strong><?= Util::e($auth['name']) ?></strong>. Acesso liberado pela solicitação <strong><?= Util::e($auth['ref']) ?></strong>.</p>
  <p class="muted">Esta página representa o WG TECH Remote Pro. As permissões de cada cliente e a autorização para iniciar uma conexão remota continuam sendo do sistema existente.</p>
  <h2>Clientes (via API protegida)</h2>
  <ul id="clientes" class="list"><li class="muted">Carregando…</li></ul>
  <?php if (!empty($auth['is_owner'])): ?>
    <p><a class="btn btn-primary" href="admin.php">Segurança e celulares vinculados</a></p>
  <?php endif; ?>
</section>
<?php View::footer(['assets/painel.js']);
