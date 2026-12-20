<?php
/**
 * Ponte entre a pasta pública e o código privado.
 * Em hospedagem compartilhada, se você copiar o conteúdo de public/ para public_html/
 * e o restante para uma pasta acima (ex.: /home/usuario/wgtech-auth), ajuste WGA_ROOT.
 */
declare(strict_types=1);

if (!defined('WGA_ROOT')) {
    // Pacote da hospedagem: tudo na raiz do site (src/ ao lado). Desenvolvimento: public/ separado.
    define('WGA_ROOT', is_dir(__DIR__ . '/src') ? __DIR__ : dirname(__DIR__));
}
require WGA_ROOT . '/src/bootstrap.php';
