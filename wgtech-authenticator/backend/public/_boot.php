<?php
/**
 * Ponte entre a pasta pública e o código privado.
 * Em hospedagem compartilhada, se você copiar o conteúdo de public/ para public_html/
 * e o restante para uma pasta acima (ex.: /home/usuario/wgtech-auth), ajuste WGA_ROOT.
 */
declare(strict_types=1);

if (!defined('WGA_ROOT')) {
    define('WGA_ROOT', dirname(__DIR__));
}
require WGA_ROOT . '/src/bootstrap.php';
