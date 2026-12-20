<?php
// Servidor falso da WhatsApp API para testes (php -S 127.0.0.1:8099 tests/mock_whatsapp.php)
$dir = getenv('MOCK_DIR') ?: sys_get_temp_dir() . '/wga-mock';
@mkdir($dir, 0700, true);
$mode = is_file("$dir/mode") ? trim(file_get_contents("$dir/mode")) : 'ok';
header('Content-Type: application/json');
if ($_SERVER['REQUEST_URI'] !== '/api/send' || $_SERVER['REQUEST_METHOD'] !== 'POST') { http_response_code(404); echo '{"error":"not found"}'; return; }
if (($_SERVER['HTTP_X_API_TOKEN'] ?? '') !== 'token-de-teste') { http_response_code(401); echo '{"success":false,"error":"token"}'; return; }
$body = json_decode(file_get_contents('php://input'), true);
if ($mode === '503') { http_response_code(503); echo '{"success":false}'; return; }
if ($mode === 'nack') { echo '{"success":false,"error":"instance offline"}'; return; }
file_put_contents("$dir/outbox.jsonl", json_encode($body, JSON_UNESCAPED_UNICODE) . "\n", FILE_APPEND | LOCK_EX);
echo json_encode(['success' => true, 'id' => 'MSG' . bin2hex(random_bytes(4))]);
