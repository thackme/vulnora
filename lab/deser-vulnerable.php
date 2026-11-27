<?php
// Purpose-built lab fixture: controlled __wakeup marker, no gadget chain.
header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');
if ($_SERVER['REQUEST_METHOD'] !== 'GET') {http_response_code(405);exit('METHOD_DENIED');}
class VulnoraLabCanary {
    public function __wakeup(): void { echo 'VULNORA_WAKEUP_LAB_ONLY'; }
}
$data = $_GET['data'] ?? '';
if (!is_string($data) || strlen($data) > 96) {http_response_code(422);exit('INVALID_INPUT');}
if ($data === 'VULNORA_MALFORMED_CONTROL') {http_response_code(422);exit('INVALID_INPUT');}
// Deliberately vulnerable: user-controlled PHP serialized objects instantiated.
$result = @unserialize($data, ['allowed_classes' => true]);
if ($result === 'safe') {echo 'VULNORA_SAFE_SCALAR';}
