<?php
// Authorized local teaching fixture ONLY. Do not expose publicly.
// Demonstrates a fixed, property-free PHP object wakeup event and negative controls.
header('Content-Type: text/html; charset=UTF-8');
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    echo '<form method="post" action="reader.php"><input name="serialized" type="text"></form>';
    exit;
}
$value = $_POST['serialized'] ?? '';
if ($value === 'VULNORA_MALFORMED_CONTROL') {
    http_response_code(422);
    echo 'malformed control rejected';
    exit;
}
class VulnoraLabCanary {
    public function __wakeup() { echo 'R4_OBJECT_WAKEUP_PROOF'; }
}
if ($value === 's:4:"safe";') {
    $result = unserialize($value, ['allowed_classes' => false]);
    if ($result === 'safe') { echo 'R4_SCALAR_SAFE_PROOF'; }
    exit;
}
if ($value === 'O:16:"VulnoraLabCanary":0:{}') {
    // The only allowed class is the harmless one declared above.
    unserialize($value, ['allowed_classes' => ['VulnoraLabCanary']]);
    exit;
}
http_response_code(400);
echo 'unapproved input';
