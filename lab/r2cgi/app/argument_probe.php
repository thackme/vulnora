<?php
// Benign named-parameter parsing only. No raw CGI option injection is attempted.
header('Content-Type: application/json');
header('Cache-Control: no-store');
$label = $_GET['label'] ?? null;
$valid = is_string($label) && preg_match('/^[a-zA-Z0-9-]{1,24}$/D', $label) === 1;
echo json_encode([
    'fixture_id' => 'vulnora-r2-cgi-v09946',
    'sapi' => PHP_SAPI,
    'label_accepted' => $valid,
    'label' => $valid ? $label : null,
    'query_parameter_count' => count($_GET)
]);
