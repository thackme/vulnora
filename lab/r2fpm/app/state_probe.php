<?php
// Safe per-request runtime observation; no memory pressure, persistent writes or native introspection.
header('Content-Type: application/json');
header('Cache-Control: no-store');
function vulnora_request_counter() {
    static $counter = 0;
    return ++$counter;
}
$first = vulnora_request_counter();
$second = vulnora_request_counter();
echo json_encode([
    'fixture_id' => 'vulnora-r2-fpm-v09946',
    'sapi' => PHP_SAPI,
    'worker_pid' => getmypid(),
    'request_local_first' => $first,
    'request_local_second' => $second,
    'memory_usage_bytes' => memory_get_usage(true),
    'memory_peak_bytes' => memory_get_peak_usage(true)
]);
