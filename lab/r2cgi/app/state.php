<?php
header('Content-Type: application/json');
header('Cache-Control: no-store');
function local_counter() {
    static $counter = 0;
    $counter++;
    return $counter;
}
$first = local_counter();
$second = local_counter();
echo json_encode([
    'fixture_id' => 'vulnora-r2-cgi-v09942',
    'sapi' => PHP_SAPI,
    'request_local_first' => $first,
    'request_local_second' => $second,
]);
