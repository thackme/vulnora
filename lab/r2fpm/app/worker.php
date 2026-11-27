<?php
header('Content-Type: application/json');
header('Cache-Control: no-store');
// Fixed bounded delay makes different workers observable during concurrent requests.
usleep(200000);
echo json_encode([
  'fixture_id' => 'vulnora-r2-fpm-v09941',
  'worker_pid' => getmypid(),
]);
