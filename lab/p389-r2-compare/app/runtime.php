<?php
header('Content-Type: application/json');
header('Cache-Control: no-store');
echo json_encode(['php_version'=>PHP_VERSION,'sapi'=>PHP_SAPI,'pid'=>getmypid(), 'fixture'=>'p389-r2-runtime-compare']);
