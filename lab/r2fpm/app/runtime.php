<?php
header('Content-Type: application/json');
header('Cache-Control: no-store');
echo json_encode([
  'fixture_id' => 'vulnora-r2-fpm-v09941',
  'sapi' => PHP_SAPI,
  'file_uploads' => ini_get('file_uploads') === '1',
  'progress_enabled' => ini_get('session.upload_progress.enabled') === '1',
  'progress_cleanup' => ini_get('session.upload_progress.cleanup') === '1',
]);
