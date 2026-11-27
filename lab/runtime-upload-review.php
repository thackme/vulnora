<?php
// Loopback-only disposable fixture: no persistent storage or executable uploads.
if (PHP_SAPI !== 'cli-server' || ($_SERVER['REMOTE_ADDR'] ?? '') !== '127.0.0.1') { http_response_code(404); exit; }
header('Content-Type: application/json');
header('Cache-Control: no-store');
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') { http_response_code(405); exit; }
$f = $_FILES['sample'] ?? null;
if (!is_array($f) || !isset($f['tmp_name'], $f['name'], $f['error'], $f['size'], $f['type']) || !is_string($f['tmp_name']) || !is_string($f['name']) || !is_string($f['type']) || $f['error'] !== UPLOAD_ERR_OK || !is_uploaded_file($f['tmp_name'])) { http_response_code(400); exit; }
$tmp = $f['tmp_name'];
$validSize = $f['size'] === strlen('VULNORA_UPLOAD_019');
$hashOK = $validSize && hash_file('sha256', $tmp) === hash('sha256', 'VULNORA_UPLOAD_019');
$nameOK = $f['name'] === 'review.txt';
$mimeOK = $f['type'] === 'text/plain';
$detected = function_exists('finfo_open') ? (new finfo(FILEINFO_MIME_TYPE))->file($tmp) : false;
$contentOK = $detected === 'text/plain';
$cleanup = unlink($tmp) && !file_exists($tmp);
echo json_encode(['fixture'=>'vulnora-upload-019','bytes_match'=>$hashOK,'filename_allowed'=>$nameOK,'declared_type_allowed'=>$mimeOK,'content_type_allowed'=>$contentOK,'content_type_available'=>$detected !== false,'strict_policy_accepts'=>$hashOK && $nameOK && $mimeOK && $contentOK,'content_only_policy_accepts'=>$hashOK && $contentOK,'temp_removed'=>$cleanup], JSON_THROW_ON_ERROR);
