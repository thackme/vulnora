<?php
// Local-only fixture: cookie changes an application-defined diagnostic marker.
// Never use this pattern for real login or session authorization.
header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');
if (isset($_COOKIE['vulnora_lab_session']) && $_COOKIE['vulnora_lab_session'] === 'demo') {
  echo 'session_authenticated:vulnora-demo';
} else {
  http_response_code(401);
  echo 'anonymous context';
}
