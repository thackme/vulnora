<?php
// Harmless local diagnostic fixture. A supplied cookie changes the response.
header('Content-Type: text/plain; charset=utf-8');
if (isset($_COOKIE['vulnora_lab_session']) && $_COOKIE['vulnora_lab_session'] === 'demo') {
    echo 'configured session context';
} else {
    echo 'anonymous session context';
}
