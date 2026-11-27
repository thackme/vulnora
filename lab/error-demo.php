<?php
// Deliberately unsafe diagnostic page, only for a localhost training lab.
header('Content-Type: text/html; charset=UTF-8');
echo '<p>Lab diagnostic</p>';
if (isset($_GET['show']) && $_GET['show'] === '1') {
    // A deterministic, harmless PHP-format error for a parser regression test.
    echo 'Warning: Undefined variable $demo in /srv/lab/error-demo.php on line 12';
}
