<?php
header('Content-Type: text/html; charset=UTF-8');
echo '<!doctype html><html><body><h1>Safe mapping lab</h1>';
foreach (['search', 'page', 'id'] as $name) {
    $value = htmlspecialchars((string)($_GET[$name] ?? 'baseline'), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    echo '<p>'.htmlspecialchars($name, ENT_QUOTES, 'UTF-8').': '.$value.'</p>';
    echo '<form method="GET" action="/mapping/"><input name="'.htmlspecialchars($name, ENT_QUOTES, 'UTF-8').'" value="baseline"><button>Submit</button></form>';
}
echo '</body></html>';
