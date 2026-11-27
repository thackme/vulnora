<?php
header('Content-Type: text/html; charset=UTF-8');
echo '<h1>Approved upload test fixture</h1><form method="POST" action="/upload-vulnerable/upload.php" enctype="multipart/form-data"><input type="file" name="file"><button>Upload</button></form>';
