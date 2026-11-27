<?php
// Disposable loopback-only lab fixture. Never deploy to a public interface.
header('Content-Type: text/html; charset=UTF-8');
echo '<form method="POST" action="upload.php" enctype="multipart/form-data"><input type="file" name="file"><button type="submit">Upload</button></form>';
