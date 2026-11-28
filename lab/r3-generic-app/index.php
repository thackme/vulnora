<?php
// Demonstration fixture only. This application is NOT a scanner dependency.
header('Content-Type: text/html; charset=UTF-8');
?>
<!doctype html>
<html><head><title>Generic upload demonstration</title></head><body>
<h1>Generic PHP upload form</h1>
<form method="POST" action="/r3-generic-app/upload.php" enctype="multipart/form-data">
  <label>Harmless test document <input type="file" name="document" required></label>
  <button type="submit">Upload</button>
</form>
</body></html>
