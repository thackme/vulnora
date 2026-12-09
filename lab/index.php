<?php header('X-Powered-By: PHP'); ?>
<!DOCTYPE html>
<html>
<head><title>Vulnora R2 Command-Execution Lab</title></head>
<body>
  <h1>Vulnora R2 / php2shell command-execution lab</h1>
  <p>Intentionally vulnerable teaching target. Authorized local (loopback) use only.</p>
  <h2>R2 - Command Execution (CWE-78)</h2>
  <ul>
    <li><a href="/command-vulnerable.php?input=hello">Vulnerable command execution</a></li>
    <li><a href="/command-secure.php?input=hello">Secure command execution (control)</a></li>
  </ul>
</body>
</html>
