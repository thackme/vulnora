<?php
header('X-Powered-By: PHP/8.x');
?>
<!DOCTYPE html>
<html>
<head>
    <title>Vulnora PHP Security Laboratory</title>
</head>
<body>
    <h1>Vulnora PHP Security Laboratory</h1>
    <p>Authorized local vulnerability assessment environment.</p>

    <h2>R1 - File Inclusion</h2>
    <a href="/r1-fi-positive.php?page=default">Vulnerable File Inclusion</a>
    <a href="/r1-fi-secure.php?page=default">Secure File Inclusion</a>

    <h2>R2 - PHP Runtime</h2>
    <a href="/phpinfo.php">PHP Configuration</a>
    <a href="/r2-session-progress.php">Session Progress</a>

    <h2>R3 - File Upload</h2>
    <a href="/upload-vulnerable/">Vulnerable Upload</a>
    <a href="/upload-secure/">Secure Upload</a>
    <a href="/r3-generic-app/">Generic R3 Application Upload Fixture</a>

    <h2>R4 - Deserialization</h2>
    <a href="/deser-vulnerable.php">Vulnerable Deserialization</a>
    <a href="/deser-secure.php">Secure Deserialization</a>

    <h2>R5 - Command Injection</h2>
    <a href="/command-vulnerable.php">Vulnerable Command Execution</a>
    <a href="/command-secure.php">Secure Command Execution</a>

    <h2>R6 - SQL Injection</h2>
    <a href="/sql-vulnerable.php?item=1">Vulnerable SQL</a>
    <a href="/sql-secure.php?item=1">Secure SQL</a>

    <h2>R7 - Path Traversal</h2>
    <a href="/traversal-vulnerable.php?file=default">Vulnerable Traversal</a>
    <a href="/traversal-secure.php?file=default">Secure Traversal</a>

    <h2>R8 - Access Control</h2>
    <a href="/r8-authorization-vulnerable.php">Vulnerable Authorization</a>
    <a href="/r8-authorization-secure.php">Secure Authorization</a>

    <h2>R9 - Information Disclosure</h2>
    <a href="/error-demo.php">Error Disclosure</a>
    <a href="/error-clean.php">Secure Error Handling</a>

    <h2>Additional Test Surfaces</h2>
    <a href="/dynamic-parameters.php?search=hello">Dynamic Parameters</a>
    <a href="/xss-vulnerable.php?input=hello">XSS Test</a>
    <a href="/reflection.php?input=hello">Reflection Test</a>
</body>
</html>


