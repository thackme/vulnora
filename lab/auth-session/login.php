<?php
session_start();
if ($_SERVER['REQUEST_METHOD']==='POST') {
  if (isset($_POST['username'],$_POST['password'],$_POST['Login']) && hash_equals('vulnora-lab', $_POST['username']) && hash_equals('vulnora-lab-pass', $_POST['password'])) {
    session_regenerate_id(true);
    $_SESSION['vulnora_lab_authenticated']=true;
    header('Location: protected.php');
    exit;
  }
  http_response_code(403);
}
?><!doctype html><html><body><form method="post" action="login.php">
<input type="text" name="username"><input type="password" name="password"><input type="submit" name="Login" value="Login"></form></body></html>
