<?php
session_start();
if (empty($_SESSION['vulnora_lab_authenticated'])) {header('Location: login.php');exit;}
?><!doctype html><html><body><p>VULNORA_AUTHENTICATED_LAB_MARKER</p></body></html>
