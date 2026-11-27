<?php
// Read-only sign-in form metadata. Never accepts or stores submitted credentials.
header('Content-Type: text/html; charset=utf-8');
echo '<!doctype html><html><body><form method="post" action="/p368-coverage/auth/" enctype="application/x-www-form-urlencoded"><label>User<input type="text" name="username"></label><label>Password<input type="password" name="password"></label><input type="submit" name="Login" value="Log in"></form></body></html>';
