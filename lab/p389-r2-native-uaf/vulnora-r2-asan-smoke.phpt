--TEST--
Vulnora R2: ASan FPM harmless worker baseline
--SKIPIF--
<?php include 'skipif.inc'; ?>
--FILE--
<?php
require_once 'tester.inc';
$cfg = <<<'EOT'
[global]
error_log = {{FILE:LOG}}
log_level = notice
[smoke]
listen = {{ADDR:UDS}}
pm = static
pm.max_children = 1
php_admin_flag[opcache.enable] = off
EOT;
$tester = new FPM\Tester($cfg, '<?php echo "FPM_BASELINE_OK";');
try {
    $tester->start();
    $tester->expectLogStartNotices();
    $tester->request(address: '{{ADDR:UDS}}')->expectBody('FPM_BASELINE_OK');
    echo "FPM_SMOKE_COMPLETE\n";
} finally {
    $tester->terminate();
    $tester->close();
}
?>
--EXPECT--
FPM_SMOKE_COMPLETE
--CLEAN--
<?php require_once 'tester.inc'; FPM\Tester::clean(); ?>
