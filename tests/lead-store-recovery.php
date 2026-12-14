<?php
declare(strict_types=1);

require __DIR__ . '/../public/api/lib.php';
require __DIR__ . '/../public/api/lead-store.php';

$completed = false;
register_shutdown_function(static function () use (&$completed): void {
    if (!$completed) {
        fwrite(STDERR, "Lead transaction recovery did not complete.\n");
        exit(1);
    }
});

$root = sys_get_temp_dir() . '/lead-store-test-' . bin2hex(random_bytes(8));
if (!mkdir($root)) throw new RuntimeException('Cannot create test directory');
foreach (['before', 'partial', 'complete', 'consumed', 'missing-token'] as $stage) {
    $dir = $root . '/' . $stage;
    mkdir($dir); mkdir($dir . '/audit-tokens'); mkdir($dir . '/reports');
    $name = str_repeat('a', 64) . '.json';
    if ($stage !== 'missing-token') {
        file_put_contents($dir . '/audit-tokens/' . $name, json_encode(['used' => $stage === 'consumed']));
    }
    $before = "existing,row\n";
    $row = "new,row\n";
    $extra = $stage === 'partial' ? substr($row, 0, 3) : (in_array($stage, ['complete', 'consumed'], true) ? $row : '');
    file_put_contents($dir . '/leads.csv', $before . $extra);
    $report = '{"ok":true}';
    file_put_contents($dir . '/lead-transaction.json', json_encode([
        'report' => $report, 'report_name' => $name, 'token_name' => $name,
        'offset' => strlen($before), 'csv' => base64_encode($row),
    ]));
    recover_lead_transaction($dir);
    recover_lead_transaction($dir);
    $token = json_decode(file_get_contents($dir . '/audit-tokens/' . $name), true);
    if (file_get_contents($dir . '/leads.csv') !== $before . $row
        || file_get_contents($dir . '/reports/' . $name) !== $report
        || !$token['used'] || file_exists($dir . '/lead-transaction.json')) {
        throw new RuntimeException('Recovery failed: ' . $stage);
    }
    unlink($dir . '/leads.csv'); unlink($dir . '/audit-tokens/' . $name); unlink($dir . '/reports/' . $name);
    rmdir($dir . '/audit-tokens'); rmdir($dir . '/reports'); rmdir($dir);
}
rmdir($root);
$completed = true;
echo "Lead transaction recovery passed.\n";
