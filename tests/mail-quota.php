<?php
declare(strict_types=1);

$root = sys_get_temp_dir() . '/mail-quota-test-' . bin2hex(random_bytes(8));
if (!mkdir($root . '/public/api', 0700, true)) throw new RuntimeException('Cannot create test directory');
foreach (['lib.php', 'lead-store.php', 'ratelimit.php'] as $name) {
    if (!copy(__DIR__ . '/../public/api/' . $name, $root . '/public/api/' . $name)) throw new RuntimeException('Cannot copy test dependency');
}

try {
    $script = 'require $argv[1]; $_SERVER["REMOTE_ADDR"] = "192.0.2.77"; mail_limit_or_fail($argv[2]); echo "ALLOWED";';
    $workers = [];
    for ($i = 0; $i < 12; $i++) {
        $process = proc_open([PHP_BINARY, '-r', $script, $root . '/public/api/ratelimit.php', 'person' . $i . '@example.org'], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        if (!is_resource($process)) throw new RuntimeException('Cannot start test process');
        $workers[] = [$process, $pipes];
    }
    $allowed = $limited = 0;
    foreach ($workers as [$process, $pipes]) {
        $output = stream_get_contents($pipes[1]);
        $error = stream_get_contents($pipes[2]);
        fclose($pipes[1]); fclose($pipes[2]);
        if (proc_close($process) !== 0 || $error !== '') throw new RuntimeException('Quota process failed: ' . $error);
        if ($output === 'ALLOWED') $allowed++;
        elseif (str_contains($output, 'mail_rate_limited')) $limited++;
    }
    if ($allowed !== 5 || $limited !== 7) throw new RuntimeException('Concurrent quota was not enforced');

    file_put_contents($root . '/data/ratelimit/mail.json', '');
    $process = proc_open([PHP_BINARY, '-r', $script, $root . '/public/api/ratelimit.php', 'person@example.org'], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($process)) throw new RuntimeException('Cannot start test process');
    $output = stream_get_contents($pipes[1]); $error = stream_get_contents($pipes[2]);
    fclose($pipes[1]); fclose($pipes[2]);
    if (proc_close($process) !== 0 || $error !== '' || !str_contains($output, 'Service temporairement indisponible')) {
        throw new RuntimeException('Corrupt quota storage was accepted');
    }
    echo "Mail quota tests passed.\n";
} finally {
    $items = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($items as $item) {
        if ($item->isDir()) rmdir($item->getPathname());
        else unlink($item->getPathname());
    }
    rmdir($root);
}
