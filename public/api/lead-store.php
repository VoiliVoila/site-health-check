<?php
declare(strict_types=1);

/** Write a complete file before making it visible under its final name. */
function atomic_write(string $path, string $contents): bool
{
    $temp = $path . '.' . bin2hex(random_bytes(8)) . '.tmp';
    $fh = @fopen($temp, 'xb');
    if (!$fh) return false;
    $ok = fwrite($fh, $contents) === strlen($contents) && fflush($fh);
    if ($ok && function_exists('fsync')) $ok = fsync($fh);
    fclose($fh);
    if ($ok) $ok = @rename($temp, $path);
    if (!$ok) @unlink($temp);
    return $ok;
}

function lead_storage_error(): void
{
    fail('Impossible d’enregistrer votre demande. Réessayez.', 503);
}

/** Recover an interrupted file transaction while holding the storage lock. */
function recover_lead_transaction(string $dir): void
{
    $journal = $dir . '/lead-transaction.json';
    if (!is_file($journal)) return;
    $data = json_decode((string) @file_get_contents($journal), true);
    if (!is_array($data) || !is_string($data['report'] ?? null) || !is_string($data['report_name'] ?? null)
        || !preg_match('/\A[a-f0-9]{64}\.json\z/', $data['report_name'])
        || !is_string($data['token_name'] ?? null) || !preg_match('/\A[a-f0-9]{64}\.json\z/', $data['token_name'])
        || !is_int($data['offset'] ?? null) || $data['offset'] < 0 || !is_string($data['csv'] ?? null)) lead_storage_error();
    $row = base64_decode($data['csv'], true);
    if ($row === false || $row === '') lead_storage_error();
    $reports = $dir . '/reports';
    if (!is_dir($reports) && !@mkdir($reports, 0755, true) && !is_dir($reports)) lead_storage_error();
    if (!atomic_write($reports . '/' . $data['report_name'], $data['report'])) lead_storage_error();

    $csv = @fopen($dir . '/leads.csv', 'c+');
    if (!$csv || !flock($csv, LOCK_EX)) { if ($csv) fclose($csv); lead_storage_error(); }
    $stat = fstat($csv);
    $size = $stat === false ? -1 : $stat['size'];
    $offset = $data['offset'];
    if ($size < $offset || fseek($csv, $offset) !== 0) lead_storage_error();
    $existing = stream_get_contents($csv, strlen($row));
    if ($existing === false || !str_starts_with($row, $existing)) lead_storage_error();
    if (strlen($existing) < strlen($row)) {
        if ($size !== $offset + strlen($existing) || !ftruncate($csv, $offset) || fseek($csv, $offset) !== 0
            || fwrite($csv, $row) !== strlen($row) || !fflush($csv)
            || (function_exists('fsync') && !fsync($csv))) lead_storage_error();
    }
    flock($csv, LOCK_UN); fclose($csv);

    $tokenPath = $dir . '/audit-tokens/' . $data['token_name'];
    $raw = @file_get_contents($tokenPath);
    if ($raw === false) {
        if (!is_dir($dir . '/audit-tokens') || file_exists($tokenPath)) lead_storage_error();
        $entry = [];
    } else {
        $entry = json_decode($raw, true);
        if (!is_array($entry)) lead_storage_error();
    }
    $entry['used'] = true;
    $encoded = json_encode($entry);
    if ($encoded === false || !atomic_write($tokenPath, $encoded) || !@unlink($journal)) lead_storage_error();
}

/** Commit the report, contact and consumed token through a recoverable journal. */
function store_lead(string $dir, string $token, array $report, array $line): void
{
    $reports = $dir . '/reports';
    if (!is_dir($reports) && !@mkdir($reports, 0755, true) && !is_dir($reports)) lead_storage_error();
    $csv = @fopen($dir . '/leads.csv', 'c+');
    if (!$csv || !flock($csv, LOCK_EX)) { if ($csv) fclose($csv); lead_storage_error(); }
    $stat = fstat($csv);
    if ($stat === false) lead_storage_error();
    $buffer = fopen('php://temp', 'w+');
    if (!$buffer) lead_storage_error();
    if ($stat['size'] === 0 && fputcsv($buffer, ['date', 'email', 'site_teste', 'consentement']) === false) lead_storage_error();
    if (fputcsv($buffer, $line) === false) lead_storage_error();
    rewind($buffer);
    $row = stream_get_contents($buffer);
    fclose($buffer);
    flock($csv, LOCK_UN); fclose($csv);
    $encodedReport = json_encode($report, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
    if ($row === false || $encodedReport === false) lead_storage_error();
    $name = hash('sha256', $token) . '.json';
    $journal = json_encode(['report' => $encodedReport, 'report_name' => $name, 'token_name' => $name, 'offset' => $stat['size'], 'csv' => base64_encode($row)]);
    if ($journal === false || !atomic_write($dir . '/lead-transaction.json', $journal)) lead_storage_error();
    recover_lead_transaction($dir);
}
