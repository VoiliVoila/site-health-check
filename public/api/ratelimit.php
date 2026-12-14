<?php
/**
 * Simple per-IP, file-based rate limit — the tool is public and makes outbound
 * requests: without this it would become a scan relay for anyone.
 */

declare(strict_types=1);

require_once __DIR__ . '/lib.php';
require_once __DIR__ . '/lead-store.php';

const RL_FENETRE = 3600; // 1 h
const RL_MAX     = 20;   // scans per IP per hour

function rate_limit_or_fail(): void
{
    $dir = __DIR__ . '/../../data/ratelimit';
    if (!is_dir($dir) && !@mkdir($dir, 0755, true) && !is_dir($dir)) {
        fail('Service temporairement indisponible.', 503);
    }

    // REMOTE_ADDR only, on purpose. Do not "fix" this by falling back to
    // X-Forwarded-For or CF-Connecting-IP: those headers are set by the caller,
    // and this origin is reachable directly, so a client could forge a fresh
    // value on every request and the limit would count to one forever.
    // Behind a proxy, restore the client IP at the server level (mod_remoteip
    // or equivalent, trusting the proxy's ranges only) — REMOTE_ADDR is then
    // already the real visitor and this line needs no change.
    $ip   = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
    $file = $dir . '/' . hash('sha256', $ip) . '.json';
    $now  = time();

    $fh = @fopen($file . '.lock', 'c+');
    if (!$fh || !flock($fh, LOCK_EX)) {
        if ($fh) fclose($fh);
        fail('Service temporairement indisponible.', 503);
    }
    $raw = file_exists($file) ? @file_get_contents($file) : null;
    $hits = $raw === null ? [] : (is_string($raw) ? json_decode($raw, true) : null);
    if (!is_array($hits) || array_filter($hits, fn($t) => !is_int($t))) {
        flock($fh, LOCK_UN); fclose($fh);
        fail('Service temporairement indisponible.', 503);
    }
    $hits = array_values(array_filter($hits, fn($t) => $now - $t < RL_FENETRE));

    if (count($hits) >= RL_MAX) {
        flock($fh, LOCK_UN); fclose($fh);
        fail('Trop de tests lancés depuis cette connexion. Réessayez dans une heure.', 429, 'audit_rate_limited');
    }

    $hits[] = $now;
    $encoded = json_encode($hits);
    $ok = $encoded !== false && atomic_write($file, $encoded);
    flock($fh, LOCK_UN); fclose($fh);
    if (!$ok) fail('Service temporairement indisponible.', 503);
}

/** Limit mail attempts atomically across IPs and recipients. */
function mail_limit_or_fail(string $email): void
{
    $dir = __DIR__ . '/../../data/ratelimit';
    if (!is_dir($dir) && !@mkdir($dir, 0755, true) && !is_dir($dir)) {
        fail('Service temporairement indisponible.', 503);
    }
    $file = $dir . '/mail.json';
    $fh = @fopen($file . '.lock', 'c+');
    if (!$fh || !flock($fh, LOCK_EX)) {
        if ($fh) fclose($fh);
        fail('Service temporairement indisponible.', 503);
    }
    $raw = file_exists($file) ? @file_get_contents($file) : null;
    $entries = $raw === null ? [] : (is_string($raw) ? json_decode($raw, true) : null);
    if (!is_array($entries) || array_filter($entries, fn($e) => !is_array($e) || !is_int($e['time'] ?? null) || !is_string($e['ip'] ?? null) || !is_string($e['recipient'] ?? null))) {
        flock($fh, LOCK_UN); fclose($fh);
        fail('Service temporairement indisponible.', 503);
    }
    $now = time();
    $entries = array_values(array_filter($entries, fn($e) => is_array($e) && isset($e['time']) && $e['time'] > $now - 3600));
    $ip = hash('sha256', $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
    $recipient = hash('sha256', strtolower($email));
    $ipCount = 0; $recipientCount = 0;
    foreach ($entries as $entry) {
        if (($entry['ip'] ?? '') === $ip) $ipCount++;
        if (($entry['recipient'] ?? '') === $recipient) $recipientCount++;
    }
    if ($ipCount >= 5 || $recipientCount >= 2 || count($entries) >= 50) {
        flock($fh, LOCK_UN); fclose($fh);
        fail('Trop de demandes pour le moment. Réessayez plus tard.', 429, 'mail_rate_limited');
    }
    $entries[] = ['time' => $now, 'ip' => $ip, 'recipient' => $recipient];
    $encoded = json_encode($entries);
    $ok = $encoded !== false && atomic_write($file, $encoded);
    flock($fh, LOCK_UN); fclose($fh);
    if (!$ok) fail('Service temporairement indisponible.', 503);
}

/** Issue a short-lived, single-use token after a completed scan. */
function issue_audit_token(string $url, array $pillar): string
{
    $dir = __DIR__ . '/../../data/audit-tokens';
    if (!is_dir($dir) && !@mkdir($dir, 0755, true) && !is_dir($dir)) {
        fail('Service temporairement indisponible.', 503);
    }
    if (random_int(1, 50) === 1) {
        foreach (glob($dir . '/*.json') ?: [] as $old) {
            if (filemtime($old) < time() - 7200) @unlink($old);
        }
    }
    $token = bin2hex(random_bytes(32));
    $file = $dir . '/' . hash('sha256', $token) . '.json';
    $content = json_encode(['url' => $url, 'expires' => time() + 1800, 'used' => false, 'pillar' => $pillar]);
    if ($content === false || @file_put_contents($file, $content, LOCK_EX) !== strlen($content)) {
        fail('Service temporairement indisponible.', 503);
    }
    return $token;
}

function open_audit_token(string $token, string $url, bool $nonBlocking = false)
{
    if (!preg_match('/\A[a-f0-9]{64}\z/', $token)) {
        fail('Relancez le bilan avant de demander son envoi.', 422, 'invalid_audit_token');
    }
    $file = __DIR__ . '/../../data/audit-tokens/' . hash('sha256', $token) . '.json';
    $fh = @fopen($file, 'r+');
    if (!$fh || !flock($fh, LOCK_EX | ($nonBlocking ? LOCK_NB : 0))) {
        if ($fh) fclose($fh);
        if ($nonBlocking && $fh) fail('Service temporairement indisponible. Réessayez.', 503);
        fail('Relancez le bilan avant de demander son envoi.', 422, 'invalid_audit_token');
    }
    $entry = json_decode(stream_get_contents($fh), true);
    if (!is_array($entry) || ($entry['used'] ?? true) || ($entry['expires'] ?? 0) < time() || ($entry['url'] ?? '') !== $url) {
        flock($fh, LOCK_UN); fclose($fh);
        fail('Relancez le bilan avant de demander son envoi.', 422, 'invalid_audit_token');
    }
    if (!is_array($entry['pillar'] ?? null)) {
        flock($fh, LOCK_UN); fclose($fh);
        fail('Relancez le bilan avant de demander son envoi.', 422, 'invalid_audit_token');
    }
    return [$fh, $entry];
}
