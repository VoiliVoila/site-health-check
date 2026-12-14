<?php
/**
 * POST /api/lead.php  { email, url, consent, tokens }
 *
 * Unlocks the remaining pillars and records the contact.
 * Explicit consent is required; contact details and scan results are stored.
 *
 * Four outputs:
 *   1. leads.csv           — the contact line (as before)
 *   2. data/reports/       — full scan results as JSON (for follow-up)
 *   3. Internal email      — enriched with scores and key findings
 *   4. Visitor email       — short recap so they keep a trace
 */

declare(strict_types=1);

require_once __DIR__ . '/lib.php';
require_once __DIR__ . '/ratelimit.php';
require_once __DIR__ . '/lead-store.php';

if ($allowOrigin = getenv('CHECK_ALLOW_ORIGIN')) {
    header('Access-Control-Allow-Origin: ' . $allowOrigin);
    header('Vary: Origin');
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    fail('Méthode non autorisée.', 405);
}

rate_limit_or_fail();

$config = require __DIR__ . '/../../config.php';

$raw = file_get_contents('php://input', false, null, 0, 32769);
if ($raw === false || strlen($raw) > 32768) fail('Demande trop volumineuse.', 413);
$input = json_decode($raw, true);
if (!is_array($input)) fail('Demande invalide.', 422);
if (!is_string($input['email'] ?? null) || !is_string($input['url'] ?? null)) fail('Demande invalide.', 422);
$email     = trim((string) ($input['email'] ?? ''));
$url       = trim((string) ($input['url'] ?? ''));
$consent   = ($input['consent'] ?? false) === true;

if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
    fail('Adresse e-mail invalide.', 422);
}
if (!$consent) {
    fail('Le consentement est nécessaire pour recevoir le rapport.', 422);
}
if (!empty($input['website'])) fail('Demande invalide.', 422);
if (strlen($url) > 2048 || preg_match('/[\x00-\x1f\x7f]/', $url)) fail('Adresse invalide.', 422);
$url = normalize_url($url);
$tokens = $input['tokens'] ?? null;
$groups = ['visibilite', 'securite', 'entretien', 'performance'];
if (!is_array($tokens) || array_diff(array_keys($tokens), $groups) || count($tokens) < 3 || count($tokens) > 4) fail('Relancez le bilan avant de demander son envoi.', 422, 'invalid_audit_token');
foreach (['visibilite', 'securite', 'entretien'] as $group) {
    if (!is_string($tokens[$group] ?? null)) fail('Relancez le bilan avant de demander son envoi.', 422, 'invalid_audit_token');
}
if (count(array_filter($tokens, 'is_string')) !== count($tokens) || count(array_unique($tokens)) !== count($tokens)) fail('Relancez le bilan avant de demander son envoi.', 422, 'invalid_audit_token');
$dir = __DIR__ . '/../../data';
if (!is_dir($dir) && !@mkdir($dir, 0755, true) && !is_dir($dir)) lead_storage_error();
$storageLock = @fopen($dir . '/lead-transaction.lock', 'c+');
if (!$storageLock || !flock($storageLock, LOCK_EX)) lead_storage_error();
recover_lead_transaction($dir);
[$primaryFile, $primary] = open_audit_token($tokens['entretien'], $url);
$resultats = [];
foreach ($groups as $group) {
    if (!isset($tokens[$group])) continue;
    if ($group === 'entretien') {
        $entry = $primary;
    } else {
        [$fh, $entry] = open_audit_token($tokens[$group], $url, true);
        flock($fh, LOCK_UN); fclose($fh);
    }
    if (($entry['pillar']['id'] ?? null) !== $group) fail('Relancez le bilan avant de demander son envoi.', 422, 'invalid_audit_token');
    $resultats[] = $entry['pillar'];
}
$scores = array_values(array_filter(array_column($resultats, 'score'), fn($s) => $s !== null));
$score = $scores ? (int) round(array_sum($scores) / count($scores)) : null;
mail_limit_or_fail($email);

store_lead($dir, $tokens['entretien'], [
    'date' => date('c'), 'email' => $email, 'url' => $url,
    'score' => $score, 'piliers' => $resultats,
], [date('c'), $email, $url, 'consentement-explicite']);
flock($primaryFile, LOCK_UN); fclose($primaryFile);
flock($storageLock, LOCK_UN); fclose($storageLock);

/* ---- 3. Internal notification (enriched) ---- */

$internalSent = false;
if (!empty($config['notify_to'])) {
    $body = build_internal_email($url, $email, $score, $resultats);
    $subject = utf8_subject('Check santé — ' . ($score !== null ? "{$score}/100" : 'nouveau test') . ' : ' . $url);
    $internalSent = send_application_email($config, $config['notify_to'], $subject, $body);
}

/* ---- 4. Visitor recap email ---- */

$visitorSent = false;
if (!empty($config['notify_from'])) {
    $visitorBody = build_visitor_email($url, $score, $resultats);
    $visitorSent = send_application_email(
        $config,
        $email,
        utf8_subject("Votre bilan de santé : {$url}"),
        $visitorBody,
        $config['notify_to'] ?? $config['notify_from']
    );
}

if (!$internalSent) error_log('Audit internal notification was not sent');
if (!$visitorSent) error_log('Audit visitor recap was not sent');
json_out(['ok' => true, 'mail_sent' => $visitorSent]);

function utf8_subject(string $s): string
{
    return '=?UTF-8?B?' . base64_encode($s) . '?=';
}

/** Send application mail through the configured SMTP relay. */
function send_application_email(array $config, string $to, string $subject, string $body, ?string $replyTo = null): bool
{
    $from = trim((string) ($config['notify_from'] ?? ''));
    $host = trim((string) ($config['smtp_host'] ?? 'mail.infomaniak.com'));
    $port = (int) ($config['smtp_port'] ?? 587);
    $user = trim((string) ($config['smtp_user'] ?? $from));
    $pass = (string) ($config['smtp_password'] ?? '');

    if ($from === '' || $user === '' || $pass === '') {
        error_log('Audit SMTP is not configured');
        return false;
    }

    $socket = @stream_socket_client(
        "tcp://{$host}:{$port}",
        $errno,
        $errstr,
        15,
        STREAM_CLIENT_CONNECT
    );
    if (!$socket) {
        error_log("Audit SMTP connection failed ({$errno}): {$errstr}");
        return false;
    }
    stream_set_timeout($socket, 15);

    try {
        smtp_expect($socket, 220);
        smtp_command($socket, 'EHLO audit.lajetee.fr', 250);
        smtp_command($socket, 'STARTTLS', 220);
        if (!@stream_socket_enable_crypto($socket, true, STREAM_CRYPTO_METHOD_TLS_CLIENT)) {
            throw new RuntimeException('TLS negotiation failed');
        }
        smtp_command($socket, 'EHLO audit.lajetee.fr', 250);
        smtp_command($socket, 'AUTH LOGIN', 334);
        smtp_command($socket, base64_encode($user), 334);
        smtp_command($socket, base64_encode($pass), 235);
        smtp_command($socket, "MAIL FROM:<{$from}>", 250);
        smtp_command($socket, "RCPT TO:<{$to}>", 250);
        smtp_command($socket, 'DATA', 354);

        $headers = [
            "From: La Jetée <{$from}>",
            "To: {$to}",
            "Subject: {$subject}",
            'Date: ' . date(DATE_RFC2822),
            'Message-ID: <' . bin2hex(random_bytes(12)) . '@audit.lajetee.fr>',
            'MIME-Version: 1.0',
            'Content-Type: text/plain; charset=UTF-8',
            'Content-Transfer-Encoding: 8bit',
        ];
        if ($replyTo !== null) {
            $headers[] = "Reply-To: {$replyTo}";
        }
        $message = implode("\r\n", $headers) . "\r\n\r\n" . $body;
        $message = str_replace(["\r\n", "\r"], "\n", $message);
        $message = preg_replace('/(?m)^\./', '..', $message);
        fwrite($socket, str_replace("\n", "\r\n", $message) . "\r\n.\r\n");
        smtp_expect($socket, 250);
        fwrite($socket, "QUIT\r\n");
        fclose($socket);
        return true;
    } catch (Throwable $e) {
        error_log('Audit SMTP send failed: ' . $e->getMessage());
        fclose($socket);
        return false;
    }
}

function smtp_command($socket, string $command, int $expected): void
{
    fwrite($socket, $command . "\r\n");
    smtp_expect($socket, $expected);
}

function smtp_expect($socket, int $expected): string
{
    $response = '';
    while (($line = fgets($socket, 515)) !== false) {
        $response .= $line;
        if (isset($line[3]) && $line[3] === ' ') {
            break;
        }
    }
    $code = (int) substr($response, 0, 3);
    if ($code !== $expected) {
        throw new RuntimeException("SMTP {$code}, expected {$expected}");
    }
    return $response;
}

/* ==================================================================
 * Email builders
 * ================================================================== */

function build_internal_email(string $url, string $email, ?int $score, array $piliers): string
{
    $lines = [];
    $lines[] = "Site testé : {$url}";
    $lines[] = "E-mail : {$email}";
    $lines[] = 'Date : ' . date('d/m/Y H:i');
    if ($score !== null) {
        $lines[] = '';
        $lines[] = "SCORE GLOBAL : {$score}/100";
    }
    if (!empty($piliers)) {
        $lines[] = '';
        $lines[] = '--- Détail par pilier ---';
        foreach ($piliers as $p) {
            $ps = $p['score'] !== null ? "{$p['score']}/100" : 'n/a';
            $lines[] = '';
            $lines[] = strtoupper($p['titre'] ?? $p['id']) . " : {$ps}";
            foreach (($p['indicateurs'] ?? []) as $ind) {
                $icon = match($ind['status']) {
                    'ok'   => '✓',
                    'warn' => '⚠',
                    'fail' => '✗',
                    default => '—',
                };
                $lines[] = "  {$icon} {$ind['label']} — {$ind['verdict']}";
            }
        }
    }
    return implode("\n", $lines);
}

function build_visitor_email(string $url, ?int $score, array $piliers): string
{
    $lines = [];
    $lines[] = "Bonjour,";
    $lines[] = '';
    $lines[] = "Merci d'avoir testé {$url} avec notre outil de bilan de santé.";
    $lines[] = '';

    if ($score !== null) {
        $lines[] = "Votre score global : {$score}/100";
        $lines[] = '';
    }

    if (!empty($piliers)) {
        foreach ($piliers as $p) {
            $ps = $p['score'] !== null ? "{$p['score']}/100" : '—';
            $lines[] = "  • {$p['titre']} : {$ps}";
        }
        $lines[] = '';
    }

    $lines[] = "Vous pouvez relancer le test à tout moment pour mesurer vos progrès :";
    $lines[] = "https://audit.lajetee.fr";
    $lines[] = '';
    $lines[] = "Les points marqués « se corrige en 10 minutes » sont à votre portée.";
    $lines[] = "Pour le reste, La Jetée peut s'en charger :";
    $lines[] = "  • un coup de main ponctuel : https://lajetee.fr/depannage-wordpress/";
    $lines[] = "  • une maintenance qui veille toute l'année : https://lajetee.fr/maintenance-site-wordpress/";
    $lines[] = '';
    $lines[] = "Si vous avez des questions sur votre bilan, répondez simplement à cet e-mail.";
    $lines[] = '';
    $lines[] = "À bientôt,";
    $lines[] = "Cécile — La Jetée";
    $lines[] = "https://lajetee.fr";

    return implode("\n", $lines);
}
