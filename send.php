<?php
/**
 * send.php — příjem poptávky z kontaktního formuláře
 * -------------------------------------------------------------------------
 * POZOR: PHP NEBĚŽÍ na GitHub Pages. Tenhle soubor funguje jen na hostingu
 * s podporou PHP (Wedos, Forpsi, Endora, Savana…). Pokud web poběží na
 * github.io, použijte místo toho Formspree — návod je v odpovědi.
 *
 * Nahrajte vedle index.html. Formulář na něj míří přes action="send.php".
 * Odpovídá JSONem: {"ok":true} nebo {"ok":false,"error":"..."}
 */

declare(strict_types=1);

/* ---------- NASTAVENÍ ---------- */
const MAIL_TO      = 'dbaboucek@gmail.com';   // kam chodí poptávky
const MAIL_FROM    = 'web@vasedomena.cz';     // ZMĚŇTE na adresu na doméně, kde web běží
const SITE_NAME    = 'David Babouček';
const THROTTLE_SEC = 30;                      // minimální pauza mezi odesláními z jedné session

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');

function fail(string $code, int $status = 400): void {
    http_response_code($status);
    echo json_encode(['ok' => false, 'error' => $code], JSON_UNESCAPED_UNICODE);
    exit;
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    fail('method', 405);
}

/* ---------- ANTISPAM ---------- */

// 1) honeypot: skryté pole "website" vyplní jen robot
if (!empty($_POST['website'])) {
    echo json_encode(['ok' => true]);   // tváříme se úspěšně, ať robot nezkouší jinak
    exit;
}

// 2) jednoduchý rate limit
session_start();
$now = time();
if (isset($_SESSION['last_send']) && ($now - (int)$_SESSION['last_send']) < THROTTLE_SEC) {
    fail('throttle', 429);
}

/* ---------- VSTUPY ---------- */
$name  = trim((string)($_POST['name']  ?? ''));
$email = trim((string)($_POST['email'] ?? ''));
$msg   = trim((string)($_POST['msg']   ?? ''));
$typ   = trim((string)($_POST['typ']   ?? '-'));
$lang  = ($_POST['lang'] ?? 'cs') === 'en' ? 'en' : 'cs';

if (mb_strlen($name) < 2  || mb_strlen($name) > 120)  fail('name');
if (mb_strlen($msg)  < 10 || mb_strlen($msg)  > 5000) fail('msg');
if (!filter_var($email, FILTER_VALIDATE_EMAIL) || mb_strlen($email) > 190) fail('email');

$typy = [
    'novy-web'     => 'Nový web',
    'sprava'       => 'Správa webu',
    'interaktivni' => 'Interaktivní web',
    'oprava'       => 'Oprava stávajícího',
];
$typLabel = $typy[$typ] ?? '-';

// ochrana proti header injection — do hlaviček nesmí zalomení řádku
if (preg_match('/[\r\n]/', $name . $email)) fail('inject');

/* ---------- E-MAIL ---------- */
$ip      = $_SERVER['REMOTE_ADDR'] ?? '?';
$subject = sprintf('Nová poptávka — %s (%s)', $name, $typLabel);

$body = "Nová poptávka z webu\n"
      . str_repeat('-', 48) . "\n\n"
      . "Jméno:   {$name}\n"
      . "E-mail:  {$email}\n"
      . "Typ:     {$typLabel}\n"
      . "Jazyk:   {$lang}\n"
      . "Čas:     " . date('j.n.Y H:i:s') . "\n"
      . "IP:      {$ip}\n\n"
      . str_repeat('-', 48) . "\n\n"
      . $msg . "\n";

$headers = [
    'From: ' . sprintf('=?UTF-8?B?%s?= <%s>', base64_encode(SITE_NAME), MAIL_FROM),
    'Reply-To: ' . $email,          // odpovídáte rovnou klientovi
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=UTF-8',
    'Content-Transfer-Encoding: 8bit',
];

$encodedSubject = '=?UTF-8?B?' . base64_encode($subject) . '?=';
$sent = @mail(MAIL_TO, $encodedSubject, $body, implode("\r\n", $headers), '-f' . MAIL_FROM);

if (!$sent) {
    // záloha: poptávka se zapíše do souboru, aby se neztratila
    @file_put_contents(__DIR__ . '/poptavky.log', "=== " . date('c') . " ===\n" . $body . "\n", FILE_APPEND | LOCK_EX);
    fail('mail', 500);
}

$_SESSION['last_send'] = $now;
echo json_encode(['ok' => true], JSON_UNESCAPED_UNICODE);
