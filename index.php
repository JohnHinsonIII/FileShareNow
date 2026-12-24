<?php
/**
 * ═══════════════════════════════════════════════════════════════════
 *  FileShareNow — v1.5 (Prod build)
 *  Secure file sharing, collaboration, and content management
 *  (feature model: OpenText Core Content Management / Core Share)
 *  SINGLE-FILE PHP 8.1+ / SQLite multi-user application
 *  Security core, demo mode, and e-mail & notifications carried over from
 *  ProposalGatewayHub-FED v2.0
 *  Developed by John H. Hinson III, PhD
 *
 *  DEPLOY (simple): upload this one index.php into a folder, for example
 *  public_html/FileShareNow-prod/, and open it in a browser. On first visit
 *  it creates ONE data folder, locked with a deny-all .htaccess:
 *     data/fileshare.db    the only database (users, content, sharing,
 *                          workflows, sessions, settings, audit trail)
 *     data/security.log    the only log file (JSON lines, rotates at 5 MB)
 *     data/files/          documents, AES-256-GCM encrypted, random names
 *     data/tmp/            in-progress uploads and ZIP downloads
 *     data/.app-key.php    encryption key  (BACK UP WITH THE DATABASE)
 *  Back up = copy the data folder. Restore = put it back.
 *
 *  Security baseline: NIST SP 800-53 Rev 5 / FedRAMP Moderate aligned
 *  AC-2/3/6/7/8/9/11/12, AU-2/3/6/8/9/12, CM-6/7, IA-2(1)(2), IA-5(1),
 *  SC-5/8/13/18/23/28, SI-3/10/11 (see the in-app Help).
 *
 *  Page assets (CSS, HTML, JavaScript) are stored after __halt_compiler()
 *  at the end of this file, so PHP never parses them.
 * ═══════════════════════════════════════════════════════════════════
 */
declare(strict_types=1);

if (PHP_VERSION_ID < 80100 || !extension_loaded('pdo_sqlite')) {
    http_response_code(500);
    header('Content-Type: text/plain; charset=utf-8');
    echo "FileShareNow requires PHP 8.1+ with the pdo_sqlite extension.\nIn cPanel open 'MultiPHP Manager' and choose PHP 8.1 or newer.";
    exit;
}

// ═══════════════════════════════════════════════════════════════════
//  CONFIGURATION — the only values you may need to edit
// ═══════════════════════════════════════════════════════════════════
/* Data folder. Default ./data (auto-protected). For best protection
 * (FedRAMP SC-28 / AC-3) move it outside public_html, e.g.
 * define('FSN_DATA_DIR', '/home/<cpanel-user>/fileshare-data');      */
define('FSN_DATA_DIR', __DIR__ . '/data');
define('FSN_KEY_FILE', '');              // optional key file outside the web root
define('FSN_FORCE_HTTPS', true);         // SC-8 (localhost exempt for testing)
define('FSN_TRUST_PROXY', false);        // true only behind Cloudflare / a proxy
define('FSN_APP_NAME', 'FileShareNow');
define('FSN_APP_VERSION', 'v1.5');
define('FSN_ISSUER', 'FileShareNow');    // label in authenticator apps
/* ── DEMO MODE ─────────────────────────────────────────────────────
 * Initial value for NEW installations (as in ProposalGatewayHub-FED).
 * Admins switch it at any time in Administration → Settings; the live
 * value is stored in the database.
 * ON:  the first administrator and new users may be created without a
 *      password; everyone signs in by picking their name — no password,
 *      no MFA, no lockout. Sample data only.
 * OFF: full FedRAMP-aligned controls.                                */
define('FSN_DEMO_MODE', true);

define('FSN_MAX_BODY', 4 * 1024 * 1024);    // largest JSON API request
define('FSN_CHUNK', 2 * 1024 * 1024);       // upload chunk size (bypasses host upload limits)
define('FSN_MAX_UPLOAD_CAP', 4096);         // hard ceiling (MB) for the per-file setting
define('FSN_TEXT_MAX', 400000);             // characters of extracted text kept per document

define('FSN_DB', FSN_DATA_DIR . '/fileshare.db');
define('FSN_LOG', FSN_DATA_DIR . '/security.log');

// ═══════════════════════════════════════════════════════════════════
//  SECURITY PRIMITIVES  (from ProposalGatewayHub-FED)
// ═══════════════════════════════════════════════════════════════════
function isHttps(): bool {
    if (!empty($_SERVER['HTTPS']) && strtolower((string)$_SERVER['HTTPS']) !== 'off') return true;
    if ((int)($_SERVER['SERVER_PORT'] ?? 0) === 443) return true;
    return FSN_TRUST_PROXY && strtolower((string)($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')) === 'https';
}
function clientIp(): string {
    if (FSN_TRUST_PROXY && !empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
        $ip = trim(explode(',', (string)$_SERVER['HTTP_X_FORWARDED_FOR'])[0]);
        if (filter_var($ip, FILTER_VALIDATE_IP)) return $ip;
    }
    return (string)($_SERVER['REMOTE_ADDR'] ?? '');
}
function isLocalhost(): bool { return in_array(clientIp(), ['127.0.0.1', '::1'], true); }
function userAgent(): string { return substr((string)($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 255); }

/* SC-8 */
function enforceHttps(): void {
    if (FSN_FORCE_HTTPS && !isHttps() && !isLocalhost() && PHP_SAPI !== 'cli-server') {
        $host = preg_replace('/[^A-Za-z0-9.\-:\[\]]/', '', (string)($_SERVER['HTTP_HOST'] ?? ''));
        header('Location: https://' . $host . (string)($_SERVER['REQUEST_URI'] ?? '/'), true, 301);
        exit;
    }
}
/* SC-7, SC-18, SI-10 */
function sendSecurityHeaders(string $nonce): void {
    header_remove('X-Powered-By');
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: no-referrer');
    header('Cross-Origin-Opener-Policy: same-origin');
    header('Cross-Origin-Resource-Policy: same-origin');
    header('Permissions-Policy: geolocation=(), camera=(), microphone=(), payment=(), usb=()');
    header('Cache-Control: no-store, no-cache, must-revalidate, private');
    header('Pragma: no-cache');
    if (isHttps()) header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
    header("Content-Security-Policy: default-src 'none'; script-src 'nonce-$nonce'; style-src 'self' 'unsafe-inline'; "
         . "img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; frame-src 'self'; frame-ancestors 'none'; "
         . "form-action 'self'; base-uri 'none'; object-src 'none'; worker-src 'none'; manifest-src 'none'");
}

/* SC-23: PHP sessions kept encrypted inside the one SQLite database */
final class SqliteSessionHandler implements SessionHandlerInterface, SessionUpdateTimestampHandlerInterface {
    private $lock = null;
    private function acquire(string $id): void {
        $this->release();
        $f = rtrim(sys_get_temp_dir(), '/\\') . '/fsn_sess_' . substr(hash('sha256', FSN_DATA_DIR . $id), 0, 32) . '.lock';
        $h = @fopen($f, 'c');
        if ($h && flock($h, LOCK_EX)) $this->lock = $h; elseif ($h) fclose($h);
    }
    private function release(): void { if ($this->lock) { flock($this->lock, LOCK_UN); fclose($this->lock); $this->lock = null; } }
    public function open(string $path, string $name): bool { return true; }
    public function close(): bool { $this->release(); return true; }
    public function read(string $id): string|false {
        $this->acquire($id);
        $s = db()->prepare('SELECT data FROM php_sessions WHERE id=? AND ts>?');
        $s->execute([hash('sha256', $id), time() - (int)ini_get('session.gc_maxlifetime')]);
        $v = $s->fetchColumn();
        if ($v === false) return '';
        try { return decryptStr((string)$v); } catch (Throwable) { return ''; }
    }
    public function write(string $id, string $data): bool {
        db()->prepare('INSERT OR REPLACE INTO php_sessions(id,data,ts) VALUES(?,?,?)')->execute([hash('sha256', $id), encryptStr($data), time()]);
        return true;
    }
    public function destroy(string $id): bool { db()->prepare('DELETE FROM php_sessions WHERE id=?')->execute([hash('sha256', $id)]); return true; }
    public function gc(int $max): int|false { $s = db()->prepare('DELETE FROM php_sessions WHERE ts<?'); $s->execute([time() - $max]); return $s->rowCount(); }
    public function validateId(string $id): bool { $s = db()->prepare('SELECT 1 FROM php_sessions WHERE id=?'); $s->execute([hash('sha256', $id)]); return (bool)$s->fetchColumn(); }
    public function updateTimestamp(string $id, string $data): bool { return $this->write($id, $data); }
}
function startSecureSession(): void {
    if (session_status() !== PHP_SESSION_NONE) return;
    session_set_save_handler(new SqliteSessionHandler(), true);
    $path = rtrim(str_replace('\\', '/', dirname((string)($_SERVER['SCRIPT_NAME'] ?? '/'))), '/') . '/';
    ini_set('session.use_strict_mode', '1'); ini_set('session.use_only_cookies', '1'); ini_set('session.use_trans_sid', '0');
    ini_set('session.sid_length', '48'); ini_set('session.sid_bits_per_character', '6');
    ini_set('session.gc_maxlifetime', '43200'); ini_set('session.gc_probability', '1'); ini_set('session.gc_divisor', '100');
    ini_set('session.cache_limiter', 'nocache');
    session_name('FSN_SID');   // separate cookie from ProposalGatewayHub / other apps on the same domain
    session_set_cookie_params(['lifetime' => 0, 'path' => $path, 'secure' => isHttps(), 'httponly' => true, 'samesite' => 'Strict']);
    session_start();
}

/* SI-11: generic JSON responses */
function jsonOut(array $d, int $code = 200): never {
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($d, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}
function ok(array $d = []): never { jsonOut(['ok' => true] + $d); }
function fail(string $msg, int $code = 400, array $extra = []): never { jsonOut(['ok' => false, 'error' => $msg] + $extra, $code); }

/* SC-23: CSRF + same-origin */
function csrfToken(): string { if (empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(32)); return $_SESSION['csrf']; }
function csrfValid(?string $t = null): bool {
    $t = $t ?? (string)($_SERVER['HTTP_X_CSRF_TOKEN'] ?? '');
    return !empty($_SESSION['csrf']) && $t !== '' && hash_equals($_SESSION['csrf'], $t);
}
function sameOrigin(): bool {
    $host = strtolower((string)($_SERVER['HTTP_HOST'] ?? ''));
    $src = (string)($_SERVER['HTTP_ORIGIN'] ?? $_SERVER['HTTP_REFERER'] ?? '');
    if ($src === '') return true;
    $h = strtolower((string)parse_url($src, PHP_URL_HOST)); $p = parse_url($src, PHP_URL_PORT);
    if ($p) $h .= ':' . $p;
    return $h === $host || $h === preg_replace('/:\d+$/', '', $host);
}

/* SC-13 / SC-28: AES-256-GCM */
function cryptoAvailable(): bool { return function_exists('openssl_encrypt') && in_array('aes-256-gcm', openssl_get_cipher_methods(), true); }
function appKey(): string {
    static $key = null;
    if ($key !== null) return $key;
    $file = FSN_KEY_FILE !== '' ? FSN_KEY_FILE : FSN_DATA_DIR . '/.app-key.php';
    if (!is_file($file)) {
        if (!is_dir(dirname($file))) @mkdir(dirname($file), 0700, true);
        $fh = @fopen($file, 'x');
        if ($fh) { fwrite($fh, "<?php http_response_code(404); exit; ?>\n" . base64_encode(random_bytes(32)) . "\n"); fclose($fh); @chmod($file, 0600); }
    }
    $lines = preg_split('/\R/', trim((string)@file_get_contents($file)));
    $raw = base64_decode(trim((string)end($lines)), true);
    if ($raw === false || strlen($raw) !== 32) throw new RuntimeException('Encryption key unavailable');
    return $key = $raw;
}
function encryptStr(string $plain): string {
    if (!cryptoAvailable()) return 'p1:' . base64_encode($plain);
    $iv = random_bytes(12); $tag = '';
    $ct = openssl_encrypt($plain, 'aes-256-gcm', appKey(), OPENSSL_RAW_DATA, $iv, $tag, 'fsn-v1', 16);
    if ($ct === false) throw new RuntimeException('Encryption failed');
    return 'g1:' . base64_encode($iv . $tag . $ct);
}
function decryptStr(?string $blob): string {
    if ($blob === null || $blob === '') return '';
    if (str_starts_with($blob, 'p1:')) return (string)base64_decode(substr($blob, 3));
    if (!str_starts_with($blob, 'g1:')) return $blob;
    $raw = base64_decode(substr($blob, 3), true);
    if ($raw === false || strlen($raw) < 29) throw new RuntimeException('Corrupt ciphertext');
    $pt = openssl_decrypt(substr($raw, 28), 'aes-256-gcm', appKey(), OPENSSL_RAW_DATA, substr($raw, 0, 12), substr($raw, 12, 16), 'fsn-v1');
    if ($pt === false) throw new RuntimeException('Decryption failed');
    return $pt;
}
/* Streaming document encryption: "FSN1" + [len][iv][tag][ct] per 1 MB chunk, chunk index bound as AAD */
function encryptFileTo(string $src, string $dst): void {
    $in = fopen($src, 'rb'); $out = fopen($dst, 'xb');
    if (!$in || !$out) throw new RuntimeException('Cannot open file for encryption');
    $enc = cryptoAvailable(); fwrite($out, $enc ? 'FSN1' : 'FSN0'); $i = 0;
    while (!feof($in)) {
        $chunk = fread($in, 1048576);
        if ($chunk === '' || $chunk === false) break;
        if ($enc) {
            $iv = random_bytes(12); $tag = '';
            $ct = openssl_encrypt($chunk, 'aes-256-gcm', appKey(), OPENSSL_RAW_DATA, $iv, $tag, 'fsn-file|' . $i, 16);
            if ($ct === false) throw new RuntimeException('Encryption failed');
            fwrite($out, pack('N', strlen($ct)) . $iv . $tag . $ct);
        } else fwrite($out, $chunk);
        $i++;
    }
    fclose($in); fclose($out); @chmod($dst, 0600);
}
function decryptFileStream(string $path, callable $sink): void {
    $in = fopen($path, 'rb');
    if (!$in) throw new RuntimeException('Stored file missing');
    $magic = fread($in, 4);
    if ($magic === 'FSN0') { while (!feof($in)) { $c = fread($in, 1048576); if ($c !== '' && $c !== false) $sink($c); } fclose($in); return; }
    if ($magic !== 'FSN1') throw new RuntimeException('Unknown file format');
    $i = 0;
    while (true) {
        $h = fread($in, 4);
        if ($h === '' || $h === false) break;
        $len = unpack('N', $h)[1];
        $iv = fread($in, 12); $tag = fread($in, 16); $ct = $len ? fread($in, $len) : '';
        $pt = openssl_decrypt($ct, 'aes-256-gcm', appKey(), OPENSSL_RAW_DATA, $iv, $tag, 'fsn-file|' . $i);
        if ($pt === false) throw new RuntimeException('File integrity check failed');
        $sink($pt); $i++;
    }
    fclose($in);
}
function decryptFileToString(string $path, int $max = 30 * 1048576): string {
    $out = '';
    decryptFileStream($path, function (string $c) use (&$out, $max) { if (strlen($out) < $max) $out .= $c; });
    return $out;
}

/* IA-2(1): TOTP (RFC 6238) */
function base32Encode(string $bin): string {
    $a = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; $bits = ''; $out = '';
    foreach (str_split($bin) as $c) $bits .= str_pad(decbin(ord($c)), 8, '0', STR_PAD_LEFT);
    foreach (str_split($bits, 5) as $ch) $out .= $a[bindec(str_pad($ch, 5, '0'))];
    return $out;
}
function base32Decode(string $s): string {
    $a = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; $bits = ''; $out = '';
    foreach (str_split(strtoupper(preg_replace('/[^A-Za-z2-7]/', '', $s))) as $c) $bits .= str_pad(decbin(strpos($a, $c)), 5, '0', STR_PAD_LEFT);
    foreach (str_split($bits, 8) as $b) if (strlen($b) === 8) $out .= chr(bindec($b));
    return $out;
}
function newTotpSecret(): string { return base32Encode(random_bytes(20)); }
function totpAt(string $sec, int $step): string {
    $h = hash_hmac('sha1', pack('J', $step), base32Decode($sec), true); $o = ord($h[19]) & 0x0F;
    $n = ((ord($h[$o]) & 0x7F) << 24) | (ord($h[$o + 1]) << 16) | (ord($h[$o + 2]) << 8) | ord($h[$o + 3]);
    return str_pad((string)($n % 1000000), 6, '0', STR_PAD_LEFT);
}
function totpVerify(string $sec, string $code, int $last = 0): int {
    $code = preg_replace('/\D/', '', $code);
    if (strlen($code) !== 6) return 0;
    $now = intdiv(time(), 30);
    foreach ([0, -1, 1] as $d) { $s = $now + $d; if ($s <= $last) continue; if (hash_equals(totpAt($sec, $s), $code)) return $s; }
    return 0;
}
function totpUri(string $sec, string $acct): string {
    return 'otpauth://totp/' . rawurlencode(FSN_ISSUER . ':' . $acct) . "?secret=$sec&issuer=" . rawurlencode(FSN_ISSUER) . '&algorithm=SHA1&digits=6&period=30';
}

/* IA-5(1) */
function hashPassword(string $pw): string {
    return defined('PASSWORD_ARGON2ID') ? password_hash($pw, PASSWORD_ARGON2ID) : password_hash($pw, PASSWORD_BCRYPT, ['cost' => 12]);
}
const COMMON_PASSWORDS = ['password','password1','password123','passw0rd','p@ssw0rd','welcome','welcome1','welcome123','letmein','qwerty','qwerty123',
 'qwertyuiop','admin','admin123','administrator','changeme','iloveyou','123456','12345678','123456789','1234567890','111111','000000','abc123',
 'monkey','dragon','sunshine','princess','football','baseball','master','shadow','trustno1','superman','starwars','summer','winter','spring',
 'autumn','fileshare','opentext','security','secret','default','login','guest','test','testing','sharefile'];
function passwordProblem(string $pw, string $un = '', string $name = '', int $min = 12): string {
    if (mb_strlen($pw) < $min) return "Password must be at least $min characters.";
    if (mb_strlen($pw) > 128) return 'Password must be 128 characters or fewer.';
    $cls = (int)preg_match('/[a-z]/', $pw) + (int)preg_match('/[A-Z]/', $pw) + (int)preg_match('/\d/', $pw) + (int)preg_match('/[^A-Za-z0-9]/', $pw);
    if ($cls < 4) return 'Password must include upper-case, lower-case, a number, and a special character.';
    if (preg_match('/(.)\1{3,}/', $pw)) return 'Password cannot repeat the same character 4 or more times.';
    $low = strtolower($pw); $stripped = preg_replace('/[^a-z]/', '', $low);
    foreach (COMMON_PASSWORDS as $c) {
        if ($low === $c || $stripped === $c || (strlen($c) >= 6 && str_contains($low, $c) && strlen($low) - strlen($c) < 4)) return 'Password is too common or easily guessed.';
    }
    if ($un !== '' && strlen($un) >= 3 && str_contains($low, strtolower($un))) return 'Password cannot contain your username.';
    foreach (preg_split('/\s+/', strtolower($name)) ?: [] as $part) if (strlen($part) >= 4 && str_contains($low, $part)) return 'Password cannot contain your name.';
    return '';
}

/* SI-10 */
function cleanStr(mixed $v, int $max = 255, bool $multi = false): string {
    if (is_bool($v)) $v = $v ? '1' : '';
    if (!is_scalar($v)) return '';
    $s = mb_convert_encoding((string)$v, 'UTF-8', 'UTF-8');
    $s = preg_replace($multi ? '/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/u' : '/[\x00-\x1F\x7F]/u', '', $s) ?? '';
    return mb_substr($s, 0, $max);
}
function newId(string $p): string { return $p . '_' . bin2hex(random_bytes(10)); }
function iso(int $t): string { return $t ? gmdate('Y-m-d\TH:i:s\Z', $t) : ''; }

// ═══════════════════════════════════════════════════════════════════
//  ONE DATABASE, ONE LOG
// ═══════════════════════════════════════════════════════════════════
function db(): PDO {
    static $pdo = null;
    if ($pdo) return $pdo;
    if (!is_dir(FSN_DATA_DIR)) @mkdir(FSN_DATA_DIR, 0700, true);
    $new = !is_file(FSN_DB);
    $pdo = new PDO('sqlite:' . FSN_DB, null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false, PDO::ATTR_TIMEOUT => 10]);
    if ($new) @chmod(FSN_DB, 0600);
    $pdo->exec('PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=10000; PRAGMA secure_delete=ON; PRAGMA synchronous=NORMAL;');
    dbInit($pdo);
    return $pdo;
}
function dbInit(PDO $pdo): void {
    $pdo->exec("
    CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE, name TEXT NOT NULL, title TEXT NOT NULL DEFAULT '',
        email TEXT NOT NULL DEFAULT '', role TEXT NOT NULL DEFAULT 'member', pw_hash TEXT NOT NULL, pw_changed_at INTEGER NOT NULL DEFAULT 0,
        must_change_pw INTEGER NOT NULL DEFAULT 0, mfa_secret TEXT NOT NULL DEFAULT '', mfa_enabled INTEGER NOT NULL DEFAULT 0,
        mfa_last_step INTEGER NOT NULL DEFAULT 0, failed_count INTEGER NOT NULL DEFAULT 0, first_fail_at INTEGER NOT NULL DEFAULT 0,
        lock_until INTEGER NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0, disabled_reason TEXT NOT NULL DEFAULT '',
        last_login INTEGER NOT NULL DEFAULT 0, reactivated_at INTEGER NOT NULL DEFAULT 0, quota_mb INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL, created_by TEXT NOT NULL DEFAULT '', updated_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS pw_history (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, pw_hash TEXT NOT NULL, created_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS sessions (sid_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, ip TEXT NOT NULL DEFAULT '',
        user_agent TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, last_seen INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS php_sessions (id TEXT PRIMARY KEY, data TEXT NOT NULL, ts INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL DEFAULT '');
    CREATE TABLE IF NOT EXISTS ratelimit (k TEXT NOT NULL, ts INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, user_id TEXT NOT NULL DEFAULT '', username TEXT NOT NULL DEFAULT '',
        role TEXT NOT NULL DEFAULT '', event TEXT NOT NULL, outcome TEXT NOT NULL DEFAULT 'success', detail TEXT NOT NULL DEFAULT '',
        node_id TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL DEFAULT '', user_agent TEXT NOT NULL DEFAULT '', prev_hash TEXT NOT NULL DEFAULT '', hash TEXT NOT NULL DEFAULT '');
    CREATE TABLE IF NOT EXISTS nodes (
        id TEXT PRIMARY KEY, parent_id TEXT NOT NULL DEFAULT '', type TEXT NOT NULL, name TEXT NOT NULL, ext TEXT NOT NULL DEFAULT '',
        mime TEXT NOT NULL DEFAULT 'application/octet-stream', size INTEGER NOT NULL DEFAULT 0, sha256 TEXT NOT NULL DEFAULT '', storage TEXT NOT NULL DEFAULT '',
        version INTEGER NOT NULL DEFAULT 1, owner_id TEXT NOT NULL, workspace_id TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
        tags TEXT NOT NULL DEFAULT '', doc_type TEXT NOT NULL DEFAULT '', classification TEXT NOT NULL DEFAULT 'Internal', retain_until INTEGER NOT NULL DEFAULT 0,
        legal_hold INTEGER NOT NULL DEFAULT 0, pii INTEGER NOT NULL DEFAULT 0, text_enc TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL, created_by TEXT NOT NULL DEFAULT '', updated_at INTEGER NOT NULL, updated_by TEXT NOT NULL DEFAULT '',
        deleted_at INTEGER NOT NULL DEFAULT 0, deleted_by TEXT NOT NULL DEFAULT '', deleted_root INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS versions (id INTEGER PRIMARY KEY AUTOINCREMENT, node_id TEXT NOT NULL, version INTEGER NOT NULL, name TEXT NOT NULL,
        ext TEXT NOT NULL DEFAULT '', mime TEXT NOT NULL DEFAULT '', size INTEGER NOT NULL DEFAULT 0, sha256 TEXT NOT NULL DEFAULT '', storage TEXT NOT NULL,
        updated_at INTEGER NOT NULL, updated_by TEXT NOT NULL DEFAULT '', archived_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS shares (node_id TEXT NOT NULL, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, perm INTEGER NOT NULL DEFAULT 1,
        created_at INTEGER NOT NULL, created_by TEXT NOT NULL DEFAULT '', PRIMARY KEY (node_id, user_id));
    CREATE TABLE IF NOT EXISTS links (id TEXT PRIMARY KEY, node_id TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, token_enc TEXT NOT NULL,
        allow_download INTEGER NOT NULL DEFAULT 1, pw_hash TEXT NOT NULL DEFAULT '', expires_at INTEGER NOT NULL DEFAULT 0, max_downloads INTEGER NOT NULL DEFAULT 0,
        downloads INTEGER NOT NULL DEFAULT 0, views INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL, created_at INTEGER NOT NULL,
        revoked_at INTEGER NOT NULL DEFAULT 0, last_access INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS comments (id TEXT PRIMARY KEY, node_id TEXT NOT NULL, user_id TEXT NOT NULL, body TEXT NOT NULL, created_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS favorites (user_id TEXT NOT NULL, node_id TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (user_id, node_id));
    CREATE TABLE IF NOT EXISTS recent (user_id TEXT NOT NULL, node_id TEXT NOT NULL, ts INTEGER NOT NULL, PRIMARY KEY (user_id, node_id));
    CREATE TABLE IF NOT EXISTS workspaces (id TEXT PRIMARY KEY, name TEXT NOT NULL, scenario TEXT NOT NULL, reference TEXT NOT NULL DEFAULT '',
        description TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'Active', root_id TEXT NOT NULL, owner_id TEXT NOT NULL,
        created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, deleted_at INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS assignments (id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, title TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'Homework',
        course TEXT NOT NULL DEFAULT '', due_date TEXT NOT NULL DEFAULT '', due_time TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'Not started',
        priority TEXT NOT NULL DEFAULT 'Normal', points REAL, max_points REAL, weight REAL, node_id TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '',
        submitted_at INTEGER NOT NULL DEFAULT 0, created_by TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, updated_by TEXT NOT NULL DEFAULT '', updated_at INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS ix_asg_ws ON assignments(workspace_id, due_date);
    CREATE TABLE IF NOT EXISTS book_meta (workspace_id TEXT PRIMARY KEY, target_words INTEGER NOT NULL DEFAULT 0, publish_date TEXT NOT NULL DEFAULT '',
        formats TEXT NOT NULL DEFAULT 'both', genre TEXT NOT NULL DEFAULT '', trim_size TEXT NOT NULL DEFAULT '', author TEXT NOT NULL DEFAULT '', updated_at INTEGER NOT NULL DEFAULT 0, updated_by TEXT NOT NULL DEFAULT '');
    CREATE TABLE IF NOT EXISTS book_chapters (id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, seq INTEGER NOT NULL DEFAULT 0, part TEXT NOT NULL DEFAULT 'Body',
        title TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Outline', words INTEGER NOT NULL DEFAULT 0, target_words INTEGER NOT NULL DEFAULT 0, writer TEXT NOT NULL DEFAULT '',
        due_date TEXT NOT NULL DEFAULT '', node_id TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL,
        updated_by TEXT NOT NULL DEFAULT '', updated_at INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS ix_bch_ws ON book_chapters(workspace_id, seq);
    CREATE TABLE IF NOT EXISTS book_tasks (id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, seq INTEGER NOT NULL DEFAULT 0, phase TEXT NOT NULL, title TEXT NOT NULL,
        format TEXT NOT NULL DEFAULT 'Both', done INTEGER NOT NULL DEFAULT 0, done_at INTEGER NOT NULL DEFAULT 0, done_by TEXT NOT NULL DEFAULT '', due_date TEXT NOT NULL DEFAULT '',
        owner TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS ix_btk_ws ON book_tasks(workspace_id, seq);
    CREATE TABLE IF NOT EXISTS credentials (id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'Certification',
        issuer TEXT NOT NULL DEFAULT '', holder TEXT NOT NULL DEFAULT '', number_enc TEXT NOT NULL DEFAULT '', issued_on TEXT NOT NULL DEFAULT '', expires_on TEXT NOT NULL DEFAULT '',
        lead_days INTEGER NOT NULL DEFAULT 60, status TEXT NOT NULL DEFAULT 'Active', ce_required REAL, ce_earned REAL, ce_unit TEXT NOT NULL DEFAULT 'Hours',
        renewal_fee REAL, verify_url TEXT NOT NULL DEFAULT '', node_id TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '',
        reminder_stage INTEGER NOT NULL DEFAULT 0, reminded_for TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL,
        updated_by TEXT NOT NULL DEFAULT '', updated_at INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS ix_cred_ws ON credentials(workspace_id, expires_on);
    CREATE TABLE IF NOT EXISTS workflows (id TEXT PRIMARY KEY, node_id TEXT NOT NULL, type TEXT NOT NULL, title TEXT NOT NULL, message TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'In progress', node_version INTEGER NOT NULL DEFAULT 1, due TEXT NOT NULL DEFAULT '',
        created_by TEXT NOT NULL, created_at INTEGER NOT NULL, completed_at INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS tasks (id TEXT PRIMARY KEY, workflow_id TEXT NOT NULL, node_id TEXT NOT NULL, step INTEGER NOT NULL, assignee_id TEXT NOT NULL,
        action TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'waiting', comment TEXT NOT NULL DEFAULT '', sign_name TEXT NOT NULL DEFAULT '',
        sig_hash TEXT NOT NULL DEFAULT '', acted_at INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS notifications (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL, text TEXT NOT NULL, link TEXT NOT NULL DEFAULT '',
        ts INTEGER NOT NULL, seen INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS uploads (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, parent_id TEXT NOT NULL, name TEXT NOT NULL, size INTEGER NOT NULL,
        received INTEGER NOT NULL DEFAULT 0, chunks INTEGER NOT NULL DEFAULT 0, replace_id TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS notify_groups (id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', emails TEXT NOT NULL DEFAULT '[]',
        is_default INTEGER NOT NULL DEFAULT 0, enabled INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL, created_by TEXT NOT NULL DEFAULT '',
        updated_at INTEGER NOT NULL, updated_by TEXT NOT NULL DEFAULT '');
    CREATE TABLE IF NOT EXISTS item_notify (node_id TEXT PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 1, group_ids TEXT NOT NULL DEFAULT '[]',
        extra_emails TEXT NOT NULL DEFAULT '[]', events TEXT NOT NULL DEFAULT '[]', updated_at INTEGER NOT NULL, updated_by TEXT NOT NULL DEFAULT '');
    CREATE TABLE IF NOT EXISTS notify_events (id INTEGER PRIMARY KEY AUTOINCREMENT, scope TEXT NOT NULL, event TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '',
        link TEXT NOT NULL DEFAULT '', actor TEXT NOT NULL DEFAULT '', ts INTEGER NOT NULL, status INTEGER NOT NULL DEFAULT 0, attempts INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS mail_log (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, kind TEXT NOT NULL, scope TEXT NOT NULL DEFAULT '',
        to_list TEXT NOT NULL DEFAULT '', subject TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT '', error TEXT NOT NULL DEFAULT '', actor TEXT NOT NULL DEFAULT '');
    CREATE INDEX IF NOT EXISTS ix_nev ON notify_events(status, scope);
    CREATE INDEX IF NOT EXISTS ix_nodes_parent ON nodes(parent_id, deleted_at);
    CREATE INDEX IF NOT EXISTS ix_nodes_owner ON nodes(owner_id);
    CREATE INDEX IF NOT EXISTS ix_shares_user ON shares(user_id);
    CREATE INDEX IF NOT EXISTS ix_tasks_user ON tasks(assignee_id, status);
    CREATE INDEX IF NOT EXISTS ix_audit_node ON audit(node_id);
    CREATE INDEX IF NOT EXISTS ix_rl ON ratelimit(k, ts);
    CREATE INDEX IF NOT EXISTS ix_notif ON notifications(user_id, seen);
    CREATE TRIGGER IF NOT EXISTS trg_audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
    CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
    ");
    $ins = $pdo->prepare('INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)');
    foreach (DEFAULT_SETTINGS as $k => $v) $ins->execute([$k, json_encode($v)]);
}

/* CM-6: settings (FedRAMP Moderate defaults) */
const DEFAULT_SETTINGS = [
    'marking'        => 'CONTROLLED — AUTHORIZED USERS ONLY',
    'loginBanner'    => 'You are accessing a restricted information system. Use of this system may be monitored, recorded, and subject to audit. Unauthorized use is prohibited and may be subject to criminal and civil penalties. Use of the system indicates consent to monitoring and recording.',
    'timeoutMin'     => 15,  'terminateMin' => 60, 'absoluteHours' => 12,          // AC-11 / AC-12
    'maxFails'       => 3,   'failWindowMin' => 15, 'lockMin' => 30,               // AC-7
    'mfaRequired'    => true, 'pwMinLen' => 12, 'pwHistory' => 24, 'pwMaxAgeDays' => 0, 'inactiveDays' => 90, // IA-2, IA-5, AC-2(3)
    'demoMode'       => FSN_DEMO_MODE,
    'maxUploadMB'    => 250, 'quotaMB' => 10240, 'recycleDays' => 93, 'maxVersions' => 25,
    'externalSharing' => true, 'linkMaxDays' => 30, 'linkRequirePassword' => false,
    'autoClassify'   => true,                                                      // PII detection → Restricted
    'mailEnabled'    => false, // e-mail and notifications (Administration → Email & notifications)
    'smtpHost'       => '',    // blank = PHP mail() via the host's sendmail
    'smtpPort'       => 587,
    'smtpSecure'     => 'tls', // tls (STARTTLS) | ssl (implicit TLS) | none
    'smtpVerify'     => true,  // verify the server certificate (SC-8)
    'smtpUser'       => '',
    'smtpPassEnc'    => '',    // AES-256-GCM encrypted; never sent to the browser
    'mailFrom'       => '',
    'mailFromName'   => 'FileShareNow',
    'notifyBatchSec' => 120,   // group activity into one e-mail after this quiet period
    'emailUserNotices' => true, // also e-mail personal notices (shared with you, tasks, mentions)
    'baseUrl'        => '',    // public address for links in e-mails (blank = detect)
    'blockedExt'     => 'exe,msi,msp,dll,com,scr,pif,bat,cmd,ps1,psm1,vbs,vbe,wsf,wsh,hta,cpl,jar,php,phtml,phar,cgi,pl,sh',
];
const SETTING_RULES = ['timeoutMin' => [5, 30], 'terminateMin' => [15, 480], 'absoluteHours' => [1, 24], 'maxFails' => [0, 10],
    'failWindowMin' => [5, 60], 'lockMin' => [15, 1440], 'pwMinLen' => [12, 64], 'pwHistory' => [0, 24], 'pwMaxAgeDays' => [0, 365],
    'inactiveDays' => [0, 365], 'maxUploadMB' => [1, FSN_MAX_UPLOAD_CAP], 'quotaMB' => [100, 10485760], 'recycleDays' => [1, 3650],
    'maxVersions' => [1, 100], 'linkMaxDays' => [1, 365], 'smtpPort' => [1, 65535], 'notifyBatchSec' => [0, 3600]];
const SETTING_BOOLS = ['mfaRequired', 'demoMode', 'externalSharing', 'linkRequirePassword', 'autoClassify', 'mailEnabled', 'smtpVerify', 'emailUserNotices'];

function settings(bool $fresh = false): array {
    static $cache = null;
    if ($cache !== null && !$fresh) return $cache;
    $out = DEFAULT_SETTINGS;
    foreach (db()->query('SELECT key,value FROM settings') as $r) {
        if (array_key_exists($r['key'], DEFAULT_SETTINGS)) { $v = json_decode($r['value'], true); if ($v !== null) $out[$r['key']] = $v; }
    }
    return $cache = $out;
}
/* SC-5 */
function rateLimit(string $key, int $max, int $win): bool {
    $d = db(); $now = time();
    if (random_int(1, 50) === 1) $d->prepare('DELETE FROM ratelimit WHERE ts<?')->execute([$now - 86400]);
    $c = $d->prepare('SELECT COUNT(*) FROM ratelimit WHERE k=? AND ts>?'); $c->execute([$key, $now - $win]);
    if ((int)$c->fetchColumn() >= $max) return false;
    $d->prepare('INSERT INTO ratelimit(k,ts) VALUES(?,?)')->execute([$key, $now]);
    return true;
}
/* AU-2/3/9: tamper-evident audit (SHA-256 chain) + one flat security log (AU-4/6) */
function auditHash(array $r): string {
    return hash('sha256', implode('|', [$r['prev_hash'], $r['ts'], $r['user_id'], $r['username'], $r['role'], $r['event'], $r['outcome'],
        $r['detail'], $r['node_id'], $r['ip'], $r['user_agent']]));
}
function audit(string $event, string $detail = '', string $outcome = 'success', ?array $actor = null, string $nodeId = ''): void {
    try {
        $d = db(); $a = $actor ?? ($GLOBALS['ME'] ?? null);
        $d->exec('BEGIN IMMEDIATE');
        $prev = (string)($d->query('SELECT hash FROM audit ORDER BY id DESC LIMIT 1')->fetchColumn() ?: '');
        $r = ['ts' => gmdate('Y-m-d\TH:i:s\Z'), 'user_id' => (string)($a['id'] ?? ''), 'username' => (string)($a['username'] ?? ''),
              'role' => (string)($a['role'] ?? ''), 'event' => cleanStr($event, 60), 'outcome' => $outcome, 'detail' => cleanStr($detail, 1000),
              'node_id' => $nodeId, 'ip' => clientIp(), 'user_agent' => userAgent(), 'prev_hash' => $prev];
        $r['hash'] = auditHash($r);
        $d->prepare('INSERT INTO audit(ts,user_id,username,role,event,outcome,detail,node_id,ip,user_agent,prev_hash,hash)
                     VALUES(:ts,:user_id,:username,:role,:event,:outcome,:detail,:node_id,:ip,:user_agent,:prev_hash,:hash)')->execute($r);
        $d->exec('COMMIT');
        if ($nodeId !== '') { try { notifyFromAudit($r['event'], $r['detail'], $nodeId, (string)($a['name'] ?? $a['username'] ?? '')); } catch (Throwable $e) { error_log('[FSN] notify: ' . $e->getMessage()); } }
        if (!empty($GLOBALS['FSN_NOTIFY_PENDING'])) scheduleDispatch();
        if ($outcome !== 'success' || preg_match('/^(LOGIN|LOGOUT|ACCOUNT|MFA|PASSWORD|USER|ROLE|SETTINGS|SESSION_REVOKED|SETUP|LINK|DEMO|LEGAL_HOLD)/', $event)) {
            if (is_file(FSN_LOG) && filesize(FSN_LOG) > 5 * 1048576) @rename(FSN_LOG, FSN_LOG . '.1');
            @file_put_contents(FSN_LOG, json_encode($r, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n", FILE_APPEND | LOCK_EX);
        }
    } catch (Throwable $e) {
        try { db()->exec('ROLLBACK'); } catch (Throwable) {}
        error_log('[FSN] audit write failed: ' . $e->getMessage());
    }
}
function notifyUser(string $uid, string $text, string $link = ''): void {
    $me = $GLOBALS['ME'] ?? null;
    if ($uid === '' || ($me && $me['id'] === $uid)) return;
    db()->prepare('INSERT INTO notifications(user_id,text,link,ts) VALUES(?,?,?,?)')->execute([$uid, mb_substr($text, 0, 400), $link, time()]);
    try { queueUserEmail($uid, $text, $link); } catch (Throwable $e) { error_log('[FSN] notice e-mail: ' . $e->getMessage()); }
}

// ═══════════════════════════════════════════════════════════════════
//  ROLES, PERMISSIONS, SESSIONS
// ═══════════════════════════════════════════════════════════════════
const ROLES = ['admin' => 'Administrator', 'manager' => 'Content Manager', 'member' => 'Member', 'viewer' => 'Viewer'];
const ROLE_CAPS = [
    'admin'   => ['upload', 'createWorkspace', 'shareExternal', 'viewAudit', 'manageUsers', 'manageSettings', 'legalHold', 'startWorkflow', 'sendEmail', 'manageNotifications'],
    'manager' => ['upload', 'createWorkspace', 'shareExternal', 'viewAudit', 'legalHold', 'startWorkflow', 'sendEmail', 'manageNotifications'],
    'member'  => ['upload', 'shareExternal', 'startWorkflow', 'sendEmail'],
    'viewer'  => [],
];
/* Item permission levels (like Core: Viewer, Commenter, Editor, Manager/Owner) */
const PERMS = [1 => 'Viewer', 2 => 'Commenter', 3 => 'Editor', 4 => 'Manager'];
const ROLE_MAX = ['admin' => 4, 'manager' => 4, 'member' => 4, 'viewer' => 2];
const CLASSIFICATIONS = ['Public', 'Internal', 'Confidential', 'Restricted'];
const INLINE_TYPES = ['pdf' => 'application/pdf', 'png' => 'image/png', 'jpg' => 'image/jpeg', 'jpeg' => 'image/jpeg', 'gif' => 'image/gif',
    'webp' => 'image/webp', 'bmp' => 'image/bmp', 'txt' => 'text/plain; charset=utf-8', 'md' => 'text/plain; charset=utf-8',
    'csv' => 'text/plain; charset=utf-8', 'log' => 'text/plain; charset=utf-8', 'json' => 'text/plain; charset=utf-8', 'xml' => 'text/plain; charset=utf-8',
    'mp4' => 'video/mp4', 'mp3' => 'audio/mpeg', 'wav' => 'audio/wav'];

/* Business scenarios: ready-to-use workspace types with folder structures and document types */
const SCENARIOS = [
    'project'  => ['label' => 'Project', 'icon' => '📐', 'ref' => 'Project code', 'folders' => ['01 Charter & Planning' => [], '02 Requirements' => [], '03 Design' => [], '04 Deliverables' => ['Drafts' => [], 'Final' => []], '05 Status Reports' => [], '06 Meeting Notes' => [], '07 Closeout' => []]],
    'sales'    => ['label' => 'Sales Opportunity', 'icon' => '💼', 'ref' => 'Opportunity / CRM ID', 'folders' => ['Customer Correspondence' => [], 'Proposals & Quotes' => [], 'Contracts' => [], 'Pricing' => [], 'Presentations' => []]],
    'contract' => ['label' => 'Contract', 'icon' => '📜', 'ref' => 'Contract number', 'folders' => ['Executed Agreement' => [], 'Amendments & Modifications' => [], 'Deliverables' => [], 'Invoices' => [], 'Correspondence' => [], 'Compliance & Audits' => []]],
    'hr'       => ['label' => 'Employee File (HR)', 'icon' => '🧑‍💼', 'ref' => 'Employee ID', 'folders' => ['Onboarding' => [], 'Personnel Actions' => [], 'Performance' => [], 'Training & Certifications' => [], 'Benefits' => []]],
    'customer' => ['label' => 'Customer Service Case', 'icon' => '🎧', 'ref' => 'Case number', 'folders' => ['Intake' => [], 'Evidence & Attachments' => [], 'Correspondence' => [], 'Resolution' => []]],
    'proposal' => ['label' => 'Proposal', 'icon' => '📝', 'ref' => 'Solicitation number', 'folders' => ['Solicitation' => ['Amendments' => [], 'Q&A' => []], 'Proposal Development' => ['Pink Team' => [], 'Red Team' => [], 'Gold Team' => []], 'Proposal Management' => [], 'Pricing' => [], 'Final Submission' => []]],
    'academic' => ['label' => 'Course / School Assignments', 'icon' => '🎓', 'ref' => 'Course code / Class', 'tracker' => 'assignments',
                   'folders' => ['01 Syllabus & Schedule' => [], '02 Assignments' => ['Instructions & Rubrics' => [], 'Drafts' => []], '03 Submitted Work' => [], '04 Graded & Feedback' => [],
                                 '05 Class Notes' => [], '06 Readings & Resources' => [], '07 Exams & Quizzes' => ['Study Guides' => []]]],
    'book'     => ['label' => 'Ebook / Paper Book Project', 'icon' => '📖', 'ref' => 'Working title / ISBN', 'tracker' => 'book',
                   'folders' => ['01 Planning & Outline' => ['Book Proposal' => [], 'Research' => []], '02 Manuscript' => ['Drafts' => [], 'Revisions' => [], 'Final Manuscript' => []],
                                 '03 Editorial' => ['Developmental Edit' => [], 'Copyedit' => [], 'Proofreading' => [], 'Beta Reader Feedback' => []],
                                 '04 Design' => ['Cover - Ebook' => [], 'Cover - Print Wrap' => [], 'Interior Layout' => [], 'Images & Illustrations' => []],
                                 '05 Front & Back Matter' => [], '06 Production Files' => ['Ebook (EPUB)' => [], 'Print (PDF)' => []],
                                 '07 Publishing & Distribution' => ['ISBN & Copyright' => [], 'Metadata & Descriptions' => []],
                                 '08 Marketing & Launch' => [], '09 Contracts & Permissions' => []]],
    'certs'    => ['label' => 'Certifications & Licenses', 'icon' => '🪪', 'ref' => 'Person / team', 'tracker' => 'credentials',
                   'folders' => ['01 Certificates & Licenses' => ['Current' => [], 'Expired & Superseded' => []], '02 Renewal Applications' => [],
                                 '03 Continuing Education' => ['Certificates of Completion' => [], 'Transcripts' => []], '04 Exam Prep & Study Materials' => [],
                                 '05 Verification Letters' => [], '06 Receipts & Fees' => []]],
    'blank'    => ['label' => 'General Workspace', 'icon' => '🗂️', 'ref' => 'Reference', 'folders' => ['Documents' => []]],
];
/* Assignment tracker (Course / School Assignments workspaces) */
const ASG_KINDS = ['Homework', 'Reading', 'Essay / Paper', 'Project', 'Lab', 'Discussion post', 'Presentation', 'Quiz', 'Exam', 'Other'];
const ASG_STATUSES = ['Not started', 'In progress', 'Submitted', 'Graded', 'Excused'];
const ASG_OPEN = ['Not started', 'In progress'];
const ASG_PRIORITIES = ['Low', 'Normal', 'High'];
/* Book project tracker (Ebook / Paper Book Project workspaces) */
const BOOK_PARTS = ['Front matter', 'Body', 'Back matter'];
const BOOK_CH_STATUSES = ['Outline', 'Drafting', 'Revising', 'Editing', 'Proofread', 'Final'];
const BOOK_PHASES = ['Planning', 'Writing', 'Editing', 'Design & Formatting', 'Publishing', 'Marketing & Launch'];
const BOOK_FORMATS = ['both' => 'Ebook and paperback / hardcover', 'ebook' => 'Ebook only', 'print' => 'Print only'];
const BOOK_TASK_FORMATS = ['Both', 'Ebook', 'Print'];
const BOOK_WORDS_PER_PAGE = 275;   // rough average for a 6" x 9" trade paperback
/** Standard production checklist seeded into every new book workspace: [phase, title, format]. */
const BOOK_SEED_TASKS = [
    ['Planning', 'Define the audience, genre, and comparable titles', 'Both'], ['Planning', 'Outline the chapters', 'Both'], ['Planning', 'Set the word-count target and writing schedule', 'Both'],
    ['Writing', 'Finish the first draft', 'Both'], ['Writing', 'Self-revision pass', 'Both'],
    ['Editing', 'Developmental edit', 'Both'], ['Editing', 'Beta reader feedback', 'Both'], ['Editing', 'Copyedit', 'Both'], ['Editing', 'Proofread the final manuscript', 'Both'],
    ['Design & Formatting', 'Front and back matter (title page, copyright, dedication, about the author)', 'Both'],
    ['Design & Formatting', 'Ebook cover (front)', 'Ebook'], ['Design & Formatting', 'Format the ebook (EPUB) and validate it', 'Ebook'],
    ['Design & Formatting', 'Choose trim size and paper; typeset the print interior', 'Print'], ['Design & Formatting', 'Print cover wrap (front, spine, back) sized to the final page count', 'Print'],
    ['Design & Formatting', 'Order and review a printed proof copy', 'Print'],
    ['Publishing', 'Get ISBNs (separate ISBN for each format)', 'Both'], ['Publishing', 'Register the copyright', 'Both'],
    ['Publishing', 'Write the book description, keywords, and categories', 'Both'], ['Publishing', 'Set prices for each format and market', 'Both'],
    ['Publishing', 'Upload the ebook to retailers (e.g., KDP, Apple Books, Kobo)', 'Ebook'], ['Publishing', 'Upload the print edition (e.g., KDP Print, IngramSpark)', 'Print'],
    ['Publishing', 'Set the release date / pre-order', 'Both'],
    ['Marketing & Launch', 'Launch plan and timeline', 'Both'], ['Marketing & Launch', 'Advance reader copies (ARCs) and reviews', 'Both'],
    ['Marketing & Launch', 'Author website / book page and social posts', 'Both'], ['Marketing & Launch', 'Launch announcement to email list', 'Both'],
];
/* Credential tracker (Certifications & Licenses workspaces) */
const CRED_KINDS = ['Certification', 'License', 'Registration', 'Security clearance', 'Training', 'Membership', 'Other'];
const CRED_STATUSES = ['Active', 'Pending', 'In renewal', 'Lapsed', 'Retired'];
const CRED_CE_UNITS = ['Hours', 'CEUs', 'CPEs', 'PDUs', 'CMEs', 'Credits', 'Points'];
const DOC_TYPES = ['', 'Agreement', 'Correspondence', 'Deliverable', 'Invoice', 'Meeting Notes', 'Plan', 'Policy', 'Presentation', 'Proposal', 'Report', 'Specification', 'Template', 'Other'];

function demo(): bool { return (bool)(settings()['demoMode'] ?? false); }
function lockoutOn(): bool { return !demo() && (int)settings()['maxFails'] > 0; }
function authLimit(string $k, int $max, int $win): bool { return demo() || rateLimit($k, $max, $win); }
function can(string $cap): bool { $me = $GLOBALS['ME'] ?? null; return $me && in_array($cap, ROLE_CAPS[$me['role']] ?? [], true); }
function requireCap(string $cap): void { if (!can($cap)) { audit('ACCESS_DENIED', $cap, 'failure'); fail('Permission denied for your role.', 403); } }
function capsFor(string $role): array { $o = []; foreach (ROLE_CAPS[$role] ?? [] as $c) $o[$c] = 1; return $o; }
function dummyVerify(string $pw): void { hashPassword($pw); }

function sidHash(): string { return hash('sha256', session_id()); }
function endSession(): void {
    try { db()->prepare('DELETE FROM sessions WHERE sid_hash=?')->execute([sidHash()]); } catch (Throwable) {}
    $_SESSION = []; session_regenerate_id(true); $_SESSION['csrf'] = bin2hex(random_bytes(32));
}
function fetchUser(string $id): ?array { $s = db()->prepare('SELECT * FROM users WHERE id=?'); $s->execute([$id]); return $s->fetch() ?: null; }
function fetchUserByName(string $un): ?array { $s = db()->prepare('SELECT * FROM users WHERE username=? COLLATE NOCASE'); $s->execute([$un]); return $s->fetch() ?: null; }
function userName(string $id): string { static $c = []; if (!isset($c[$id])) { $u = $id !== '' ? fetchUser($id) : null; $c[$id] = $u ? $u['name'] : ($id === '' ? '' : 'Former user'); } return $c[$id]; }
function publicUser(array $u): array {
    return ['id' => $u['id'], 'username' => $u['username'], 'name' => $u['name'], 'title' => $u['title'], 'email' => $u['email'], 'role' => $u['role'],
            'mfaEnabled' => (bool)$u['mfa_enabled'], 'lastLogin' => iso((int)$u['last_login']), 'hasPassword' => (int)$u['pw_changed_at'] > 0];
}
function sessionState(): array {
    if (empty($_SESSION['uid'])) {
        if (!empty($_SESSION['pend_uid'])) {
            if (time() - (int)($_SESSION['pend_at'] ?? 0) > 300) { unset($_SESSION['pend_uid'], $_SESSION['pend_at'], $_SESSION['pend_stage'], $_SESSION['pend_secret']); return ['anon', null, 'mfa-expired']; }
            return ['mfa', null, ''];
        }
        return ['anon', null, ''];
    }
    $S = settings(); $now = time(); $u = fetchUser((string)$_SESSION['uid']);
    $row = db()->prepare('SELECT 1 FROM sessions WHERE sid_hash=? AND user_id=?'); $row->execute([sidHash(), (string)$_SESSION['uid']]);
    $reason = '';
    if (!$u || $u['disabled']) $reason = 'disabled';
    elseif (!$row->fetchColumn()) $reason = 'revoked';
    elseif (!hash_equals((string)($_SESSION['fp'] ?? ''), hash('sha256', userAgent()))) $reason = 'fingerprint';
    elseif ($now - (int)$_SESSION['auth_at'] > $S['absoluteHours'] * 3600) $reason = 'expired';
    elseif ($now - (int)$_SESSION['last_act'] > $S['terminateMin'] * 60) $reason = 'expired';
    if ($reason !== '') {
        audit($reason === 'expired' ? 'SESSION_TERMINATED' : 'SESSION_INVALIDATED', $reason, 'success', $u ? ['id' => $u['id'], 'username' => $u['username'], 'role' => $u['role']] : null);
        endSession();
        return ['anon', null, $reason];
    }
    if (empty($_SESSION['locked']) && $now - (int)$_SESSION['last_act'] > $S['timeoutMin'] * 60) {
        $_SESSION['locked'] = true; audit('SESSION_TIMEOUT_LOCK', 'Locked after ' . $S['timeoutMin'] . ' min inactivity', 'success', $u);
    }
    if (!empty($_SESSION['locked'])) return ['locked', $u, ''];
    if ((int)$u['must_change_pw'] === 1 && !demo()) return ['mustChange', $u, ''];
    return ['active', $u, ''];
}
function touchSession(bool $activity): void {
    if ($activity && empty($_SESSION['locked'])) $_SESSION['last_act'] = time();
    db()->prepare('UPDATE sessions SET last_seen=? WHERE sid_hash=?')->execute([time(), sidHash()]);
}
function statusPayload(string $state, ?array $u, string $reason = ''): array {
    $S = settings();
    $p = ['csrf' => csrfToken(), 'state' => $state, 'reason' => $reason,
        'setupRequired' => (int)db()->query('SELECT COUNT(*) FROM users')->fetchColumn() === 0,
        'settings' => ['marking' => $S['marking'], 'loginBanner' => $S['loginBanner'], 'timeoutMin' => $S['timeoutMin'], 'mfaRequired' => (bool)$S['mfaRequired'],
            'pwMinLen' => $S['pwMinLen'], 'demoMode' => (bool)$S['demoMode'], 'maxUploadMB' => (int)$S['maxUploadMB'], 'recycleDays' => (int)$S['recycleDays'],
            'chunkBytes' => FSN_CHUNK, 'mailReady' => mailReady(), 'emailUserNotices' => (bool)$S['emailUserNotices'], 'externalSharing' => (bool)$S['externalSharing'], 'linkMaxDays' => (int)$S['linkMaxDays'], 'linkRequirePassword' => (bool)$S['linkRequirePassword']],
        'app' => ['name' => FSN_APP_NAME, 'version' => FSN_APP_VERSION, 'encryptionAtRest' => cryptoAvailable(), 'zip' => class_exists('ZipArchive')],
        'roles' => ROLES, 'perms' => PERMS, 'classifications' => CLASSIFICATIONS, 'docTypes' => DOC_TYPES,
        'scenarios' => array_map(fn($s) => ['label' => $s['label'], 'icon' => $s['icon'], 'ref' => $s['ref'], 'tracker' => $s['tracker'] ?? ''], SCENARIOS),
        'roleCaps' => array_map('capsFor', array_combine(array_keys(ROLES), array_keys(ROLES)))];
    if ($u) {
        $p['user'] = publicUser($u); $p['caps'] = capsFor($u['role']);
        $p['session'] = ['startedAt' => iso((int)($_SESSION['auth_at'] ?? 0))];
    }
    if ($state === 'mfa') {
        $p['mfa'] = ['mode' => $_SESSION['pend_stage'] ?? 'verify'];
        if (($_SESSION['pend_stage'] ?? '') === 'enroll') { $p['mfa']['secret'] = $_SESSION['pend_secret']; $p['mfa']['uri'] = totpUri($_SESSION['pend_secret'], (string)($_SESSION['pend_un'] ?? '')); }
    }
    return $p;
}
/* AC-7 */
function recordFailure(array $u, string $what): bool {
    $S = settings(); $now = time();
    $count = ((int)$u['first_fail_at'] < $now - $S['failWindowMin'] * 60) ? 1 : (int)$u['failed_count'] + 1;
    $first = $count === 1 ? $now : (int)$u['first_fail_at'];
    $actor = ['id' => $u['id'], 'username' => $u['username'], 'role' => $u['role']];
    if (!lockoutOn()) { audit($what . '_FAILED', 'lockout disabled' . (demo() ? ' (demo mode)' : ''), 'failure', $actor); return false; }
    if ($count >= $S['maxFails']) {
        db()->prepare('UPDATE users SET failed_count=0, first_fail_at=0, lock_until=? WHERE id=?')->execute([$now + $S['lockMin'] * 60, $u['id']]);
        audit($what . '_FAILED', "attempt $count of {$S['maxFails']}", 'failure', $actor);
        audit('ACCOUNT_LOCKED', "Locked {$S['lockMin']} min after {$S['maxFails']} failed attempts", 'failure', $actor);
        return true;
    }
    db()->prepare('UPDATE users SET failed_count=?, first_fail_at=? WHERE id=?')->execute([$count, $first, $u['id']]);
    audit($what . '_FAILED', "attempt $count of {$S['maxFails']}", 'failure', $actor);
    return false;
}
function clearFailures(string $uid): void { db()->prepare('UPDATE users SET failed_count=0, first_fail_at=0, lock_until=0 WHERE id=?')->execute([$uid]); }
function activeAdminCount(string $ex = ''): int { $s = db()->prepare("SELECT COUNT(*) FROM users WHERE role='admin' AND disabled=0 AND id<>?"); $s->execute([$ex]); return (int)$s->fetchColumn(); }
function revokeUserSessions(string $uid, bool $exceptCurrent = false): void {
    if ($exceptCurrent) db()->prepare('DELETE FROM sessions WHERE user_id=? AND sid_hash<>?')->execute([$uid, sidHash()]);
    else db()->prepare('DELETE FROM sessions WHERE user_id=?')->execute([$uid]);
}
function completeLogin(array $u): never {
    session_regenerate_id(true);
    unset($_SESSION['pend_uid'], $_SESSION['pend_at'], $_SESSION['pend_stage'], $_SESSION['pend_secret'], $_SESSION['pend_un']);
    $now = time();
    $_SESSION['uid'] = $u['id']; $_SESSION['auth_at'] = $now; $_SESSION['last_act'] = $now; $_SESSION['locked'] = false;
    $_SESSION['fp'] = hash('sha256', userAgent()); $_SESSION['csrf'] = bin2hex(random_bytes(32));
    db()->prepare('INSERT OR REPLACE INTO sessions(sid_hash,user_id,ip,user_agent,created_at,last_seen) VALUES(?,?,?,?,?,?)')->execute([sidHash(), $u['id'], clientIp(), userAgent(), $now, $now]);
    $prev = (int)$u['last_login'];
    db()->prepare('UPDATE users SET last_login=? WHERE id=?')->execute([$now, $u['id']]);
    $S = settings();
    if ($S['pwMaxAgeDays'] > 0 && $now - (int)$u['pw_changed_at'] > $S['pwMaxAgeDays'] * 86400) db()->prepare('UPDATE users SET must_change_pw=1 WHERE id=?')->execute([$u['id']]);
    $GLOBALS['ME'] = $u;
    audit('LOGIN_SUCCESS', 'Signed in as ' . (ROLES[$u['role']] ?? $u['role']) . ((int)$u['mfa_enabled'] ? ' with MFA' : ''));
    $u = fetchUser($u['id']);
    $p = statusPayload(((int)$u['must_change_pw'] && !demo()) ? 'mustChange' : 'active', $u);
    $p['previousLogin'] = iso($prev);   // AC-9
    ok($p);
}

// ═══════════════════════════════════════════════════════════════════
//  CONTENT MODEL — nodes (folders + documents), permissions, storage
// ═══════════════════════════════════════════════════════════════════
function nodeRow(string $id, bool $includeDeleted = false): ?array {
    if ($id === '') return null;
    $s = db()->prepare('SELECT * FROM nodes WHERE id=?' . ($includeDeleted ? '' : ' AND deleted_at=0')); $s->execute([$id]);
    return $s->fetch() ?: null;
}
/** Effective permission rank (0 none … 4 manager) — owner of the item or an ancestor, explicit shares on the item or an ancestor (workspace membership = share on the workspace root), capped by account role. */
function nodePerm(?array $n): int {
    static $cache = [];
    $me = $GLOBALS['ME'] ?? null;
    if (!$me || !$n) return 0;
    if ($me['role'] === 'admin') return 4;
    $key = $me['id'] . '|' . $n['id'];
    if (isset($cache[$key])) return $cache[$key];
    $rank = 0; $cur = $n; $ids = []; $guard = 0;
    while ($cur && $guard++ < 64) {
        if ($cur['owner_id'] === $me['id']) { $rank = 4; break; }
        $ids[] = $cur['id'];
        if ($cur['parent_id'] === '') break;
        $cur = nodeRow($cur['parent_id'], true);
    }
    if ($rank < 4 && $ids) {
        $in = implode(',', array_fill(0, count($ids), '?'));
        $s = db()->prepare("SELECT MAX(perm) FROM shares WHERE user_id=? AND node_id IN ($in)"); $s->execute(array_merge([$me['id']], $ids));
        $rank = max($rank, (int)$s->fetchColumn());
    }
    return $cache[$key] = min($rank, ROLE_MAX[$me['role']] ?? 1);
}
/** Permission another user has on an item (used for @mentions and workflow assignees). */
function permFor(array $user, array $n): int { $save = $GLOBALS['ME']; $GLOBALS['ME'] = $user; $p = nodePerm($n); $GLOBALS['ME'] = $save; return $p; }
function loadNode(mixed $id, int $need = 1, string $what = 'Item'): array {
    $n = nodeRow(cleanStr($id ?? '', 40));
    if (!$n || nodePerm($n) < 1) fail("$what not found or you do not have access.", 404);
    if (nodePerm($n) < $need) { audit('ACCESS_DENIED', "Needs " . PERMS[$need] . " on {$n['name']}", 'failure', null, $n['id']); fail('You need ' . PERMS[$need] . ' permission for this.', 403); }
    return $n;
}
function cleanName(mixed $n): string {
    $n = trim(preg_replace('/[\\\\\/:*?"<>|#%]+/u', '-', cleanStr($n, 200)) ?? '', " .\t");
    if ($n === '' || preg_match('/^(con|prn|aux|nul|com\d|lpt\d)(\..*)?$/i', $n)) fail('Enter a valid name (no / \\ : * ? " < > | # %).');
    return mb_substr($n, 0, 180);
}
function extOf(string $name): string { $p = strrpos($name, '.'); return $p === false ? '' : strtolower(substr($name, $p + 1, 12)); }
function blockedExt(string $name): bool {   // SI-3: also catches double extensions (report.php.pdf)
    $list = array_filter(array_map('trim', explode(',', strtolower((string)settings()['blockedExt']))));
    foreach (explode('.', strtolower($name)) as $i => $part) if ($i > 0 && in_array($part, $list, true)) return true;
    return false;
}
function siblingSql(string $parent, string $ownerId): array {
    return $parent === '' ? ["parent_id='' AND owner_id=? AND workspace_id=''", [$ownerId]] : ['parent_id=?', [$parent]];
}
function siblingExists(string $parent, string $ownerId, string $name, string $type, string $exclude = ''): bool {
    [$w, $a] = siblingSql($parent, $ownerId);
    $s = db()->prepare("SELECT 1 FROM nodes WHERE $w AND type=? AND name=? COLLATE NOCASE AND deleted_at=0 AND id<>?");
    $s->execute(array_merge($a, [$type, $name, $exclude]));
    return (bool)$s->fetchColumn();
}
function uniqueName(string $parent, string $ownerId, string $name, string $type, string $exclude = ''): string {
    if (!siblingExists($parent, $ownerId, $name, $type, $exclude)) return $name;
    $ext = $type === 'file' ? extOf($name) : ''; $base = $ext !== '' ? substr($name, 0, -strlen($ext) - 1) : $name;
    for ($i = 1; $i < 1000; $i++) { $t = $base . " ($i)" . ($ext !== '' ? ".$ext" : ''); if (!siblingExists($parent, $ownerId, $t, $type, $exclude)) return $t; }
    return $base . ' (' . bin2hex(random_bytes(3)) . ')' . ($ext !== '' ? ".$ext" : '');
}
function filesDir(): string { $d = FSN_DATA_DIR . '/files'; if (!is_dir($d)) @mkdir($d, 0700, true); return $d; }
function tmpDir(): string { $d = FSN_DATA_DIR . '/tmp'; if (!is_dir($d)) @mkdir($d, 0700, true); return $d; }
function storagePath(string $k): string { if (!preg_match('/^[a-f0-9]{40}$/', $k)) throw new RuntimeException('Bad storage key'); return filesDir() . '/' . $k . '.bin'; }
function newStorageKey(): string { return bin2hex(random_bytes(20)); }
function descendants(string $id, ?int $deletedAt = null): array {
    $out = []; $q = [$id];
    $sql = 'SELECT id FROM nodes WHERE parent_id=?' . ($deletedAt === null ? ' AND deleted_at=0' : ' AND deleted_at=? AND deleted_root=0');
    $s = db()->prepare($sql);
    while ($q) { $p = array_shift($q); $s->execute($deletedAt === null ? [$p] : [$p, $deletedAt]); foreach ($s->fetchAll(PDO::FETCH_COLUMN) as $c) { $out[] = $c; $q[] = $c; } if (count($out) > 20000) break; }
    return $out;
}
function workspaceRow(string $id): ?array { if ($id === '') return null; $s = db()->prepare('SELECT * FROM workspaces WHERE id=?'); $s->execute([$id]); return $s->fetch() ?: null; }
/** Breadcrumb path, starting at the highest ancestor the user can see. */
function nodePath(array $n): array {
    $chain = []; $cur = $n; $g = 0;
    while ($cur && $g++ < 64) { array_unshift($chain, $cur); if ($cur['parent_id'] === '') break; $cur = nodeRow($cur['parent_id'], true); }
    $start = 0;
    foreach ($chain as $i => $c) { if (nodePerm($c) >= 1) { $start = $i; break; } }
    $chain = array_slice($chain, $start);
    $top = $chain[0] ?? $n; $me = $GLOBALS['ME'];
    if ($top['parent_id'] === '' && $top['workspace_id'] !== '') $root = ['id' => 'ws:' . $top['workspace_id'], 'name' => 'Workspaces', 'kind' => 'workspaces'];
    elseif ($top['parent_id'] === '' && $top['owner_id'] === $me['id']) $root = ['id' => '', 'name' => 'My Files', 'kind' => 'files'];
    elseif ($top['parent_id'] === '' && $me['role'] === 'admin') $root = ['id' => '', 'name' => userName($top['owner_id']) . "'s files", 'kind' => 'other'];
    else $root = ['id' => '', 'name' => 'Shared with me', 'kind' => 'shared'];
    return ['root' => $root, 'items' => array_map(fn($c) => ['id' => $c['id'], 'name' => $c['name']], $chain)];
}
function locationLabel(array $n): string {
    $p = nodePath($n); $names = array_map(fn($x) => $x['name'], $p['items']); array_pop($names);
    return implode(' / ', array_merge([$p['root']['name']], $names));
}
function nodeOut(array $r, bool $rich = false): array {
    $me = $GLOBALS['ME'];
    $o = ['id' => $r['id'], 'type' => $r['type'], 'parentId' => $r['parent_id'], 'name' => $r['name'], 'ext' => $r['ext'], 'size' => (int)$r['size'],
        'version' => (int)$r['version'], 'mime' => $r['mime'], 'ownerId' => $r['owner_id'], 'owner' => userName($r['owner_id']), 'workspaceId' => $r['workspace_id'],
        'description' => $r['description'], 'tags' => $r['tags'], 'docType' => $r['doc_type'], 'classification' => $r['classification'],
        'retainUntil' => $r['retain_until'] ? gmdate('Y-m-d', (int)$r['retain_until']) : '', 'legalHold' => (bool)$r['legal_hold'], 'pii' => (bool)$r['pii'],
        'inline' => isset(INLINE_TYPES[$r['ext']]), 'hasText' => $r['text_enc'] !== '', 'perm' => nodePerm($r),
        'createdAt' => iso((int)$r['created_at']), 'createdBy' => $r['created_by'], 'updatedAt' => iso((int)$r['updated_at']), 'updatedBy' => $r['updated_by']];
    $f = db()->prepare('SELECT 1 FROM favorites WHERE user_id=? AND node_id=?'); $f->execute([$me['id'], $r['id']]); $o['favorite'] = (bool)$f->fetchColumn();
    $s = db()->prepare('SELECT COUNT(*) FROM shares WHERE node_id=?'); $s->execute([$r['id']]); $o['shareCount'] = (int)$s->fetchColumn();
    $l = db()->prepare('SELECT COUNT(*) FROM links WHERE node_id=? AND revoked_at=0 AND (expires_at=0 OR expires_at>?)'); $l->execute([$r['id'], time()]); $o['linkCount'] = (int)$l->fetchColumn();
    $w = db()->prepare("SELECT status,type FROM workflows WHERE node_id=? ORDER BY created_at DESC LIMIT 1"); $w->execute([$r['id']]); $wf = $w->fetch();
    $o['workflow'] = $wf ? $wf['type'] . ': ' . $wf['status'] : '';
    if ($r['type'] === 'folder') { $c = db()->prepare('SELECT COUNT(*) FROM nodes WHERE parent_id=? AND deleted_at=0'); $c->execute([$r['id']]); $o['items'] = (int)$c->fetchColumn(); }
    if ($rich) { $o['location'] = locationLabel($r); $o['path'] = nodePath($r); $o['sha256'] = $r['sha256']; }
    return $o;
}
function setWorkspaceDeep(string $id, string $ws): void {
    $ids = array_merge([$id], descendants($id));
    $u = db()->prepare('UPDATE nodes SET workspace_id=? WHERE id=?');
    foreach ($ids as $x) $u->execute([$ws, $x]);
}
/** Governance: is the item (or anything inside a folder) under legal hold or a retention date? */
function governanceBlock(array $n): string {
    $ids = $n['type'] === 'folder' ? array_merge([$n['id']], descendants($n['id'])) : [$n['id']];
    foreach (array_chunk($ids, 500) as $chunk) {
        $in = implode(',', array_fill(0, count($chunk), '?'));
        $s = db()->prepare("SELECT name, legal_hold, retain_until FROM nodes WHERE id IN ($in) AND (legal_hold=1 OR retain_until>?) LIMIT 1");
        $s->execute(array_merge($chunk, [time()]));
        if ($r = $s->fetch()) return (int)$r['legal_hold'] ? "“{$r['name']}” is under legal hold." : "“{$r['name']}” is retained until " . gmdate('M j, Y', (int)$r['retain_until']) . '.';
    }
    return '';
}
function usedBytes(string $uid): int {
    $s = db()->prepare("SELECT COALESCE(SUM(size),0) FROM nodes WHERE owner_id=? AND type='file'"); $s->execute([$uid]); $a = (int)$s->fetchColumn();
    $v = db()->prepare("SELECT COALESCE(SUM(v.size),0) FROM versions v JOIN nodes n ON n.id=v.node_id WHERE n.owner_id=?"); $v->execute([$uid]);
    return $a + (int)$v->fetchColumn();
}
function quotaBytes(array $u): int { return ((int)$u['quota_mb'] ?: (int)settings()['quotaMB']) * 1048576; }
function touchRecent(string $nid): void { db()->prepare('INSERT OR REPLACE INTO recent(user_id,node_id,ts) VALUES(?,?,?)')->execute([$GLOBALS['ME']['id'], $nid, time()]); }

function createFolder(string $parent, string $name, string $ownerId, string $ws = ''): string {
    $id = newId('f'); $now = time(); $me = $GLOBALS['ME'];
    db()->prepare('INSERT INTO nodes(id,parent_id,type,name,owner_id,workspace_id,created_at,created_by,updated_at,updated_by) VALUES(?,?,?,?,?,?,?,?,?,?)')
        ->execute([$id, $parent, 'folder', $name, $ownerId, $ws, $now, $me['name'], $now, $me['name']]);
    return $id;
}
function seedTree(string $parent, array $tree, string $owner, string $ws): void { foreach ($tree as $name => $kids) { $id = createFolder($parent, $name, $owner, $ws); if ($kids) seedTree($id, $kids, $owner, $ws); } }
function copyFile(array $r, string $parent, string $name, string $owner, string $ws): string {
    $key = newStorageKey();
    if (!@copy(storagePath($r['storage']), storagePath($key))) throw new RuntimeException('Could not copy stored file');
    @chmod(storagePath($key), 0600);
    $id = newId('d'); $now = time(); $me = $GLOBALS['ME'];
    db()->prepare('INSERT INTO nodes(id,parent_id,type,name,ext,mime,size,sha256,storage,owner_id,workspace_id,description,tags,doc_type,classification,pii,text_enc,created_at,created_by,updated_at,updated_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
        ->execute([$id, $parent, 'file', $name, $r['ext'], $r['mime'], $r['size'], $r['sha256'], $key, $owner, $ws, $r['description'], $r['tags'], $r['doc_type'], $r['classification'], $r['pii'], $r['text_enc'], $now, $me['name'], $now, $me['name']]);
    return $id;
}
function copyTree(array $src, string $parent, string $name, string $owner, string $ws): void {
    $id = createFolder($parent, $name, $owner, $ws);
    $s = db()->prepare('SELECT * FROM nodes WHERE parent_id=? AND deleted_at=0'); $s->execute([$src['id']]);
    foreach ($s->fetchAll() as $c) { if ($c['type'] === 'file') copyFile($c, $id, $c['name'], $owner, $ws); else copyTree($c, $id, $c['name'], $owner, $ws); }
}
function archiveVersion(array $f): void {
    db()->prepare('INSERT INTO versions(node_id,version,name,ext,mime,size,sha256,storage,updated_at,updated_by,archived_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)')
        ->execute([$f['id'], (int)$f['version'], $f['name'], $f['ext'], $f['mime'], (int)$f['size'], $f['sha256'], $f['storage'], (int)$f['updated_at'], $f['updated_by'], time()]);
    $max = max(1, (int)settings()['maxVersions']);
    $old = db()->prepare('SELECT id,storage FROM versions WHERE node_id=? ORDER BY version DESC LIMIT -1 OFFSET ?'); $old->execute([$f['id'], $max]);
    foreach ($old->fetchAll() as $o) { try { @unlink(storagePath($o['storage'])); } catch (Throwable) {} db()->prepare('DELETE FROM versions WHERE id=?')->execute([$o['id']]); }
}
function purgeNode(array $n): void {
    if ($n['type'] === 'file') {
        try { @unlink(storagePath($n['storage'])); } catch (Throwable) {}
        $v = db()->prepare('SELECT storage FROM versions WHERE node_id=?'); $v->execute([$n['id']]);
        foreach ($v->fetchAll(PDO::FETCH_COLUMN) as $st) { try { @unlink(storagePath($st)); } catch (Throwable) {} }
        db()->prepare('DELETE FROM versions WHERE node_id=?')->execute([$n['id']]);
    }
    foreach (['shares', 'links', 'comments', 'favorites', 'recent', 'item_notify'] as $t) db()->prepare("DELETE FROM $t WHERE node_id=?")->execute([$n['id']]);
    db()->prepare('DELETE FROM nodes WHERE id=?')->execute([$n['id']]);
}
function purgeTree(array $n): void {
    $ids = $n['type'] === 'folder' ? descendants($n['id'], (int)$n['deleted_at']) : [];
    foreach (array_reverse($ids) as $d) { $r = nodeRow($d, true); if ($r) purgeNode($r); }
    purgeNode($n);
    $w = db()->prepare('SELECT id FROM workspaces WHERE root_id=?'); $w->execute([$n['id']]);
    foreach ($w->fetchAll(PDO::FETCH_COLUMN) as $wid) {   // workspace root purged → remove the workspace and its tracker data
        foreach (['assignments', 'book_chapters', 'book_tasks', 'book_meta', 'credentials'] as $t) db()->prepare("DELETE FROM $t WHERE workspace_id=?")->execute([$wid]);
        db()->prepare('DELETE FROM workspaces WHERE id=?')->execute([$wid]);
    }
}

/* ── Text extraction (search, content assistant, PII auto-classification) ── */
function xmlText(string $xml, string $paraTag): string {
    $xml = preg_replace('#</' . $paraTag . '>#', "\n", $xml);
    $xml = preg_replace('#<(w:tab|a:br|w:br)[^>]*/>#', ' ', $xml);
    return html_entity_decode(strip_tags($xml), ENT_QUOTES | ENT_XML1, 'UTF-8');
}
function extractText(string $plainPath, string $ext): string {
    $t = '';
    try {
        if (in_array($ext, ['txt', 'md', 'csv', 'tsv', 'json', 'xml', 'log', 'html', 'htm', 'yaml', 'yml', 'sql', 'ini'], true)) {
            $t = (string)file_get_contents($plainPath, false, null, 0, FSN_TEXT_MAX * 2);
            if (in_array($ext, ['html', 'htm', 'xml'], true)) $t = html_entity_decode(strip_tags($t), ENT_QUOTES, 'UTF-8');
        } elseif (in_array($ext, ['docx', 'xlsx', 'pptx', 'xlsm', 'odt'], true) && class_exists('ZipArchive')) {
            $z = new ZipArchive();
            if ($z->open($plainPath) === true) {
                if ($ext === 'docx') $t = xmlText((string)$z->getFromName('word/document.xml'), 'w:p');
                elseif ($ext === 'odt') $t = xmlText((string)$z->getFromName('content.xml'), 'text:p');
                elseif ($ext === 'pptx') { for ($i = 1; $i <= 300; $i++) { $x = $z->getFromName("ppt/slides/slide$i.xml"); if ($x === false) break; $t .= "Slide $i\n" . xmlText($x, 'a:p') . "\n"; } }
                else {
                    $t = xmlText((string)$z->getFromName('xl/sharedStrings.xml'), 'si');
                    for ($i = 1; $i <= 50; $i++) { $x = $z->getFromName("xl/worksheets/sheet$i.xml"); if ($x === false) break; if (preg_match_all('#<v>([^<]*)</v>#', $x, $m)) $t .= "\n" . implode(' ', array_slice($m[1], 0, 5000)); }
                }
                $z->close();
            }
        } elseif ($ext === 'pdf') {
            $raw = (string)file_get_contents($plainPath, false, null, 0, 40 * 1048576);
            if (preg_match_all('#stream\r?\n(.*?)\r?\nendstream#s', $raw, $m)) {
                foreach ($m[1] as $st) {
                    $d = @gzuncompress($st); if ($d === false) $d = @gzinflate($st); if ($d === false) $d = $st;
                    if (preg_match_all('#\[(.*?)\]\s*TJ|\((.*?)\)\s*Tj#s', $d, $mm, PREG_SET_ORDER)) {
                        foreach ($mm as $x) { $seg = $x[1] !== '' ? implode('', preg_match_all('#\((.*?)(?<!\\\\)\)#s', $x[1], $p) ? $p[1] : []) : ($x[2] ?? ''); $t .= stripcslashes($seg) . ' '; }
                        $t .= "\n";
                    }
                    if (strlen($t) > FSN_TEXT_MAX) break;
                }
            }
        }
    } catch (Throwable) { $t = ''; }
    $t = mb_convert_encoding($t, 'UTF-8', 'UTF-8');
    $t = preg_replace("/[ \t]+/", ' ', preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/u', '', $t) ?? '') ?? '';
    return trim(mb_substr(preg_replace("/\n{3,}/", "\n\n", $t) ?? '', 0, FSN_TEXT_MAX));
}
/** Automated classification: flags documents containing SSNs or card numbers (Luhn-checked). */
function detectPii(string $t): bool {
    if (preg_match('/\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/', $t)) return true;
    if (preg_match_all('/\b(?:\d[ -]?){13,16}\b/', $t, $m)) {
        foreach ($m[0] as $c) {
            $d = preg_replace('/\D/', '', $c); $sum = 0; $alt = false;
            for ($i = strlen($d) - 1; $i >= 0; $i--) { $n = (int)$d[$i]; if ($alt) { $n *= 2; if ($n > 9) $n -= 9; } $sum += $n; $alt = !$alt; }
            if (strlen($d) >= 13 && $sum % 10 === 0) return true;
        }
    }
    return false;
}
function nodeText(array $n): string { try { return decryptStr($n['text_enc']); } catch (Throwable) { return ''; } }

/* ── Built-in content assistant (runs on this server; no content leaves it) ── */
const STOPWORDS = ['the','a','an','and','or','but','of','to','in','on','for','with','is','are','was','were','be','been','by','at','as','it','this','that','these','those',
 'from','will','shall','may','can','not','no','we','you','they','he','she','its','our','your','their','has','have','had','do','does','did','if','then','than','so','such',
 'all','any','each','which','who','whom','what','when','where','how','also','into','other','more','most','some','there','about','per','via','i','me','my','us'];
function words(string $t): array {
    preg_match_all('/[\p{L}\p{N}][\p{L}\p{N}\'\-]{1,}/u', mb_strtolower($t), $m);
    return array_values(array_filter($m[0], fn($w) => !in_array($w, STOPWORDS, true) && !ctype_digit($w)));
}
function sentences(string $t): array {
    $parts = preg_split('/(?<=[.!?])\s+(?=[A-Z0-9“"(])|\n+/u', $t) ?: [];
    $out = array_values(array_filter(array_map('trim', $parts), fn($s) => mb_strlen($s) >= 12 && mb_strlen($s) <= 600));
    if (!$out && trim($t) !== '') $out = array_map('trim', str_split(mb_substr(trim($t), 0, 6000), 400));
    return $out;
}
function summarize(string $t, int $n = 5): array {
    $sents = array_slice(sentences($t), 0, 1500);
    $freq = array_count_values(words($t)); arsort($freq);
    $top = array_slice($freq, 0, 60, true);
    $scores = [];
    foreach ($sents as $i => $s) { $ws = words($s); if (!$ws) continue; $sc = 0; foreach ($ws as $w) $sc += $top[$w] ?? 0; $scores[$i] = $sc / sqrt(count($ws)) + ($i < 3 ? 1 : 0); }
    arsort($scores); $pick = array_slice(array_keys($scores), 0, $n); sort($pick);
    return ['summary' => array_map(fn($i) => $sents[$i], $pick), 'keywords' => array_slice(array_keys($top), 0, 12)];
}
function entities(string $t): array {
    $grab = function (string $re) use ($t) { preg_match_all($re, $t, $m); return array_values(array_slice(array_unique($m[0]), 0, 10)); };
    return ['Dates' => $grab('/\b(?:(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)[a-z]*\.? \d{1,2},? \d{4}|\d{1,2}\/\d{1,2}\/\d{2,4}|\d{4}-\d{2}-\d{2})\b/'),
            'Amounts' => $grab('/\$\s?\d[\d,]*(?:\.\d{2})?(?:\s?(?:million|billion|M|B|K))?/'),
            'E-mail addresses' => $grab('/[\w.+-]+@[\w-]+\.[\w.-]+/'),
            'Percentages' => $grab('/\b\d+(?:\.\d+)?\s?%/')];
}

// ═══════════════════════════════════════════════════════════════════
//  JSON API
// ═══════════════════════════════════════════════════════════════════
function handleApi(): never {
    if (isset($_GET['chunk'])) handleChunk();
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') fail('Method not allowed', 405);
    if ((int)($_SERVER['CONTENT_LENGTH'] ?? 0) > FSN_MAX_BODY) fail('Request too large', 413);
    if (!sameOrigin()) fail('Cross-origin request rejected', 403);
    $body = json_decode((string)file_get_contents('php://input', false, null, 0, FSN_MAX_BODY + 1), true);
    if (!is_array($body)) fail('Malformed request');
    $action = cleanStr($body['action'] ?? '', 40);
    $GLOBALS['FSN_TODAY'] = is_string($body['today'] ?? null) && preg_match('/^\d{4}-\d{2}-\d{2}$/', $body['today']) ? $body['today'] : gmdate('Y-m-d');
    if (!rateLimit('api_' . clientIp(), 900, 60)) fail('Too many requests. Please slow down.', 429);
    if ($action !== 'auth.status' && !csrfValid()) fail('Your page is out of date. Reload and try again.', 403, ['csrf' => csrfToken()]);
    [$STATE, $U, $REASON] = sessionState();
    $GLOBALS['ME'] = $U;
    $S = settings();
    $public = ['auth.status', 'auth.setup', 'auth.login', 'auth.mfa', 'auth.logout', 'auth.demoUsers'];
    if (!in_array($action, $public, true)) {
        if ($STATE === 'anon' || $STATE === 'mfa') fail('Your session has ended. Please sign in again.', 401, ['csrf' => csrfToken(), 'reason' => $REASON]);
        if ($STATE === 'locked' && !in_array($action, ['auth.unlock', 'session.ping'], true)) fail('Session locked.', 423, ['locked' => true]);
        if ($STATE === 'mustChange' && !in_array($action, ['auth.changePassword', 'session.ping'], true)) fail('You must change your password first.', 403, ['mustChangePassword' => true]);
    }
    if (in_array($STATE, ['active', 'mustChange'], true)) touchSession(!($action === 'session.ping' && empty($body['active'])));
    if (str_starts_with($action, 'auth.') || str_starts_with($action, 'account.') || $action === 'session.ping') handleAuth($action, $body, $STATE, $U, $REASON, $S);
    if (preg_match('/^(users|sessions|audit|settings|admin)\./', $action)) handleAdmin($action, $body, $U, $S);
    if (preg_match('/^(mail|ngroups|notify)\./', $action)) handleMail($action, $body, $U, $S);
    handleContent($action, $body, $U, $S);
}

/* ═══════════════ AUTH ═══════════════ */
function handleAuth(string $action, array $body, string $STATE, ?array $U, string $REASON, array $S): never {
    switch ($action) {
    case 'auth.status': ok(statusPayload($STATE, $U, $REASON));
    case 'auth.setup': {
        if (!authLimit('setup_' . clientIp(), 10, 600)) fail('Too many attempts. Try again later.', 429);
        if (empty($body['ack'])) fail('You must acknowledge the system use notice.');
        $name = trim(cleanStr($body['name'] ?? '', 80)); $un = strtolower(trim(cleanStr($body['username'] ?? '', 40))); $pw = (string)($body['password'] ?? '');
        if ($name === '') fail('Enter your full name.');
        if (!preg_match('/^[a-z0-9._-]{3,40}$/', $un)) fail('Username must be 3–40 characters: letters, numbers, dot, dash, underscore.');
        if ($pw !== (string)($body['password2'] ?? '')) fail('Passwords do not match.');
        $noPw = $pw === '' && demo();
        if ($noPw) $pw = bin2hex(random_bytes(24)); elseif ($p = passwordProblem($pw, $un, $name, (int)$S['pwMinLen'])) fail($p);
        $d = db(); $now = time(); $id = newId('u');
        $d->exec('BEGIN IMMEDIATE');
        if ((int)$d->query('SELECT COUNT(*) FROM users')->fetchColumn() > 0) { $d->exec('ROLLBACK'); fail('Setup has already been completed.', 409); }
        $d->prepare('INSERT INTO users(id,username,name,title,email,role,pw_hash,pw_changed_at,created_at,created_by,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)')
          ->execute([$id, $un, $name, cleanStr($body['title'] ?? '', 80), cleanStr(filter_var((string)($body['email'] ?? ''), FILTER_SANITIZE_EMAIL), 120), 'admin', hashPassword($pw), $noPw ? 0 : $now, $now, 'setup', $now]);
        $d->exec('COMMIT');
        $u = fetchUser($id);
        audit('SETUP_ADMIN_CREATED', 'Initial administrator created' . (demo() ? ' (demo mode)' : ''), 'success', $u);
        if ($S['mfaRequired'] && !demo()) {
            session_regenerate_id(true);
            $_SESSION['pend_uid'] = $id; $_SESSION['pend_at'] = time(); $_SESSION['pend_stage'] = 'enroll'; $_SESSION['pend_secret'] = newTotpSecret(); $_SESSION['pend_un'] = $un;
            ok(statusPayload('mfa', null));
        }
        completeLogin($u);
    }
    case 'auth.login': {
        $un = strtolower(trim(cleanStr($body['username'] ?? '', 40))); $pw = (string)($body['password'] ?? '');
        if (!authLimit('login_ip_' . clientIp(), 20, 300) || !authLimit('login_un_' . $un, 10, 300)) { audit('LOGIN_RATE_LIMITED', "username=$un", 'failure'); fail('Too many sign-in attempts. Wait a few minutes and try again.', 429); }
        if (empty($body['ack'])) fail('You must acknowledge the system use notice to continue.');
        if ($un === '' || ($pw === '' && !demo())) fail('Enter your username and password.');
        $generic = lockoutOn() ? 'Invalid username or password, or the account is locked or disabled.' : 'Invalid username or password, or the account is disabled.';
        $u = fetchUserByName($un);
        if (!$u) { dummyVerify($pw); audit('LOGIN_FAILED', "Unknown username: $un", 'failure'); fail($generic, 401); }
        $actor = ['id' => $u['id'], 'username' => $u['username'], 'role' => $u['role']]; $now = time();
        if (lockoutOn() && (int)$u['lock_until'] > $now) { dummyVerify($pw); audit('LOGIN_DENIED', 'Account locked', 'failure', $actor); fail($generic, 401); }
        if ((int)$u['disabled']) { dummyVerify($pw); audit('LOGIN_DENIED', 'Account disabled', 'failure', $actor); fail($generic, 401); }
        if (demo() && $pw === '') { clearFailures($u['id']); audit('LOGIN_DEMO', 'Signed in without password or MFA (demo mode)', 'success', $actor); completeLogin($u); }
        if (!password_verify($pw, $u['pw_hash'])) { recordFailure($u, 'LOGIN'); fail($generic, 401); }
        $ref = max((int)$u['last_login'], (int)$u['created_at'], (int)$u['reactivated_at']);
        if (!demo() && $S['inactiveDays'] > 0 && $now - $ref > $S['inactiveDays'] * 86400 && !($u['role'] === 'admin' && activeAdminCount($u['id']) === 0)) {
            db()->prepare("UPDATE users SET disabled=1, disabled_reason='Inactive', updated_at=? WHERE id=?")->execute([$now, $u['id']]);
            audit('ACCOUNT_DISABLED_INACTIVE', "No sign-in for {$S['inactiveDays']}+ days", 'failure', $actor);
            fail($generic, 401);
        }
        clearFailures($u['id']);
        if (password_needs_rehash($u['pw_hash'], defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT)) db()->prepare('UPDATE users SET pw_hash=? WHERE id=?')->execute([hashPassword($pw), $u['id']]);
        if (((int)$u['mfa_enabled'] || $S['mfaRequired']) && !demo()) {
            session_regenerate_id(true);
            $_SESSION['pend_uid'] = $u['id']; $_SESSION['pend_at'] = $now; $_SESSION['pend_un'] = $u['username'];
            if ((int)$u['mfa_enabled']) { $_SESSION['pend_stage'] = 'verify'; unset($_SESSION['pend_secret']); }
            else { $_SESSION['pend_stage'] = 'enroll'; $_SESSION['pend_secret'] = newTotpSecret(); }
            audit('LOGIN_PASSWORD_OK', 'Awaiting MFA ' . $_SESSION['pend_stage'], 'success', $actor);
            ok(statusPayload('mfa', null));
        }
        completeLogin($u);
    }
    case 'auth.mfa': {
        if ($STATE !== 'mfa') fail('Your sign-in expired. Start again.', 401, ['csrf' => csrfToken()]);
        $u = fetchUser((string)$_SESSION['pend_uid']);
        if (!$u || (int)$u['disabled'] || (lockoutOn() && (int)$u['lock_until'] > time())) { endSession(); fail('Invalid username or password, or the account is locked or disabled.', 401, ['csrf' => csrfToken()]); }
        if (!authLimit('mfa_' . $u['id'], 10, 300)) fail('Too many attempts. Wait a few minutes.', 429);
        $enroll = ($_SESSION['pend_stage'] ?? '') === 'enroll';
        $secret = $enroll ? (string)$_SESSION['pend_secret'] : decryptStr($u['mfa_secret']);
        $step = totpVerify($secret, (string)($body['code'] ?? ''), $enroll ? 0 : (int)$u['mfa_last_step']);
        if (!$step) {
            if (recordFailure($u, 'MFA')) { endSession(); fail('Too many failed codes. The account is locked.', 401, ['csrf' => csrfToken()]); }
            fail('That code is not valid. Check the time on your phone and try the newest code.');
        }
        if ($enroll) { db()->prepare('UPDATE users SET mfa_secret=?, mfa_enabled=1, mfa_last_step=?, updated_at=? WHERE id=?')->execute([encryptStr($secret), $step, time(), $u['id']]); audit('MFA_ENROLLED', 'Authenticator app registered', 'success', $u); }
        else db()->prepare('UPDATE users SET mfa_last_step=? WHERE id=?')->execute([$step, $u['id']]);
        clearFailures($u['id']);
        completeLogin(fetchUser($u['id']));
    }
    case 'auth.demoUsers': {
        if (!demo()) fail('Demo mode is off.', 403);
        ok(['users' => db()->query("SELECT username,name,role FROM users WHERE disabled=0 ORDER BY CASE role WHEN 'admin' THEN 0 WHEN 'manager' THEN 1 WHEN 'member' THEN 2 ELSE 3 END, name COLLATE NOCASE")->fetchAll()]);
    }
    case 'auth.logout': if ($U) audit('LOGOUT', 'Signed out'); endSession(); ok(statusPayload('anon', null));
    case 'auth.lock': $_SESSION['locked'] = true; audit('SESSION_LOCKED', 'Locked by user'); ok(['locked' => true]);
    case 'auth.unlock': {
        if ($STATE !== 'locked') ok(statusPayload($STATE, $U));
        if (lockoutOn() && (int)$U['lock_until'] > time()) { endSession(); fail('Account locked. Contact an administrator.', 401, ['csrf' => csrfToken()]); }
        if (!demo() && !password_verify((string)($body['password'] ?? ''), $U['pw_hash'])) {
            if (recordFailure($U, 'UNLOCK')) { endSession(); fail('Too many failed attempts. The account is locked.', 401, ['csrf' => csrfToken()]); }
            fail('Incorrect password.');
        }
        clearFailures($U['id']); $_SESSION['locked'] = false; $_SESSION['last_act'] = time();
        audit('SESSION_UNLOCKED', 'Re-authenticated');
        $U = fetchUser($U['id']);
        ok(statusPayload(((int)$U['must_change_pw'] && !demo()) ? 'mustChange' : 'active', $U));
    }
    case 'auth.changePassword': {
        $new = (string)($body['password'] ?? '');
        if (!demo() && !password_verify((string)($body['current'] ?? ''), $U['pw_hash'])) {
            if (recordFailure($U, 'PASSWORD_CHANGE')) { endSession(); fail('Too many failed attempts. The account is locked.', 401, ['csrf' => csrfToken()]); }
            fail('Current password is incorrect.');
        }
        if ($new !== (string)($body['password2'] ?? '')) fail('New passwords do not match.');
        if ($p = passwordProblem($new, $U['username'], $U['name'], (int)$S['pwMinLen'])) fail($p);
        if (password_verify($new, $U['pw_hash'])) fail('New password must be different from the current password.');
        $h = db()->prepare('SELECT pw_hash FROM pw_history WHERE user_id=? ORDER BY id DESC LIMIT ?'); $h->execute([$U['id'], max(0, (int)$S['pwHistory'] - 1)]);
        foreach ($h->fetchAll(PDO::FETCH_COLUMN) as $old) if (password_verify($new, $old)) fail("You cannot reuse any of your last {$S['pwHistory']} passwords.");
        $now = time();
        db()->prepare('INSERT INTO pw_history(user_id,pw_hash,created_at) VALUES(?,?,?)')->execute([$U['id'], $U['pw_hash'], $now]);
        db()->prepare('DELETE FROM pw_history WHERE user_id=? AND id NOT IN (SELECT id FROM pw_history WHERE user_id=? ORDER BY id DESC LIMIT 24)')->execute([$U['id'], $U['id']]);
        db()->prepare('UPDATE users SET pw_hash=?, pw_changed_at=?, must_change_pw=0, updated_at=? WHERE id=?')->execute([hashPassword($new), $now, $now, $U['id']]);
        clearFailures($U['id']); revokeUserSessions($U['id'], true);
        audit('PASSWORD_CHANGED', 'Password changed by user; other sessions ended');
        ok(statusPayload('active', fetchUser($U['id'])));
    }
    case 'account.mfaBegin': {
        if (!demo() && !password_verify((string)($body['password'] ?? ''), $U['pw_hash'])) {
            if (recordFailure($U, 'MFA_REENROLL')) { endSession(); fail('Too many failed attempts. The account is locked.', 401, ['csrf' => csrfToken()]); }
            fail('Password is incorrect.');
        }
        $_SESSION['reenroll_secret'] = newTotpSecret();
        ok(['secret' => $_SESSION['reenroll_secret'], 'uri' => totpUri($_SESSION['reenroll_secret'], $U['username'])]);
    }
    case 'account.mfaConfirm': {
        $sec = (string)($_SESSION['reenroll_secret'] ?? ''); if ($sec === '') fail('Start MFA registration again.');
        $step = totpVerify($sec, (string)($body['code'] ?? ''), 0); if (!$step) fail('That code is not valid. Try the newest code from your app.');
        db()->prepare('UPDATE users SET mfa_secret=?, mfa_enabled=1, mfa_last_step=?, updated_at=? WHERE id=?')->execute([encryptStr($sec), $step, time(), $U['id']]);
        unset($_SESSION['reenroll_secret']); audit('MFA_ENROLLED', 'Authenticator re-registered by user');
        ok(['user' => publicUser(fetchUser($U['id']))]);
    }
    case 'account.profile': {
        $name = trim(cleanStr($body['name'] ?? '', 80)); $title = trim(cleanStr($body['title'] ?? '', 80));
        $email = trim(cleanStr($body['email'] ?? '', 120));
        if ($name === '') fail('Enter your name.');
        if ($email !== '' && !filter_var($email, FILTER_VALIDATE_EMAIL)) fail('Enter a valid e-mail address.');
        db()->prepare('UPDATE users SET name=?, title=?, email=?, updated_at=? WHERE id=?')->execute([$name, $title, $email, time(), $U['id']]);
        audit('USER_UPDATED', 'Profile updated by user'); ok(['user' => publicUser(fetchUser($U['id']))]);
    }
    case 'session.ping': {
        if ($STATE === 'locked') ok(['locked' => true]);
        $n = db()->prepare('SELECT COUNT(*) FROM notifications WHERE user_id=? AND seen=0'); $n->execute([$U['id']]);
        $t = db()->prepare("SELECT COUNT(*) FROM tasks WHERE assignee_id=? AND status='pending'"); $t->execute([$U['id']]);
        if (random_int(1, 30) === 1) contentGc();
        if (mailReady() && random_int(1, 4) === 1 && (int)db()->query('SELECT COUNT(*) FROM notify_events WHERE status=0')->fetchColumn() > 0) scheduleDispatch();
        ok(['locked' => false, 'mustChange' => $STATE === 'mustChange', 'role' => $U['role'], 'caps' => capsFor($U['role']),
            'unread' => (int)$n->fetchColumn(), 'pendingTasks' => (int)$t->fetchColumn(), 'usedBytes' => usedBytes($U['id']), 'quotaBytes' => quotaBytes($U)]);
    }
    }
    fail('Unknown action.', 404);
}

/* ═══════════════ ADMINISTRATION (AC-2, AU-6, CM-6) ═══════════════ */
function handleAdmin(string $action, array $body, array $U, array $S): never {
    switch ($action) {
    case 'users.list': {
        requireCap('manageUsers'); $now = time();
        ok(['users' => array_map(fn($u) => publicUser($u) + ['disabled' => (bool)$u['disabled'], 'disabledReason' => $u['disabled_reason'],
            'locked' => lockoutOn() && (int)$u['lock_until'] > $now, 'mustChange' => (bool)$u['must_change_pw'], 'createdAt' => iso((int)$u['created_at']),
            'usedBytes' => usedBytes($u['id']), 'quotaBytes' => quotaBytes($u), 'quotaMb' => (int)$u['quota_mb']], db()->query('SELECT * FROM users ORDER BY name COLLATE NOCASE')->fetchAll())]);
    }
    case 'users.create': {
        requireCap('manageUsers');
        $name = trim(cleanStr($body['name'] ?? '', 80)); $un = strtolower(trim(cleanStr($body['username'] ?? '', 40))); $role = (string)($body['role'] ?? ''); $pw = (string)($body['password'] ?? '');
        if ($name === '') fail('Enter a full name.');
        if (!preg_match('/^[a-z0-9._-]{3,40}$/', $un)) fail('Username must be 3–40 characters: letters, numbers, dot, dash, underscore.');
        if (!isset(ROLES[$role])) fail('Choose a role.');
        if (fetchUserByName($un)) fail('That username is already in use.');
        $noPw = $pw === '' && demo();   // demo user: signs in from the demo picker, sets a password later
        if ($noPw) $pw = bin2hex(random_bytes(24)); elseif ($p = passwordProblem($pw, $un, $name, (int)$S['pwMinLen'])) fail('Temporary password: ' . $p);
        $id = newId('u'); $now = time();
        db()->prepare('INSERT INTO users(id,username,name,title,email,role,pw_hash,pw_changed_at,must_change_pw,quota_mb,created_at,created_by,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)')
            ->execute([$id, $un, $name, cleanStr($body['title'] ?? '', 80), cleanStr(filter_var((string)($body['email'] ?? ''), FILTER_SANITIZE_EMAIL), 120), $role, hashPassword($pw), $noPw ? 0 : $now, $noPw ? 0 : 1, max(0, (int)($body['quotaMb'] ?? 0)), $now, $U['username'], $now]);
        audit('USER_CREATED', "$un ($name) as " . ROLES[$role] . ($noPw ? ' — demo user without a password' : ''));
        ok(['id' => $id]);
    }
    case 'users.update': {
        requireCap('manageUsers');
        $t = fetchUser(cleanStr($body['id'] ?? '', 40)); if (!$t) fail('User not found.', 404);
        $now = time(); $changes = [];
        if (isset($body['role'])) {
            $role = (string)$body['role']; if (!isset(ROLES[$role])) fail('Invalid role.');
            if ($t['role'] === 'admin' && $role !== 'admin' && activeAdminCount($t['id']) === 0) fail('At least one active Administrator is required.');
            if ($role !== $t['role']) { db()->prepare('UPDATE users SET role=?, updated_at=? WHERE id=?')->execute([$role, $now, $t['id']]); audit('ROLE_CHANGED', "{$t['username']}: " . ROLES[$t['role']] . ' → ' . ROLES[$role]); }
        }
        if (isset($body['disabled'])) {
            $dis = (bool)$body['disabled'];
            if ($dis && $t['id'] === $U['id']) fail('You cannot disable your own account.');
            if ($dis && $t['role'] === 'admin' && activeAdminCount($t['id']) === 0) fail('At least one active Administrator is required.');
            if ($dis !== (bool)$t['disabled']) {
                if ($dis) { db()->prepare("UPDATE users SET disabled=1, disabled_reason='Disabled by administrator', updated_at=? WHERE id=?")->execute([$now, $t['id']]); revokeUserSessions($t['id']); audit('USER_DISABLED', $t['username']); }
                else { db()->prepare("UPDATE users SET disabled=0, disabled_reason='', reactivated_at=?, updated_at=? WHERE id=?")->execute([$now, $now, $t['id']]); audit('USER_ENABLED', $t['username']); }
            }
        }
        if (isset($body['quotaMb'])) { $q = max(0, min(10485760, (int)$body['quotaMb'])); if ($q !== (int)$t['quota_mb']) { db()->prepare('UPDATE users SET quota_mb=? WHERE id=?')->execute([$q, $t['id']]); $changes[] = 'quota'; } }
        foreach (['name' => 80, 'title' => 80, 'email' => 120] as $f => $max) {
            if (!isset($body[$f])) continue;
            $v = trim(cleanStr($body[$f], $max)); if ($f === 'email') $v = (string)filter_var($v, FILTER_SANITIZE_EMAIL); if ($f === 'name' && $v === '') continue;
            if ($v !== $t[$f]) { db()->prepare("UPDATE users SET $f=?, updated_at=? WHERE id=?")->execute([$v, $now, $t['id']]); $changes[] = $f; }
        }
        if ($changes) audit('USER_UPDATED', $t['username'] . ': ' . implode(', ', $changes));
        ok();
    }
    case 'users.unlock': { requireCap('manageUsers'); $t = fetchUser(cleanStr($body['id'] ?? '', 40)); if (!$t) fail('User not found.', 404); clearFailures($t['id']); audit('ACCOUNT_UNLOCKED', $t['username']); ok(); }
    case 'users.resetPassword': {
        requireCap('manageUsers'); $t = fetchUser(cleanStr($body['id'] ?? '', 40)); if (!$t) fail('User not found.', 404);
        $pw = (string)($body['password'] ?? ''); if ($p = passwordProblem($pw, $t['username'], $t['name'], (int)$S['pwMinLen'])) fail('Temporary password: ' . $p);
        $now = time();
        db()->prepare('INSERT INTO pw_history(user_id,pw_hash,created_at) VALUES(?,?,?)')->execute([$t['id'], $t['pw_hash'], $now]);
        db()->prepare('UPDATE users SET pw_hash=?, pw_changed_at=?, must_change_pw=1, failed_count=0, first_fail_at=0, lock_until=0, updated_at=? WHERE id=?')->execute([hashPassword($pw), $now, $now, $t['id']]);
        if ($t['id'] !== $U['id']) revokeUserSessions($t['id']);
        audit('PASSWORD_RESET', $t['username'] . ' (temporary password; change required at next sign-in)'); ok();
    }
    case 'users.resetMfa': {
        requireCap('manageUsers'); $t = fetchUser(cleanStr($body['id'] ?? '', 40)); if (!$t) fail('User not found.', 404);
        db()->prepare("UPDATE users SET mfa_secret='', mfa_enabled=0, mfa_last_step=0, updated_at=? WHERE id=?")->execute([time(), $t['id']]);
        if ($t['id'] !== $U['id']) revokeUserSessions($t['id']);
        audit('MFA_RESET', $t['username'] . ' must register a new authenticator at next sign-in'); ok();
    }
    case 'users.delete': {
        requireCap('manageUsers'); $t = fetchUser(cleanStr($body['id'] ?? '', 40)); if (!$t) fail('User not found.', 404);
        if ($t['id'] === $U['id']) fail('You cannot delete your own account.');
        if ($t['role'] === 'admin' && activeAdminCount($t['id']) === 0) fail('At least one active Administrator is required.');
        $to = fetchUser(cleanStr($body['transferTo'] ?? '', 40));
        if (!$to || $to['id'] === $t['id']) fail('Choose who receives this user’s files and workspaces.');
        db()->prepare('UPDATE nodes SET owner_id=? WHERE owner_id=?')->execute([$to['id'], $t['id']]);
        db()->prepare('UPDATE workspaces SET owner_id=? WHERE owner_id=?')->execute([$to['id'], $t['id']]);
        db()->prepare('UPDATE links SET revoked_at=? WHERE created_by=? AND revoked_at=0')->execute([time(), $t['id']]);
        db()->prepare("UPDATE tasks SET status='cancelled' WHERE assignee_id=? AND status IN ('pending','waiting')")->execute([$t['id']]);
        foreach (['favorites', 'recent', 'notifications'] as $x) db()->prepare("DELETE FROM $x WHERE user_id=?")->execute([$t['id']]);
        db()->prepare('DELETE FROM users WHERE id=?')->execute([$t['id']]);
        audit('USER_DELETED', "{$t['username']} ({$t['name']}); content transferred to {$to['username']}; their public links revoked — audit history retained");
        ok();
    }
    case 'sessions.list': {
        requireCap('manageUsers'); $me = sidHash();
        ok(['sessions' => array_map(fn($r) => ['sid' => $r['sid_hash'], 'username' => $r['username'], 'name' => $r['name'], 'ip' => $r['ip'], 'userAgent' => $r['user_agent'],
            'createdAt' => iso((int)$r['created_at']), 'lastSeen' => iso((int)$r['last_seen']), 'current' => hash_equals($r['sid_hash'], $me)],
            db()->query('SELECT s.*, u.username, u.name FROM sessions s JOIN users u ON u.id=s.user_id ORDER BY s.last_seen DESC')->fetchAll())]);
    }
    case 'sessions.revoke': {
        requireCap('manageUsers'); $sid = cleanStr($body['sid'] ?? '', 64);
        $s = db()->prepare('SELECT s.*, u.username FROM sessions s JOIN users u ON u.id=s.user_id WHERE sid_hash=?'); $s->execute([$sid]); $r = $s->fetch();
        if (!$r) fail('Session not found.', 404);
        db()->prepare('DELETE FROM sessions WHERE sid_hash=?')->execute([$sid]); audit('SESSION_REVOKED', "{$r['username']} from {$r['ip']}"); ok();
    }
    case 'audit.list':
    case 'audit.export': {
        requireCap('viewAudit');
        $q = trim(cleanStr($body['q'] ?? '', 100)); $where = ''; $args = [];
        if ($q !== '') { $where = "WHERE (username LIKE :q ESCAPE '\\' OR event LIKE :q ESCAPE '\\' OR detail LIKE :q ESCAPE '\\' OR ip LIKE :q ESCAPE '\\' OR outcome LIKE :q ESCAPE '\\')"; $args[':q'] = '%' . addcslashes($q, '%_\\') . '%'; }
        $c = db()->prepare("SELECT COUNT(*) FROM audit $where"); $c->execute($args); $total = (int)$c->fetchColumn();
        $exp = $action === 'audit.export';
        $limit = $exp ? 200000 : max(1, min(500, (int)($body['limit'] ?? 200))); $offset = $exp ? 0 : max(0, (int)($body['offset'] ?? 0));
        $s = db()->prepare("SELECT id,ts,username,role,event,outcome,detail,ip,user_agent FROM audit $where ORDER BY id DESC LIMIT $limit OFFSET $offset"); $s->execute($args);
        $rows = $s->fetchAll();
        if ($exp) audit('AUDIT_EXPORTED', count($rows) . ' entries' . ($q !== '' ? " (filter: $q)" : ''));
        ok(['rows' => $rows, 'total' => $total]);
    }
    case 'audit.verify': {
        requireCap('viewAudit'); $prev = ''; $n = 0; $broken = null;
        foreach (db()->query('SELECT * FROM audit ORDER BY id ASC') as $r) { $n++; if ($r['prev_hash'] !== $prev || !hash_equals($r['hash'], auditHash($r))) { $broken = (int)$r['id']; break; } $prev = $r['hash']; }
        audit('AUDIT_VERIFIED', $broken ? "Chain broken at entry #$broken" : "$n entries intact", $broken ? 'failure' : 'success');
        ok(['intact' => $broken === null, 'count' => $n, 'brokenAt' => $broken]);
    }
    case 'settings.get': requireCap('manageSettings'); ok(['settings' => publicSettings(), 'rules' => SETTING_RULES]);
    case 'settings.save': {
        requireCap('manageSettings'); $before = settings(true); $new = $before;
        foreach (SETTING_RULES as $k => [$min, $max]) if (isset($body[$k])) $new[$k] = max($min, min($max, (int)$body[$k]));
        foreach (SETTING_BOOLS as $k) if (isset($body[$k])) $new[$k] = (bool)$body[$k];
        if ($new['terminateMin'] < $new['timeoutMin']) $new['terminateMin'] = $new['timeoutMin'];
        if (isset($body['marking'])) $new['marking'] = trim(cleanStr($body['marking'], 80)) ?: DEFAULT_SETTINGS['marking'];
        if (isset($body['loginBanner'])) $new['loginBanner'] = trim(cleanStr($body['loginBanner'], 2000, true)) ?: DEFAULT_SETTINGS['loginBanner'];
        if (isset($body['blockedExt'])) $new['blockedExt'] = implode(',', array_unique(array_filter(array_map(fn($x) => preg_replace('/[^a-z0-9]/', '', strtolower(trim($x))), explode(',', cleanStr($body['blockedExt'], 1000))))));
        if (isset($body['smtpSecure'])) $new['smtpSecure'] = in_array($body['smtpSecure'], ['tls', 'ssl', 'none'], true) ? $body['smtpSecure'] : 'tls';
        if (isset($body['smtpHost'])) $new['smtpHost'] = preg_replace('/[^A-Za-z0-9.\-]/', '', cleanStr($body['smtpHost'], 253));
        if (isset($body['smtpUser'])) $new['smtpUser'] = headerSafe(cleanStr($body['smtpUser'], 254));
        if (isset($body['mailFromName'])) $new['mailFromName'] = headerSafe(cleanStr($body['mailFromName'], 80)) ?: 'FileShareNow';
        if (isset($body['mailFrom'])) { $mf = trim(cleanStr($body['mailFrom'], 254)); if ($mf !== '' && !filter_var($mf, FILTER_VALIDATE_EMAIL)) fail('The From address is not a valid e-mail address.'); $new['mailFrom'] = $mf; }
        if (isset($body['baseUrl'])) { $bu = trim(cleanStr($body['baseUrl'], 300)); if ($bu !== '' && !preg_match('#^https?://[^\s"<>]+$#i', $bu)) fail('The site address must start with https://'); $new['baseUrl'] = $bu; }
        if (!empty($body['smtpPassClear'])) $new['smtpPassEnc'] = '';
        elseif (isset($body['smtpPass']) && (string)$body['smtpPass'] !== '') $new['smtpPassEnc'] = encryptStr(substr((string)$body['smtpPass'], 0, 500));
        if ($new['mailEnabled'] && !filter_var($new['mailFrom'], FILTER_VALIDATE_EMAIL)) fail('Enter a From address before turning e-mail on.');
        if ($before['demoMode'] && !$new['demoMode'] && (int)$U['pw_changed_at'] === 0) fail('Set a password for your own account first (Admin → My account). Otherwise you would be locked out when demo mode turns off.');
        $st = db()->prepare('INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)'); $diff = [];
        foreach ($new as $k => $v) if ($v !== $before[$k]) { $st->execute([$k, json_encode($v)]); $diff[] = $k === 'loginBanner' ? 'loginBanner (text changed)' : ($k === 'smtpPassEnc' ? 'SMTP password ' . ($v === '' ? 'cleared' : 'changed') : "$k: " . json_encode($before[$k]) . ' → ' . json_encode($v)); }
        if ($diff) audit('SETTINGS_CHANGED', implode('; ', $diff));
        if ($before['demoMode'] !== $new['demoMode']) audit($new['demoMode'] ? 'DEMO_MODE_ENABLED' : 'DEMO_MODE_DISABLED', $new['demoMode'] ? 'Password, MFA, and lockout checks bypassed — not for real data' : 'Full security controls restored', $new['demoMode'] ? 'failure' : 'success');
        if ($before['mfaRequired'] && !$new['mfaRequired']) audit('SETTINGS_MFA_DISABLED', 'MFA requirement turned off — not FedRAMP compliant', 'failure');
        if ($before['externalSharing'] && !$new['externalSharing']) audit('SETTINGS_EXTERNAL_SHARING_OFF', 'Public links disabled for everyone');
        ok(['settings' => publicSettings()]);
    }
    case 'admin.demoUsers': {   // demo mode: one sample user per role, signing in without a password
        requireCap('manageUsers'); if (!demo()) fail('Turn on demo mode first (Administration → Settings).');
        $made = []; $now = time();
        foreach ([['demo.manager', 'Morgan Manager', 'manager', 'Content Manager'], ['demo.member', 'Mia Member', 'member', 'Project Analyst'], ['demo.viewer', 'Victor Viewer', 'viewer', 'Reviewer']] as [$un, $nm, $rl, $ti]) {
            if (fetchUserByName($un)) continue;
            db()->prepare('INSERT INTO users(id,username,name,title,email,role,pw_hash,pw_changed_at,must_change_pw,created_at,created_by,updated_at) VALUES(?,?,?,?,?,?,?,0,0,?,?,?)')
                ->execute([newId('u'), $un, $nm, $ti, '', $rl, hashPassword(bin2hex(random_bytes(24))), $now, $U['username'], $now]);
            $made[] = $un;
        }
        if ($made) audit('USER_CREATED', 'Demo users: ' . implode(', ', $made) . ' (no password; demo mode only)');
        ok(['created' => $made]);
    }
    case 'admin.stats': {
        requireCap('viewAudit');
        $q = fn($sql) => db()->query($sql)->fetchColumn();
        $dataBytes = 0; foreach (glob(filesDir() . '/*.bin') ?: [] as $f) $dataBytes += (int)filesize($f);
        $cls = db()->query("SELECT classification, COUNT(*) c FROM nodes WHERE type='file' AND deleted_at=0 GROUP BY classification")->fetchAll(PDO::FETCH_KEY_PAIR);
        ok(['users' => (int)$q('SELECT COUNT(*) FROM users'), 'activeUsers' => (int)$q('SELECT COUNT(*) FROM users WHERE disabled=0'),
            'files' => (int)$q("SELECT COUNT(*) FROM nodes WHERE type='file' AND deleted_at=0"), 'folders' => (int)$q("SELECT COUNT(*) FROM nodes WHERE type='folder' AND deleted_at=0"),
            'workspaces' => (int)$q('SELECT COUNT(*) FROM workspaces WHERE deleted_at=0'), 'versions' => (int)$q('SELECT COUNT(*) FROM versions'),
            'activeLinks' => (int)$q('SELECT COUNT(*) FROM links WHERE revoked_at=0 AND (expires_at=0 OR expires_at>' . time() . ')'),
            'legalHolds' => (int)$q('SELECT COUNT(*) FROM nodes WHERE legal_hold=1 AND deleted_at=0'), 'pii' => (int)$q('SELECT COUNT(*) FROM nodes WHERE pii=1 AND deleted_at=0'),
            'recycle' => (int)$q('SELECT COUNT(*) FROM nodes WHERE deleted_at>0 AND deleted_root=1'), 'storedBytes' => $dataBytes,
            'dbBytes' => (int)@filesize(FSN_DB), 'classifications' => $cls, 'openWorkflows' => (int)$q("SELECT COUNT(*) FROM workflows WHERE status='In progress'")]);
    }
    case 'admin.links': {
        requireCap('viewAudit');
        $rows = db()->query('SELECT l.*, n.name FROM links l LEFT JOIN nodes n ON n.id=l.node_id ORDER BY l.created_at DESC LIMIT 500')->fetchAll();
        ok(['links' => array_map(fn($l) => linkOut($l) + ['name' => $l['name'] ?? '(deleted)', 'createdByName' => userName($l['created_by'])], $rows)]);
    }
    case 'admin.revokeLink': {
        requireCap('viewAudit');
        $s = db()->prepare('SELECT * FROM links WHERE id=?'); $s->execute([cleanStr($body['id'] ?? '', 40)]); $l = $s->fetch(); if (!$l) fail('Link not found.', 404);
        db()->prepare('UPDATE links SET revoked_at=? WHERE id=?')->execute([time(), $l['id']]); audit('LINK_REVOKED', 'Revoked by administrator', 'success', null, $l['node_id']); ok();
    }
    }
    fail('Unknown action.', 404);
}
function linkOut(array $l): array {
    $tok = ''; try { $tok = decryptStr($l['token_enc']); } catch (Throwable) {}
    $now = time();
    $state = $l['revoked_at'] ? 'Revoked' : (($l['expires_at'] && $l['expires_at'] <= $now) ? 'Expired' : (($l['max_downloads'] && $l['downloads'] >= $l['max_downloads']) ? 'Limit reached' : 'Active'));
    return ['id' => $l['id'], 'nodeId' => $l['node_id'], 'url' => appBaseUrl() . '?s=' . $tok, 'allowDownload' => (bool)$l['allow_download'], 'password' => $l['pw_hash'] !== '',
        'expiresAt' => iso((int)$l['expires_at']), 'maxDownloads' => (int)$l['max_downloads'], 'downloads' => (int)$l['downloads'], 'views' => (int)$l['views'],
        'note' => $l['note'], 'createdAt' => iso((int)$l['created_at']), 'lastAccess' => iso((int)$l['last_access']), 'state' => $state];
}
function appBaseUrl(): string {
    $b = trim((string)settings()['baseUrl']);
    if ($b !== '' && preg_match('#^https?://#i', $b)) return rtrim(preg_replace('#index\.php$#', '', $b), '/') . '/';
    $host = preg_replace('/[^A-Za-z0-9.\-:\[\]]/', '', (string)($_SERVER['HTTP_HOST'] ?? 'localhost'));
    $path = rtrim(str_replace('\\', '/', dirname((string)($_SERVER['SCRIPT_NAME'] ?? '/'))), '/') . '/';
    return (isHttps() ? 'https://' : 'http://') . $host . $path;
}

/* ═══════════════ Housekeeping: retention, abandoned uploads (AU-11) ═══════════════ */
function contentGc(): void {
    $cut = time() - (int)settings()['recycleDays'] * 86400; $n = 0;
    $s = db()->prepare('SELECT * FROM nodes WHERE deleted_at>0 AND deleted_at<? AND deleted_root=1 AND legal_hold=0'); $s->execute([$cut]);
    foreach ($s->fetchAll() as $r) { if (governanceBlock(['id' => $r['id'], 'type' => $r['type']] + $r) === '') { purgeTree($r); $n++; } }
    if ($n) audit('RETENTION_PURGE', "$n recycle-bin item(s) older than " . settings()['recycleDays'] . ' days permanently deleted', 'success', ['id' => '', 'username' => 'system', 'role' => '']);
    $us = db()->prepare('SELECT id FROM uploads WHERE created_at<?'); $us->execute([time() - 86400]);
    foreach ($us->fetchAll(PDO::FETCH_COLUMN) as $u) { @unlink(tmpDir() . "/$u.part"); db()->prepare('DELETE FROM uploads WHERE id=?')->execute([$u]); }
    foreach (glob(tmpDir() . '/zip_*') ?: [] as $z) if (filemtime($z) < time() - 3600) @unlink($z);
    db()->prepare('DELETE FROM notifications WHERE ts<?')->execute([time() - 90 * 86400]);
}

/* ═══════════════ CONTENT ACTIONS ═══════════════ */
function itemIds(mixed $ids): array {
    if (!is_array($ids) || !$ids) fail('Select at least one item.');
    if (count($ids) > 500) fail('Too many items selected.');
    return array_values(array_unique(array_filter(array_map(fn($x) => cleanStr($x, 40), $ids))));
}
function handleContent(string $action, array $body, array $U, array $S): never {
    switch ($action) {

    /* ── Browse ── */
    case 'nodes.list': {
        $pid = cleanStr($body['parentId'] ?? '', 40);
        if ($pid === '') {
            $s = db()->prepare("SELECT * FROM nodes WHERE parent_id='' AND owner_id=? AND workspace_id='' AND deleted_at=0 ORDER BY type DESC, name COLLATE NOCASE");
            $s->execute([$U['id']]);
            ok(['folder' => null, 'path' => ['root' => ['id' => '', 'name' => 'My Files', 'kind' => 'files'], 'items' => []], 'perm' => min(4, ROLE_MAX[$U['role']]),
                'items' => array_map('nodeOut', $s->fetchAll())]);
        }
        $f = loadNode($pid, 1, 'Folder');
        if ($f['type'] !== 'folder') fail('Not a folder.');
        touchRecent($f['id']);
        $s = db()->prepare('SELECT * FROM nodes WHERE parent_id=? AND deleted_at=0 ORDER BY type DESC, name COLLATE NOCASE'); $s->execute([$f['id']]);
        $ws = $f['workspace_id'] !== '' ? workspaceRow($f['workspace_id']) : null;
        ok(['folder' => nodeOut($f), 'path' => nodePath($f), 'perm' => nodePerm($f), 'items' => array_map('nodeOut', $s->fetchAll()),
            'workspace' => $ws && $ws['root_id'] === $f['id'] ? wsOut($ws) : null]);
    }
    case 'nodes.get': {
        $n = loadNode($body['id'] ?? '');
        if (!empty($body['open'])) { touchRecent($n['id']); audit('ITEM_OPENED', $n['name'], 'success', null, $n['id']); }
        ok(['item' => nodeOut($n, true)]);
    }
    case 'nodes.tree': {   // folders the user can add to (for Move / Copy)
        $out = [];
        $s = db()->prepare("SELECT * FROM nodes WHERE type='folder' AND deleted_at=0 ORDER BY name COLLATE NOCASE LIMIT 5000"); $s->execute();
        foreach ($s->fetchAll() as $r) if (nodePerm($r) >= 3) $out[] = ['id' => $r['id'], 'parentId' => $r['parent_id'], 'name' => $r['name'], 'ws' => $r['workspace_id'], 'own' => $r['owner_id'] === $U['id']];
        $wss = []; foreach (db()->query('SELECT id,name,root_id FROM workspaces WHERE deleted_at=0')->fetchAll() as $w) $wss[$w['root_id']] = $w['name'];
        ok(['folders' => $out, 'workspaceRoots' => $wss]);
    }
    case 'nodes.newFolder': {
        $pid = cleanStr($body['parentId'] ?? '', 40); $name = cleanName($body['name'] ?? '');
        if ($pid === '') { requireCap('upload'); $owner = $U['id']; $ws = ''; }
        else { $p = loadNode($pid, 3, 'Folder'); if ($p['type'] !== 'folder') fail('Not a folder.'); $owner = $p['owner_id']; $ws = $p['workspace_id']; }
        if (siblingExists($pid, $U['id'], $name, 'folder')) fail('A folder with that name already exists here.');
        $id = createFolder($pid, $name, $pid === '' ? $owner : $U['id'], $ws);
        audit('FOLDER_CREATED', $name, 'success', null, $id);
        ok(['id' => $id]);
    }
    case 'nodes.ensurePath': {   // folder upload: create a nested folder path under parentId, reusing folders that already exist
        $pid = cleanStr($body['parentId'] ?? '', 40);
        $parts = array_values(array_filter((array)($body['path'] ?? []), fn($x) => is_string($x) && trim($x) !== ''));
        if (!$parts) fail('Folder path is empty.'); if (count($parts) > 32) fail('Folders can be nested at most 32 levels deep.');
        if ($pid === '') { requireCap('upload'); $owner = $U['id']; $ws = ''; }
        else { $p = loadNode($pid, 3, 'Folder'); if ($p['type'] !== 'folder') fail('Not a folder.'); $owner = $p['owner_id']; $ws = $p['workspace_id']; }
        $created = 0;
        foreach ($parts as $seg) {
            $name = cleanName($seg);
            [$w, $a] = siblingSql($pid, $U['id']);
            $q = db()->prepare("SELECT * FROM nodes WHERE $w AND type='folder' AND name=? COLLATE NOCASE AND deleted_at=0 LIMIT 1"); $q->execute(array_merge($a, [$name]));
            if ($ex = $q->fetch()) { loadNode($ex['id'], 3, 'Folder'); $pid = $ex['id']; continue; }
            $pid = createFolder($pid, $name, $pid === '' ? $owner : $U['id'], $ws); $created++;
            audit('FOLDER_CREATED', $name . ' (folder upload)', 'success', null, $pid);
        }
        ok(['id' => $pid, 'created' => $created]);
    }
    case 'nodes.rename': {
        $n = loadNode($body['id'] ?? '', 3); $name = cleanName($body['name'] ?? '');
        if ($n['type'] === 'file' && blockedExt($name)) fail('That file type is blocked by policy.');
        if (siblingExists($n['parent_id'], $n['owner_id'], $name, $n['type'], $n['id'])) fail('An item with that name already exists here.');
        db()->prepare('UPDATE nodes SET name=?, ext=?, updated_at=?, updated_by=? WHERE id=?')->execute([$name, $n['type'] === 'file' ? extOf($name) : '', time(), $U['name'], $n['id']]);
        if ($n['workspace_id'] !== '') { $w = workspaceRow($n['workspace_id']); if ($w && $w['root_id'] === $n['id']) db()->prepare('UPDATE workspaces SET name=?, updated_at=? WHERE id=?')->execute([$name, time(), $w['id']]); }
        audit('ITEM_RENAMED', "{$n['name']} → $name", 'success', null, $n['id']); ok();
    }
    case 'nodes.properties': {
        $n = loadNode($body['id'] ?? '', 3); $ch = [];
        $desc = trim(cleanStr($body['description'] ?? $n['description'], 2000, true));
        $tags = implode(', ', array_slice(array_unique(array_filter(array_map(fn($t) => trim(cleanStr($t, 40)), explode(',', (string)($body['tags'] ?? $n['tags']))))), 0, 20));
        $dt = in_array($body['docType'] ?? $n['doc_type'], DOC_TYPES, true) ? (string)($body['docType'] ?? $n['doc_type']) : $n['doc_type'];
        $cls = in_array($body['classification'] ?? $n['classification'], CLASSIFICATIONS, true) ? (string)($body['classification'] ?? $n['classification']) : $n['classification'];
        $retain = (int)$n['retain_until'];
        if (array_key_exists('retainUntil', $body)) {
            $r = (string)$body['retainUntil'];
            if ($r === '') { if ($retain > time() && nodePerm($n) < 4) fail('Only a Manager of this item can shorten a retention period.'); if ($retain > time() && !can('legalHold')) fail('Only Administrators and Content Managers can remove a retention date.'); $retain = 0; }
            elseif (preg_match('/^\d{4}-\d{2}-\d{2}$/', $r)) { $t = strtotime($r . ' 23:59:59 UTC'); if ($t < $retain && !can('legalHold')) fail('Only Administrators and Content Managers can shorten a retention period.'); $retain = (int)$t; }
            else fail('Enter a valid retention date.');
        }
        if ($cls !== $n['classification'] && $n['pii'] && $cls !== 'Restricted' && !can('legalHold')) fail('This document was automatically classified Restricted (personal data detected). Only Administrators and Content Managers can lower it.');
        foreach (['description' => $desc, 'tags' => $tags, 'doc_type' => $dt, 'classification' => $cls] as $k => $v) if ($v !== $n[$k]) $ch[] = $k === 'classification' ? "classification {$n['classification']} → $v" : $k;
        if ($retain !== (int)$n['retain_until']) $ch[] = 'retain until ' . ($retain ? gmdate('Y-m-d', $retain) : 'none');
        db()->prepare('UPDATE nodes SET description=?, tags=?, doc_type=?, classification=?, retain_until=?, updated_at=?, updated_by=? WHERE id=?')
            ->execute([$desc, $tags, $dt, $cls, $retain, time(), $U['name'], $n['id']]);
        if ($ch) audit('PROPERTIES_UPDATED', $n['name'] . ': ' . implode('; ', $ch), 'success', null, $n['id']);
        if ($cls === 'Restricted' && $n['classification'] !== 'Restricted') {
            $c = db()->prepare('UPDATE links SET revoked_at=? WHERE node_id=? AND revoked_at=0'); $c->execute([time(), $n['id']]);
            if ($c->rowCount()) audit('LINK_REVOKED', $c->rowCount() . ' public link(s) revoked: item classified Restricted', 'success', null, $n['id']);
        }
        ok(['item' => nodeOut(nodeRow($n['id']), true)]);
    }
    case 'nodes.legalHold': {
        requireCap('legalHold'); $n = loadNode($body['id'] ?? '', 1); $on = !empty($body['on']);
        $reason = trim(cleanStr($body['reason'] ?? '', 300)); if ($on && $reason === '') fail('Enter the reason or matter for the legal hold.');
        $ids = $n['type'] === 'folder' ? array_merge([$n['id']], descendants($n['id'])) : [$n['id']];
        $u = db()->prepare('UPDATE nodes SET legal_hold=? WHERE id=?'); foreach ($ids as $x) $u->execute([$on ? 1 : 0, $x]);
        audit($on ? 'LEGAL_HOLD_APPLIED' : 'LEGAL_HOLD_RELEASED', $n['name'] . ' (' . count($ids) . ' item(s))' . ($reason ? " — $reason" : ''), 'success', null, $n['id']);
        ok();
    }
    case 'nodes.favorite': {
        $n = loadNode($body['id'] ?? '');
        if (!empty($body['on'])) db()->prepare('INSERT OR IGNORE INTO favorites(user_id,node_id,created_at) VALUES(?,?,?)')->execute([$U['id'], $n['id'], time()]);
        else db()->prepare('DELETE FROM favorites WHERE user_id=? AND node_id=?')->execute([$U['id'], $n['id']]);
        ok();
    }
    case 'nodes.delete': {
        $names = []; $now = time();
        foreach (itemIds($body['ids'] ?? null) as $id) {
            $n = loadNode($id, 4);
            if ($n['parent_id'] === '' && $n['workspace_id'] !== '') fail('To delete a workspace, use 🗑 Delete on the workspace banner or the Workspaces page.');
            if ($b = governanceBlock($n)) fail("Cannot delete: $b");
            db()->prepare('UPDATE nodes SET deleted_at=?, deleted_by=?, deleted_root=1 WHERE id=?')->execute([$now, $U['name'], $n['id']]);
            if ($n['type'] === 'folder') { $u = db()->prepare('UPDATE nodes SET deleted_at=?, deleted_by=?, deleted_root=0 WHERE id=? AND deleted_at=0'); foreach (descendants($n['id']) as $d) $u->execute([$now, $U['name'], $d]); }
            audit('ITEM_DELETED', $n['name'] . ' → recycle bin', 'success', null, $n['id']); $names[] = $n['name'];
        }
        ok(['count' => count($names)]);
    }
    case 'nodes.move': {
        $target = cleanStr($body['targetId'] ?? '', 40); $copy = !empty($body['copy']); $n0 = 0;
        if ($target === '') { requireCap('upload'); $tOwner = $U['id']; $tWs = ''; }
        else { $t = loadNode($target, 3, 'Destination folder'); if ($t['type'] !== 'folder') fail('Choose a folder.'); $tOwner = $t['owner_id']; $tWs = $t['workspace_id']; }
        foreach (itemIds($body['ids'] ?? null) as $id) {
            $n = loadNode($id, $copy ? 1 : 4);
            if ($n['parent_id'] === '' && $n['workspace_id'] !== '' && !$copy) fail('A workspace root cannot be moved.');
            if ($n['type'] === 'folder' && ($target === $n['id'] || in_array($target, descendants($n['id']), true))) fail("Cannot move “{$n['name']}” into itself.");
            $owner = $target === '' ? $U['id'] : ($copy ? $U['id'] : $n['owner_id']);
            $name = uniqueName($target, $U['id'], $n['name'], $n['type'], $copy ? '' : $n['id']);
            if ($copy) { if ($n['type'] === 'file') copyFile($n, $target, $name, $owner, $tWs); else copyTree($n, $target, $name, $owner, $tWs); }
            else {
                db()->prepare('UPDATE nodes SET parent_id=?, name=?, owner_id=?, updated_at=?, updated_by=? WHERE id=?')->execute([$target, $name, $target === '' ? $U['id'] : $n['owner_id'], time(), $U['name'], $n['id']]);
                setWorkspaceDeep($n['id'], $tWs);
            }
            audit($copy ? 'ITEM_COPIED' : 'ITEM_MOVED', $n['name'] . ' → ' . ($target === '' ? 'My Files' : $t['name']), 'success', null, $n['id']); $n0++;
        }
        ok(['count' => $n0]);
    }

    /* ── Uploads (chunked; encrypted at rest; versioned) ── */
    case 'files.uploadInit': {
        requireCap('upload');
        $replaceId = cleanStr($body['replaceId'] ?? '', 40);
        $size = (int)($body['size'] ?? -1); $max = (int)$S['maxUploadMB'] * 1048576;
        if ($replaceId !== '') { $ex = loadNode($replaceId, 3); if ($ex['type'] !== 'file') fail('Not a document.'); if ($ex['legal_hold']) fail('This document is under legal hold and cannot be changed.'); $pid = $ex['parent_id']; $name = $ex['name']; $owner = $ex['owner_id']; }
        else {
            $pid = cleanStr($body['parentId'] ?? '', 40); $name = cleanName($body['name'] ?? '');
            if ($pid !== '') { $p = loadNode($pid, 3, 'Folder'); if ($p['type'] !== 'folder') fail('Not a folder.'); }
            $owner = $U['id'];
        }
        if ($size < 0) fail('Invalid file size.');
        if ($size > $max) fail("“{$name}” is larger than the {$S['maxUploadMB']} MB limit.");
        if (blockedExt($name)) { audit('UPLOAD_BLOCKED', "$name (blocked file type)", 'failure'); fail("“{$name}” is a blocked file type (executable or script)."); }
        if (usedBytes($U['id']) + $size > quotaBytes($U)) fail('You have reached your storage quota. Empty your recycle bin or ask an administrator for more space.');
        $mode = (string)($body['mode'] ?? '');
        if ($replaceId === '' && siblingExists($pid, $U['id'], $name, 'file')) {
            [$w, $a] = siblingSql($pid, $U['id']);
            $e = db()->prepare("SELECT id FROM nodes WHERE $w AND type='file' AND name=? COLLATE NOCASE AND deleted_at=0"); $e->execute(array_merge($a, [$name])); $exId = (string)$e->fetchColumn();
            if ($mode === 'replace') { $ex = loadNode($exId, 3); if ($ex['legal_hold']) fail("“{$name}” is under legal hold."); $replaceId = $exId; }
            elseif ($mode === 'keep') $name = uniqueName($pid, $U['id'], $name, 'file');
            else ok(['conflict' => true, 'name' => $name]);
        }
        $act = db()->prepare('SELECT COUNT(*) FROM uploads WHERE user_id=?'); $act->execute([$U['id']]);
        if ((int)$act->fetchColumn() >= 20) fail('Too many uploads in progress. Wait for them to finish.');
        $id = newId('u');
        db()->prepare('INSERT INTO uploads(id,user_id,parent_id,name,size,replace_id,created_at) VALUES(?,?,?,?,?,?,?)')->execute([$id, $U['id'], $pid, $name, $size, $replaceId, time()]);
        @file_put_contents(tmpDir() . "/$id.part", '');
        ok(['uploadId' => $id, 'chunkSize' => FSN_CHUNK, 'name' => $name]);
    }
    case 'files.uploadFinish': {
        $id = cleanStr($body['uploadId'] ?? '', 40);
        $s = db()->prepare('SELECT * FROM uploads WHERE id=? AND user_id=?'); $s->execute([$id, $U['id']]); $up = $s->fetch();
        if (!$up) fail('Upload not found or expired.', 404);
        $tmp = tmpDir() . "/$id.part";
        $cleanup = function () use ($id, $tmp) { @unlink($tmp); db()->prepare('DELETE FROM uploads WHERE id=?')->execute([$id]); };
        if (!is_file($tmp) || filesize($tmp) !== (int)$up['size'] || (int)$up['received'] !== (int)$up['size']) { $cleanup(); fail('The upload was incomplete. Try again.'); }
        if ($up['parent_id'] !== '') { $p = nodeRow($up['parent_id']); if (!$p || nodePerm($p) < 3) { $cleanup(); fail('The destination folder was deleted or your access changed.'); } }
        $sha = hash_file('sha256', $tmp); $ext = extOf($up['name']); $mime = 'application/octet-stream';
        if (function_exists('finfo_open')) { $fi = finfo_open(FILEINFO_MIME_TYPE); $m = $fi ? finfo_file($fi, $tmp) : false; if ($m) $mime = substr((string)$m, 0, 100); }
        $text = extractText($tmp, $ext); $pii = settings()['autoClassify'] && $text !== '' && detectPii($text);
        $key = newStorageKey();
        try { encryptFileTo($tmp, storagePath($key)); } catch (Throwable $e) { $cleanup(); @unlink(storagePath($key)); throw $e; }
        $cleanup(); $now = time(); $textEnc = $text !== '' ? encryptStr($text) : '';
        if ($up['replace_id'] !== '' && ($old = nodeRow($up['replace_id'])) && nodePerm($old) >= 3) {
            archiveVersion($old);
            db()->prepare("UPDATE nodes SET storage=?, size=?, sha256=?, mime=?, ext=?, text_enc=?, pii=CASE WHEN ? THEN 1 ELSE pii END, classification=CASE WHEN ? THEN 'Restricted' ELSE classification END, version=version+1, updated_at=?, updated_by=? WHERE id=?")
                ->execute([$key, $up['size'], $sha, $mime, $ext, $textEnc, $pii ? 1 : 0, $pii ? 1 : 0, $now, $U['name'], $old['id']]);
            audit('FILE_NEW_VERSION', $old['name'] . ' v' . ((int)$old['version'] + 1) . ' (sha256 ' . substr($sha, 0, 16) . '…)' . ($pii ? ' — personal data detected, classified Restricted' : ''), 'success', null, $old['id']);
            if ($old['owner_id'] !== $U['id']) notifyUser($old['owner_id'], "{$U['name']} uploaded a new version of “{$old['name']}”", 'node:' . $old['id']);
            touchRecent($old['id']);
            ok(['item' => nodeOut(nodeRow($old['id']))]);
        }
        $parent = $up['parent_id'] !== '' ? nodeRow($up['parent_id']) : null;
        $name = uniqueName($up['parent_id'], $U['id'], $up['name'], 'file'); $fid = newId('d');
        $cls = $pii ? 'Restricted' : ($parent && in_array($parent['classification'], ['Confidential', 'Restricted'], true) ? $parent['classification'] : 'Internal');
        db()->prepare('INSERT INTO nodes(id,parent_id,type,name,ext,mime,size,sha256,storage,owner_id,workspace_id,classification,pii,text_enc,created_at,created_by,updated_at,updated_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
            ->execute([$fid, $up['parent_id'], 'file', $name, $ext, $mime, $up['size'], $sha, $key, $U['id'], $parent['workspace_id'] ?? '', $cls, $pii ? 1 : 0, $textEnc, $now, $U['name'], $now, $U['name']]);
        audit('FILE_UPLOADED', "$name (" . number_format((int)$up['size']) . ' bytes, sha256 ' . substr($sha, 0, 16) . '…)' . ($pii ? ' — personal data detected, classified Restricted' : ''), 'success', null, $fid);
        if ($parent && $parent['owner_id'] !== $U['id']) notifyUser($parent['owner_id'], "{$U['name']} added “{$name}” to “{$parent['name']}”", 'node:' . $parent['id']);
        touchRecent($fid);
        ok(['item' => nodeOut(nodeRow($fid)), 'pii' => $pii]);
    }
    case 'files.uploadAbort': {
        $id = cleanStr($body['uploadId'] ?? '', 40);
        $s = db()->prepare('DELETE FROM uploads WHERE id=? AND user_id=?'); $s->execute([$id, $U['id']]); if ($s->rowCount()) @unlink(tmpDir() . "/$id.part");
        ok();
    }
    case 'files.createText': {   // new blank document (text / markdown / csv) created in the browser
        requireCap('upload');
        $pid = cleanStr($body['parentId'] ?? '', 40); $name = cleanName($body['name'] ?? '');
        if (!in_array(extOf($name), ['txt', 'md', 'csv'], true)) fail('Use a .txt, .md, or .csv name.');
        if ($pid !== '') { $p = loadNode($pid, 3, 'Folder'); if ($p['type'] !== 'folder') fail('Not a folder.'); }
        $name = uniqueName($pid, $U['id'], $name, 'file');
        $content = cleanStr($body['content'] ?? '', 1048576, true);
        $tmp = tmpDir() . '/new_' . bin2hex(random_bytes(8)); file_put_contents($tmp, $content);
        $key = newStorageKey(); encryptFileTo($tmp, storagePath($key)); $sha = hash_file('sha256', $tmp); @unlink($tmp);
        $fid = newId('d'); $now = time(); $parent = $pid !== '' ? nodeRow($pid) : null; $pii = settings()['autoClassify'] && detectPii($content);
        db()->prepare('INSERT INTO nodes(id,parent_id,type,name,ext,mime,size,sha256,storage,owner_id,workspace_id,classification,pii,text_enc,created_at,created_by,updated_at,updated_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
            ->execute([$fid, $pid, 'file', $name, extOf($name), 'text/plain', strlen($content), $sha, $key, $U['id'], $parent['workspace_id'] ?? '', $pii ? 'Restricted' : 'Internal', $pii ? 1 : 0, $content !== '' ? encryptStr($content) : '', $now, $U['name'], $now, $U['name']]);
        audit('FILE_CREATED', $name, 'success', null, $fid);
        ok(['item' => nodeOut(nodeRow($fid))]);
    }
    case 'files.readText': {
        $n = loadNode($body['id'] ?? ''); if ($n['type'] !== 'file' || !in_array($n['ext'], ['txt', 'md', 'csv', 'log', 'json', 'xml'], true)) fail('Only text documents open in the editor.');
        if ($n['size'] > 1048576) fail('This document is too large for the browser editor. Download it instead.');
        audit('FILE_VIEWED', $n['name'] . ' (text editor)', 'success', null, $n['id']); touchRecent($n['id']);
        ok(['content' => decryptFileToString(storagePath($n['storage'])), 'version' => (int)$n['version'], 'canEdit' => nodePerm($n) >= 3 && !$n['legal_hold']]);
    }
    case 'files.saveText': {
        $n = loadNode($body['id'] ?? '', 3); if ($n['legal_hold']) fail('This document is under legal hold.');
        if ((int)($body['baseVersion'] ?? 0) !== (int)$n['version'] && empty($body['force'])) ok(['conflict' => true, 'updatedBy' => $n['updated_by'], 'version' => (int)$n['version']]);
        $content = cleanStr($body['content'] ?? '', 1048576, true);
        $tmp = tmpDir() . '/edit_' . bin2hex(random_bytes(8)); file_put_contents($tmp, $content);
        $key = newStorageKey(); encryptFileTo($tmp, storagePath($key)); $sha = hash_file('sha256', $tmp); @unlink($tmp);
        archiveVersion($n); $pii = settings()['autoClassify'] && detectPii($content);
        db()->prepare("UPDATE nodes SET storage=?, size=?, sha256=?, text_enc=?, pii=CASE WHEN ? THEN 1 ELSE pii END, classification=CASE WHEN ? THEN 'Restricted' ELSE classification END, version=version+1, updated_at=?, updated_by=? WHERE id=?")
            ->execute([$key, strlen($content), $sha, $content !== '' ? encryptStr($content) : '', $pii ? 1 : 0, $pii ? 1 : 0, time(), $U['name'], $n['id']]);
        audit('FILE_EDITED', $n['name'] . ' v' . ((int)$n['version'] + 1), 'success', null, $n['id']);
        ok(['version' => (int)$n['version'] + 1]);
    }
    case 'files.zipPrepare': {
        if (!class_exists('ZipArchive')) fail('ZIP downloads are not available on this server (PHP zip extension missing).');
        $ids = itemIds($body['ids'] ?? null); $tok = bin2hex(random_bytes(16)); $zipPath = tmpDir() . "/zip_$tok.zip";
        $zip = new ZipArchive(); if ($zip->open($zipPath, ZipArchive::CREATE | ZipArchive::OVERWRITE) !== true) fail('Could not create the ZIP file.', 500);
        $temps = []; $count = 0; $bytes = 0;
        $addFile = function (array $f, string $prefix) use ($zip, &$temps, &$count, &$bytes) {
            $bytes += (int)$f['size']; if ($bytes > 2048 * 1048576) fail('Selection is larger than 2 GB. Download smaller groups.');
            $t = tmpDir() . '/zip_part_' . bin2hex(random_bytes(8)); $h = fopen($t, 'xb');
            decryptFileStream(storagePath($f['storage']), function (string $c) use ($h): void { fwrite($h, $c); });
            fclose($h); $temps[] = $t; $zip->addFile($t, $prefix . $f['name']); $count++;
        };
        $addFolder = function (array $folder, string $prefix) use (&$addFolder, $addFile, $zip) {
            $p = $prefix . $folder['name'] . '/'; $zip->addEmptyDir(rtrim($p, '/'));
            $s = db()->prepare('SELECT * FROM nodes WHERE parent_id=? AND deleted_at=0'); $s->execute([$folder['id']]);
            foreach ($s->fetchAll() as $c) { if ($c['type'] === 'file') $addFile($c, $p); else $addFolder($c, $p); }
        };
        try { foreach ($ids as $id) { $n = loadNode($id); if ($n['type'] === 'file') $addFile($n, ''); else $addFolder($n, ''); } $zip->close(); }
        finally { foreach ($temps as $t) @unlink($t); }
        $_SESSION['zips'][$tok] = ['uid' => $U['id'], 'name' => 'FileShareNow_' . gmdate('Ymd_His') . '.zip'];
        audit('FILES_ZIPPED', "$count document(s)"); ok(['token' => $tok, 'count' => $count]);
    }

    /* ── Versions ── */
    case 'versions.list': {
        $n = loadNode($body['id'] ?? ''); if ($n['type'] !== 'file') fail('Not a document.');
        $s = db()->prepare('SELECT id,version,size,sha256,updated_at,updated_by FROM versions WHERE node_id=? ORDER BY version DESC'); $s->execute([$n['id']]);
        ok(['current' => ['version' => (int)$n['version'], 'size' => (int)$n['size'], 'sha256' => $n['sha256'], 'updatedAt' => iso((int)$n['updated_at']), 'updatedBy' => $n['updated_by']],
            'versions' => array_map(fn($r) => ['id' => (int)$r['id'], 'version' => (int)$r['version'], 'size' => (int)$r['size'], 'sha256' => $r['sha256'], 'updatedAt' => iso((int)$r['updated_at']), 'updatedBy' => $r['updated_by']], $s->fetchAll())]);
    }
    case 'versions.restore': {
        $s = db()->prepare('SELECT * FROM versions WHERE id=?'); $s->execute([(int)($body['versionId'] ?? 0)]); $v = $s->fetch(); if (!$v) fail('Version not found.', 404);
        $n = loadNode($v['node_id'], 3); if ($n['legal_hold']) fail('This document is under legal hold.');
        $key = newStorageKey(); if (!@copy(storagePath($v['storage']), storagePath($key))) fail('Could not restore the version.', 500);
        archiveVersion($n);
        $text = ''; try { $t = tmpDir() . '/rv_' . bin2hex(random_bytes(6)); file_put_contents($t, decryptFileToString(storagePath($key))); $text = extractText($t, $v['ext']); @unlink($t); } catch (Throwable) {}
        db()->prepare('UPDATE nodes SET storage=?, size=?, sha256=?, mime=?, text_enc=?, version=version+1, updated_at=?, updated_by=? WHERE id=?')->execute([$key, $v['size'], $v['sha256'], $v['mime'], $text !== '' ? encryptStr($text) : '', time(), $U['name'], $n['id']]);
        audit('FILE_VERSION_RESTORED', "{$n['name']} v{$v['version']} restored as v" . ((int)$n['version'] + 1), 'success', null, $n['id']);
        ok(['version' => (int)$n['version'] + 1]);
    }
    case 'versions.delete': {
        $s = db()->prepare('SELECT * FROM versions WHERE id=?'); $s->execute([(int)($body['versionId'] ?? 0)]); $v = $s->fetch(); if (!$v) fail('Version not found.', 404);
        $n = loadNode($v['node_id'], 4); if ($b = governanceBlock($n)) fail("Cannot delete: $b");
        try { @unlink(storagePath($v['storage'])); } catch (Throwable) {}
        db()->prepare('DELETE FROM versions WHERE id=?')->execute([$v['id']]); audit('FILE_VERSION_DELETED', "{$n['name']} v{$v['version']}", 'success', null, $n['id']); ok();
    }

    /* ── Sharing with people (internal) ── */
    case 'share.list': {
        $n = loadNode($body['id'] ?? '');
        $s = db()->prepare('SELECT s.*, u.name, u.username, u.role, u.disabled FROM shares s JOIN users u ON u.id=s.user_id WHERE s.node_id=? ORDER BY u.name COLLATE NOCASE'); $s->execute([$n['id']]);
        $direct = array_map(fn($r) => ['userId' => $r['user_id'], 'name' => $r['name'], 'username' => $r['username'], 'role' => $r['role'], 'perm' => (int)$r['perm'], 'cap' => ROLE_MAX[$r['role']] ?? 1, 'disabled' => (bool)$r['disabled'], 'sharedAt' => iso((int)$r['created_at'])], $s->fetchAll());
        $inherited = []; $cur = $n; $g = 0;
        while ($cur['parent_id'] !== '' && $g++ < 64 && ($cur = nodeRow($cur['parent_id'], true))) {
            $q = db()->prepare('SELECT s.perm, u.name FROM shares s JOIN users u ON u.id=s.user_id WHERE s.node_id=?'); $q->execute([$cur['id']]);
            foreach ($q->fetchAll() as $r) $inherited[] = ['name' => $r['name'], 'perm' => (int)$r['perm'], 'from' => $cur['name']];
        }
        $users = nodePerm($n) >= 4 ? db()->query("SELECT id,name,username,role FROM users WHERE disabled=0 ORDER BY name COLLATE NOCASE")->fetchAll() : [];
        $links = nodePerm($n) >= 4 ? (function () use ($n) { $l = db()->prepare('SELECT * FROM links WHERE node_id=? ORDER BY created_at DESC'); $l->execute([$n['id']]); return array_map('linkOut', $l->fetchAll()); })() : [];
        ok(['owner' => userName($n['owner_id']), 'ownerId' => $n['owner_id'], 'direct' => $direct, 'inherited' => $inherited, 'users' => $users, 'links' => $links, 'perm' => nodePerm($n),
            'classification' => $n['classification'], 'externalAllowed' => (bool)$S['externalSharing'] && can('shareExternal') && $n['classification'] !== 'Restricted']);
    }
    case 'share.set': {
        $n = loadNode($body['id'] ?? '', 4); $perm = (int)($body['perm'] ?? 0); if (!isset(PERMS[$perm])) fail('Choose a permission.');
        $t = fetchUser(cleanStr($body['userId'] ?? '', 40)); if (!$t || $t['disabled']) fail('User not found.', 404);
        if ($t['id'] === $n['owner_id']) fail('That person already owns this item.');
        db()->prepare('INSERT INTO shares(node_id,user_id,perm,created_at,created_by) VALUES(?,?,?,?,?) ON CONFLICT(node_id,user_id) DO UPDATE SET perm=excluded.perm')->execute([$n['id'], $t['id'], $perm, time(), $U['id']]);
        audit('SHARE_GRANTED', "{$n['name']} → {$t['username']} as " . PERMS[$perm] . ($perm > ROLE_MAX[$t['role']] ? ' (limited to ' . PERMS[ROLE_MAX[$t['role']]] . ' by account role)' : ''), 'success', null, $n['id']);
        $msg = trim(cleanStr($body['message'] ?? '', 300));
        notifyUser($t['id'], "{$U['name']} shared “{$n['name']}” with you (" . PERMS[$perm] . ')' . ($msg ? ": $msg" : ''), 'node:' . $n['id']);
        ok();
    }
    case 'share.remove': {
        $n = loadNode($body['id'] ?? '', 4); $uid = cleanStr($body['userId'] ?? '', 40);
        db()->prepare('DELETE FROM shares WHERE node_id=? AND user_id=?')->execute([$n['id'], $uid]);
        audit('SHARE_REMOVED', $n['name'] . ' — ' . userName($uid), 'success', null, $n['id']); ok();
    }

    /* ── Public links (external sharing) ── */
    case 'links.create': {
        $n = loadNode($body['id'] ?? '', 4);
        if (!$S['externalSharing']) fail('External sharing is turned off by your administrator.');
        requireCap('shareExternal');
        if ($n['classification'] === 'Restricted') fail('Restricted items cannot be shared with a public link.');
        $pw = (string)($body['password'] ?? '');
        if (($S['linkRequirePassword'] || $n['classification'] === 'Confidential') && $pw === '') fail($n['classification'] === 'Confidential' ? 'Confidential items need a password on public links.' : 'Your administrator requires a password on public links.');
        if ($pw !== '' && mb_strlen($pw) < 8) fail('Link passwords must be at least 8 characters.');
        $days = (int)($body['days'] ?? $S['linkMaxDays']); if ($days < 1 || $days > (int)$S['linkMaxDays']) fail("Links can last 1 to {$S['linkMaxDays']} days.");
        $max = max(0, min(100000, (int)($body['maxDownloads'] ?? 0)));
        $tok = rtrim(strtr(base64_encode(random_bytes(24)), '+/', '-_'), '='); $id = newId('l'); $now = time();
        db()->prepare('INSERT INTO links(id,node_id,token_hash,token_enc,allow_download,pw_hash,expires_at,max_downloads,note,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)')
            ->execute([$id, $n['id'], hash('sha256', $tok), encryptStr($tok), empty($body['viewOnly']) ? 1 : 0, $pw !== '' ? hashPassword($pw) : '', $now + $days * 86400, $max, trim(cleanStr($body['note'] ?? '', 200)), $U['id'], $now]);
        audit('LINK_CREATED', "{$n['name']}: expires in $days day(s)" . ($pw !== '' ? ', password' : '') . ($max ? ", max $max downloads" : '') . (empty($body['viewOnly']) ? '' : ', view only'), 'success', null, $n['id']);
        $s = db()->prepare('SELECT * FROM links WHERE id=?'); $s->execute([$id]);
        ok(['link' => linkOut($s->fetch())]);
    }
    case 'links.revoke': {
        $s = db()->prepare('SELECT * FROM links WHERE id=?'); $s->execute([cleanStr($body['linkId'] ?? '', 40)]); $l = $s->fetch(); if (!$l) fail('Link not found.', 404);
        $n = nodeRow($l['node_id'], true); if (!$n || nodePerm($n) < 4) fail('Link not found.', 404);
        db()->prepare('UPDATE links SET revoked_at=? WHERE id=?')->execute([time(), $l['id']]); audit('LINK_REVOKED', $n['name'], 'success', null, $n['id']); ok();
    }

    /* ── Comments ── */
    case 'comments.list': {
        $n = loadNode($body['id'] ?? '');
        $s = db()->prepare('SELECT * FROM comments WHERE node_id=? ORDER BY created_at'); $s->execute([$n['id']]);
        ok(['comments' => array_map(fn($c) => ['id' => $c['id'], 'body' => $c['body'], 'author' => userName($c['user_id']), 'mine' => $c['user_id'] === $U['id'], 'createdAt' => iso((int)$c['created_at'])], $s->fetchAll()), 'canComment' => nodePerm($n) >= 2]);
    }
    case 'comments.add': {
        $n = loadNode($body['id'] ?? '', 2); $b = trim(cleanStr($body['body'] ?? '', 4000, true)); if ($b === '') fail('Write a comment first.');
        db()->prepare('INSERT INTO comments(id,node_id,user_id,body,created_at) VALUES(?,?,?,?,?)')->execute([newId('c'), $n['id'], $U['id'], $b, time()]);
        audit('COMMENT_ADDED', $n['name'], 'success', null, $n['id']);
        notifyUser($n['owner_id'], "{$U['name']} commented on “{$n['name']}”: " . mb_substr($b, 0, 120), 'node:' . $n['id']);
        if (preg_match_all('/@([a-z0-9._-]{3,40})/i', $b, $m)) foreach (array_unique($m[1]) as $un) { $t = fetchUserByName($un); if ($t && !$t['disabled'] && permFor($t, $n) >= 1) notifyUser($t['id'], "{$U['name']} mentioned you on “{$n['name']}”", 'node:' . $n['id']); }
        ok();
    }
    case 'comments.delete': {
        $s = db()->prepare('SELECT * FROM comments WHERE id=?'); $s->execute([cleanStr($body['commentId'] ?? '', 40)]); $c = $s->fetch(); if (!$c) fail('Comment not found.', 404);
        $n = loadNode($c['node_id']); if ($c['user_id'] !== $U['id'] && nodePerm($n) < 4) fail('You can delete only your own comments.', 403);
        db()->prepare('DELETE FROM comments WHERE id=?')->execute([$c['id']]); audit('COMMENT_DELETED', $n['name'], 'success', null, $n['id']); ok();
    }

    /* ── Views: shared, favorites, recent, recycle bin, search, dashboard ── */
    case 'views.shared': {
        $s = db()->prepare('SELECT n.*, s.perm AS share_perm, s.created_by AS sharer, s.created_at AS shared_at FROM shares s JOIN nodes n ON n.id=s.node_id WHERE s.user_id=? AND n.deleted_at=0 ORDER BY s.created_at DESC'); $s->execute([$U['id']]);
        $with = []; foreach ($s->fetchAll() as $r) $with[] = nodeOut($r) + ['sharedBy' => userName($r['sharer']), 'sharedAt' => iso((int)$r['shared_at'])];
        $b = db()->prepare('SELECT DISTINCT n.* FROM nodes n WHERE n.deleted_at=0 AND n.owner_id=? AND (EXISTS (SELECT 1 FROM shares x WHERE x.node_id=n.id) OR EXISTS (SELECT 1 FROM links l WHERE l.node_id=n.id AND l.revoked_at=0 AND l.expires_at>?)) ORDER BY n.updated_at DESC LIMIT 300');
        $b->execute([$U['id'], time()]);
        ok(['withMe' => $with, 'byMe' => array_map('nodeOut', $b->fetchAll())]);
    }
    case 'views.favorites': {
        $s = db()->prepare('SELECT n.* FROM favorites f JOIN nodes n ON n.id=f.node_id WHERE f.user_id=? AND n.deleted_at=0 ORDER BY f.created_at DESC'); $s->execute([$U['id']]);
        ok(['items' => array_map('nodeOut', array_values(array_filter($s->fetchAll(), fn($r) => nodePerm($r) >= 1)))]);
    }
    case 'views.recent': {
        $s = db()->prepare('SELECT n.*, r.ts AS opened FROM recent r JOIN nodes n ON n.id=r.node_id WHERE r.user_id=? AND n.deleted_at=0 ORDER BY r.ts DESC LIMIT 60'); $s->execute([$U['id']]);
        ok(['items' => array_map(fn($r) => nodeOut($r) + ['openedAt' => iso((int)$r['opened'])], array_values(array_filter($s->fetchAll(), fn($r) => nodePerm($r) >= 1)))]);
    }
    case 'recycle.list': {
        $all = $U['role'] === 'admin' && !empty($body['all']);
        $s = $all ? db()->query('SELECT * FROM nodes WHERE deleted_at>0 AND deleted_root=1 ORDER BY deleted_at DESC LIMIT 1000')
                  : (function () use ($U) { $q = db()->prepare('SELECT * FROM nodes WHERE deleted_at>0 AND deleted_root=1 AND (owner_id=? OR deleted_by=?) ORDER BY deleted_at DESC LIMIT 1000'); $q->execute([$U['id'], $U['name']]); return $q; })();
        $out = [];
        foreach ($s->fetchAll() as $r) {
            $p = $r['parent_id'] !== '' ? nodeRow($r['parent_id'], true) : null;
            $out[] = ['id' => $r['id'], 'type' => $r['type'], 'name' => $r['name'], 'ext' => $r['ext'], 'size' => (int)$r['size'], 'location' => $p ? $p['name'] : ($r['workspace_id'] ? 'Workspace' : 'My Files'),
                'owner' => userName($r['owner_id']), 'deletedAt' => iso((int)$r['deleted_at']), 'deletedBy' => $r['deleted_by'], 'legalHold' => (bool)$r['legal_hold']];
        }
        ok(['items' => $out, 'retentionDays' => (int)$S['recycleDays']]);
    }
    case 'recycle.restore': {
        $n0 = 0;
        foreach (itemIds($body['ids'] ?? null) as $id) {
            $r = nodeRow($id, true); if (!$r || !(int)$r['deleted_at'] || !$r['deleted_root']) continue;
            if ($U['role'] !== 'admin' && $r['owner_id'] !== $U['id'] && $r['deleted_by'] !== $U['name']) continue;
            $stamp = (int)$r['deleted_at']; $parent = $r['parent_id']; $owner = $r['owner_id']; $ws = $r['workspace_id'];
            if ($parent !== '') { $p = nodeRow($parent); if (!$p) { $parent = ''; $owner = $r['owner_id']; $ws = ''; } }
            $name = uniqueName($parent, $owner, $r['name'], $r['type'], $r['id']);
            $desc = $r['type'] === 'folder' ? descendants($r['id'], $stamp) : [];
            db()->prepare("UPDATE nodes SET deleted_at=0, deleted_by='', deleted_root=0, parent_id=?, name=?, workspace_id=? WHERE id=?")->execute([$parent, $name, $ws, $r['id']]);
            $u = db()->prepare("UPDATE nodes SET deleted_at=0, deleted_by='' WHERE id=?"); foreach ($desc as $d) $u->execute([$d]);
            if ($r['type'] === 'folder') setWorkspaceDeep($r['id'], $ws);
            $wq = db()->prepare('SELECT * FROM workspaces WHERE root_id=? AND deleted_at>0'); $wq->execute([$r['id']]);
            if ($wr = $wq->fetch()) {   // a deleted workspace: reactivate it (renaming if an active workspace now uses the name)
                $wn = $wr['name']; $dup = db()->prepare('SELECT 1 FROM workspaces WHERE name=? COLLATE NOCASE AND deleted_at=0 AND id<>?');
                for ($i = 1; $dup->execute([$wn, $wr['id']]) && $dup->fetchColumn(); $i++) $wn = $wr['name'] . ($i === 1 ? ' (restored)' : " (restored $i)");
                db()->prepare('UPDATE workspaces SET deleted_at=0, name=?, updated_at=? WHERE id=?')->execute([$wn, time(), $wr['id']]);
                db()->prepare('UPDATE nodes SET name=? WHERE id=?')->execute([$wn, $r['id']]); $name = $wn;
                audit('WORKSPACE_RESTORED', $wn, 'success', null, $r['id']);
            }
            audit('ITEM_RESTORED', $name, 'success', null, $r['id']); $n0++;
        }
        ok(['count' => $n0]);
    }
    case 'recycle.purge': {
        $n0 = 0;
        foreach (itemIds($body['ids'] ?? null) as $id) {
            $r = nodeRow($id, true); if (!$r || !(int)$r['deleted_at'] || !$r['deleted_root']) continue;
            if ($U['role'] !== 'admin' && $r['owner_id'] !== $U['id']) fail("Only the owner or an administrator can permanently delete “{$r['name']}”.", 403);
            if ($r['legal_hold']) fail("“{$r['name']}” is under legal hold.");
            $blk = 0; foreach (array_merge([$r['id']], $r['type'] === 'folder' ? descendants($r['id'], (int)$r['deleted_at']) : []) as $x) { $xr = nodeRow($x, true); if ($xr && ($xr['legal_hold'] || $xr['retain_until'] > time())) $blk = 1; }
            if ($blk) fail("“{$r['name']}” contains items under legal hold or retention.");
            purgeTree($r); audit('ITEM_PURGED', $r['name'] . ' permanently deleted', 'success', null, $r['id']); $n0++;
        }
        ok(['count' => $n0]);
    }
    case 'search': {
        $q = trim(cleanStr($body['q'] ?? '', 100)); $content = !empty($body['content']);
        $type = (string)($body['type'] ?? ''); $cls = (string)($body['classification'] ?? '');
        if (mb_strlen($q) < 2 && $type === '' && $cls === '') fail('Enter at least 2 characters.');
        $like = '%' . addcslashes($q, '%_\\') . '%'; $hits = []; $seen = [];
        $where = 'deleted_at=0'; $args = [];
        if ($q !== '') { $where .= " AND (name LIKE ? ESCAPE '\\' OR tags LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\' OR doc_type LIKE ? ESCAPE '\\')"; array_push($args, $like, $like, $like, $like); }
        if ($type === 'folder' || $type === 'file') { $where .= ' AND type=?'; $args[] = $type; }
        elseif ($type !== '') { $where .= ' AND ext=?'; $args[] = preg_replace('/[^a-z0-9]/', '', strtolower($type)); }
        if (in_array($cls, CLASSIFICATIONS, true)) { $where .= ' AND classification=?'; $args[] = $cls; }
        $s = db()->prepare("SELECT * FROM nodes WHERE $where ORDER BY updated_at DESC LIMIT 1000"); $s->execute($args);
        foreach ($s->fetchAll() as $r) { if (nodePerm($r) < 1) continue; $seen[$r['id']] = 1; $hits[] = nodeOut($r) + ['location' => locationLabel($r), 'match' => 'name']; if (count($hits) >= 200) break; }
        if ($content && mb_strlen($q) >= 3) {
            $s = db()->prepare("SELECT * FROM nodes WHERE deleted_at=0 AND type='file' AND text_enc<>'' ORDER BY updated_at DESC LIMIT 2000"); $s->execute();
            foreach ($s->fetchAll() as $r) {
                if (isset($seen[$r['id']]) || nodePerm($r) < 1) continue;
                $t = nodeText($r); $pos = mb_stripos($t, $q); if ($pos === false) continue;
                $snip = mb_substr($t, max(0, $pos - 70), 200);
                $hits[] = nodeOut($r) + ['location' => locationLabel($r), 'match' => 'content', 'snippet' => trim(preg_replace('/\s+/', ' ', $snip))];
                if (count($hits) >= 250) break;
            }
        }
        audit('SEARCH', ($content ? 'content+metadata' : 'metadata') . ': ' . $q . ' (' . count($hits) . ' results)');
        ok(['hits' => $hits]);
    }
    case 'dashboard': {
        $own = db()->prepare("SELECT COUNT(*) FROM nodes WHERE owner_id=? AND type='file' AND deleted_at=0"); $own->execute([$U['id']]);
        $sh = db()->prepare('SELECT COUNT(*) FROM shares WHERE user_id=?'); $sh->execute([$U['id']]);
        $byMe = db()->prepare("SELECT COUNT(DISTINCT node_id) FROM (SELECT node_id FROM shares WHERE created_by=? UNION SELECT node_id FROM links WHERE created_by=? AND revoked_at=0 AND expires_at>?)"); $byMe->execute([$U['id'], $U['id'], time()]);
        $collab = db()->prepare("SELECT COUNT(DISTINCT u) FROM (SELECT s.user_id u FROM shares s JOIN nodes n ON n.id=s.node_id WHERE n.owner_id=? UNION SELECT n.owner_id u FROM shares s JOIN nodes n ON n.id=s.node_id WHERE s.user_id=?)"); $collab->execute([$U['id'], $U['id']]);
        $tasks = db()->prepare("SELECT COUNT(*) FROM tasks WHERE assignee_id=? AND status='pending'"); $tasks->execute([$U['id']]);
        $wfs = db()->prepare("SELECT status, COUNT(*) c FROM workflows WHERE created_by=? GROUP BY status"); $wfs->execute([$U['id']]);
        $act = []; $a = db()->query("SELECT ts,username,event,detail,node_id FROM audit WHERE node_id<>'' AND outcome='success' AND event NOT IN ('ITEM_OPENED','FILE_VIEWED','ASSISTANT_SUMMARY','ASSISTANT_COMPARE') ORDER BY id DESC LIMIT 400")->fetchAll();
        foreach ($a as $r) { $n = nodeRow($r['node_id']); if (!$n || nodePerm($n) < 1) continue; $act[] = ['ts' => $r['ts'], 'user' => $r['username'], 'event' => $r['event'], 'detail' => $r['detail'], 'nodeId' => $r['node_id'], 'nodeType' => $n['type']]; if (count($act) >= 15) break; }
        $wsCount = 0; foreach (db()->query('SELECT root_id FROM workspaces WHERE deleted_at=0')->fetchAll(PDO::FETCH_COLUMN) as $root) { if (nodePerm(nodeRow($root)) >= 1) $wsCount++; }
        $rec = db()->prepare('SELECT n.*, r.ts AS opened FROM recent r JOIN nodes n ON n.id=r.node_id WHERE r.user_id=? AND n.deleted_at=0 ORDER BY r.ts DESC LIMIT 8'); $rec->execute([$U['id']]);
        $notes = db()->prepare('SELECT id,text,link,ts,seen FROM notifications WHERE user_id=? ORDER BY id DESC LIMIT 6'); $notes->execute([$U['id']]);
        try { credReminders(); } catch (Throwable $e) { error_log('[FSN] credential reminders: ' . $e->getMessage()); }
        $upcoming = array_merge(asgUpcoming(14, 8), bookUpcoming(14, 8), credUpcoming(8));
        usort($upcoming, fn($a, $b) => strcmp($a['dueDate'] . $a['dueTime'], $b['dueDate'] . $b['dueTime'])); $upcoming = array_slice($upcoming, 0, 10);
        ok(['myFiles' => (int)$own->fetchColumn(), 'sharedWithMe' => (int)$sh->fetchColumn(), 'sharedByMe' => (int)$byMe->fetchColumn(), 'collaborators' => (int)$collab->fetchColumn(),
            'pendingTasks' => (int)$tasks->fetchColumn(), 'workspaces' => $wsCount, 'myWorkflows' => $wfs->fetchAll(PDO::FETCH_KEY_PAIR),
            'usedBytes' => usedBytes($U['id']), 'quotaBytes' => quotaBytes($U), 'activity' => $act, 'assignments' => $upcoming,
            'recent' => array_map(fn($r) => nodeOut($r) + ['openedAt' => iso((int)$r['opened'])], array_filter($rec->fetchAll(), fn($r) => nodePerm($r) >= 1)),
            'notifications' => array_map(fn($n) => ['id' => (int)$n['id'], 'text' => $n['text'], 'link' => $n['link'], 'ts' => iso((int)$n['ts']), 'seen' => (bool)$n['seen']], $notes->fetchAll())]);
    }
    case 'activity.node': {
        $n = loadNode($body['id'] ?? '');
        $s = db()->prepare('SELECT ts,username,event,outcome,detail FROM audit WHERE node_id=? ORDER BY id DESC LIMIT 200'); $s->execute([$n['id']]);
        ok(['rows' => $s->fetchAll()]);
    }
    case 'notifications.list': {
        $s = db()->prepare('SELECT id,text,link,ts,seen FROM notifications WHERE user_id=? ORDER BY id DESC LIMIT 50'); $s->execute([$U['id']]);
        $rows = $s->fetchAll(); db()->prepare('UPDATE notifications SET seen=1 WHERE user_id=?')->execute([$U['id']]);
        ok(['items' => array_map(fn($n) => ['id' => (int)$n['id'], 'text' => $n['text'], 'link' => $n['link'], 'ts' => iso((int)$n['ts']), 'seen' => (bool)$n['seen']], $rows)]);
    }
    case 'directory.users': {   // people picker for sharing / workflows
        ok(['users' => db()->query('SELECT id,name,username,role,title FROM users WHERE disabled=0 ORDER BY name COLLATE NOCASE')->fetchAll()]);
    }

    /* ── Business workspaces ── */
    case 'ws.list': {
        $out = [];
        foreach (db()->query('SELECT * FROM workspaces WHERE deleted_at=0 ORDER BY name COLLATE NOCASE')->fetchAll() as $w) { $r = nodeRow($w['root_id']); if ($r && nodePerm($r) >= 1) $out[] = wsOut($w); }
        ok(['items' => $out]);
    }
    case 'ws.create': {
        requireCap('createWorkspace');
        $sc = (string)($body['scenario'] ?? ''); if (!isset(SCENARIOS[$sc])) fail('Choose a business scenario.');
        $name = cleanName($body['name'] ?? '');
        $d = db()->prepare("SELECT 1 FROM workspaces WHERE name=? COLLATE NOCASE AND deleted_at=0"); $d->execute([$name]); if ($d->fetchColumn()) fail('A workspace with that name already exists.');
        $id = newId('w'); $now = time();
        $root = createFolder('', $name, $U['id'], $id);
        db()->prepare('INSERT INTO workspaces(id,name,scenario,reference,description,status,root_id,owner_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)')
            ->execute([$id, $name, $sc, trim(cleanStr($body['reference'] ?? '', 120)), trim(cleanStr($body['description'] ?? '', 2000, true)), 'Active', $root, $U['id'], $now, $now]);
        seedTree($root, SCENARIOS[$sc]['folders'], $U['id'], $id);
        if ((SCENARIOS[$sc]['tracker'] ?? '') === 'book') bookSeed($id, $U['id']);
        $cls = in_array($body['classification'] ?? '', CLASSIFICATIONS, true) ? $body['classification'] : 'Internal';
        db()->prepare('UPDATE nodes SET classification=? WHERE workspace_id=?')->execute([$cls, $id]);
        foreach ((array)($body['members'] ?? []) as $m) {
            if (!is_array($m)) continue; $t = fetchUser(cleanStr($m['userId'] ?? '', 40)); $p = (int)($m['perm'] ?? 0);
            if ($t && !$t['disabled'] && isset(PERMS[$p]) && $t['id'] !== $U['id']) { db()->prepare('INSERT OR REPLACE INTO shares(node_id,user_id,perm,created_at,created_by) VALUES(?,?,?,?,?)')->execute([$root, $t['id'], $p, $now, $U['id']]); notifyUser($t['id'], "{$U['name']} added you to the workspace “{$name}” (" . PERMS[$p] . ')', 'node:' . $root); }
        }
        audit('WORKSPACE_CREATED', "$name (" . SCENARIOS[$sc]['label'] . ')', 'success', null, $root);
        ok(['id' => $id, 'rootId' => $root]);
    }
    case 'ws.update': {
        $w = workspaceRow(cleanStr($body['id'] ?? '', 40)); if (!$w || $w['deleted_at']) fail('Workspace not found.', 404);
        $r = loadNode($w['root_id'], 4, 'Workspace');
        $status = in_array($body['status'] ?? $w['status'], ['Active', 'On hold', 'Closed', 'Archived'], true) ? (string)($body['status'] ?? $w['status']) : $w['status'];
        db()->prepare('UPDATE workspaces SET reference=?, description=?, status=?, updated_at=? WHERE id=?')->execute([trim(cleanStr($body['reference'] ?? $w['reference'], 120)), trim(cleanStr($body['description'] ?? $w['description'], 2000, true)), $status, time(), $w['id']]);
        audit('WORKSPACE_UPDATED', $w['name'] . ($status !== $w['status'] ? " — status {$w['status']} → $status" : ''), 'success', null, $r['id']); ok();
    }
    case 'ws.delete': {
        $w = workspaceRow(cleanStr($body['id'] ?? '', 40)); if (!$w || $w['deleted_at']) fail('Workspace not found.', 404);
        $r = loadNode($w['root_id'], 4, 'Workspace');
        if ($b = governanceBlock($r)) fail("Cannot delete: $b");
        $now = time();
        db()->prepare('UPDATE workspaces SET deleted_at=? WHERE id=?')->execute([$now, $w['id']]);
        db()->prepare('UPDATE nodes SET deleted_at=?, deleted_by=?, deleted_root=1 WHERE id=?')->execute([$now, $U['name'], $r['id']]);
        $u = db()->prepare('UPDATE nodes SET deleted_at=?, deleted_by=?, deleted_root=0 WHERE id=? AND deleted_at=0'); foreach (descendants($r['id']) as $d) $u->execute([$now, $U['name'], $d]);
        $m = db()->prepare('SELECT user_id FROM shares WHERE node_id=? AND user_id<>?'); $m->execute([$r['id'], $U['id']]);
        foreach ($m->fetchAll(PDO::FETCH_COLUMN) as $uid) notifyUser($uid, "{$U['name']} deleted the workspace “{$w['name']}”");
        audit('WORKSPACE_DELETED', $w['name'] . ' → recycle bin', 'success', null, $r['id']); ok(['recycleDays' => (int)$S['recycleDays']]);
    }

    /* ── Credential tracker (Certifications & Licenses workspaces) ── */
    case 'cred.list': {
        [$w, $root] = credWorkspace($body, 1); $edit = nodePerm($root) >= 3;
        $s = db()->prepare("SELECT * FROM credentials WHERE workspace_id=? ORDER BY CASE WHEN expires_on='' THEN 1 ELSE 0 END, expires_on, name COLLATE NOCASE"); $s->execute([$w['id']]);
        $rows = $s->fetchAll();
        $d = db()->prepare("SELECT id,name FROM nodes WHERE workspace_id=? AND type='file' AND deleted_at=0 ORDER BY name COLLATE NOCASE LIMIT 2000"); $d->execute([$w['id']]);
        ok(['workspace' => wsOut($w), 'canEdit' => $edit, 'items' => array_map(fn($c) => credOut($c, $edit), $rows), 'summary' => credSummary($rows),
            'kinds' => CRED_KINDS, 'statuses' => CRED_STATUSES, 'ceUnits' => CRED_CE_UNITS, 'docs' => $d->fetchAll(), 'emailOn' => mailReady()]);
    }
    case 'cred.save': {
        [$w, $root] = credWorkspace($body, 3);
        $name = trim(cleanStr($body['name'] ?? '', 200)); if ($name === '') fail('Enter the credential name.');
        $kind = in_array($body['kind'] ?? '', CRED_KINDS, true) ? $body['kind'] : 'Certification';
        $status = in_array($body['status'] ?? '', CRED_STATUSES, true) ? $body['status'] : 'Active';
        $unit = in_array($body['ceUnit'] ?? '', CRED_CE_UNITS, true) ? $body['ceUnit'] : 'Hours';
        $issued = bookDate($body['issuedOn'] ?? '', 'issue date'); $exp = bookDate($body['expiresOn'] ?? '', 'expiration date');
        if ($issued !== '' && $exp !== '' && $exp < $issued) fail('The expiration date is before the issue date.');
        $lead = bookInt($body['leadDays'] ?? 60, 'Reminder lead time', 730); if (($body['leadDays'] ?? '') === '') $lead = 60;
        $ceReq = asgNum($body['ceRequired'] ?? null, 'Required credits', 100000); $ceEarn = asgNum($body['ceEarned'] ?? null, 'Earned credits', 100000);
        $fee = asgNum($body['renewalFee'] ?? null, 'Renewal fee', 1000000);
        $url = trim(cleanStr($body['verifyUrl'] ?? '', 500)); if ($url !== '' && !preg_match('#^https?://[^\s<>"]+$#i', $url)) fail('The verification link must start with http:// or https://');
        $doc = bookDoc($w, $body['docId'] ?? '');
        $issuer = trim(cleanStr($body['issuer'] ?? '', 160)); $holder = trim(cleanStr($body['holder'] ?? '', 120)); $notes = trim(cleanStr($body['notes'] ?? '', 4000, true));
        $now = time(); $id = cleanStr($body['id'] ?? '', 40);
        $old = null; if ($id !== '') { $q = db()->prepare('SELECT * FROM credentials WHERE id=? AND workspace_id=?'); $q->execute([$id, $w['id']]); $old = $q->fetch(); if (!$old) fail('Credential not found.', 404); }
        // Number: '' clears it; the masked value sent back unchanged keeps the stored one
        $numIn = trim(cleanStr($body['number'] ?? '', 120));
        $numEnc = ($old && ($numIn === credMask(credNumber($old)) || !array_key_exists('number', $body))) ? $old['number_enc'] : ($numIn === '' ? '' : encryptStr($numIn));
        $resetRemind = !$old || $old['expires_on'] !== $exp || (int)$old['lead_days'] !== $lead;
        if ($old) {
            db()->prepare('UPDATE credentials SET name=?,kind=?,issuer=?,holder=?,number_enc=?,issued_on=?,expires_on=?,lead_days=?,status=?,ce_required=?,ce_earned=?,ce_unit=?,renewal_fee=?,verify_url=?,node_id=?,notes=?,reminder_stage=?,reminded_for=?,updated_by=?,updated_at=? WHERE id=?')
                ->execute([$name, $kind, $issuer, $holder, $numEnc, $issued, $exp, $lead, $status, $ceReq, $ceEarn, $unit, $fee, $url, $doc, $notes, $resetRemind ? 0 : (int)$old['reminder_stage'], $resetRemind ? '' : $old['reminded_for'], $U['id'], $now, $id]);
            audit('CREDENTIAL_UPDATED', "$name" . ($holder ? " ($holder)" : '') . " — {$w['name']}" . ($old['expires_on'] !== $exp ? " (expires {$old['expires_on']} → " . ($exp ?: 'never') . ')' : ''), 'success', null, $root['id']);
        } else {
            $c = db()->prepare('SELECT COUNT(*) FROM credentials WHERE workspace_id=?'); $c->execute([$w['id']]); if ((int)$c->fetchColumn() >= 2000) fail('This workspace has reached the limit of 2,000 credentials.');
            $id = newId('cr');
            db()->prepare('INSERT INTO credentials(id,workspace_id,name,kind,issuer,holder,number_enc,issued_on,expires_on,lead_days,status,ce_required,ce_earned,ce_unit,renewal_fee,verify_url,node_id,notes,created_by,created_at,updated_by,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
                ->execute([$id, $w['id'], $name, $kind, $issuer, $holder, $numEnc, $issued, $exp, $lead, $status, $ceReq, $ceEarn, $unit, $fee, $url, $doc, $notes, $U['id'], $now, $U['id'], $now]);
            audit('CREDENTIAL_ADDED', "$name" . ($holder ? " ($holder)" : '') . " — {$w['name']}" . ($exp ? " (expires $exp)" : ''), 'success', null, $root['id']);
        }
        ok(['id' => $id]);
    }
    case 'cred.renew': {   // record a renewal: new expiration (and optionally issue) date, reset credits and reminders
        [$w, $root] = credWorkspace($body, 3);
        $q = db()->prepare('SELECT * FROM credentials WHERE id=? AND workspace_id=?'); $q->execute([cleanStr($body['id'] ?? '', 40), $w['id']]); $c = $q->fetch(); if (!$c) fail('Credential not found.', 404);
        $exp = bookDate($body['expiresOn'] ?? '', 'new expiration date'); if ($exp === '') fail('Enter the new expiration date.');
        if ($c['expires_on'] !== '' && $exp <= $c['expires_on']) fail('The new expiration date must be after the current one (' . $c['expires_on'] . ').');
        $issued = bookDate($body['issuedOn'] ?? '', 'renewal date') ?: asgToday();
        $keepCe = !empty($body['keepCredits']);
        db()->prepare('UPDATE credentials SET issued_on=?, expires_on=?, status=?, ce_earned=?, reminder_stage=0, reminded_for=?, updated_by=?, updated_at=? WHERE id=?')
            ->execute([$issued, $exp, 'Active', $keepCe ? $c['ce_earned'] : ($c['ce_required'] !== null ? 0 : null), '', $U['id'], time(), $c['id']]);
        audit('CREDENTIAL_RENEWED', "{$c['name']}" . ($c['holder'] ? " ({$c['holder']})" : '') . " — {$w['name']} (expires " . ($c['expires_on'] ?: '—') . " → $exp)", 'success', null, $root['id']);
        ok();
    }
    case 'cred.delete': {
        [$w, $root] = credWorkspace($body, 3);
        $q = db()->prepare('SELECT * FROM credentials WHERE id=? AND workspace_id=?'); $q->execute([cleanStr($body['id'] ?? '', 40), $w['id']]); $c = $q->fetch(); if (!$c) fail('Credential not found.', 404);
        db()->prepare('DELETE FROM credentials WHERE id=?')->execute([$c['id']]);
        audit('CREDENTIAL_DELETED', "{$c['name']}" . ($c['holder'] ? " ({$c['holder']})" : '') . " — {$w['name']}", 'success', null, $root['id']); ok();
    }

    /* ── Book project tracker (Ebook / Paper Book Project workspaces) ── */
    case 'book.get': {
        [$w, $root] = bookWorkspace($body, 1);
        $d = db()->prepare("SELECT id,name FROM nodes WHERE workspace_id=? AND type='file' AND deleted_at=0 ORDER BY name COLLATE NOCASE LIMIT 2000"); $d->execute([$w['id']]);
        ok(['workspace' => wsOut($w), 'canEdit' => nodePerm($root) >= 3, 'meta' => bookMetaOut(bookMeta($w['id'])), 'chapters' => array_map('bookChapterOut', bookChapters($w['id'])),
            'tasks' => array_map('bookTaskOut', bookTasks($w['id'])), 'summary' => bookSummary($w['id']), 'docs' => $d->fetchAll(),
            'lists' => ['parts' => BOOK_PARTS, 'statuses' => BOOK_CH_STATUSES, 'phases' => BOOK_PHASES, 'formats' => BOOK_FORMATS, 'taskFormats' => BOOK_TASK_FORMATS, 'wordsPerPage' => BOOK_WORDS_PER_PAGE]]);
    }
    case 'book.meta': {
        [$w, $root] = bookWorkspace($body, 3); bookMeta($w['id']);
        $pub = bookDate($body['publishDate'] ?? '', 'target publish date');
        $fmt = isset(BOOK_FORMATS[$body['formats'] ?? '']) ? $body['formats'] : 'both';
        db()->prepare('UPDATE book_meta SET target_words=?, publish_date=?, formats=?, genre=?, trim_size=?, author=?, updated_at=?, updated_by=? WHERE workspace_id=?')
            ->execute([bookInt($body['targetWords'] ?? 0, 'Word-count target', 5000000), $pub, $fmt, trim(cleanStr($body['genre'] ?? '', 80)), trim(cleanStr($body['trimSize'] ?? '', 40)),
                trim(cleanStr($body['author'] ?? '', 120)), time(), $U['id'], $w['id']]);
        audit('BOOK_DETAILS_UPDATED', $w['name'], 'success', null, $root['id']); ok();
    }
    case 'book.chapter.save': {
        [$w, $root] = bookWorkspace($body, 3);
        $title = trim(cleanStr($body['title'] ?? '', 200)); if ($title === '') fail('Enter the chapter title.');
        $part = in_array($body['part'] ?? '', BOOK_PARTS, true) ? $body['part'] : 'Body';
        $status = in_array($body['status'] ?? '', BOOK_CH_STATUSES, true) ? $body['status'] : 'Outline';
        $words = bookInt($body['words'] ?? 0, 'Word count', 1000000); $target = bookInt($body['targetWords'] ?? 0, 'Target words', 1000000);
        $due = bookDate($body['dueDate'] ?? '', 'due date'); $doc = bookDoc($w, $body['docId'] ?? '');
        $writer = trim(cleanStr($body['writer'] ?? '', 120)); $notes = trim(cleanStr($body['notes'] ?? '', 4000, true)); $now = time();
        $id = cleanStr($body['id'] ?? '', 40);
        if ($id !== '') {
            $old = bookRow('book_chapters', $id, $w['id']);
            db()->prepare('UPDATE book_chapters SET part=?,title=?,status=?,words=?,target_words=?,writer=?,due_date=?,node_id=?,notes=?,updated_by=?,updated_at=? WHERE id=?')
                ->execute([$part, $title, $status, $words, $target, $writer, $due, $doc, $notes, $U['id'], $now, $id]);
            audit('BOOK_CHAPTER_UPDATED', "$title — {$w['name']}" . ($old['status'] !== $status ? " (status {$old['status']} → $status)" : ''), 'success', null, $root['id']);
        } else {
            $c = db()->prepare('SELECT COUNT(*), COALESCE(MAX(seq),0) FROM book_chapters WHERE workspace_id=?'); $c->execute([$w['id']]); [$cnt, $max] = $c->fetch(PDO::FETCH_NUM);
            if ((int)$cnt >= 1000) fail('A book can have up to 1,000 chapters and sections.');
            $id = newId('bc');
            db()->prepare('INSERT INTO book_chapters(id,workspace_id,seq,part,title,status,words,target_words,writer,due_date,node_id,notes,created_by,created_at,updated_by,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
                ->execute([$id, $w['id'], (int)$max + 1, $part, $title, $status, $words, $target, $writer, $due, $doc, $notes, $U['id'], $now, $U['id'], $now]);
            audit('BOOK_CHAPTER_ADDED', "$title — {$w['name']}", 'success', null, $root['id']);
        }
        ok(['id' => $id]);
    }
    case 'book.chapter.move': {
        [$w, $root] = bookWorkspace($body, 3);
        $ch = bookChapters($w['id']); $ids = array_column($ch, 'id'); $i = array_search(cleanStr($body['id'] ?? '', 40), $ids, true);
        if ($i === false) fail('Chapter not found.', 404);
        $j = $i + (($body['dir'] ?? '') === 'up' ? -1 : 1);
        if ($j >= 0 && $j < count($ids)) { [$ids[$i], $ids[$j]] = [$ids[$j], $ids[$i]]; $u = db()->prepare('UPDATE book_chapters SET seq=? WHERE id=?'); foreach ($ids as $k => $cid) $u->execute([$k + 1, $cid]); }
        ok();
    }
    case 'book.chapter.count': {   // word count from the linked document's extracted text
        [$w, $root] = bookWorkspace($body, 3);
        $c = bookRow('book_chapters', cleanStr($body['id'] ?? '', 40), $w['id']);
        $n = $c['node_id'] !== '' ? nodeRow($c['node_id']) : null; if (!$n) fail('Link a document to this chapter first.');
        $text = nodeText($n); if (trim($text) === '') fail('No readable text was found in “' . $n['name'] . '”. Word counts work with Word, text, and text-based PDF files.');
        $words = preg_match_all("/[\p{L}\p{N}][\p{L}\p{N}'’\-]*/u", $text);
        db()->prepare('UPDATE book_chapters SET words=?, updated_by=?, updated_at=? WHERE id=?')->execute([$words, $U['id'], time(), $c['id']]);
        audit('BOOK_CHAPTER_UPDATED', "{$c['title']} — {$w['name']} (word count $words from {$n['name']})", 'success', null, $root['id']);
        ok(['words' => $words, 'truncated' => mb_strlen($text) >= FSN_TEXT_MAX]);
    }
    case 'book.chapter.delete': {
        [$w, $root] = bookWorkspace($body, 3); $c = bookRow('book_chapters', cleanStr($body['id'] ?? '', 40), $w['id']);
        db()->prepare('DELETE FROM book_chapters WHERE id=?')->execute([$c['id']]);
        audit('BOOK_CHAPTER_DELETED', "{$c['title']} — {$w['name']}", 'success', null, $root['id']); ok();
    }
    case 'book.task.save': {
        [$w, $root] = bookWorkspace($body, 3);
        $title = trim(cleanStr($body['title'] ?? '', 200)); if ($title === '') fail('Enter the task.');
        $phase = in_array($body['phase'] ?? '', BOOK_PHASES, true) ? $body['phase'] : 'Planning';
        $fmt = in_array($body['format'] ?? '', BOOK_TASK_FORMATS, true) ? $body['format'] : 'Both';
        $due = bookDate($body['dueDate'] ?? '', 'due date'); $owner = trim(cleanStr($body['owner'] ?? '', 120)); $notes = trim(cleanStr($body['notes'] ?? '', 4000, true)); $now = time();
        $id = cleanStr($body['id'] ?? '', 40);
        if ($id !== '') {
            bookRow('book_tasks', $id, $w['id']);
            db()->prepare('UPDATE book_tasks SET phase=?,title=?,format=?,due_date=?,owner=?,notes=?,updated_at=? WHERE id=?')->execute([$phase, $title, $fmt, $due, $owner, $notes, $now, $id]);
            audit('BOOK_TASK_UPDATED', "$title — {$w['name']}", 'success', null, $root['id']);
        } else {
            $c = db()->prepare('SELECT COUNT(*), COALESCE(MAX(seq),0) FROM book_tasks WHERE workspace_id=?'); $c->execute([$w['id']]); [$cnt, $max] = $c->fetch(PDO::FETCH_NUM);
            if ((int)$cnt >= 500) fail('A book can have up to 500 checklist tasks.');
            $id = newId('bt');
            db()->prepare('INSERT INTO book_tasks(id,workspace_id,seq,phase,title,format,due_date,owner,notes,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)')
                ->execute([$id, $w['id'], (int)$max + 1, $phase, $title, $fmt, $due, $owner, $notes, $now, $now]);
            audit('BOOK_TASK_ADDED', "$title — {$w['name']}", 'success', null, $root['id']);
        }
        ok(['id' => $id]);
    }
    case 'book.task.toggle': {
        [$w, $root] = bookWorkspace($body, 3); $t = bookRow('book_tasks', cleanStr($body['id'] ?? '', 40), $w['id']); $done = !empty($body['done']);
        db()->prepare('UPDATE book_tasks SET done=?, done_at=?, done_by=?, updated_at=? WHERE id=?')->execute([$done ? 1 : 0, $done ? time() : 0, $done ? $U['id'] : '', time(), $t['id']]);
        audit($done ? 'BOOK_TASK_DONE' : 'BOOK_TASK_REOPENED', "{$t['title']} — {$w['name']}", 'success', null, $root['id']); ok();
    }
    case 'book.task.delete': {
        [$w, $root] = bookWorkspace($body, 3); $t = bookRow('book_tasks', cleanStr($body['id'] ?? '', 40), $w['id']);
        db()->prepare('DELETE FROM book_tasks WHERE id=?')->execute([$t['id']]);
        audit('BOOK_TASK_DELETED', "{$t['title']} — {$w['name']}", 'success', null, $root['id']); ok();
    }

    /* ── Assignment tracker (Course / School Assignments workspaces) ── */
    case 'asg.list': {
        [$w, $root] = asgWorkspace($body, 1);
        $s = db()->prepare("SELECT * FROM assignments WHERE workspace_id=? ORDER BY CASE WHEN due_date='' THEN 1 ELSE 0 END, due_date, due_time, title COLLATE NOCASE"); $s->execute([$w['id']]);
        $rows = $s->fetchAll();
        $d = db()->prepare("SELECT id,name FROM nodes WHERE workspace_id=? AND type='file' AND deleted_at=0 ORDER BY name COLLATE NOCASE LIMIT 2000"); $d->execute([$w['id']]);
        ok(['workspace' => wsOut($w), 'canEdit' => nodePerm($root) >= 3, 'items' => array_map('asgOut', $rows), 'summary' => asgSummary($rows),
            'kinds' => ASG_KINDS, 'statuses' => ASG_STATUSES, 'priorities' => ASG_PRIORITIES, 'docs' => $d->fetchAll()]);
    }
    case 'asg.save': {
        [$w, $root] = asgWorkspace($body, 3);
        $title = trim(cleanStr($body['title'] ?? '', 200)); if ($title === '') fail('Enter the assignment title.');
        $kind = in_array($body['kind'] ?? '', ASG_KINDS, true) ? $body['kind'] : 'Homework';
        $status = in_array($body['status'] ?? '', ASG_STATUSES, true) ? $body['status'] : 'Not started';
        $prio = in_array($body['priority'] ?? '', ASG_PRIORITIES, true) ? $body['priority'] : 'Normal';
        $course = trim(cleanStr($body['course'] ?? '', 120));
        $due = trim((string)($body['dueDate'] ?? ''));
        if ($due !== '' && (!preg_match('/^(\d{4})-(\d{2})-(\d{2})$/', $due, $m) || !checkdate((int)$m[2], (int)$m[3], (int)$m[1]))) fail('Enter a valid due date.');
        $time = trim((string)($body['dueTime'] ?? '')); if ($time !== '' && !preg_match('/^([01]\d|2[0-3]):[0-5]\d$/', $time)) fail('Enter a valid due time.');
        $points = asgNum($body['points'] ?? null, 'Points earned', 100000); $max = asgNum($body['maxPoints'] ?? null, 'Points possible', 100000); $weight = asgNum($body['weight'] ?? null, 'Weight', 100);
        if ($points !== null && !$max) fail('Enter the points possible as well as the points earned.');
        $doc = cleanStr($body['docId'] ?? '', 40);
        if ($doc !== '') { $n = nodeRow($doc); if (!$n || $n['type'] !== 'file' || $n['workspace_id'] !== $w['id']) fail('Choose a document from this workspace.'); }
        $notes = trim(cleanStr($body['notes'] ?? '', 4000, true)); $now = time();
        $id = cleanStr($body['id'] ?? '', 40);
        if ($id !== '') {
            $q = db()->prepare('SELECT * FROM assignments WHERE id=? AND workspace_id=?'); $q->execute([$id, $w['id']]); $old = $q->fetch();
            if (!$old) fail('Assignment not found.', 404);
            $sub = in_array($status, ASG_OPEN, true) ? 0 : ((int)$old['submitted_at'] ?: $now);
            db()->prepare('UPDATE assignments SET title=?,kind=?,course=?,due_date=?,due_time=?,status=?,priority=?,points=?,max_points=?,weight=?,node_id=?,notes=?,submitted_at=?,updated_by=?,updated_at=? WHERE id=?')
                ->execute([$title, $kind, $course, $due, $time, $status, $prio, $points, $max, $weight, $doc, $notes, $sub, $U['id'], $now, $id]);
            audit('ASSIGNMENT_UPDATED', "$title — {$w['name']}" . ($old['status'] !== $status ? " (status {$old['status']} → $status)" : ''), 'success', null, $root['id']);
        } else {
            $c = db()->prepare('SELECT COUNT(*) FROM assignments WHERE workspace_id=?'); $c->execute([$w['id']]); if ((int)$c->fetchColumn() >= 2000) fail('This workspace has reached the limit of 2,000 assignments.');
            $id = newId('as');
            db()->prepare('INSERT INTO assignments(id,workspace_id,title,kind,course,due_date,due_time,status,priority,points,max_points,weight,node_id,notes,submitted_at,created_by,created_at,updated_by,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
                ->execute([$id, $w['id'], $title, $kind, $course, $due, $time, $status, $prio, $points, $max, $weight, $doc, $notes, in_array($status, ASG_OPEN, true) ? 0 : $now, $U['id'], $now, $U['id'], $now]);
            audit('ASSIGNMENT_ADDED', "$title — {$w['name']}" . ($due ? " (due $due)" : ''), 'success', null, $root['id']);
        }
        ok(['id' => $id]);
    }
    case 'asg.delete': {
        [$w, $root] = asgWorkspace($body, 3);
        $q = db()->prepare('SELECT * FROM assignments WHERE id=? AND workspace_id=?'); $q->execute([cleanStr($body['id'] ?? '', 40), $w['id']]); $a = $q->fetch();
        if (!$a) fail('Assignment not found.', 404);
        db()->prepare('DELETE FROM assignments WHERE id=?')->execute([$a['id']]);
        audit('ASSIGNMENT_DELETED', "{$a['title']} — {$w['name']}", 'success', null, $root['id']); ok();
    }

    /* ── Workflows: approval, review, digital signature ── */
    case 'wf.start': {
        requireCap('startWorkflow');
        $n = loadNode($body['id'] ?? '', 3); if ($n['type'] !== 'file') fail('Workflows run on documents.');
        $type = (string)($body['type'] ?? ''); $map = ['Approval' => 'approve', 'Review' => 'review', 'Signature' => 'sign'];
        if (!isset($map[$type])) fail('Choose a workflow type.');
        $open = db()->prepare("SELECT 1 FROM workflows WHERE node_id=? AND status='In progress'"); $open->execute([$n['id']]); if ($open->fetchColumn()) fail('This document already has a workflow in progress.');
        $ids = array_values(array_unique(array_filter(array_map(fn($x) => cleanStr($x, 40), (array)($body['assignees'] ?? []))))); if (!$ids) fail('Choose at least one person.'); if (count($ids) > 20) fail('Up to 20 people per workflow.');
        $users = []; foreach ($ids as $uid) { $t = fetchUser($uid); if (!$t || $t['disabled']) fail('One of the selected people is not an active user.'); $users[] = $t; }
        $due = preg_match('/^\d{4}-\d{2}-\d{2}$/', (string)($body['due'] ?? '')) ? (string)$body['due'] : '';
        $wid = newId('wf'); $now = time(); $title = trim(cleanStr($body['title'] ?? '', 200)) ?: "$type: {$n['name']}";
        db()->prepare('INSERT INTO workflows(id,node_id,type,title,message,status,node_version,due,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)')
            ->execute([$wid, $n['id'], $type, $title, trim(cleanStr($body['message'] ?? '', 2000, true)), 'In progress', (int)$n['version'], $due, $U['id'], $now]);
        foreach ($users as $i => $t) {
            db()->prepare('INSERT INTO tasks(id,workflow_id,node_id,step,assignee_id,action,status,created_at) VALUES(?,?,?,?,?,?,?,?)')->execute([newId('t'), $wid, $n['id'], $i + 1, $t['id'], $map[$type], $i === 0 ? 'pending' : 'waiting', $now]);
            if (permFor($t, $n) < 2) db()->prepare('INSERT OR REPLACE INTO shares(node_id,user_id,perm,created_at,created_by) VALUES(?,?,?,?,?)')->execute([$n['id'], $t['id'], 2, $now, $U['id']]);
        }
        notifyUser($users[0]['id'], "{$U['name']} sent you a task: $title", 'tasks');
        audit('WORKFLOW_STARTED', "$title — " . implode(' → ', array_map(fn($t) => $t['username'], $users)), 'success', null, $n['id']);
        ok(['id' => $wid]);
    }
    case 'wf.act': {
        $s = db()->prepare('SELECT * FROM tasks WHERE id=? AND assignee_id=?'); $s->execute([cleanStr($body['taskId'] ?? '', 40), $U['id']]); $t = $s->fetch();
        if (!$t || $t['status'] !== 'pending') fail('This task is not waiting for you.', 404);
        $w = db()->prepare('SELECT * FROM workflows WHERE id=?'); $w->execute([$t['workflow_id']]); $wf = $w->fetch();
        $n = nodeRow($t['node_id']); if (!$n || !$wf) fail('The document was deleted.', 404);
        $decision = (string)($body['decision'] ?? ''); $comment = trim(cleanStr($body['comment'] ?? '', 2000, true)); $now = time();
        if ((int)$n['version'] !== (int)$wf['node_version'] && $decision !== 'reject') fail('The document changed after this workflow started (now v' . $n['version'] . '). Ask the sender to restart the workflow.');
        $sigName = ''; $sig = '';
        if ($t['action'] === 'sign' && $decision === 'sign') {
            $sigName = trim(cleanStr($body['signName'] ?? '', 80));
            if (mb_strtolower($sigName) !== mb_strtolower($U['name'])) fail('Type your full name exactly as it appears on your account (' . $U['name'] . ') to sign.');
            if (!demo() && !password_verify((string)($body['password'] ?? ''), $U['pw_hash'])) { if (recordFailure($U, 'SIGNATURE')) { endSession(); fail('Too many failed attempts. The account is locked.', 401); } fail('Password is incorrect. Signing requires re-authentication.'); }
            $sig = hash('sha256', implode('|', [$n['sha256'], $n['version'], $U['id'], $sigName, $now, $wf['id']]));
            $status = 'signed';
        } elseif ($decision === 'approve' && in_array($t['action'], ['approve', 'review'], true)) $status = $t['action'] === 'review' ? 'reviewed' : 'approved';
        elseif ($decision === 'reject') { if ($comment === '') fail('Add a comment explaining the rejection.'); $status = 'rejected'; }
        else fail('Choose a decision.');
        db()->prepare('UPDATE tasks SET status=?, comment=?, sign_name=?, sig_hash=?, acted_at=? WHERE id=?')->execute([$status, $comment, $sigName, $sig, $now, $t['id']]);
        if ($comment !== '') db()->prepare('INSERT INTO comments(id,node_id,user_id,body,created_at) VALUES(?,?,?,?,?)')->execute([newId('c'), $n['id'], $U['id'], '[' . ucfirst($status) . '] ' . $comment, $now]);
        audit($status === 'signed' ? 'DOCUMENT_SIGNED' : 'TASK_' . strtoupper($status), $wf['title'] . ($sig ? ' — signature ' . substr($sig, 0, 16) . '…' : '') . ($comment ? " — $comment" : ''), 'success', null, $n['id']);
        if ($status === 'rejected') {
            db()->prepare("UPDATE tasks SET status='cancelled' WHERE workflow_id=? AND status='waiting'")->execute([$wf['id']]);
            db()->prepare("UPDATE workflows SET status='Rejected', completed_at=? WHERE id=?")->execute([$now, $wf['id']]);
            notifyUser($wf['created_by'], "{$U['name']} rejected “{$wf['title']}”: " . mb_substr($comment, 0, 150), 'node:' . $n['id']);
        } else {
            $nx = db()->prepare("SELECT * FROM tasks WHERE workflow_id=? AND status='waiting' ORDER BY step LIMIT 1"); $nx->execute([$wf['id']]); $next = $nx->fetch();
            if ($next) { db()->prepare("UPDATE tasks SET status='pending' WHERE id=?")->execute([$next['id']]); notifyUser($next['assignee_id'], "Task waiting for you: {$wf['title']}", 'tasks'); }
            else {
                $final = ['Approval' => 'Approved', 'Review' => 'Reviewed', 'Signature' => 'Signed'][$wf['type']];
                db()->prepare('UPDATE workflows SET status=?, completed_at=? WHERE id=?')->execute([$final, $now, $wf['id']]);
                notifyUser($wf['created_by'], "“{$wf['title']}” is complete ($final).", 'node:' . $n['id']);
                audit('WORKFLOW_COMPLETED', "{$wf['title']} — $final", 'success', ['id' => '', 'username' => 'system', 'role' => ''], $n['id']);
            }
        }
        ok();
    }
    case 'wf.cancel': {
        $w = db()->prepare('SELECT * FROM workflows WHERE id=?'); $w->execute([cleanStr($body['id'] ?? '', 40)]); $wf = $w->fetch(); if (!$wf) fail('Workflow not found.', 404);
        $n = loadNode($wf['node_id']); if ($wf['created_by'] !== $U['id'] && nodePerm($n) < 4) fail('Only the sender or a Manager can cancel this workflow.', 403);
        if ($wf['status'] !== 'In progress') fail('This workflow is already finished.');
        db()->prepare("UPDATE tasks SET status='cancelled' WHERE workflow_id=? AND status IN ('pending','waiting')")->execute([$wf['id']]);
        db()->prepare("UPDATE workflows SET status='Cancelled', completed_at=? WHERE id=?")->execute([time(), $wf['id']]);
        audit('WORKFLOW_CANCELLED', $wf['title'], 'success', null, $n['id']); ok();
    }
    case 'wf.forNode': {
        $n = loadNode($body['id'] ?? '');
        $w = db()->prepare('SELECT * FROM workflows WHERE node_id=? ORDER BY created_at DESC'); $w->execute([$n['id']]);
        ok(['workflows' => array_map('wfOut', $w->fetchAll())]);
    }
    case 'tasks.list': {
        $t = db()->prepare("SELECT t.*, w.title, w.type, w.message, w.due, w.created_by AS sender, w.created_at AS sent, n.name AS doc, n.ext FROM tasks t JOIN workflows w ON w.id=t.workflow_id JOIN nodes n ON n.id=t.node_id WHERE t.assignee_id=? AND n.deleted_at=0 ORDER BY CASE t.status WHEN 'pending' THEN 0 ELSE 1 END, t.created_at DESC LIMIT 200");
        $t->execute([$U['id']]);
        $mine = array_map(fn($r) => ['id' => $r['id'], 'workflowId' => $r['workflow_id'], 'nodeId' => $r['node_id'], 'doc' => $r['doc'], 'ext' => $r['ext'], 'title' => $r['title'], 'type' => $r['type'],
            'action' => $r['action'], 'status' => $r['status'], 'message' => $r['message'], 'due' => $r['due'], 'sender' => userName($r['sender']), 'sentAt' => iso((int)$r['sent']),
            'comment' => $r['comment'], 'actedAt' => iso((int)$r['acted_at'])], array_filter($t->fetchAll(), fn($r) => $r['status'] !== 'waiting'));
        $w = db()->prepare('SELECT * FROM workflows WHERE created_by=? ORDER BY created_at DESC LIMIT 100'); $w->execute([$U['id']]);
        ok(['tasks' => array_values($mine), 'started' => array_map('wfOut', $w->fetchAll())]);
    }

    /* ── Content assistant ── */
    case 'assist.summarize': {
        $n = loadNode($body['id'] ?? ''); if ($n['type'] !== 'file') fail('Choose a document.');
        $t = nodeText($n); if ($t === '') fail('No readable text was found in this document (scanned images and some PDFs cannot be read).');
        $wc = count(preg_split('/\s+/', $t)); $sum = summarize($t, (int)($body['length'] ?? 5) ?: 5);
        audit('ASSISTANT_SUMMARY', $n['name'], 'success', null, $n['id']);
        ok(['summary' => $sum['summary'], 'keywords' => $sum['keywords'], 'entities' => entities($t), 'words' => $wc, 'minutes' => max(1, (int)round($wc / 230)), 'characters' => mb_strlen($t)]);
    }
    case 'assist.ask': {
        $q = trim(cleanStr($body['question'] ?? '', 300)); $qw = array_unique(words($q)); if (!$qw) fail('Ask a question with a few key words.');
        $scope = cleanStr($body['scope'] ?? '', 40); $cands = [];
        if ($scope !== '') { $f = loadNode($scope); $ids = $f['type'] === 'folder' ? descendants($f['id']) : [$f['id']]; foreach (array_slice($ids, 0, 1500) as $x) { $r = nodeRow($x); if ($r && $r['type'] === 'file' && $r['text_enc'] !== '') $cands[] = $r; } if ($f['type'] === 'file') $cands = [$f]; }
        else { $s = db()->query("SELECT * FROM nodes WHERE deleted_at=0 AND type='file' AND text_enc<>'' ORDER BY updated_at DESC LIMIT 1500"); foreach ($s->fetchAll() as $r) if (nodePerm($r) >= 1) $cands[] = $r; }
        $passages = []; $docs = 0;
        foreach ($cands as $r) {
            if (nodePerm($r) < 1) continue; $docs++;
            foreach (sentences(nodeText($r)) as $sen) {
                $sw = array_flip(words($sen)); $hit = 0; foreach ($qw as $w) if (isset($sw[$w])) $hit++;
                if ($hit === 0) continue; $score = $hit / count($qw) + ($hit / max(1, sqrt(count($sw)))) * 0.3;
                $passages[] = ['score' => $score, 'text' => $sen, 'nodeId' => $r['id'], 'name' => $r['name']];
            }
        }
        usort($passages, fn($a, $b) => $b['score'] <=> $a['score']);
        $top = []; $per = [];
        foreach ($passages as $p) { $per[$p['nodeId']] = ($per[$p['nodeId']] ?? 0) + 1; if ($per[$p['nodeId']] > 3) continue; $top[] = ['text' => $p['text'], 'nodeId' => $p['nodeId'], 'name' => $p['name'], 'score' => round($p['score'], 2)]; if (count($top) >= 8) break; }
        audit('ASSISTANT_QUESTION', mb_substr($q, 0, 200) . " ($docs document(s) searched)");
        ok(['passages' => $top, 'searched' => $docs, 'terms' => array_values($qw)]);
    }
    case 'assist.compare': {
        $a = loadNode($body['a'] ?? ''); $b = loadNode($body['b'] ?? '');
        $ta = nodeText($a); $tb = nodeText($b); if ($ta === '' || $tb === '') fail('Both documents need readable text.');
        $la = array_map('trim', preg_split('/\n+/', $ta)); $lb = array_map('trim', preg_split('/\n+/', $tb));
        $sa = array_flip($la); $sb = array_flip($lb);
        $removed = array_values(array_slice(array_filter($la, fn($l) => $l !== '' && !isset($sb[$l])), 0, 100));
        $added = array_values(array_slice(array_filter($lb, fn($l) => $l !== '' && !isset($sa[$l])), 0, 100));
        $wa = array_unique(words($ta)); $wb = array_unique(words($tb)); $inter = count(array_intersect($wa, $wb)); $union = max(1, count(array_unique(array_merge($wa, $wb))));
        audit('ASSISTANT_COMPARE', "{$a['name']} ↔ {$b['name']}", 'success', null, $a['id']);
        ok(['similarity' => round($inter / $union * 100), 'added' => $added, 'removed' => $removed]);
    }
    }
    fail('Unknown action.', 404);
}
function wsOut(array $w): array {
    $r = nodeRow($w['root_id']);
    $m = db()->prepare('SELECT COUNT(*) FROM shares WHERE node_id=?'); $m->execute([$w['root_id']]);
    $f = db()->prepare("SELECT COUNT(*) FROM nodes WHERE workspace_id=? AND type='file' AND deleted_at=0"); $f->execute([$w['id']]);
    return ['id' => $w['id'], 'name' => $w['name'], 'scenario' => $w['scenario'], 'scenarioLabel' => SCENARIOS[$w['scenario']]['label'] ?? $w['scenario'],
        'icon' => SCENARIOS[$w['scenario']]['icon'] ?? '🗂️', 'refLabel' => SCENARIOS[$w['scenario']]['ref'] ?? 'Reference', 'reference' => $w['reference'],
        'description' => $w['description'], 'status' => $w['status'], 'rootId' => $w['root_id'], 'owner' => userName($w['owner_id']), 'members' => (int)$m->fetchColumn() + 1,
        'files' => (int)$f->fetchColumn(), 'perm' => $r ? nodePerm($r) : 0, 'classification' => $r['classification'] ?? '', 'createdAt' => iso((int)$w['created_at']), 'updatedAt' => iso((int)$w['updated_at'])]
        + match ($t = SCENARIOS[$w['scenario']]['tracker'] ?? '') { 'assignments' => ['tracker' => $t, 'assignments' => asgCounts($w['id'])], 'book' => ['tracker' => $t, 'book' => bookSummary($w['id'])],
            'credentials' => ['tracker' => $t, 'creds' => credCounts($w['id'])], default => ['tracker' => ''] };
}
/* ── Credential tracker helpers ── */
function credWorkspace(array $body, int $need): array {
    $w = workspaceRow(cleanStr($body['wsId'] ?? '', 40));
    if (!$w || $w['deleted_at']) fail('Workspace not found.', 404);
    if ((SCENARIOS[$w['scenario']]['tracker'] ?? '') !== 'credentials') fail('This workspace does not track certifications and licenses.');
    return [$w, loadNode($w['root_id'], $need, 'Workspace')];
}
function credNumber(array $c): string { if ($c['number_enc'] === '') return ''; try { return decryptStr($c['number_enc']); } catch (Throwable) { return ''; } }
function credMask(string $n): string { if ($n === '') return ''; $l = mb_strlen($n); return $l <= 4 ? str_repeat('•', $l) : '••••' . mb_substr($n, -4); }
function credDays(string $date, string $today): ?int { if ($date === '') return null; return (int)round((strtotime($date . ' 00:00:00 UTC') - strtotime($today . ' 00:00:00 UTC')) / 86400); }
/** Expiration state: Retired / Pending / No expiration / Expired / Expiring (inside the reminder window) / Current. */
function credState(array $c, ?string $today = null): string {
    if ($c['status'] === 'Retired') return 'Retired';
    if ($c['expires_on'] === '') return $c['status'] === 'Pending' ? 'Pending' : 'No expiration';
    $d = credDays($c['expires_on'], $today ?? asgToday());
    if ($d < 0) return 'Expired';
    if ($d <= (int)$c['lead_days']) return 'Expiring';
    return $c['status'] === 'Pending' ? 'Pending' : 'Current';
}
function credOut(array $c, bool $full): array {
    $doc = $c['node_id'] !== '' ? nodeRow($c['node_id']) : null; $num = credNumber($c);
    $req = $c['ce_required'] === null ? null : (float)$c['ce_required']; $earn = $c['ce_earned'] === null ? null : (float)$c['ce_earned'];
    return ['id' => $c['id'], 'name' => $c['name'], 'kind' => $c['kind'], 'issuer' => $c['issuer'], 'holder' => $c['holder'],
        'numberMasked' => credMask($num), 'number' => $full ? $num : credMask($num), 'issuedOn' => $c['issued_on'], 'expiresOn' => $c['expires_on'],
        'leadDays' => (int)$c['lead_days'], 'status' => $c['status'], 'state' => credState($c), 'daysLeft' => credDays($c['expires_on'], asgToday()),
        'ceRequired' => $req, 'ceEarned' => $earn, 'ceUnit' => $c['ce_unit'], 'cePct' => $req ? min(100, round(($earn ?? 0) / $req * 100)) : null,
        'renewalFee' => $c['renewal_fee'] === null ? null : (float)$c['renewal_fee'], 'verifyUrl' => $c['verify_url'],
        'docId' => $doc ? $doc['id'] : '', 'docName' => $doc ? $doc['name'] : '', 'notes' => $c['notes'],
        'updatedAt' => iso((int)$c['updated_at']), 'updatedBy' => userName($c['updated_by'])];
}
function credSummary(array $rows): array {
    $o = ['total' => count($rows), 'current' => 0, 'expiring' => 0, 'expired' => 0, 'noExpiry' => 0, 'pending' => 0, 'retired' => 0, 'next' => null, 'ceRequired' => 0.0, 'ceEarned' => 0.0, 'fees' => 0.0];
    $map = ['Current' => 'current', 'Expiring' => 'expiring', 'Expired' => 'expired', 'No expiration' => 'noExpiry', 'Pending' => 'pending', 'Retired' => 'retired'];
    $year = date('Y-m-d', strtotime(asgToday() . ' +365 days'));
    foreach ($rows as $c) {
        $st = credState($c); $o[$map[$st]]++;
        if (in_array($st, ['Current', 'Expiring', 'Pending'], true) && $c['expires_on'] !== '' && (!$o['next'] || $c['expires_on'] < $o['next']['date'])) $o['next'] = ['name' => $c['name'], 'holder' => $c['holder'], 'date' => $c['expires_on']];
        if ($st !== 'Retired' && $c['ce_required'] !== null && (float)$c['ce_required'] > 0) { $o['ceRequired'] += (float)$c['ce_required']; $o['ceEarned'] += min((float)$c['ce_earned'], (float)$c['ce_required']); }
        if ($st !== 'Retired' && $c['renewal_fee'] !== null && $c['expires_on'] !== '' && $c['expires_on'] <= $year) $o['fees'] += (float)$c['renewal_fee'];
    }
    return $o;
}
function credCounts(string $wsId): array {
    $s = db()->prepare('SELECT * FROM credentials WHERE workspace_id=?'); $s->execute([$wsId]); $m = credSummary($s->fetchAll());
    return ['total' => $m['total'], 'current' => $m['current'], 'expiring' => $m['expiring'], 'expired' => $m['expired'], 'next' => $m['next']];
}
function credWorkspaces(): array {
    $types = array_keys(array_filter(SCENARIOS, fn($s) => ($s['tracker'] ?? '') === 'credentials')); if (!$types) return [];
    $ws = db()->prepare('SELECT * FROM workspaces WHERE deleted_at=0 AND scenario IN (' . implode(',', array_fill(0, count($types), '?')) . ')'); $ws->execute($types);
    return $ws->fetchAll();
}
/** Credentials inside their reminder window or expired, across every credential workspace the user can see. */
function credUpcoming(int $limit): array {
    $out = []; $q = db()->prepare("SELECT * FROM credentials WHERE workspace_id=? AND status<>'Retired' AND expires_on<>''");
    foreach (credWorkspaces() as $w) {
        if (nodePerm(nodeRow($w['root_id'])) < 1) continue;
        $q->execute([$w['id']]);
        foreach ($q->fetchAll() as $c) { $st = credState($c); if (!in_array($st, ['Expiring', 'Expired'], true)) continue;
            $out[] = ['title' => 'Renew: ' . $c['name'] . ($c['holder'] ? ' — ' . $c['holder'] : ''), 'dueDate' => $c['expires_on'], 'dueTime' => '', 'status' => 'Not started', 'kind' => $c['kind'],
                'wsId' => $w['id'], 'wsName' => $w['name'], 'course' => $w['name'], 'icon' => SCENARIOS[$w['scenario']]['icon'], 'route' => 'credentials/' . $w['id']]; }
    }
    usort($out, fn($a, $b) => strcmp($a['dueDate'], $b['dueDate']));
    return array_slice($out, 0, $limit);
}
/**
 * Reminder sweep (cron, or at most hourly from the dashboard): notifies the workspace owner and members once when a
 * credential enters its reminder window and once when it expires. In-app notice + e-mail when e-mail is set up.
 */
function credReminders(bool $force = false): int {
    $d = db(); $now = time();
    $last = (int)($d->query("SELECT value FROM settings WHERE key='__credReminders'")->fetchColumn() ?: 0);
    if (!$force && $now - $last < 3600) return 0;
    $d->prepare("INSERT OR REPLACE INTO settings(key,value) VALUES('__credReminders',?)")->execute([(string)$now]);
    $today = gmdate('Y-m-d'); $sent = 0; $save = $GLOBALS['ME'] ?? null; $GLOBALS['ME'] = null;   // notify everyone, including the person viewing
    try {
        $q = $d->prepare("SELECT * FROM credentials WHERE workspace_id=? AND status<>'Retired' AND expires_on<>''");
        $mark = $d->prepare('UPDATE credentials SET reminder_stage=?, reminded_for=? WHERE id=?');
        $mem = $d->prepare('SELECT user_id FROM shares WHERE node_id=?');
        foreach (credWorkspaces() as $w) {
            $q->execute([$w['id']]); $rows = $q->fetchAll(); if (!$rows) continue;
            $mem->execute([$w['root_id']]); $users = array_unique(array_merge([$w['owner_id']], $mem->fetchAll(PDO::FETCH_COLUMN)));
            foreach ($rows as $c) {
                $st = credState($c, $today); $stage = $st === 'Expired' ? 2 : ($st === 'Expiring' ? 1 : 0);
                if (!$stage || ($c['reminded_for'] === $c['expires_on'] && (int)$c['reminder_stage'] >= $stage)) continue;
                $days = credDays($c['expires_on'], $today); $who = $c['holder'] ? " ({$c['holder']})" : '';
                $text = $stage === 2 ? "🪪 EXPIRED: {$c['name']}$who expired on {$c['expires_on']} — {$w['name']}"
                                     : "🪪 Renewal due: {$c['name']}$who expires on {$c['expires_on']} (" . ($days === 0 ? 'today' : "in $days day" . ($days === 1 ? '' : 's')) . ") — {$w['name']}";
                foreach ($users as $uid) { $u = fetchUser($uid); if ($u && !$u['disabled']) notifyUser($uid, $text, 'node:' . $w['root_id']); }
                $mark->execute([$stage, $c['expires_on'], $c['id']]); $sent++;
                audit($stage === 2 ? 'CREDENTIAL_EXPIRED' : 'CREDENTIAL_REMINDER', "{$c['name']}$who — {$w['name']} (expires {$c['expires_on']})", 'success', ['id' => '', 'username' => 'system', 'role' => ''], $w['root_id']);
            }
        }
    } finally { $GLOBALS['ME'] = $save; }
    if ($sent && !empty($GLOBALS['FSN_NOTIFY_PENDING'])) scheduleDispatch();
    return $sent;
}
/* ── Book project tracker helpers ── */
function bookWorkspace(array $body, int $need): array {
    $w = workspaceRow(cleanStr($body['wsId'] ?? '', 40));
    if (!$w || $w['deleted_at']) fail('Workspace not found.', 404);
    if ((SCENARIOS[$w['scenario']]['tracker'] ?? '') !== 'book') fail('This workspace is not a book project.');
    return [$w, loadNode($w['root_id'], $need, 'Workspace')];
}
function bookSeed(string $wsId, string $uid): void {
    bookMeta($wsId); $now = time();
    $ins = db()->prepare('INSERT INTO book_tasks(id,workspace_id,seq,phase,title,format,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)');
    foreach (BOOK_SEED_TASKS as $i => [$ph, $t, $f]) $ins->execute([newId('bt'), $wsId, $i + 1, $ph, $t, $f, $now, $now]);
}
function bookMeta(string $wsId): array {
    db()->prepare('INSERT OR IGNORE INTO book_meta(workspace_id) VALUES(?)')->execute([$wsId]);
    $s = db()->prepare('SELECT * FROM book_meta WHERE workspace_id=?'); $s->execute([$wsId]); return $s->fetch();
}
function bookMetaOut(array $m): array {
    return ['targetWords' => (int)$m['target_words'], 'publishDate' => $m['publish_date'], 'formats' => $m['formats'], 'formatsLabel' => BOOK_FORMATS[$m['formats']] ?? '',
        'genre' => $m['genre'], 'trimSize' => $m['trim_size'], 'author' => $m['author']];
}
function bookChapters(string $wsId): array { $s = db()->prepare('SELECT * FROM book_chapters WHERE workspace_id=? ORDER BY seq, created_at'); $s->execute([$wsId]); return $s->fetchAll(); }
function bookTasks(string $wsId): array { $s = db()->prepare('SELECT * FROM book_tasks WHERE workspace_id=? ORDER BY seq, created_at'); $s->execute([$wsId]); return $s->fetchAll(); }
function bookRow(string $table, string $id, string $wsId): array {
    $s = db()->prepare("SELECT * FROM $table WHERE id=? AND workspace_id=?"); $s->execute([$id, $wsId]); $r = $s->fetch();
    if (!$r) fail($table === 'book_tasks' ? 'Task not found.' : 'Chapter not found.', 404); return $r;
}
function bookInt(mixed $v, string $label, int $max): int {
    if ($v === null || $v === '') return 0;
    if (!is_numeric($v) || (float)$v < 0 || (float)$v > $max) fail("$label must be a whole number from 0 to " . number_format($max) . '.');
    return (int)round((float)$v);
}
function bookDate(mixed $v, string $label): string {
    $v = trim((string)$v); if ($v === '') return '';
    if (!preg_match('/^(\d{4})-(\d{2})-(\d{2})$/', $v, $m) || !checkdate((int)$m[2], (int)$m[3], (int)$m[1])) fail("Enter a valid $label.");
    return $v;
}
function bookDoc(array $w, mixed $id): string {
    $id = cleanStr($id ?? '', 40); if ($id === '') return '';
    $n = nodeRow($id); if (!$n || $n['type'] !== 'file' || $n['workspace_id'] !== $w['id']) fail('Choose a document from this workspace.');
    return $id;
}
function bookChapterOut(array $c): array {
    $doc = $c['node_id'] !== '' ? nodeRow($c['node_id']) : null;
    return ['id' => $c['id'], 'seq' => (int)$c['seq'], 'part' => $c['part'], 'title' => $c['title'], 'status' => $c['status'], 'words' => (int)$c['words'], 'targetWords' => (int)$c['target_words'],
        'writer' => $c['writer'], 'dueDate' => $c['due_date'], 'docId' => $doc ? $doc['id'] : '', 'docName' => $doc ? $doc['name'] : '', 'hasText' => $doc ? $doc['text_enc'] !== '' : false,
        'notes' => $c['notes'], 'overdue' => $c['status'] !== 'Final' && $c['due_date'] !== '' && $c['due_date'] < asgToday(), 'updatedAt' => iso((int)$c['updated_at']), 'updatedBy' => userName($c['updated_by'])];
}
function bookTaskOut(array $t): array {
    return ['id' => $t['id'], 'seq' => (int)$t['seq'], 'phase' => $t['phase'], 'title' => $t['title'], 'format' => $t['format'], 'done' => (bool)$t['done'], 'doneAt' => iso((int)$t['done_at']),
        'doneBy' => $t['done_by'] !== '' ? userName($t['done_by']) : '', 'dueDate' => $t['due_date'], 'owner' => $t['owner'], 'notes' => $t['notes'],
        'overdue' => !$t['done'] && $t['due_date'] !== '' && $t['due_date'] < asgToday()];
}
/** Progress roll-up. Tasks for a format the book is not being published in are left out of the counts. */
function bookSummary(string $wsId): array {
    $m = bookMeta($wsId); $ch = bookChapters($wsId); $today = asgToday();
    $skip = $m['formats'] === 'ebook' ? 'Print' : ($m['formats'] === 'print' ? 'Ebook' : '');
    $tasks = array_values(array_filter(bookTasks($wsId), fn($t) => $t['format'] !== $skip));
    $words = array_sum(array_map(fn($c) => (int)$c['words'], $ch)); $chTarget = array_sum(array_map(fn($c) => (int)$c['target_words'], $ch));
    $target = (int)$m['target_words'] ?: $chTarget;
    $by = array_fill_keys(BOOK_CH_STATUSES, 0); foreach ($ch as $c) if (isset($by[$c['status']])) $by[$c['status']]++;
    $od = count(array_filter($ch, fn($c) => $c['status'] !== 'Final' && $c['due_date'] !== '' && $c['due_date'] < $today)) + count(array_filter($tasks, fn($t) => !$t['done'] && $t['due_date'] !== '' && $t['due_date'] < $today));
    return ['words' => $words, 'targetWords' => $target, 'wordPct' => $target ? min(100, round($words / $target * 100, 1)) : null, 'pages' => (int)ceil($words / BOOK_WORDS_PER_PAGE),
        'chapters' => count($ch), 'chaptersFinal' => $by['Final'], 'byStatus' => $by, 'tasks' => count($tasks), 'tasksDone' => count(array_filter($tasks, fn($t) => (bool)$t['done'])),
        'overdue' => $od, 'publishDate' => $m['publish_date'], 'formats' => $m['formats']];
}
/** Chapters (not Final) and checklist tasks (not done) that are overdue or due within $days, across every book workspace the user can see. */
function bookUpcoming(int $days, int $limit): array {
    $types = array_keys(array_filter(SCENARIOS, fn($s) => ($s['tracker'] ?? '') === 'book')); if (!$types) return [];
    $horizon = date('Y-m-d', strtotime(asgToday() . " +$days days")); $out = [];
    $ws = db()->prepare('SELECT * FROM workspaces WHERE deleted_at=0 AND scenario IN (' . implode(',', array_fill(0, count($types), '?')) . ')'); $ws->execute($types);
    $qc = db()->prepare("SELECT title, due_date, status FROM book_chapters WHERE workspace_id=? AND status<>'Final' AND due_date<>'' AND due_date<=? ORDER BY due_date LIMIT 20");
    $qt = db()->prepare("SELECT title, due_date FROM book_tasks WHERE workspace_id=? AND done=0 AND due_date<>'' AND due_date<=? ORDER BY due_date LIMIT 20");
    foreach ($ws->fetchAll() as $w) {
        if (nodePerm(nodeRow($w['root_id'])) < 1) continue;
        $base = ['dueTime' => '', 'status' => 'Not started', 'wsId' => $w['id'], 'wsName' => $w['name'], 'course' => $w['name'], 'icon' => SCENARIOS[$w['scenario']]['icon'], 'route' => 'book/' . $w['id']];
        $qc->execute([$w['id'], $horizon]); foreach ($qc->fetchAll() as $c) $out[] = ['title' => $c['title'] . ' (' . $c['status'] . ')', 'dueDate' => $c['due_date'], 'kind' => 'Chapter'] + $base;
        $qt->execute([$w['id'], $horizon]); foreach ($qt->fetchAll() as $t) $out[] = ['title' => $t['title'], 'dueDate' => $t['due_date'], 'kind' => 'Task'] + $base;
    }
    usort($out, fn($a, $b) => strcmp($a['dueDate'], $b['dueDate']));
    return array_slice($out, 0, $limit);
}
/* ── Assignment tracker helpers ── */
function asgToday(): string { return $GLOBALS['FSN_TODAY'] ?? gmdate('Y-m-d'); }
function asgWorkspace(array $body, int $need): array {
    $w = workspaceRow(cleanStr($body['wsId'] ?? '', 40));
    if (!$w || $w['deleted_at']) fail('Workspace not found.', 404);
    if ((SCENARIOS[$w['scenario']]['tracker'] ?? '') !== 'assignments') fail('This workspace does not track assignments.');
    return [$w, loadNode($w['root_id'], $need, 'Workspace')];
}
function asgNum(mixed $v, string $label, float $max): ?float {
    if ($v === null || $v === '') return null;
    if (!is_numeric($v)) fail("$label must be a number.");
    $f = (float)$v; if ($f < 0 || $f > $max) fail("$label must be between 0 and " . (int)$max . '.');
    return round($f, 2);
}
function asgOverdue(array $a): bool { return in_array($a['status'], ASG_OPEN, true) && $a['due_date'] !== '' && $a['due_date'] < asgToday(); }
function asgOut(array $a): array {
    $doc = $a['node_id'] !== '' ? nodeRow($a['node_id']) : null;
    $pts = $a['points'] === null ? null : (float)$a['points']; $max = $a['max_points'] === null ? null : (float)$a['max_points'];
    return ['id' => $a['id'], 'title' => $a['title'], 'kind' => $a['kind'], 'course' => $a['course'], 'dueDate' => $a['due_date'], 'dueTime' => $a['due_time'],
        'status' => $a['status'], 'priority' => $a['priority'], 'points' => $pts, 'maxPoints' => $max, 'weight' => $a['weight'] === null ? null : (float)$a['weight'],
        'pct' => $pts !== null && $max ? round($pts / $max * 100, 1) : null, 'docId' => $doc ? $doc['id'] : '', 'docName' => $doc ? $doc['name'] : '',
        'notes' => $a['notes'], 'overdue' => asgOverdue($a), 'submittedAt' => iso((int)$a['submitted_at']), 'updatedAt' => iso((int)$a['updated_at']), 'updatedBy' => userName($a['updated_by'])];
}
/** Totals and current grade. Grade = weighted average of graded items when weights are set, otherwise total points earned ÷ possible. */
function asgSummary(array $rows): array {
    $today = asgToday(); $week = date('Y-m-d', strtotime($today . ' +7 days'));
    $o = ['total' => count($rows), 'open' => 0, 'overdue' => 0, 'dueSoon' => 0, 'submitted' => 0, 'graded' => 0, 'grade' => null, 'earned' => 0.0, 'possible' => 0.0];
    $wSum = 0.0; $wPct = 0.0; $n = 0;
    foreach ($rows as $a) {
        $open = in_array($a['status'], ASG_OPEN, true);
        if ($open) { $o['open']++; if (asgOverdue($a)) $o['overdue']++; elseif ($a['due_date'] !== '' && $a['due_date'] <= $week) $o['dueSoon']++; }
        if ($a['status'] === 'Submitted') $o['submitted']++;
        if ($a['status'] === 'Graded') {
            $o['graded']++;
            if ($a['points'] !== null && (float)$a['max_points'] > 0) {
                $n++; $o['earned'] += (float)$a['points']; $o['possible'] += (float)$a['max_points'];
                if ((float)$a['weight'] > 0) { $wSum += (float)$a['weight']; $wPct += (float)$a['points'] / (float)$a['max_points'] * 100 * (float)$a['weight']; }
            }
        }
    }
    if ($wSum > 0) { $o['grade'] = round($wPct / $wSum, 1); $o['gradeBasis'] = 'weighted'; }
    elseif ($n && $o['possible'] > 0) { $o['grade'] = round($o['earned'] / $o['possible'] * 100, 1); $o['gradeBasis'] = 'points'; }
    return $o;
}
function asgCounts(string $wsId): array {
    $s = db()->prepare('SELECT * FROM assignments WHERE workspace_id=?'); $s->execute([$wsId]); $sum = asgSummary($s->fetchAll());
    return ['total' => $sum['total'], 'open' => $sum['open'], 'overdue' => $sum['overdue'], 'dueSoon' => $sum['dueSoon'], 'grade' => $sum['grade']];
}
/** Open assignments that are overdue or due within $days, across every assignment workspace the user can see. */
function asgUpcoming(int $days, int $limit): array {
    $types = array_keys(array_filter(SCENARIOS, fn($s) => ($s['tracker'] ?? '') === 'assignments')); if (!$types) return [];
    $horizon = date('Y-m-d', strtotime(asgToday() . " +$days days")); $out = [];
    $ws = db()->prepare('SELECT * FROM workspaces WHERE deleted_at=0 AND scenario IN (' . implode(',', array_fill(0, count($types), '?')) . ')'); $ws->execute($types);
    $q = db()->prepare("SELECT * FROM assignments WHERE workspace_id=? AND status IN ('Not started','In progress') AND due_date<>'' AND due_date<=? ORDER BY due_date, due_time LIMIT 50");
    foreach ($ws->fetchAll() as $w) {
        if (nodePerm(nodeRow($w['root_id'])) < 1) continue;
        $q->execute([$w['id'], $horizon]);
        foreach ($q->fetchAll() as $a) $out[] = asgOut($a) + ['wsId' => $w['id'], 'wsName' => $w['name'], 'icon' => SCENARIOS[$w['scenario']]['icon']];
    }
    usort($out, fn($a, $b) => strcmp($a['dueDate'] . $a['dueTime'], $b['dueDate'] . $b['dueTime']));
    return array_slice($out, 0, $limit);
}
function wfOut(array $wf): array {
    $t = db()->prepare('SELECT * FROM tasks WHERE workflow_id=? ORDER BY step'); $t->execute([$wf['id']]);
    $n = nodeRow($wf['node_id'], true);
    return ['id' => $wf['id'], 'nodeId' => $wf['node_id'], 'doc' => $n['name'] ?? '', 'type' => $wf['type'], 'title' => $wf['title'], 'message' => $wf['message'], 'status' => $wf['status'],
        'nodeVersion' => (int)$wf['node_version'], 'due' => $wf['due'], 'sender' => userName($wf['created_by']), 'mine' => $wf['created_by'] === ($GLOBALS['ME']['id'] ?? ''),
        'createdAt' => iso((int)$wf['created_at']), 'completedAt' => iso((int)$wf['completed_at']),
        'steps' => array_map(fn($s) => ['step' => (int)$s['step'], 'assignee' => userName($s['assignee_id']), 'action' => $s['action'], 'status' => $s['status'], 'comment' => $s['comment'],
            'signName' => $s['sign_name'], 'sigHash' => $s['sig_hash'], 'actedAt' => iso((int)$s['acted_at'])], $t->fetchAll())];
}

// ═══════════════════════════════════════════════════════════════════
//  E-MAIL & NOTIFICATIONS  (ported from ProposalGatewayHub-FED v2.0)
//  SMTP (STARTTLS / TLS) or the host's PHP mail(); notification groups;
//  per-folder / per-workspace notification settings; batched summary
//  e-mails; personal e-mail notices; ad-hoc "Email the team" with document
//  links (never attachments); cron endpoint; mail log.
//  Security: addresses validated, header-injection safe, SMTP password
//  encrypted at rest, sign-in required for every link, all actions audited.
// ═══════════════════════════════════════════════════════════════════
const NOTIFY_EVENTS = [
    'file.added'         => 'Documents uploaded or created',
    'file.updated'       => 'Documents edited or replaced (new version)',
    'file.deleted'       => 'Items deleted (moved to the recycle bin)',
    'item.restored'      => 'Items restored from the recycle bin',
    'item.moved'         => 'Items moved, copied, renamed, or folders created',
    'comment.added'      => 'Comments added',
    'sharing.changed'    => 'Sharing and public links changed',
    'link.download'      => 'Files downloaded through a public link',
    'workflow.changed'   => 'Workflows started, approved, rejected, signed, or completed',
    'governance.changed' => 'Properties, classification, retention, or legal hold changed',
];
const NOTIFY_DEFAULT_EVENTS = ['file.added', 'file.updated', 'file.deleted', 'comment.added', 'workflow.changed', 'link.download'];
const AUDIT_NOTIFY = ['FILE_UPLOADED' => 'file.added', 'FILE_CREATED' => 'file.added', 'FILE_NEW_VERSION' => 'file.updated', 'FILE_EDITED' => 'file.updated',
    'FILE_VERSION_RESTORED' => 'file.updated', 'ITEM_DELETED' => 'file.deleted', 'ITEM_RESTORED' => 'item.restored', 'ITEM_MOVED' => 'item.moved',
    'ITEM_COPIED' => 'item.moved', 'ITEM_RENAMED' => 'item.moved', 'FOLDER_CREATED' => 'item.moved', 'COMMENT_ADDED' => 'comment.added',
    'SHARE_GRANTED' => 'sharing.changed', 'SHARE_REMOVED' => 'sharing.changed', 'LINK_CREATED' => 'sharing.changed', 'LINK_REVOKED' => 'sharing.changed',
    'LINK_DOWNLOADED' => 'link.download', 'WORKFLOW_STARTED' => 'workflow.changed', 'WORKFLOW_COMPLETED' => 'workflow.changed', 'WORKFLOW_CANCELLED' => 'workflow.changed',
    'DOCUMENT_SIGNED' => 'workflow.changed', 'TASK_APPROVED' => 'workflow.changed', 'TASK_REJECTED' => 'workflow.changed', 'TASK_REVIEWED' => 'workflow.changed',
    'PROPERTIES_UPDATED' => 'governance.changed', 'LEGAL_HOLD_APPLIED' => 'governance.changed', 'LEGAL_HOLD_RELEASED' => 'governance.changed'];

/* ── Addresses ── */
function cleanEmails(mixed $list, int $max = 500): array {
    if (is_string($list)) $list = preg_split('/[\s,;]+/', $list) ?: [];
    if (!is_array($list)) return [];
    $out = [];
    foreach ($list as $e) {
        $e = strtolower(trim(cleanStr($e, 254)));
        if ($e !== '' && filter_var($e, FILTER_VALIDATE_EMAIL) && !preg_match('/[\r\n,;<>"]/', $e)) $out[$e] = true;
        if (count($out) >= $max) break;
    }
    return array_keys($out);
}
function badEmails(mixed $list): array {
    if (is_string($list)) $list = preg_split('/[\s,;]+/', $list) ?: [];
    $bad = []; foreach ((array)$list as $e) { $e = trim((string)$e); if ($e !== '' && !filter_var($e, FILTER_VALIDATE_EMAIL)) $bad[] = $e; }
    return $bad;
}
function headerSafe(string $s): string { return trim(preg_replace('/[\r\n\t]+/', ' ', $s) ?? ''); }
function mimeHeader(string $s): string { return preg_match('/[^\x20-\x7E]/', $s) ? '=?UTF-8?B?' . base64_encode($s) . '?=' : $s; }
function mailReady(): bool { $S = settings(); return (bool)$S['mailEnabled'] && filter_var($S['mailFrom'], FILTER_VALIDATE_EMAIL); }
function smtpPassword(): string { $e = (string)settings()['smtpPassEnc']; if ($e === '') return ''; try { return decryptStr($e); } catch (Throwable) { return ''; } }
function publicSettings(): array {
    $s = settings(true); $s['smtpPassSet'] = $s['smtpPassEnc'] !== ''; unset($s['smtpPassEnc']);
    $s['cronUrl'] = appBaseUrl() . '?cron=' . cronToken();
    return $s;
}
function itemUrl(string $link): string {
    if ($link === 'tasks') return appBaseUrl() . '#/tasks';
    if (str_starts_with($link, 'node:')) $link = substr($link, 5);
    return appBaseUrl() . ($link !== '' && preg_match('/^[a-z]{1,3}_[a-f0-9]{20}$/', $link) ? '#/item/' . $link : '');
}

/* ── Sending ── */
/** Sends one message. $visibleTo = To: addresses, $bcc = hidden recipients. Returns '' or an error. */
function sendMail(array $visibleTo, array $bcc, string $subject, string $text, string $html): string {
    $S = settings(); $from = (string)$S['mailFrom']; $fromName = headerSafe((string)$S['mailFromName']) ?: FSN_APP_NAME;
    $all = array_values(array_unique(array_merge($visibleTo, $bcc)));
    if (!$all) return 'No recipients.';
    if (!filter_var($from, FILTER_VALIDATE_EMAIL)) return 'The From address is not configured (Administration → Email & notifications).';
    $subject = headerSafe($subject); $boundary = 'fsn_' . bin2hex(random_bytes(12)); $domain = substr(strrchr($from, '@') ?: '@localhost', 1);
    $headers = ['Date: ' . date('r'), 'From: ' . mimeHeader($fromName) . " <$from>", 'To: ' . ($visibleTo ? implode(', ', $visibleTo) : 'undisclosed-recipients:;'),
        'Subject: ' . mimeHeader($subject), 'Message-ID: <' . bin2hex(random_bytes(16)) . "@$domain>", 'MIME-Version: 1.0',
        "Content-Type: multipart/alternative; boundary=\"$boundary\"", 'X-Mailer: FileShareNow', 'Auto-Submitted: auto-generated'];
    $body = "--$boundary\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" . chunk_split(base64_encode($text))
          . "--$boundary\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" . chunk_split(base64_encode($html)) . "--$boundary--\r\n";
    $host = trim((string)$S['smtpHost']);
    if ($host === '') {   // PHP mail() via the host's sendmail (GatorHost / cPanel)
        $hdr = array_filter($headers, fn($h) => !str_starts_with($h, 'To: ') && !str_starts_with($h, 'Subject: '));
        if ($bcc) $hdr[] = 'Bcc: ' . implode(', ', $bcc);
        return @mail($visibleTo ? implode(', ', $visibleTo) : $from, mimeHeader($subject), $body, implode("\r\n", $hdr), '-f' . $from) ? '' : 'PHP mail() failed. Configure an SMTP server in Administration → Email & notifications.';
    }
    return smtpSend($host, (int)$S['smtpPort'], (string)$S['smtpSecure'], (string)$S['smtpUser'], smtpPassword(), (bool)$S['smtpVerify'], $from, $all, implode("\r\n", $headers) . "\r\n\r\n" . $body);
}
/** Minimal SMTP client: STARTTLS (587) or implicit TLS (465), AUTH LOGIN, no external libraries (SC-8). */
function smtpSend(string $host, int $port, string $secure, string $user, string $pass, bool $verify, string $from, array $rcpts, string $data): string {
    $ctx = stream_context_create(['ssl' => ['verify_peer' => $verify, 'verify_peer_name' => $verify, 'allow_self_signed' => !$verify, 'SNI_enabled' => true, 'peer_name' => $host]]);
    $sock = @stream_socket_client(($secure === 'ssl' ? 'ssl://' : 'tcp://') . $host . ':' . $port, $errno, $errstr, 15, STREAM_CLIENT_CONNECT, $ctx);
    if (!$sock) return "Cannot connect to $host:$port ($errstr)";
    stream_set_timeout($sock, 20);
    $read = function () use ($sock): string { $r = ''; while (($l = fgets($sock, 2048)) !== false) { $r .= $l; if (strlen($l) < 4 || $l[3] === ' ') break; } return $r; };
    $cmd = function (string $c, array $ok, string $label = '') use ($sock, $read): string {
        if ($c !== '') fwrite($sock, $c . "\r\n");
        $r = $read();
        if (!in_array(substr($r, 0, 3), $ok, true)) throw new RuntimeException(($label ?: strtok($c, ' ') ?: 'Connect') . ' failed: ' . trim($r));
        return $r;
    };
    try {
        $cmd('', ['220'], 'Connect');
        $ehlo = 'EHLO ' . (preg_replace('/[^A-Za-z0-9.\-]/', '', (string)($_SERVER['SERVER_NAME'] ?? 'localhost')) ?: 'localhost');
        $cap = $cmd($ehlo, ['250']);
        if ($secure === 'tls') {
            if (stripos($cap, 'STARTTLS') === false) throw new RuntimeException('Server does not offer STARTTLS');
            $cmd('STARTTLS', ['220']);
            if (!stream_socket_enable_crypto($sock, true, STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | (defined('STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT') ? STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT : 0))) throw new RuntimeException('TLS negotiation failed');
            $cmd($ehlo, ['250']);
        }
        if ($user !== '') { $cmd('AUTH LOGIN', ['334']); $cmd(base64_encode($user), ['334'], 'Authentication (user name)'); $cmd(base64_encode($pass), ['235'], 'Authentication (password)'); }
        $cmd("MAIL FROM:<$from>", ['250']);
        foreach ($rcpts as $r) $cmd("RCPT TO:<$r>", ['250', '251']);
        $cmd('DATA', ['354']);
        $cmd(preg_replace('/^\./m', '..', $data) . "\r\n.", ['250'], 'Message delivery');
        @fwrite($sock, "QUIT\r\n"); fclose($sock);
        return '';
    } catch (Throwable $e) { @fclose($sock); return $e->getMessage(); }
}
function mailLog(string $kind, array $to, string $subject, string $status, string $error = '', string $scope = ''): void {
    $me = $GLOBALS['ME'] ?? null;
    db()->prepare('INSERT INTO mail_log(ts,kind,scope,to_list,subject,status,error,actor) VALUES(?,?,?,?,?,?,?,?)')
        ->execute([time(), $kind, $scope, implode(', ', array_slice($to, 0, 200)), mb_substr($subject, 0, 300), $status, mb_substr($error, 0, 500), $me['name'] ?? 'system']);
    db()->exec('DELETE FROM mail_log WHERE id NOT IN (SELECT id FROM mail_log ORDER BY id DESC LIMIT 5000)');
}
/** Branded HTML e-mail (FileShareNow blue). */
function mailHtml(string $title, string $introHtml, array $rows, string $buttonUrl, string $buttonLabel): string {
    $e = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'); $tr = '';
    foreach ($rows as $i => $r) $tr .= '<tr><td style="padding:6px 8px;border:1px solid #dbe1ea;background:#e8f1fb;font-weight:bold;vertical-align:top;white-space:nowrap">' . $e($r[0]) . '</td><td style="padding:6px 8px;border:1px solid #dbe1ea;background:' . ($i % 2 ? '#f6f8fb' : '#ffffff') . '">' . nl2br($e($r[1])) . '</td></tr>';
    return '<!doctype html><html><body style="margin:0;background:#f3f6fa;font-family:Segoe UI,Arial,Helvetica,sans-serif;color:#1d2433">'
        . '<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td align="center" style="padding:20px">'
        . '<table role="presentation" width="640" cellpadding="0" cellspacing="0" style="background:#fff;border:1px solid #dbe1ea;border-radius:10px;overflow:hidden">'
        . '<tr><td style="background:#0b5cad;color:#fff;padding:14px 18px;font-size:18px;font-weight:bold">FileShareNow <span style="font-weight:normal;font-size:12px;opacity:.85">Secure content &amp; collaboration</span></td></tr>'
        . '<tr><td style="padding:18px"><h2 style="margin:0 0 10px;color:#0b5cad;font-size:18px">' . $e($title) . '</h2>' . $introHtml
        . ($tr ? '<table cellpadding="0" cellspacing="0" style="border-collapse:collapse;width:100%;font-size:13px;margin-top:12px">' . $tr . '</table>' : '')
        . ($buttonUrl ? '<p style="margin:18px 0 4px"><a href="' . $e($buttonUrl) . '" style="background:#0b5cad;color:#fff;text-decoration:none;padding:10px 16px;border-radius:7px;display:inline-block;font-weight:bold">' . $e($buttonLabel) . '</a></p><p style="font-size:11px;color:#5f6b7d">Sign-in is required. Files are never attached to FileShareNow e-mails.</p>' : '')
        . '</td></tr><tr><td style="padding:10px 18px;background:#f6f8fb;font-size:10px;color:#5f6b7d;border-top:1px solid #dbe1ea">' . $e(settings()['marking']) . ' — You receive this because of your FileShareNow notification settings.</td></tr>'
        . '</table></td></tr></table></body></html>';
}

/* ── Notification groups and per-folder settings ── */
function groupOut(array $r): array {
    $em = json_decode($r['emails'], true) ?: [];
    return ['id' => $r['id'], 'name' => $r['name'], 'description' => $r['description'], 'emails' => $em, 'count' => count($em), 'isDefault' => (bool)$r['is_default'],
            'enabled' => (bool)$r['enabled'], 'updatedAt' => iso((int)$r['updated_at']), 'updatedBy' => $r['updated_by']];
}
function itemNotify(string $nodeId): array {
    $s = db()->prepare('SELECT * FROM item_notify WHERE node_id=?'); $s->execute([$nodeId]); $r = $s->fetch();
    if ($r) return ['enabled' => (bool)$r['enabled'], 'groupIds' => json_decode($r['group_ids'], true) ?: [], 'extraEmails' => json_decode($r['extra_emails'], true) ?: [],
                    'events' => json_decode($r['events'], true) ?: [], 'updatedAt' => iso((int)$r['updated_at']), 'updatedBy' => $r['updated_by'], 'custom' => true];
    return ['enabled' => false, 'groupIds' => db()->query('SELECT id FROM notify_groups WHERE is_default=1')->fetchAll(PDO::FETCH_COLUMN), 'extraEmails' => [],
            'events' => NOTIFY_DEFAULT_EVENTS, 'updatedAt' => '', 'updatedBy' => '', 'custom' => false];
}
function resolveRecipients(array $groupIds, array $extra): array {
    $out = array_fill_keys(cleanEmails($extra), true);
    if ($groupIds) {
        $in = implode(',', array_fill(0, count($groupIds), '?'));
        $s = db()->prepare("SELECT emails FROM notify_groups WHERE enabled=1 AND id IN ($in)"); $s->execute(array_values($groupIds));
        foreach ($s->fetchAll(PDO::FETCH_COLUMN) as $j) foreach (cleanEmails(json_decode($j, true) ?: []) as $e) $out[$e] = true;
    }
    return array_keys($out);
}
/** Called by audit(): queues a notification for every watched folder above (or at) the item. */
function notifyFromAudit(string $event, string $detail, string $nodeId, string $actor): void {
    if (!isset(AUDIT_NOTIFY[$event]) || $nodeId === '' || !mailReady()) return;
    $ev = AUDIT_NOTIFY[$event]; $n = nodeRow($nodeId, true); if (!$n) return;
    $ids = []; $cur = $n; $g = 0;
    while ($cur && $g++ < 64) { $ids[] = $cur['id']; if ($cur['parent_id'] === '') break; $cur = nodeRow($cur['parent_id'], true); }
    $in = implode(',', array_fill(0, count($ids), '?'));
    $s = db()->prepare("SELECT * FROM item_notify WHERE enabled=1 AND node_id IN ($in)"); $s->execute($ids);
    $text = str_contains($detail, $n['name']) ? $detail : $n['name'] . ' — ' . $detail;
    foreach ($s->fetchAll() as $c) {
        if (!in_array($ev, json_decode($c['events'], true) ?: [], true)) continue;
        if (!resolveRecipients(json_decode($c['group_ids'], true) ?: [], json_decode($c['extra_emails'], true) ?: [])) continue;
        db()->prepare('INSERT INTO notify_events(scope,event,detail,link,actor,ts) VALUES(?,?,?,?,?,?)')->execute([$c['node_id'], $ev, mb_substr($text, 0, 1000), $n['id'], $actor ?: 'system', time()]);
        $GLOBALS['FSN_NOTIFY_PENDING'] = true;
    }
}
/** Personal notices (shared with you, task assigned, mentions…) also go to the person's e-mail. */
function queueUserEmail(string $uid, string $text, string $link): void {
    if (!mailReady() || !settings()['emailUserNotices']) return;
    $u = fetchUser($uid); if (!$u || $u['disabled'] || !filter_var($u['email'], FILTER_VALIDATE_EMAIL)) return;
    $me = $GLOBALS['ME'] ?? null;
    db()->prepare('INSERT INTO notify_events(scope,event,detail,link,actor,ts) VALUES(?,?,?,?,?,?)')->execute(['user:' . $uid, 'notice', mb_substr($text, 0, 1000), $link, $me['name'] ?? 'system', time()]);
    $GLOBALS['FSN_NOTIFY_PENDING'] = true;
}
/**
 * Sends queued notifications in batches: one summary e-mail per watched folder (or per person) after
 * the quiet period (default 120 s) or when the oldest item is 10 minutes old.
 */
function notifyDispatch(bool $force = false, string $onlyScope = ''): int {
    if (!mailReady()) return 0;
    $d = db(); $now = time(); $S = settings();
    $last = (int)($d->query("SELECT value FROM settings WHERE key='__lastDispatch'")->fetchColumn() ?: 0);
    if (!$force && $now - $last < 20) return 0;
    $d->prepare("INSERT OR REPLACE INTO settings(key,value) VALUES('__lastDispatch',?)")->execute([(string)$now]);
    $batch = (int)$S['notifyBatchSec']; $sent = 0; $sys = ['id' => '', 'username' => 'system', 'role' => ''];
    foreach ($d->query('SELECT scope, MIN(ts) mn, MAX(ts) mx FROM notify_events WHERE status=0 GROUP BY scope')->fetchAll() as $o) {
        if ($onlyScope !== '' && $o['scope'] !== $onlyScope) continue;
        if (!$force && $batch > 0 && $now - (int)$o['mx'] < $batch && $now - (int)$o['mn'] < 600) continue;
        $ev = $d->prepare('SELECT * FROM notify_events WHERE status=0 AND scope=? ORDER BY id LIMIT 200'); $ev->execute([$o['scope']]);
        $rows = $ev->fetchAll(); if (!$rows) continue;
        $mark = $d->prepare('UPDATE notify_events SET status=?, attempts=attempts+1 WHERE id=?');
        if (str_starts_with($o['scope'], 'user:')) {
            $u = fetchUser(substr($o['scope'], 5)); $to = $u && !$u['disabled'] && filter_var($u['email'], FILTER_VALIDATE_EMAIL) ? [strtolower($u['email'])] : [];
            $title = 'Your FileShareNow notifications'; $label = $u['name'] ?? '';
        } else {
            $n = nodeRow($o['scope'], true); $c = $n ? itemNotify($n['id']) : null;
            $to = $n && $c && $c['enabled'] ? resolveRecipients($c['groupIds'], $c['extraEmails']) : [];
            $title = 'Activity in “' . ($n['name'] ?? 'a folder') . '”'; $label = $n['name'] ?? '';
        }
        if (!$to) { foreach ($rows as $r) $mark->execute([2, $r['id']]); continue; }
        $single = count($rows) === 1;
        $subject = '[FileShareNow' . ($label !== '' && !str_starts_with($o['scope'], 'user:') ? ' • ' . mb_substr($label, 0, 50) : '') . '] '
                 . ($single ? mb_substr(($rows[0]['event'] === 'notice' ? '' : NOTIFY_EVENTS[$rows[0]['event']] . ' — ') . $rows[0]['detail'], 0, 110) : count($rows) . ' updates');
        $tableRows = []; $text = "$title\n" . str_repeat('=', min(70, mb_strlen($title))) . "\n\n";
        foreach ($rows as $r) {
            $when = date('M j, g:i a', (int)$r['ts']); $what = $r['event'] === 'notice' ? $r['detail'] : NOTIFY_EVENTS[$r['event']] . ': ' . $r['detail'];
            $tableRows[] = [$when . ' — ' . $r['actor'], $what]; $text .= "• $when  {$r['actor']}: $what\n";
        }
        $url = itemUrl((string)$rows[count($rows) - 1]['link'] ?: (str_starts_with($o['scope'], 'user:') ? '' : $o['scope']));
        $text .= "\nOpen FileShareNow: $url\n\n" . $S['marking'] . " — sign-in required; files are never attached.\n";
        $html = mailHtml($single ? $title : count($rows) . ' new updates — ' . $title, '', $tableRows, $url, 'Open in FileShareNow');
        $err = sendMail([], $to, $subject, $text, $html);
        mailLog('notify', $to, $subject, $err === '' ? 'sent' : 'failed', $err, $o['scope']);
        if ($err === '') { foreach ($rows as $r) $mark->execute([1, $r['id']]); $sent++; audit('NOTIFICATION_SENT', count($rows) . ' update(s) to ' . count($to) . " recipient(s) — $label", 'success', $sys); }
        else { foreach ($rows as $r) $mark->execute([(int)$r['attempts'] + 1 >= 3 ? 3 : 0, $r['id']]); audit('NOTIFICATION_FAILED', "$label: $err", 'failure', $sys); }
    }
    $d->prepare('DELETE FROM notify_events WHERE status>0 AND ts<?')->execute([$now - 30 * 86400]);
    return $sent;
}
/** Runs the dispatcher after the HTTP response is sent (PHP-FPM), so users never wait on SMTP. */
function scheduleDispatch(bool $force = false, string $scope = ''): void {
    static $done = false; if ($done) return; $done = true;
    register_shutdown_function(function () use ($force, $scope) {
        if (session_status() === PHP_SESSION_ACTIVE) session_write_close();
        if (function_exists('fastcgi_finish_request')) @fastcgi_finish_request();
        ignore_user_abort(true); @set_time_limit(60);
        try { notifyDispatch($force, $scope); } catch (Throwable $e) { error_log('[FSN] dispatch: ' . $e->getMessage()); }
    });
}
function cronToken(): string {
    $t = (string)(db()->query("SELECT value FROM settings WHERE key='__cronToken'")->fetchColumn() ?: '');
    if ($t === '') { $t = bin2hex(random_bytes(20)); db()->prepare("INSERT OR REPLACE INTO settings(key,value) VALUES('__cronToken',?)")->execute([$t]); }
    return $t;
}
/** cPanel cron endpoint: GET index.php?cron=<token> (Administration → Email & notifications shows the full command). */
function handleCron(): never {
    $real = (string)(db()->query("SELECT value FROM settings WHERE key='__cronToken'")->fetchColumn() ?: '');
    header('Content-Type: text/plain; charset=utf-8');
    if ($real === '' || !hash_equals($real, (string)($_GET['cron'] ?? '')) || !rateLimit('cron_' . clientIp(), 30, 60)) { http_response_code(403); echo 'forbidden'; exit; }
    try { contentGc(); } catch (Throwable) {}
    try { credReminders(true); } catch (Throwable $e) { error_log('[FSN] credential reminders: ' . $e->getMessage()); }
    echo 'ok ' . notifyDispatch(true); exit;
}

/* ── Actions ── */
function handleMail(string $action, array $body, array $U, array $S): never {
    switch ($action) {
    case 'ngroups.list': {
        $out = array_map('groupOut', db()->query('SELECT * FROM notify_groups ORDER BY name COLLATE NOCASE')->fetchAll());
        if (!can('manageNotifications')) $out = array_map(fn($g) => array_diff_key($g, ['emails' => 1]), $out);
        $users = can('manageNotifications') ? db()->query("SELECT name, email FROM users WHERE disabled=0 AND email<>'' ORDER BY name COLLATE NOCASE")->fetchAll() : [];
        ok(['groups' => $out, 'users' => $users, 'mailReady' => mailReady()]);
    }
    case 'ngroups.save': {
        requireCap('manageNotifications');
        $name = trim(cleanStr($body['name'] ?? '', 100)); if ($name === '') fail('Enter a group name.');
        if ($bad = badEmails($body['emails'] ?? [])) fail('Not valid e-mail address(es): ' . implode(', ', array_slice($bad, 0, 5)));
        $emails = cleanEmails($body['emails'] ?? []); $id = cleanStr($body['id'] ?? '', 40); $now = time();
        $args = [$name, trim(cleanStr($body['description'] ?? '', 300)), json_encode($emails), !empty($body['isDefault']) ? 1 : 0, isset($body['enabled']) && !$body['enabled'] ? 0 : 1, $now, $U['name']];
        if ($id !== '') {
            $o = db()->prepare('SELECT * FROM notify_groups WHERE id=?'); $o->execute([$id]); $o = $o->fetch(); if (!$o) fail('Group not found.', 404);
            db()->prepare('UPDATE notify_groups SET name=?, description=?, emails=?, is_default=?, enabled=?, updated_at=?, updated_by=? WHERE id=?')->execute(array_merge($args, [$id]));
            $before = json_decode($o['emails'], true) ?: []; $added = array_diff($emails, $before); $removed = array_diff($before, $emails);
            audit('NOTIFY_GROUP_UPDATED', "$name: " . count($emails) . ' address(es)' . ($added ? '; added ' . implode(', ', $added) : '') . ($removed ? '; removed ' . implode(', ', $removed) : ''));
        } else {
            $id = newId('g');
            db()->prepare('INSERT INTO notify_groups(name,description,emails,is_default,enabled,updated_at,updated_by,id,created_at,created_by) VALUES(?,?,?,?,?,?,?,?,?,?)')->execute(array_merge($args, [$id, $now, $U['name']]));
            audit('NOTIFY_GROUP_CREATED', "$name with " . count($emails) . ' address(es)');
        }
        ok(['id' => $id]);
    }
    case 'ngroups.duplicate': {
        requireCap('manageNotifications');
        $s = db()->prepare('SELECT * FROM notify_groups WHERE id=?'); $s->execute([cleanStr($body['id'] ?? '', 40)]); $g = $s->fetch(); if (!$g) fail('Group not found.', 404);
        $id = newId('g'); $now = time();
        db()->prepare('INSERT INTO notify_groups(id,name,description,emails,is_default,enabled,created_at,created_by,updated_at,updated_by) VALUES(?,?,?,?,0,?,?,?,?,?)')
            ->execute([$id, mb_substr($g['name'] . ' - Copy', 0, 100), $g['description'], $g['emails'], $g['enabled'], $now, $U['name'], $now, $U['name']]);
        audit('NOTIFY_GROUP_DUPLICATED', $g['name']); ok(['id' => $id]);
    }
    case 'ngroups.delete': {
        requireCap('manageNotifications');
        $s = db()->prepare('SELECT name FROM notify_groups WHERE id=?'); $s->execute([cleanStr($body['id'] ?? '', 40)]); $n = $s->fetchColumn(); if ($n === false) fail('Group not found.', 404);
        db()->prepare('DELETE FROM notify_groups WHERE id=?')->execute([cleanStr($body['id'], 40)]); audit('NOTIFY_GROUP_DELETED', (string)$n); ok();
    }
    case 'notify.get': {
        $n = loadNode($body['id'] ?? '', 1, 'Folder'); if ($n['type'] !== 'folder') fail('Notifications are set on folders and workspaces.');
        $c = itemNotify($n['id']); $rcpt = resolveRecipients($c['groupIds'], $c['extraEmails']);
        $groups = array_map(fn($g) => array_diff_key(groupOut($g), ['emails' => 1]), db()->query('SELECT * FROM notify_groups ORDER BY name COLLATE NOCASE')->fetchAll());
        $log = db()->prepare('SELECT ts,kind,to_list,subject,status,error,actor FROM mail_log WHERE scope=? ORDER BY id DESC LIMIT 25'); $log->execute([$n['id']]);
        $pend = db()->prepare('SELECT COUNT(*) FROM notify_events WHERE scope=? AND status=0'); $pend->execute([$n['id']]);
        $canEdit = nodePerm($n) >= 4 && can('sendEmail');
        ok(['config' => $c, 'groups' => $groups, 'events' => NOTIFY_EVENTS, 'recipients' => $canEdit ? $rcpt : [], 'recipientCount' => count($rcpt), 'canEdit' => $canEdit,
            'mailReady' => mailReady(), 'batchSec' => (int)$S['notifyBatchSec'], 'pending' => (int)$pend->fetchColumn(),
            'log' => array_map(fn($r) => ['ts' => iso((int)$r['ts']), 'kind' => $r['kind'], 'to' => $r['to_list'], 'subject' => $r['subject'], 'status' => $r['status'], 'error' => $r['error'], 'actor' => $r['actor']], $log->fetchAll())]);
    }
    case 'notify.save': {
        $n = loadNode($body['id'] ?? '', 4, 'Folder'); requireCap('sendEmail'); if ($n['type'] !== 'folder') fail('Notifications are set on folders and workspaces.');
        if ($bad = badEmails($body['extraEmails'] ?? [])) fail('Not valid e-mail address(es): ' . implode(', ', array_slice($bad, 0, 5)));
        $valid = db()->query('SELECT id FROM notify_groups')->fetchAll(PDO::FETCH_COLUMN);
        $gids = array_values(array_intersect(array_map('strval', (array)($body['groupIds'] ?? [])), $valid));
        $events = array_values(array_intersect(array_map('strval', (array)($body['events'] ?? [])), array_keys(NOTIFY_EVENTS)));
        $extra = cleanEmails($body['extraEmails'] ?? [], 500);
        db()->prepare('INSERT OR REPLACE INTO item_notify(node_id,enabled,group_ids,extra_emails,events,updated_at,updated_by) VALUES(?,?,?,?,?,?,?)')
            ->execute([$n['id'], !empty($body['enabled']) ? 1 : 0, json_encode($gids), json_encode($extra), json_encode($events), time(), $U['name']]);
        audit('NOTIFY_SETTINGS_CHANGED', ($body['enabled'] ? 'On' : 'Off') . '; ' . count($gids) . ' group(s), ' . count($extra) . ' extra address(es), ' . count($events) . ' event type(s) — ' . $n['name'], 'success', null, $n['id']);
        ok();
    }
    case 'mail.send': {
        requireCap('sendEmail');
        if (!mailReady()) fail('E-mail is not set up yet. An Administrator can configure it in Administration → Email & notifications.');
        if (!rateLimit('mail_' . $U['id'], 30, 3600)) fail('E-mail limit reached (30 per hour). Try again later.', 429);
        if ($bad = badEmails($body['to'] ?? [])) fail('Not valid e-mail address(es): ' . implode(', ', array_slice($bad, 0, 5)));
        $valid = db()->query('SELECT id FROM notify_groups WHERE enabled=1')->fetchAll(PDO::FETCH_COLUMN);
        $gids = array_values(array_intersect(array_map('strval', (array)($body['groupIds'] ?? [])), $valid));
        $uids = array_slice(array_map(fn($x) => cleanStr($x, 40), (array)($body['userIds'] ?? [])), 0, 100);
        $direct = cleanEmails($body['to'] ?? [], 100);
        foreach ($uids as $uid) { $t = fetchUser($uid); if ($t && !$t['disabled'] && filter_var($t['email'], FILTER_VALIDATE_EMAIL)) $direct[] = strtolower($t['email']); }
        $direct = array_values(array_unique($direct));
        $groupRcpt = array_values(array_diff(resolveRecipients($gids, []), $direct));
        if (!$direct && !$groupRcpt) fail('Choose at least one recipient with an e-mail address.');
        if (count($direct) + count($groupRcpt) > 200) fail('Too many recipients (200 maximum).');
        $subject = trim(cleanStr(headerSafe((string)($body['subject'] ?? '')), 200)); if ($subject === '') fail('Enter a subject.');
        $msg = trim(cleanStr($body['message'] ?? '', 10000, true));
        $rows = []; $links = ''; $firstId = '';
        foreach (array_slice((array)($body['ids'] ?? []), 0, 50) as $id) {
            $n = nodeRow(cleanStr($id, 40)); if (!$n || nodePerm($n) < 1) continue;
            $firstId = $firstId ?: $n['id']; $loc = locationLabel($n);
            $rows[] = [$n['name'], $loc . ($n['type'] === 'file' ? ' • ' . number_format((int)$n['size']) . ' bytes • v' . $n['version'] : ' • folder') . ' • ' . itemUrl($n['id'])];
            $links .= "• {$n['name']} ($loc): " . itemUrl($n['id']) . "\n";
        }
        $pub = trim((string)($body['publicUrl'] ?? ''));
        if ($pub !== '' && !str_starts_with($pub, appBaseUrl() . '?s=')) fail('That is not a FileShareNow public link.');
        $url = $pub !== '' ? $pub : itemUrl($firstId);
        $text = $msg . "\n\n" . ($links ? "Documents (sign-in required):\n$links\n" : '') . ($pub !== '' ? "Public link: $pub\n\n" : '') . "Sent by {$U['name']} via FileShareNow\n" . $S['marking'] . "\n";
        $html = mailHtml($subject, '<p style="margin:0 0 6px;font-size:13px;color:#5f6b7d">From ' . htmlspecialchars($U['name'], ENT_QUOTES, 'UTF-8') . '</p><div style="font-size:14px;line-height:1.5">' . nl2br(htmlspecialchars($msg, ENT_QUOTES, 'UTF-8')) . '</div>',
                         $rows, $url, $pub !== '' ? 'Open shared item' : ($rows ? 'Open in FileShareNow' : 'Open FileShareNow'));
        if ($pub !== '') $html = str_replace('Sign-in is required. Files are never attached to FileShareNow e-mails.', 'This public link may require a password and expires on the date set by the sender.', $html);
        $err = sendMail($direct, $groupRcpt, $subject, $text, $html);
        $all = array_merge($direct, $groupRcpt);
        mailLog('message', $all, $subject, $err === '' ? 'sent' : 'failed', $err, $firstId);
        audit($err === '' ? 'EMAIL_SENT' : 'EMAIL_FAILED', "“{$subject}” to " . count($all) . ' recipient(s)' . ($rows ? ', ' . count($rows) . ' item link(s)' : '') . ($pub !== '' ? ', public link' : '') . ($err ? " — $err" : ''), $err === '' ? 'success' : 'failure', null, $firstId);
        if ($err !== '') fail('The e-mail could not be sent: ' . $err);
        ok(['count' => count($all)]);
    }
    case 'mail.test': {
        requireCap('manageSettings');
        $to = cleanEmails($body['to'] ?? [], 5); if (!$to) fail('Enter a valid e-mail address.');
        $S2 = settings(true); $subject = 'FileShareNow test e-mail';
        $err = sendMail($to, [], $subject, "This is a test message from FileShareNow.\nIf you received it, e-mail delivery is working.\nServer: " . ($S2['smtpHost'] ?: 'PHP mail()') . "\n",
            mailHtml('E-mail delivery is working', '<p style="font-size:14px">This test was sent by ' . htmlspecialchars($U['name'], ENT_QUOTES, 'UTF-8') . ' from Administration → Email &amp; notifications.</p>',
                [['Server', $S2['smtpHost'] ?: 'PHP mail()'], ['Security', $S2['smtpSecure']], ['From', $S2['mailFrom']]], appBaseUrl(), 'Open FileShareNow'));
        mailLog('test', $to, $subject, $err === '' ? 'sent' : 'failed', $err);
        audit($err === '' ? 'EMAIL_TEST_SENT' : 'EMAIL_TEST_FAILED', implode(', ', $to) . ($err ? " — $err" : ''), $err === '' ? 'success' : 'failure');
        if ($err !== '') fail('Test failed: ' . $err);
        ok();
    }
    case 'mail.log': {
        requireCap('viewAudit');
        $rows = db()->query('SELECT l.*, n.name AS item FROM mail_log l LEFT JOIN nodes n ON n.id=l.scope ORDER BY l.id DESC LIMIT 300')->fetchAll();
        ok(['rows' => array_map(fn($r) => ['ts' => iso((int)$r['ts']), 'kind' => $r['kind'], 'item' => $r['item'] ?? (str_starts_with($r['scope'], 'user:') ? 'Personal notice' : ''), 'to' => $r['to_list'],
            'subject' => $r['subject'], 'status' => $r['status'], 'error' => $r['error'], 'actor' => $r['actor']], $rows),
            'pending' => (int)db()->query('SELECT COUNT(*) FROM notify_events WHERE status=0')->fetchColumn(), 'cronUrl' => can('manageSettings') ? appBaseUrl() . '?cron=' . cronToken() : '']);
    }
    case 'mail.dispatchNow': requireCap('manageNotifications'); ok(['sent' => notifyDispatch(true)]);
    }
    fail('Unknown action.', 404);
}

// ═══════════════════════════════════════════════════════════════════
//  RAW ENDPOINTS — upload chunks, downloads, ZIP, public links
// ═══════════════════════════════════════════════════════════════════
function handleChunk(): never {
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') fail('Method not allowed', 405);
    if (!sameOrigin()) fail('Cross-origin request rejected', 403);
    if (!rateLimit('api_' . clientIp(), 900, 60)) fail('Too many requests.', 429);
    if (!csrfValid()) fail('Your page is out of date. Reload and try again.', 403, ['csrf' => csrfToken()]);
    [$state, $u] = sessionState();
    if ($state !== 'active') fail($state === 'locked' ? 'Session locked.' : 'Your session has ended. Please sign in again.', $state === 'locked' ? 423 : 401);
    $GLOBALS['ME'] = $u; touchSession(true);
    $id = cleanStr($_GET['chunk'] ?? '', 40);
    $s = db()->prepare('SELECT * FROM uploads WHERE id=? AND user_id=?'); $s->execute([$id, $u['id']]); $up = $s->fetch();
    if (!$up) fail('Upload not found or expired. Start again.', 404);
    if ((int)($_GET['i'] ?? -1) !== (int)$up['chunks']) fail('Chunk out of order.', 409, ['expected' => (int)$up['chunks']]);
    $data = (string)file_get_contents('php://input', false, null, 0, FSN_CHUNK + 1);
    if (strlen($data) === 0 || strlen($data) > FSN_CHUNK) fail('Invalid chunk size.');
    if ((int)$up['received'] + strlen($data) > (int)$up['size']) fail('More data than declared.', 413);
    if (file_put_contents(tmpDir() . "/$id.part", $data, FILE_APPEND | LOCK_EX) === false) fail('Server could not store the upload.', 500);
    db()->prepare('UPDATE uploads SET received=received+?, chunks=chunks+1 WHERE id=?')->execute([strlen($data), $id]);
    ok(['received' => (int)$up['received'] + strlen($data)]);
}
function requireActiveForGet(): array {
    [$state, $u] = sessionState();
    if ($state !== 'active') { http_response_code($state === 'locked' ? 423 : 401); header('Content-Type: text/plain; charset=utf-8'); echo $state === 'locked' ? 'Session locked. Return to FileShareNow and unlock it.' : 'Please sign in to FileShareNow first.'; exit; }
    $GLOBALS['ME'] = $u; touchSession(true); return $u;
}
function contentDisposition(string $kind, string $name): string { return "$kind; filename=\"" . preg_replace('/[^\x20-\x7E]|["\\\\]/', '_', $name) . "\"; filename*=UTF-8''" . rawurlencode($name); }
function streamFile(array $f, bool $inline, string $nameOverride = '', ?array $ver = null): never {
    @set_time_limit(0);
    while (ob_get_level()) ob_end_clean();
    $ext = $ver['ext'] ?? $f['ext']; $inline = $inline && isset(INLINE_TYPES[$ext]);
    header_remove('Content-Security-Policy');
    header($ext === 'pdf' && $inline ? "Content-Security-Policy: default-src 'none'; object-src 'self'; style-src 'unsafe-inline'; img-src data:" : "Content-Security-Policy: default-src 'none'; img-src 'self' data:; media-src 'self'; style-src 'unsafe-inline'; sandbox");
    header('X-Frame-Options: SAMEORIGIN');
    header('Content-Type: ' . ($inline ? INLINE_TYPES[$ext] : 'application/octet-stream'));
    header('Content-Disposition: ' . contentDisposition($inline ? 'inline' : 'attachment', $nameOverride ?: $f['name']));
    header('Content-Length: ' . (int)($ver['size'] ?? $f['size']));
    header('X-Content-Type-Options: nosniff'); header('Cache-Control: private, no-store');
    decryptFileStream(storagePath($ver['storage'] ?? $f['storage']), function (string $c): void { echo $c; flush(); });
    exit;
}
function handleDownload(): never {
    requireActiveForGet();
    $f = nodeRow(cleanStr($_GET['dl'] ?? '', 40));
    if (!$f || $f['type'] !== 'file' || nodePerm($f) < 1) { http_response_code(404); header('Content-Type: text/plain'); echo 'Not found.'; exit; }
    $ver = null; $name = '';
    if (!empty($_GET['v'])) {
        $s = db()->prepare('SELECT * FROM versions WHERE id=? AND node_id=?'); $s->execute([(int)$_GET['v'], $f['id']]); $ver = $s->fetch() ?: null;
        if (!$ver) { http_response_code(404); exit; }
        $e = $ver['ext'] !== '' ? '.' . $ver['ext'] : ''; $name = ($e ? substr($ver['name'], 0, -strlen($e)) : $ver['name']) . ' (v' . $ver['version'] . ')' . $e;
    }
    $inline = !empty($_GET['inline']);
    audit($ver ? 'FILE_VERSION_DOWNLOADED' : ($inline ? 'FILE_VIEWED' : 'FILE_DOWNLOADED'), $f['name'] . ' (v' . ($ver['version'] ?? $f['version']) . ')', 'success', null, $f['id']);
    touchRecent($f['id']);
    streamFile($f, $inline, $name, $ver);
}
function handleZip(): never {
    $u = requireActiveForGet(); $tok = cleanStr($_GET['zip'] ?? '', 64);
    $z = $_SESSION['zips'][$tok] ?? null; unset($_SESSION['zips'][$tok]);
    $path = tmpDir() . '/zip_' . preg_replace('/[^a-f0-9]/', '', $tok) . '.zip';
    if (!$z || $z['uid'] !== $u['id'] || !is_file($path)) { http_response_code(404); header('Content-Type: text/plain'); echo 'Download link expired. Try again from FileShareNow.'; exit; }
    @set_time_limit(0); while (ob_get_level()) ob_end_clean();
    header('Content-Type: application/zip'); header('Content-Disposition: ' . contentDisposition('attachment', $z['name']));
    header('Content-Length: ' . filesize($path)); header('X-Content-Type-Options: nosniff'); header('Cache-Control: private, no-store');
    readfile($path); @unlink($path); exit;
}

/* ── Public share links: ?s=<token>  (rate limited, password-protected, expiring, audited) ── */
function linkState(array $l, ?array $n): string {
    if (!$n) return 'This link is no longer available.';
    if (!settings()['externalSharing']) return 'External sharing has been turned off.';
    if ($l['revoked_at']) return 'This link was turned off by its owner.';
    if ($l['expires_at'] && $l['expires_at'] <= time()) return 'This link has expired.';
    if ($l['max_downloads'] && $l['downloads'] >= $l['max_downloads']) return 'This link has reached its download limit.';
    if ($n['classification'] === 'Restricted') return 'This item is restricted and can no longer be shared publicly.';
    $c = fetchUser($l['created_by']); if (!$c || $c['disabled']) return 'This link is no longer available.';
    return '';
}
function publicPage(string $title, string $bodyHtml, string $nonce): never {
    header('Content-Type: text/html; charset=utf-8');
    $mark = htmlspecialchars((string)settings()['marking'], ENT_QUOTES, 'UTF-8');
    echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow">'
       . '<title>' . htmlspecialchars($title, ENT_QUOTES, 'UTF-8') . ' — FileShareNow</title><style>'
       . ':root{--p:#0b5cad;--ink:#1d2433;--mut:#5f6b7d;--line:#dbe1ea}*{box-sizing:border-box}body{margin:0;font-family:"Segoe UI",Roboto,Arial,sans-serif;background:#f3f6fa;color:var(--ink)}'
       . 'header{background:linear-gradient(135deg,#0b5cad,#1f86d8);color:#fff;padding:14px 22px;font-weight:700;font-size:19px}.mark{background:#132033;color:#cfe0f5;font-size:11px;text-align:center;padding:4px;letter-spacing:.4px}'
       . 'main{max-width:760px;margin:30px auto;padding:0 16px}.card{background:#fff;border:1px solid var(--line);border-radius:12px;padding:24px;box-shadow:0 6px 24px rgba(15,40,80,.07)}'
       . 'h1{font-size:20px;margin:0 0 6px}p{color:var(--mut);line-height:1.5}.btn{display:inline-block;background:var(--p);color:#fff;border:0;border-radius:8px;padding:10px 16px;font:inherit;font-weight:600;text-decoration:none;cursor:pointer}'
       . 'input{width:100%;padding:10px;border:1px solid #b9c4d3;border-radius:8px;font:inherit;margin:8px 0 12px}table{width:100%;border-collapse:collapse;margin-top:12px}td{padding:9px 6px;border-top:1px solid var(--line);font-size:14px}'
       . '.err{color:#b42318}.meta{font-size:13px;color:var(--mut)}footer{text-align:center;color:var(--mut);font-size:12px;padding:20px}</style></head><body>'
       . "<div class=\"mark\">$mark</div><header>FileShareNow</header><main><div class=\"card\">$bodyHtml</div></main><footer>Shared securely with FileShareNow. Downloads are logged.</footer></body></html>";
    exit;
}
function handlePublicLink(string $nonce): never {
    $tok = (string)($_GET['s'] ?? '');
    if (!rateLimit('link_' . clientIp(), 120, 300)) { http_response_code(429); publicPage('Too many requests', '<h1>Too many requests</h1><p>Wait a few minutes and try again.</p>', $nonce); }
    $s = db()->prepare('SELECT * FROM links WHERE token_hash=?'); $s->execute([hash('sha256', $tok)]); $l = $s->fetch();
    $sys = ['id' => '', 'username' => 'anonymous', 'role' => 'external'];
    if (!$l) { audit('LINK_INVALID', 'Unknown link token', 'failure', $sys); http_response_code(404); publicPage('Link not found', '<h1>Link not found</h1><p>Check the address, or ask the sender for a new link.</p>', $nonce); }
    $n = nodeRow($l['node_id']);
    if ($why = linkState($l, $n)) { audit('LINK_DENIED', $why, 'failure', $sys, $l['node_id']); http_response_code(410); publicPage('Link unavailable', '<h1>Link unavailable</h1><p>' . htmlspecialchars($why) . '</p>', $nonce); }
    $e = fn($x) => htmlspecialchars((string)$x, ENT_QUOTES, 'UTF-8'); $self = '?s=' . rawurlencode($tok); $okKey = 'link_ok_' . $l['id'];
    if ($l['pw_hash'] !== '' && empty($_SESSION[$okKey])) {
        $msg = '';
        if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
            if (!csrfValid((string)($_POST['csrf'] ?? '')) || !sameOrigin()) $msg = 'Your page expired. Try again.';
            elseif (!rateLimit('linkpw_' . $l['id'] . clientIp(), 8, 900)) $msg = 'Too many attempts. Wait 15 minutes.';
            elseif (password_verify((string)($_POST['pw'] ?? ''), $l['pw_hash'])) { session_regenerate_id(true); $_SESSION[$okKey] = time(); audit('LINK_UNLOCKED', 'Password accepted', 'success', $sys, $n['id']); header('Location: ' . $self, true, 303); exit; }
            else { $msg = 'That password is not correct.'; audit('LINK_PASSWORD_FAILED', 'Wrong link password', 'failure', $sys, $n['id']); }
        }
        publicPage('Password required', '<h1>🔒 Password required</h1><p>The person who shared this item protected it with a password.</p>'
            . '<form method="post" action="' . $e($self) . '"><input type="hidden" name="csrf" value="' . $e(csrfToken()) . '"><label for="pw">Password</label><input id="pw" name="pw" type="password" autocomplete="off" required autofocus>'
            . ($msg ? '<p class="err">' . $e($msg) . '</p>' : '') . '<button class="btn" type="submit">Open</button></form>', $nonce);
    }
    $fileId = cleanStr($_GET['f'] ?? '', 40);
    $target = $n;
    if ($n['type'] === 'folder' && $fileId !== '') {
        $t = nodeRow($fileId); if (!$t || $t['type'] !== 'file' || !in_array($t['id'], descendants($n['id']), true) || $t['classification'] === 'Restricted') { http_response_code(404); publicPage('Not found', '<h1>Not found</h1>', $nonce); }
        $target = $t;
    }
    if (isset($_GET['get']) && $target['type'] === 'file') {
        $inline = $_GET['get'] === 'view';
        if (!$inline && !$l['allow_download']) { http_response_code(403); publicPage('View only', '<h1>View only</h1><p>The owner allowed viewing but not downloading.</p>', $nonce); }
        db()->prepare('UPDATE links SET ' . ($inline ? 'views=views+1' : 'downloads=downloads+1') . ', last_access=? WHERE id=?')->execute([time(), $l['id']]);
        audit($inline ? 'LINK_VIEWED' : 'LINK_DOWNLOADED', $target['name'] . ' via public link from ' . clientIp(), 'success', $sys, $target['id']);
        if (!$inline) notifyUser($l['created_by'], "Someone downloaded “{$target['name']}” from your public link.", 'node:' . $n['id']);
        streamFile($target, $inline);
    }
    db()->prepare('UPDATE links SET views=views+1, last_access=? WHERE id=?')->execute([time(), $l['id']]);
    audit('LINK_OPENED', $n['name'] . ' from ' . clientIp(), 'success', $sys, $n['id']);
    $fmt = fn($b) => $b < 1048576 ? round($b / 1024, 1) . ' KB' : round($b / 1048576, 1) . ' MB';
    $exp = $l['expires_at'] ? 'Link expires ' . gmdate('M j, Y', (int)$l['expires_at']) . ' (UTC).' : '';
    $actions = function (array $f) use ($e, $self, $l, $n) {
        $q = $f['id'] !== $n['id'] ? '&f=' . rawurlencode($f['id']) : '';
        $h = isset(INLINE_TYPES[$f['ext']]) ? '<a class="btn" href="' . $e($self . $q . '&get=view') . '" target="_blank" rel="noopener">View</a> ' : '';
        return $h . ($l['allow_download'] ? '<a class="btn" href="' . $e($self . $q . '&get=dl') . '">Download</a>' : '<span class="meta">View only</span>');
    };
    if ($n['type'] === 'file') {
        publicPage($n['name'], '<p class="meta">' . $e(userName($l['created_by'])) . ' shared a file with you</p><h1>📄 ' . $e($n['name']) . '</h1><p class="meta">' . $fmt((int)$n['size']) . ' • version ' . (int)$n['version'] . ' • ' . $e($exp) . '</p>'
            . ($l['note'] ? '<p>“' . $e($l['note']) . '”</p>' : '') . '<p>' . $actions($n) . '</p>', $nonce);
    }
    $rows = ''; $ids = descendants($n['id']); $count = 0;
    foreach (array_slice($ids, 0, 2000) as $x) {
        $r = nodeRow($x); if (!$r || $r['type'] !== 'file' || $r['classification'] === 'Restricted') continue;
        $p = []; $c = $r; $g = 0; while ($c['parent_id'] !== $n['id'] && $g++ < 30 && ($c = nodeRow($c['parent_id']))) array_unshift($p, $c['name']);
        $rows .= '<tr><td>📄 ' . $e(($p ? implode(' / ', $p) . ' / ' : '') . $r['name']) . '<div class="meta">' . $fmt((int)$r['size']) . '</div></td><td style="text-align:right;white-space:nowrap">' . $actions($r) . '</td></tr>';
        if (++$count >= 500) break;
    }
    publicPage($n['name'], '<p class="meta">' . $e(userName($l['created_by'])) . ' shared a folder with you</p><h1>📁 ' . $e($n['name']) . '</h1><p class="meta">' . $count . ' file(s) • ' . $e($exp) . '</p>'
        . ($l['note'] ? '<p>“' . $e($l['note']) . '”</p>' : '') . ($rows ? "<table>$rows</table>" : '<p>This folder is empty.</p>'), $nonce);
}

// ═══════════════════════════════════════════════════════════════════
//  BOOTSTRAP + PAGE
// ═══════════════════════════════════════════════════════════════════
function asset(string $name): string {
    static $a = null;
    if ($a === null) {
        $a = []; $raw = (string)file_get_contents(__FILE__, false, null, __COMPILER_HALT_OFFSET__);
        $parts = preg_split('/^--FSN-ASSET:([A-Za-z0-9._-]+)--\R/m', $raw, -1, PREG_SPLIT_DELIM_CAPTURE);
        for ($i = 1; $i + 1 < count($parts); $i += 2) $a[$parts[$i]] = $parts[$i + 1];
    }
    return $a[$name] ?? '';
}
/* CM-7 / AC-3: one data folder, locked down */
function ensureStorage(): void {
    if (!is_dir(FSN_DATA_DIR)) @mkdir(FSN_DATA_DIR, 0700, true);
    if (!is_file(FSN_DATA_DIR . '/.htaccess')) @file_put_contents(FSN_DATA_DIR . '/.htaccess', "# Auto-generated — deny all web access\n<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n    Order allow,deny\n    Deny from all\n</IfModule>\nOptions -Indexes\n");
    if (!is_file(FSN_DATA_DIR . '/index.html')) @file_put_contents(FSN_DATA_DIR . '/index.html', '');
}

ensureStorage();
ini_set('display_errors', '0'); ini_set('display_startup_errors', '0'); ini_set('log_errors', '1');
ini_set('error_log', FSN_DATA_DIR . '/php-error.log'); ini_set('memory_limit', '512M'); error_reporting(E_ALL);
set_exception_handler(function (Throwable $e): void {
    error_log('[FSN] ' . get_class($e) . ': ' . $e->getMessage() . ' @ line ' . $e->getLine());
    if (!headers_sent()) { http_response_code(500); if (isset($_GET['api'])) { header('Content-Type: application/json'); echo '{"ok":false,"error":"Server error. The event was logged."}'; return; } }
    echo 'Server error. The event was logged.';
});
// Block direct requests for this file's own data if the host ignores .htaccess
if (preg_match('#/data(/|$)#', (string)parse_url((string)($_SERVER['REQUEST_URI'] ?? ''), PHP_URL_PATH)) && PHP_SAPI === 'cli-server') { http_response_code(403); exit; }

enforceHttps();
$NONCE = base64_encode(random_bytes(16));
sendSecurityHeaders($NONCE);
if (isset($_GET['cron'])) handleCron();   // cPanel cron: send queued notifications, run retention
startSecureSession();

if (isset($_GET['s']))   handlePublicLink($NONCE);
if (isset($_GET['api'])) handleApi();
if (isset($_GET['dl']))  handleDownload();
if (isset($_GET['zip'])) handleZip();

if (!in_array($_SERVER['REQUEST_METHOD'] ?? 'GET', ['GET', 'HEAD'], true)) { http_response_code(405); exit; }
db();
$CSRF = csrfToken();
$n = htmlspecialchars($NONCE, ENT_QUOTES, 'UTF-8');
header('Content-Type: text/html; charset=utf-8');
?><!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow,noarchive">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220 0 24 24%22%3E%3Cpath fill=%22%230b5cad%22 d=%22M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z%22/%3E%3C/svg%3E">
<meta name="csrf-token" content="<?= htmlspecialchars($CSRF, ENT_QUOTES, 'UTF-8') ?>">
<title>FileShareNow <?= htmlspecialchars(FSN_APP_VERSION, ENT_QUOTES, 'UTF-8') ?></title>
<style id="antiClickjack">body{display:none!important}</style>
<script nonce="<?= $n ?>">
<?php echo asset('purify.js'); ?>
</script>
<style>
<?php echo asset('app.css'); ?>
</style>
</head>
<body>
<?php echo asset('body.html'); ?>
<script nonce="<?= $n ?>">
<?php echo asset('qrcode.js'); ?>
</script>
<script nonce="<?= $n ?>">
<?php echo asset('app.js'); ?>
</script>
</body>
</html>
<?php
exit;
__halt_compiler();

--FSN-ASSET:purify.js--
/*! @license DOMPurify 3.1.6 | (c) Cure53 and other contributors | Released under the Apache license 2.0 and Mozilla Public License 2.0 | github.com/cure53/DOMPurify/blob/3.1.6/LICENSE */
!function(e,t){"object"==typeof exports&&"undefined"!=typeof module?module.exports=t():"function"==typeof define&&define.amd?define(t):(e="undefined"!=typeof globalThis?globalThis:e||self).DOMPurify=t()}(this,(function(){"use strict";const{entries:e,setPrototypeOf:t,isFrozen:n,getPrototypeOf:o,getOwnPropertyDescriptor:r}=Object;let{freeze:i,seal:a,create:l}=Object,{apply:c,construct:s}="undefined"!=typeof Reflect&&Reflect;i||(i=function(e){return e}),a||(a=function(e){return e}),c||(c=function(e,t,n){return e.apply(t,n)}),s||(s=function(e,t){return new e(...t)});const u=b(Array.prototype.forEach),m=b(Array.prototype.pop),p=b(Array.prototype.push),f=b(String.prototype.toLowerCase),d=b(String.prototype.toString),h=b(String.prototype.match),g=b(String.prototype.replace),T=b(String.prototype.indexOf),y=b(String.prototype.trim),E=b(Object.prototype.hasOwnProperty),_=b(RegExp.prototype.test),A=(N=TypeError,function(){for(var e=arguments.length,t=new Array(e),n=0;n<e;n++)t[n]=arguments[n];return s(N,t)});var N;function b(e){return function(t){for(var n=arguments.length,o=new Array(n>1?n-1:0),r=1;r<n;r++)o[r-1]=arguments[r];return c(e,t,o)}}function S(e,o){let r=arguments.length>2&&void 0!==arguments[2]?arguments[2]:f;t&&t(e,null);let i=o.length;for(;i--;){let t=o[i];if("string"==typeof t){const e=r(t);e!==t&&(n(o)||(o[i]=e),t=e)}e[t]=!0}return e}function R(e){for(let t=0;t<e.length;t++){E(e,t)||(e[t]=null)}return e}function w(t){const n=l(null);for(const[o,r]of e(t)){E(t,o)&&(Array.isArray(r)?n[o]=R(r):r&&"object"==typeof r&&r.constructor===Object?n[o]=w(r):n[o]=r)}return n}function C(e,t){for(;null!==e;){const n=r(e,t);if(n){if(n.get)return b(n.get);if("function"==typeof n.value)return b(n.value)}e=o(e)}return function(){return null}}const L=i(["a","abbr","acronym","address","area","article","aside","audio","b","bdi","bdo","big","blink","blockquote","body","br","button","canvas","caption","center","cite","code","col","colgroup","content","data","datalist","dd","decorator","del","details","dfn","dialog","dir","div","dl","dt","element","em","fieldset","figcaption","figure","font","footer","form","h1","h2","h3","h4","h5","h6","head","header","hgroup","hr","html","i","img","input","ins","kbd","label","legend","li","main","map","mark","marquee","menu","menuitem","meter","nav","nobr","ol","optgroup","option","output","p","picture","pre","progress","q","rp","rt","ruby","s","samp","section","select","shadow","small","source","spacer","span","strike","strong","style","sub","summary","sup","table","tbody","td","template","textarea","tfoot","th","thead","time","tr","track","tt","u","ul","var","video","wbr"]),D=i(["svg","a","altglyph","altglyphdef","altglyphitem","animatecolor","animatemotion","animatetransform","circle","clippath","defs","desc","ellipse","filter","font","g","glyph","glyphref","hkern","image","line","lineargradient","marker","mask","metadata","mpath","path","pattern","polygon","polyline","radialgradient","rect","stop","style","switch","symbol","text","textpath","title","tref","tspan","view","vkern"]),v=i(["feBlend","feColorMatrix","feComponentTransfer","feComposite","feConvolveMatrix","feDiffuseLighting","feDisplacementMap","feDistantLight","feDropShadow","feFlood","feFuncA","feFuncB","feFuncG","feFuncR","feGaussianBlur","feImage","feMerge","feMergeNode","feMorphology","feOffset","fePointLight","feSpecularLighting","feSpotLight","feTile","feTurbulence"]),O=i(["animate","color-profile","cursor","discard","font-face","font-face-format","font-face-name","font-face-src","font-face-uri","foreignobject","hatch","hatchpath","mesh","meshgradient","meshpatch","meshrow","missing-glyph","script","set","solidcolor","unknown","use"]),x=i(["math","menclose","merror","mfenced","mfrac","mglyph","mi","mlabeledtr","mmultiscripts","mn","mo","mover","mpadded","mphantom","mroot","mrow","ms","mspace","msqrt","mstyle","msub","msup","msubsup","mtable","mtd","mtext","mtr","munder","munderover","mprescripts"]),k=i(["maction","maligngroup","malignmark","mlongdiv","mscarries","mscarry","msgroup","mstack","msline","msrow","semantics","annotation","annotation-xml","mprescripts","none"]),M=i(["#text"]),I=i(["accept","action","align","alt","autocapitalize","autocomplete","autopictureinpicture","autoplay","background","bgcolor","border","capture","cellpadding","cellspacing","checked","cite","class","clear","color","cols","colspan","controls","controlslist","coords","crossorigin","datetime","decoding","default","dir","disabled","disablepictureinpicture","disableremoteplayback","download","draggable","enctype","enterkeyhint","face","for","headers","height","hidden","high","href","hreflang","id","inputmode","integrity","ismap","kind","label","lang","list","loading","loop","low","max","maxlength","media","method","min","minlength","multiple","muted","name","nonce","noshade","novalidate","nowrap","open","optimum","pattern","placeholder","playsinline","popover","popovertarget","popovertargetaction","poster","preload","pubdate","radiogroup","readonly","rel","required","rev","reversed","role","rows","rowspan","spellcheck","scope","selected","shape","size","sizes","span","srclang","start","src","srcset","step","style","summary","tabindex","title","translate","type","usemap","valign","value","width","wrap","xmlns","slot"]),U=i(["accent-height","accumulate","additive","alignment-baseline","ascent","attributename","attributetype","azimuth","basefrequency","baseline-shift","begin","bias","by","class","clip","clippathunits","clip-path","clip-rule","color","color-interpolation","color-interpolation-filters","color-profile","color-rendering","cx","cy","d","dx","dy","diffuseconstant","direction","display","divisor","dur","edgemode","elevation","end","fill","fill-opacity","fill-rule","filter","filterunits","flood-color","flood-opacity","font-family","font-size","font-size-adjust","font-stretch","font-style","font-variant","font-weight","fx","fy","g1","g2","glyph-name","glyphref","gradientunits","gradienttransform","height","href","id","image-rendering","in","in2","k","k1","k2","k3","k4","kerning","keypoints","keysplines","keytimes","lang","lengthadjust","letter-spacing","kernelmatrix","kernelunitlength","lighting-color","local","marker-end","marker-mid","marker-start","markerheight","markerunits","markerwidth","maskcontentunits","maskunits","max","mask","media","method","mode","min","name","numoctaves","offset","operator","opacity","order","orient","orientation","origin","overflow","paint-order","path","pathlength","patterncontentunits","patterntransform","patternunits","points","preservealpha","preserveaspectratio","primitiveunits","r","rx","ry","radius","refx","refy","repeatcount","repeatdur","restart","result","rotate","scale","seed","shape-rendering","specularconstant","specularexponent","spreadmethod","startoffset","stddeviation","stitchtiles","stop-color","stop-opacity","stroke-dasharray","stroke-dashoffset","stroke-linecap","stroke-linejoin","stroke-miterlimit","stroke-opacity","stroke","stroke-width","style","surfacescale","systemlanguage","tabindex","targetx","targety","transform","transform-origin","text-anchor","text-decoration","text-rendering","textlength","type","u1","u2","unicode","values","viewbox","visibility","version","vert-adv-y","vert-origin-x","vert-origin-y","width","word-spacing","wrap","writing-mode","xchannelselector","ychannelselector","x","x1","x2","xmlns","y","y1","y2","z","zoomandpan"]),P=i(["accent","accentunder","align","bevelled","close","columnsalign","columnlines","columnspan","denomalign","depth","dir","display","displaystyle","encoding","fence","frame","height","href","id","largeop","length","linethickness","lspace","lquote","mathbackground","mathcolor","mathsize","mathvariant","maxsize","minsize","movablelimits","notation","numalign","open","rowalign","rowlines","rowspacing","rowspan","rspace","rquote","scriptlevel","scriptminsize","scriptsizemultiplier","selection","separator","separators","stretchy","subscriptshift","supscriptshift","symmetric","voffset","width","xmlns"]),F=i(["xlink:href","xml:id","xlink:title","xml:space","xmlns:xlink"]),H=a(/\{\{[\w\W]*|[\w\W]*\}\}/gm),z=a(/<%[\w\W]*|[\w\W]*%>/gm),B=a(/\${[\w\W]*}/gm),W=a(/^data-[\-\w.\u00B7-\uFFFF]/),G=a(/^aria-[\-\w]+$/),Y=a(/^(?:(?:(?:f|ht)tps?|mailto|tel|callto|sms|cid|xmpp):|[^a-z]|[a-z+.\-]+(?:[^a-z+.\-:]|$))/i),j=a(/^(?:\w+script|data):/i),X=a(/[\u0000-\u0020\u00A0\u1680\u180E\u2000-\u2029\u205F\u3000]/g),q=a(/^html$/i),$=a(/^[a-z][.\w]*(-[.\w]+)+$/i);var K=Object.freeze({__proto__:null,MUSTACHE_EXPR:H,ERB_EXPR:z,TMPLIT_EXPR:B,DATA_ATTR:W,ARIA_ATTR:G,IS_ALLOWED_URI:Y,IS_SCRIPT_OR_DATA:j,ATTR_WHITESPACE:X,DOCTYPE_NAME:q,CUSTOM_ELEMENT:$});const V=1,Z=3,J=7,Q=8,ee=9,te=function(){return"undefined"==typeof window?null:window};var ne=function t(){let n=arguments.length>0&&void 0!==arguments[0]?arguments[0]:te();const o=e=>t(e);if(o.version="3.1.6",o.removed=[],!n||!n.document||n.document.nodeType!==ee)return o.isSupported=!1,o;let{document:r}=n;const a=r,c=a.currentScript,{DocumentFragment:s,HTMLTemplateElement:N,Node:b,Element:R,NodeFilter:H,NamedNodeMap:z=n.NamedNodeMap||n.MozNamedAttrMap,HTMLFormElement:B,DOMParser:W,trustedTypes:G}=n,j=R.prototype,X=C(j,"cloneNode"),$=C(j,"remove"),ne=C(j,"nextSibling"),oe=C(j,"childNodes"),re=C(j,"parentNode");if("function"==typeof N){const e=r.createElement("template");e.content&&e.content.ownerDocument&&(r=e.content.ownerDocument)}let ie,ae="";const{implementation:le,createNodeIterator:ce,createDocumentFragment:se,getElementsByTagName:ue}=r,{importNode:me}=a;let pe={};o.isSupported="function"==typeof e&&"function"==typeof re&&le&&void 0!==le.createHTMLDocument;const{MUSTACHE_EXPR:fe,ERB_EXPR:de,TMPLIT_EXPR:he,DATA_ATTR:ge,ARIA_ATTR:Te,IS_SCRIPT_OR_DATA:ye,ATTR_WHITESPACE:Ee,CUSTOM_ELEMENT:_e}=K;let{IS_ALLOWED_URI:Ae}=K,Ne=null;const be=S({},[...L,...D,...v,...x,...M]);let Se=null;const Re=S({},[...I,...U,...P,...F]);let we=Object.seal(l(null,{tagNameCheck:{writable:!0,configurable:!1,enumerable:!0,value:null},attributeNameCheck:{writable:!0,configurable:!1,enumerable:!0,value:null},allowCustomizedBuiltInElements:{writable:!0,configurable:!1,enumerable:!0,value:!1}})),Ce=null,Le=null,De=!0,ve=!0,Oe=!1,xe=!0,ke=!1,Me=!0,Ie=!1,Ue=!1,Pe=!1,Fe=!1,He=!1,ze=!1,Be=!0,We=!1,Ge=!0,Ye=!1,je={},Xe=null;const qe=S({},["annotation-xml","audio","colgroup","desc","foreignobject","head","iframe","math","mi","mn","mo","ms","mtext","noembed","noframes","noscript","plaintext","script","style","svg","template","thead","title","video","xmp"]);let $e=null;const Ke=S({},["audio","video","img","source","image","track"]);let Ve=null;const Ze=S({},["alt","class","for","id","label","name","pattern","placeholder","role","summary","title","value","style","xmlns"]),Je="http://www.w3.org/1998/Math/MathML",Qe="http://www.w3.org/2000/svg",et="http://www.w3.org/1999/xhtml";let tt=et,nt=!1,ot=null;const rt=S({},[Je,Qe,et],d);let it=null;const at=["application/xhtml+xml","text/html"];let lt=null,ct=null;const st=r.createElement("form"),ut=function(e){return e instanceof RegExp||e instanceof Function},mt=function(){let e=arguments.length>0&&void 0!==arguments[0]?arguments[0]:{};if(!ct||ct!==e){if(e&&"object"==typeof e||(e={}),e=w(e),it=-1===at.indexOf(e.PARSER_MEDIA_TYPE)?"text/html":e.PARSER_MEDIA_TYPE,lt="application/xhtml+xml"===it?d:f,Ne=E(e,"ALLOWED_TAGS")?S({},e.ALLOWED_TAGS,lt):be,Se=E(e,"ALLOWED_ATTR")?S({},e.ALLOWED_ATTR,lt):Re,ot=E(e,"ALLOWED_NAMESPACES")?S({},e.ALLOWED_NAMESPACES,d):rt,Ve=E(e,"ADD_URI_SAFE_ATTR")?S(w(Ze),e.ADD_URI_SAFE_ATTR,lt):Ze,$e=E(e,"ADD_DATA_URI_TAGS")?S(w(Ke),e.ADD_DATA_URI_TAGS,lt):Ke,Xe=E(e,"FORBID_CONTENTS")?S({},e.FORBID_CONTENTS,lt):qe,Ce=E(e,"FORBID_TAGS")?S({},e.FORBID_TAGS,lt):{},Le=E(e,"FORBID_ATTR")?S({},e.FORBID_ATTR,lt):{},je=!!E(e,"USE_PROFILES")&&e.USE_PROFILES,De=!1!==e.ALLOW_ARIA_ATTR,ve=!1!==e.ALLOW_DATA_ATTR,Oe=e.ALLOW_UNKNOWN_PROTOCOLS||!1,xe=!1!==e.ALLOW_SELF_CLOSE_IN_ATTR,ke=e.SAFE_FOR_TEMPLATES||!1,Me=!1!==e.SAFE_FOR_XML,Ie=e.WHOLE_DOCUMENT||!1,Fe=e.RETURN_DOM||!1,He=e.RETURN_DOM_FRAGMENT||!1,ze=e.RETURN_TRUSTED_TYPE||!1,Pe=e.FORCE_BODY||!1,Be=!1!==e.SANITIZE_DOM,We=e.SANITIZE_NAMED_PROPS||!1,Ge=!1!==e.KEEP_CONTENT,Ye=e.IN_PLACE||!1,Ae=e.ALLOWED_URI_REGEXP||Y,tt=e.NAMESPACE||et,we=e.CUSTOM_ELEMENT_HANDLING||{},e.CUSTOM_ELEMENT_HANDLING&&ut(e.CUSTOM_ELEMENT_HANDLING.tagNameCheck)&&(we.tagNameCheck=e.CUSTOM_ELEMENT_HANDLING.tagNameCheck),e.CUSTOM_ELEMENT_HANDLING&&ut(e.CUSTOM_ELEMENT_HANDLING.attributeNameCheck)&&(we.attributeNameCheck=e.CUSTOM_ELEMENT_HANDLING.attributeNameCheck),e.CUSTOM_ELEMENT_HANDLING&&"boolean"==typeof e.CUSTOM_ELEMENT_HANDLING.allowCustomizedBuiltInElements&&(we.allowCustomizedBuiltInElements=e.CUSTOM_ELEMENT_HANDLING.allowCustomizedBuiltInElements),ke&&(ve=!1),He&&(Fe=!0),je&&(Ne=S({},M),Se=[],!0===je.html&&(S(Ne,L),S(Se,I)),!0===je.svg&&(S(Ne,D),S(Se,U),S(Se,F)),!0===je.svgFilters&&(S(Ne,v),S(Se,U),S(Se,F)),!0===je.mathMl&&(S(Ne,x),S(Se,P),S(Se,F))),e.ADD_TAGS&&(Ne===be&&(Ne=w(Ne)),S(Ne,e.ADD_TAGS,lt)),e.ADD_ATTR&&(Se===Re&&(Se=w(Se)),S(Se,e.ADD_ATTR,lt)),e.ADD_URI_SAFE_ATTR&&S(Ve,e.ADD_URI_SAFE_ATTR,lt),e.FORBID_CONTENTS&&(Xe===qe&&(Xe=w(Xe)),S(Xe,e.FORBID_CONTENTS,lt)),Ge&&(Ne["#text"]=!0),Ie&&S(Ne,["html","head","body"]),Ne.table&&(S(Ne,["tbody"]),delete Ce.tbody),e.TRUSTED_TYPES_POLICY){if("function"!=typeof e.TRUSTED_TYPES_POLICY.createHTML)throw A('TRUSTED_TYPES_POLICY configuration option must provide a "createHTML" hook.');if("function"!=typeof e.TRUSTED_TYPES_POLICY.createScriptURL)throw A('TRUSTED_TYPES_POLICY configuration option must provide a "createScriptURL" hook.');ie=e.TRUSTED_TYPES_POLICY,ae=ie.createHTML("")}else void 0===ie&&(ie=function(e,t){if("object"!=typeof e||"function"!=typeof e.createPolicy)return null;let n=null;const o="data-tt-policy-suffix";t&&t.hasAttribute(o)&&(n=t.getAttribute(o));const r="dompurify"+(n?"#"+n:"");try{return e.createPolicy(r,{createHTML:e=>e,createScriptURL:e=>e})}catch(e){return console.warn("TrustedTypes policy "+r+" could not be created."),null}}(G,c)),null!==ie&&"string"==typeof ae&&(ae=ie.createHTML(""));i&&i(e),ct=e}},pt=S({},["mi","mo","mn","ms","mtext"]),ft=S({},["foreignobject","annotation-xml"]),dt=S({},["title","style","font","a","script"]),ht=S({},[...D,...v,...O]),gt=S({},[...x,...k]),Tt=function(e){p(o.removed,{element:e});try{re(e).removeChild(e)}catch(t){$(e)}},yt=function(e,t){try{p(o.removed,{attribute:t.getAttributeNode(e),from:t})}catch(e){p(o.removed,{attribute:null,from:t})}if(t.removeAttribute(e),"is"===e&&!Se[e])if(Fe||He)try{Tt(t)}catch(e){}else try{t.setAttribute(e,"")}catch(e){}},Et=function(e){let t=null,n=null;if(Pe)e="<remove></remove>"+e;else{const t=h(e,/^[\r\n\t ]+/);n=t&&t[0]}"application/xhtml+xml"===it&&tt===et&&(e='<html xmlns="http://www.w3.org/1999/xhtml"><head></head><body>'+e+"</body></html>");const o=ie?ie.createHTML(e):e;if(tt===et)try{t=(new W).parseFromString(o,it)}catch(e){}if(!t||!t.documentElement){t=le.createDocument(tt,"template",null);try{t.documentElement.innerHTML=nt?ae:o}catch(e){}}const i=t.body||t.documentElement;return e&&n&&i.insertBefore(r.createTextNode(n),i.childNodes[0]||null),tt===et?ue.call(t,Ie?"html":"body")[0]:Ie?t.documentElement:i},_t=function(e){return ce.call(e.ownerDocument||e,e,H.SHOW_ELEMENT|H.SHOW_COMMENT|H.SHOW_TEXT|H.SHOW_PROCESSING_INSTRUCTION|H.SHOW_CDATA_SECTION,null)},At=function(e){return e instanceof B&&("string"!=typeof e.nodeName||"string"!=typeof e.textContent||"function"!=typeof e.removeChild||!(e.attributes instanceof z)||"function"!=typeof e.removeAttribute||"function"!=typeof e.setAttribute||"string"!=typeof e.namespaceURI||"function"!=typeof e.insertBefore||"function"!=typeof e.hasChildNodes)},Nt=function(e){return"function"==typeof b&&e instanceof b},bt=function(e,t,n){pe[e]&&u(pe[e],(e=>{e.call(o,t,n,ct)}))},St=function(e){let t=null;if(bt("beforeSanitizeElements",e,null),At(e))return Tt(e),!0;const n=lt(e.nodeName);if(bt("uponSanitizeElement",e,{tagName:n,allowedTags:Ne}),e.hasChildNodes()&&!Nt(e.firstElementChild)&&_(/<[/\w]/g,e.innerHTML)&&_(/<[/\w]/g,e.textContent))return Tt(e),!0;if(e.nodeType===J)return Tt(e),!0;if(Me&&e.nodeType===Q&&_(/<[/\w]/g,e.data))return Tt(e),!0;if(!Ne[n]||Ce[n]){if(!Ce[n]&&wt(n)){if(we.tagNameCheck instanceof RegExp&&_(we.tagNameCheck,n))return!1;if(we.tagNameCheck instanceof Function&&we.tagNameCheck(n))return!1}if(Ge&&!Xe[n]){const t=re(e)||e.parentNode,n=oe(e)||e.childNodes;if(n&&t){for(let o=n.length-1;o>=0;--o){const r=X(n[o],!0);r.__removalCount=(e.__removalCount||0)+1,t.insertBefore(r,ne(e))}}}return Tt(e),!0}return e instanceof R&&!function(e){let t=re(e);t&&t.tagName||(t={namespaceURI:tt,tagName:"template"});const n=f(e.tagName),o=f(t.tagName);return!!ot[e.namespaceURI]&&(e.namespaceURI===Qe?t.namespaceURI===et?"svg"===n:t.namespaceURI===Je?"svg"===n&&("annotation-xml"===o||pt[o]):Boolean(ht[n]):e.namespaceURI===Je?t.namespaceURI===et?"math"===n:t.namespaceURI===Qe?"math"===n&&ft[o]:Boolean(gt[n]):e.namespaceURI===et?!(t.namespaceURI===Qe&&!ft[o])&&!(t.namespaceURI===Je&&!pt[o])&&!gt[n]&&(dt[n]||!ht[n]):!("application/xhtml+xml"!==it||!ot[e.namespaceURI]))}(e)?(Tt(e),!0):"noscript"!==n&&"noembed"!==n&&"noframes"!==n||!_(/<\/no(script|embed|frames)/i,e.innerHTML)?(ke&&e.nodeType===Z&&(t=e.textContent,u([fe,de,he],(e=>{t=g(t,e," ")})),e.textContent!==t&&(p(o.removed,{element:e.cloneNode()}),e.textContent=t)),bt("afterSanitizeElements",e,null),!1):(Tt(e),!0)},Rt=function(e,t,n){if(Be&&("id"===t||"name"===t)&&(n in r||n in st))return!1;if(ve&&!Le[t]&&_(ge,t));else if(De&&_(Te,t));else if(!Se[t]||Le[t]){if(!(wt(e)&&(we.tagNameCheck instanceof RegExp&&_(we.tagNameCheck,e)||we.tagNameCheck instanceof Function&&we.tagNameCheck(e))&&(we.attributeNameCheck instanceof RegExp&&_(we.attributeNameCheck,t)||we.attributeNameCheck instanceof Function&&we.attributeNameCheck(t))||"is"===t&&we.allowCustomizedBuiltInElements&&(we.tagNameCheck instanceof RegExp&&_(we.tagNameCheck,n)||we.tagNameCheck instanceof Function&&we.tagNameCheck(n))))return!1}else if(Ve[t]);else if(_(Ae,g(n,Ee,"")));else if("src"!==t&&"xlink:href"!==t&&"href"!==t||"script"===e||0!==T(n,"data:")||!$e[e]){if(Oe&&!_(ye,g(n,Ee,"")));else if(n)return!1}else;return!0},wt=function(e){return"annotation-xml"!==e&&h(e,_e)},Ct=function(e){bt("beforeSanitizeAttributes",e,null);const{attributes:t}=e;if(!t)return;const n={attrName:"",attrValue:"",keepAttr:!0,allowedAttributes:Se};let r=t.length;for(;r--;){const i=t[r],{name:a,namespaceURI:l,value:c}=i,s=lt(a);let p="value"===a?c:y(c);if(n.attrName=s,n.attrValue=p,n.keepAttr=!0,n.forceKeepAttr=void 0,bt("uponSanitizeAttribute",e,n),p=n.attrValue,Me&&_(/((--!?|])>)|<\/(style|title)/i,p)){yt(a,e);continue}if(n.forceKeepAttr)continue;if(yt(a,e),!n.keepAttr)continue;if(!xe&&_(/\/>/i,p)){yt(a,e);continue}ke&&u([fe,de,he],(e=>{p=g(p,e," ")}));const f=lt(e.nodeName);if(Rt(f,s,p)){if(!We||"id"!==s&&"name"!==s||(yt(a,e),p="user-content-"+p),ie&&"object"==typeof G&&"function"==typeof G.getAttributeType)if(l);else switch(G.getAttributeType(f,s)){case"TrustedHTML":p=ie.createHTML(p);break;case"TrustedScriptURL":p=ie.createScriptURL(p)}try{l?e.setAttributeNS(l,a,p):e.setAttribute(a,p),At(e)?Tt(e):m(o.removed)}catch(e){}}}bt("afterSanitizeAttributes",e,null)},Lt=function e(t){let n=null;const o=_t(t);for(bt("beforeSanitizeShadowDOM",t,null);n=o.nextNode();)bt("uponSanitizeShadowNode",n,null),St(n)||(n.content instanceof s&&e(n.content),Ct(n));bt("afterSanitizeShadowDOM",t,null)};return o.sanitize=function(e){let t=arguments.length>1&&void 0!==arguments[1]?arguments[1]:{},n=null,r=null,i=null,l=null;if(nt=!e,nt&&(e="\x3c!--\x3e"),"string"!=typeof e&&!Nt(e)){if("function"!=typeof e.toString)throw A("toString is not a function");if("string"!=typeof(e=e.toString()))throw A("dirty is not a string, aborting")}if(!o.isSupported)return e;if(Ue||mt(t),o.removed=[],"string"==typeof e&&(Ye=!1),Ye){if(e.nodeName){const t=lt(e.nodeName);if(!Ne[t]||Ce[t])throw A("root node is forbidden and cannot be sanitized in-place")}}else if(e instanceof b)n=Et("\x3c!----\x3e"),r=n.ownerDocument.importNode(e,!0),r.nodeType===V&&"BODY"===r.nodeName||"HTML"===r.nodeName?n=r:n.appendChild(r);else{if(!Fe&&!ke&&!Ie&&-1===e.indexOf("<"))return ie&&ze?ie.createHTML(e):e;if(n=Et(e),!n)return Fe?null:ze?ae:""}n&&Pe&&Tt(n.firstChild);const c=_t(Ye?e:n);for(;i=c.nextNode();)St(i)||(i.content instanceof s&&Lt(i.content),Ct(i));if(Ye)return e;if(Fe){if(He)for(l=se.call(n.ownerDocument);n.firstChild;)l.appendChild(n.firstChild);else l=n;return(Se.shadowroot||Se.shadowrootmode)&&(l=me.call(a,l,!0)),l}let m=Ie?n.outerHTML:n.innerHTML;return Ie&&Ne["!doctype"]&&n.ownerDocument&&n.ownerDocument.doctype&&n.ownerDocument.doctype.name&&_(q,n.ownerDocument.doctype.name)&&(m="<!DOCTYPE "+n.ownerDocument.doctype.name+">\n"+m),ke&&u([fe,de,he],(e=>{m=g(m,e," ")})),ie&&ze?ie.createHTML(m):m},o.setConfig=function(){mt(arguments.length>0&&void 0!==arguments[0]?arguments[0]:{}),Ue=!0},o.clearConfig=function(){ct=null,Ue=!1},o.isValidAttribute=function(e,t,n){ct||mt({});const o=lt(e),r=lt(t);return Rt(o,r,n)},o.addHook=function(e,t){"function"==typeof t&&(pe[e]=pe[e]||[],p(pe[e],t))},o.removeHook=function(e){if(pe[e])return m(pe[e])},o.removeHooks=function(e){pe[e]&&(pe[e]=[])},o.removeAllHooks=function(){pe={}},o}();return ne}));

--FSN-ASSET:app.css--
*{margin:0;padding:0;box-sizing:border-box}
:root{--primary:#0b5cad;--primary-2:#1f86d8;--primary-soft:#e8f1fb;--success:#1d7a46;--danger:#c0352b;--warning:#b46600;--bg:#f3f6fa;--card:#fff;--line:#dbe1ea;--ink:#1d2433;--muted:#5f6b7d;--shadow:0 2px 12px rgba(15,40,80,.06);--radius:10px}
html{scroll-behavior:smooth}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;background:var(--bg);color:var(--ink);line-height:1.5;font-size:14.5px}
[hidden]{display:none!important}
button,input,select,textarea{font:inherit;color:inherit}
a{color:var(--primary)}
.sr{position:absolute;left:-9999px}
/* banner + header */
.sec-banner{background:#132033;color:#cfe0f5;text-align:center;padding:4px 12px;font-size:11px;letter-spacing:.4px}.sec-banner strong{color:#ffd166}
body.demo .sec-banner{background:#b42318;color:#fff}body.demo .sec-banner strong{color:#fff}
header.top{background:linear-gradient(135deg,var(--primary),var(--primary-2));color:#fff;padding:10px 22px;box-shadow:0 2px 10px rgba(0,0,0,.1);position:sticky;top:0;z-index:50}
.top-in{max-width:1500px;margin:0 auto;display:flex;align-items:center;gap:18px}
.logo{display:flex;align-items:center;gap:10px;font-size:20px;font-weight:700;color:#fff;text-decoration:none;white-space:nowrap}.logo svg{width:30px;height:30px}
.logo small{display:block;font-size:11px;font-weight:400;opacity:.85;margin-top:-3px}
.gsearch{flex:1;max-width:620px;display:flex;align-items:center;background:rgba(255,255,255,.96);border-radius:99px;padding:3px 6px 3px 14px;gap:8px;color:var(--ink)}
.gsearch input{border:0;outline:0;background:transparent;flex:1;padding:6px 0;min-width:0}
.gsearch label{font-size:12px;color:var(--muted);display:flex;gap:5px;align-items:center;white-space:nowrap}.gsearch label input{width:auto}
.gsearch button{border:0;background:var(--primary);color:#fff;border-radius:99px;padding:6px 14px;cursor:pointer}
.user-menu{display:flex;align-items:center;gap:8px;margin-left:auto}
.icon-top{position:relative;background:rgba(255,255,255,.14);border:1px solid rgba(255,255,255,.3);color:#fff;border-radius:8px;width:38px;height:36px;display:flex;align-items:center;justify-content:center;cursor:pointer}
.icon-top:hover{background:rgba(255,255,255,.25)}.icon-top svg{width:19px;height:19px}
.badge-dot{position:absolute;top:-5px;right:-5px;background:#ffd166;color:#3a2600;border-radius:99px;font-size:10px;font-weight:800;min-width:17px;height:17px;padding:0 4px;display:flex;align-items:center;justify-content:center}
.user-profile{display:flex;align-items:center;gap:9px;cursor:pointer;padding:5px 10px;border-radius:8px;border:0;background:transparent;color:#fff}
.user-profile:hover{background:rgba(255,255,255,.12)}
.avatar{width:34px;height:34px;border-radius:50%;background:#fff;color:var(--primary);display:flex;align-items:center;justify-content:center;font-weight:800;font-size:13px;flex-shrink:0}
.user-profile .nm{font-weight:600;font-size:13px;line-height:1.1;text-align:left}.user-profile .rl{font-size:10.5px;opacity:.85}
/* layout */
.container{max-width:1500px;margin:20px auto;padding:0 22px}
.dashboard{display:grid;grid-template-columns:236px minmax(0,1fr);gap:20px;align-items:start}
.sidebar{background:#fff;border-radius:var(--radius);padding:16px 12px;box-shadow:var(--shadow);position:sticky;top:76px;max-height:calc(100vh - 92px);overflow:auto}
.sidebar h3{font-size:11px;text-transform:uppercase;color:var(--muted);margin:6px 8px 8px;font-weight:700;letter-spacing:.5px}
.sidebar-section{margin-bottom:16px}
.nav-item{display:flex;align-items:center;gap:10px;padding:9px 12px;border-radius:7px;cursor:pointer;margin-bottom:2px;color:var(--ink);text-decoration:none;border:0;background:transparent;width:100%;text-align:left;font-size:14px}
.nav-item:hover{background:var(--primary-soft)}.nav-item.active{background:var(--primary);color:#fff}
.nav-item svg{width:18px;height:18px;flex-shrink:0}.nav-item .cnt{margin-left:auto;font-size:11px;font-weight:700;background:#ffd166;color:#3a2600;border-radius:99px;padding:0 7px}
.nav-item.active .cnt{background:#fff;color:var(--primary)}
.storage{padding:0 10px}.bar{background:#e9eef5;height:8px;border-radius:4px;overflow:hidden;margin-bottom:6px}.bar>span{display:block;height:100%;background:var(--primary);width:0}
.bar.warn>span{background:var(--warning)}.bar.bad>span{background:var(--danger)}
.muted{color:var(--muted)}.small{font-size:12.5px}.tiny{font-size:11.5px}
.main-content{background:#fff;border-radius:var(--radius);padding:22px 24px;box-shadow:var(--shadow);min-height:640px;min-width:0}
h2.pg{font-size:22px;margin-bottom:4px}.pg-sub{color:var(--muted);margin-bottom:18px;font-size:13.5px}
/* buttons */
.btn{padding:8px 15px;border:1px solid transparent;border-radius:7px;cursor:pointer;font-size:14px;display:inline-flex;align-items:center;gap:7px;font-weight:600;background:var(--bg);color:var(--ink);border-color:var(--line);white-space:nowrap;text-decoration:none}
.btn:hover{background:#e7ecf3}.btn:disabled{opacity:.5;cursor:not-allowed}
.btn svg{width:17px;height:17px}
.btn-primary{background:var(--primary);color:#fff;border-color:var(--primary)}.btn-primary:hover{background:#094c90}
.btn-danger{background:#fff0ef;color:var(--danger);border-color:#f1b7b1}.btn-danger:hover{background:#ffe2df}
.btn-sm{padding:5px 10px;font-size:12.5px}.btn-ghost{background:transparent;border-color:transparent}
.icon-btn{border:0;background:transparent;cursor:pointer;border-radius:6px;padding:4px 7px;color:var(--muted);font-size:15px}.icon-btn:hover{background:#edf1f6;color:var(--ink)}
/* stats + cards */
.stats-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px;margin-bottom:22px}
.stat-card{background:#fff;border-radius:10px;padding:15px 16px;border:1px solid var(--line);border-left:4px solid var(--primary);cursor:pointer;text-align:left}
.stat-card:hover{box-shadow:var(--shadow)}
.stat-value{font-size:27px;font-weight:800;color:var(--primary);line-height:1.1}.stat-label{color:var(--muted);font-size:12.5px;margin-top:3px}
.c-green{border-left-color:var(--success)}.c-green .stat-value{color:var(--success)}.c-amber{border-left-color:var(--warning)}.c-amber .stat-value{color:var(--warning)}
.c-purple{border-left-color:#6b4fbf}.c-purple .stat-value{color:#6b4fbf}.c-red{border-left-color:var(--danger)}.c-red .stat-value{color:var(--danger)}
.two-col{display:grid;grid-template-columns:minmax(0,1.4fr) minmax(0,1fr);gap:18px}
.panel{border:1px solid var(--line);border-radius:10px;padding:16px;background:#fff;margin-bottom:18px}
.panel h3{font-size:15px;margin-bottom:10px;display:flex;justify-content:space-between;align-items:center;gap:8px}
.activity-item{display:flex;gap:12px;padding:10px 0;border-bottom:1px solid #eef1f5}.activity-item:last-child{border-bottom:0}
.activity-icon{width:34px;height:34px;border-radius:50%;background:var(--primary-soft);display:flex;align-items:center;justify-content:center;flex-shrink:0;font-size:15px}
.activity-text{font-size:13.5px}.activity-text a{cursor:pointer;font-weight:600;text-decoration:none}.activity-time{font-size:12px;color:var(--muted)}
/* action bar + files */
.action-bar{display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;flex-wrap:wrap;gap:10px}
.crumbs{display:flex;align-items:center;gap:4px;flex-wrap:wrap;font-size:20px;font-weight:700}
.crumbs a{color:var(--muted);text-decoration:none;font-weight:500;cursor:pointer}.crumbs a:hover{text-decoration:underline;color:var(--primary)}.crumbs .sep{color:#a6b0be;font-weight:400;font-size:16px}
.toolbar{display:flex;gap:7px;flex-wrap:wrap;align-items:center;margin-bottom:12px}
.toolbar .grow{flex:1}
.filter-box{display:flex;align-items:center;background:var(--bg);border:1px solid var(--line);border-radius:7px;padding:5px 10px;gap:6px;min-width:200px}
.filter-box svg{width:16px;height:16px;flex-shrink:0;color:var(--muted)}
svg{flex-shrink:0}
.filter-box input{border:0;background:transparent;outline:0;flex:1;min-width:0}
.view-toggle{display:flex;gap:3px;background:var(--bg);padding:3px;border-radius:7px;border:1px solid var(--line)}
.view-btn{padding:5px 9px;border:0;background:transparent;cursor:pointer;border-radius:5px;display:flex}.view-btn svg{width:18px;height:18px}
.view-btn.active{background:#fff;box-shadow:0 1px 4px rgba(0,0,0,.12)}
.sel-info{font-size:12.5px;color:var(--muted);margin-bottom:8px;min-height:18px}
.files-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(178px,1fr));gap:14px}
.file-card{background:#fff;border:1px solid var(--line);border-radius:9px;padding:16px 12px 12px;cursor:pointer;position:relative;text-align:center;transition:transform .15s,box-shadow .15s,border-color .15s}
.file-card:hover{transform:translateY(-3px);box-shadow:0 8px 20px rgba(15,40,80,.1);border-color:var(--primary)}
.file-card.sel{border-color:var(--primary);background:var(--primary-soft);box-shadow:0 0 0 2px var(--primary) inset}
.file-card .ck{position:absolute;top:8px;left:8px;width:auto}
.file-card .fav{position:absolute;top:6px;right:34px;font-size:14px}
.file-icon{width:58px;height:58px;margin:0 auto 10px;display:flex;align-items:center;justify-content:center;background:var(--bg);border-radius:10px;font-size:30px}
.file-name{font-weight:600;font-size:13.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.file-meta{display:flex;justify-content:space-between;font-size:11.5px;color:var(--muted);margin-top:4px;gap:6px}
.file-actions{position:absolute;top:6px;right:6px}
.chips{display:flex;gap:4px;justify-content:center;flex-wrap:wrap;margin-top:6px;min-height:18px}
.chip{display:inline-block;font-size:10.5px;font-weight:700;padding:1px 7px;border-radius:99px;background:#eef1f5;color:var(--muted);white-space:nowrap}
.chip.Public{background:#e7f6ec;color:var(--success)}.chip.Internal{background:#e8f1fb;color:var(--primary)}.chip.Confidential{background:#fff4e0;color:#8a5000}.chip.Restricted{background:#fdecea;color:var(--danger)}
.chip.hold{background:#2b2b33;color:#fff}.chip.share{background:#eae6fa;color:#5a3fb0}.chip.wf{background:#e1f5f2;color:#0f6b5e}
table.list{width:100%;border-collapse:collapse}
.list th{text-align:left;font-size:12px;color:var(--muted);font-weight:600;padding:8px;border-bottom:1px solid var(--line);white-space:nowrap;cursor:default;user-select:none}
.list th[data-sort]{cursor:pointer}.list th.sorted::after{content:' ↑'}.list th.sorted.desc::after{content:' ↓'}
.list td{padding:8px;border-bottom:1px solid #eef1f5;font-size:13.5px;vertical-align:middle}
.list tbody tr{cursor:pointer}.list tbody tr:hover{background:#f7f9fc}.list tr.sel{background:var(--primary-soft)}
.list td.nm{font-weight:600;max-width:380px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.list td.num{text-align:right;white-space:nowrap}.list .ck{width:30px}.list .ck input{width:auto}
.list .ic{width:30px;font-size:18px;text-align:center}
.table-wrap{overflow:auto;border:1px solid var(--line);border-radius:9px}
.upload-area{border:2px dashed var(--line);border-radius:10px;padding:18px;text-align:center;margin:12px 0;cursor:pointer;color:var(--muted);transition:.2s}
.upload-area:hover,.upload-area.drag-over{border-color:var(--primary);background:rgba(11,92,173,.05);color:var(--ink)}
.upload-area strong{color:var(--primary)}
.empty{text-align:center;padding:50px 20px;color:var(--muted)}.empty .big{font-size:44px}.empty b{display:block;color:var(--ink);font-size:16px;margin:8px 0 4px}
/* details drawer */
.drawer{position:fixed;top:0;right:0;bottom:0;width:min(480px,100vw);background:#fff;box-shadow:-8px 0 30px rgba(15,40,80,.18);z-index:120;display:flex;flex-direction:column;transform:translateX(105%);transition:transform .2s}
.drawer.open{transform:none}
.drawer-head{padding:16px 18px 10px;border-bottom:1px solid var(--line)}
.drawer-head h3{font-size:17px;overflow-wrap:anywhere;margin-right:30px}.drawer-close{position:absolute;top:12px;right:12px}
.drawer-head .chips{justify-content:flex-start}
.dtabs{display:flex;gap:2px;border-bottom:1px solid var(--line);padding:0 10px;overflow-x:auto}
.dtab{border:0;background:transparent;padding:9px 10px;cursor:pointer;font-weight:600;color:var(--muted);border-bottom:3px solid transparent;white-space:nowrap;font-size:13px}
.dtab.active{color:var(--primary);border-bottom-color:var(--primary)}
.drawer-body{padding:16px 18px;overflow:auto;flex:1}
.kv{display:grid;grid-template-columns:auto 1fr;gap:6px 12px;font-size:13px;margin-bottom:14px}.kv dt{color:var(--muted);font-weight:600}.kv dd{overflow-wrap:anywhere}
.preview{background:var(--bg);border-radius:8px;text-align:center;padding:8px;margin-bottom:12px}.preview img{max-width:100%;max-height:260px;border-radius:4px}
.preview iframe{width:100%;height:320px;border:0;background:#fff}
.d-actions{display:flex;gap:6px;flex-wrap:wrap;margin:10px 0}
.field{display:flex;flex-direction:column;gap:4px;margin-bottom:12px}.field label{font-size:12px;font-weight:700;color:#4a5466}
.field input,.field select,.field textarea,.inp{width:100%;padding:8px 10px;border:1px solid #c3ccd8;border-radius:7px;background:#fff}
.field textarea{min-height:76px;resize:vertical}
.field input:focus,.field select:focus,.field textarea:focus,.inp:focus{outline:3px solid rgba(11,92,173,.18);border-color:var(--primary)}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:0 12px}.grid3{display:grid;grid-template-columns:repeat(3,1fr);gap:0 12px}
.hint{color:var(--muted);font-size:12.5px;background:#f6f8fb;border-left:3px solid var(--primary);padding:8px 10px;margin-bottom:12px;border-radius:0 6px 6px 0}
.hint.warn{border-left-color:var(--warning);background:#fff8ec}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.person{display:flex;align-items:center;gap:10px;padding:8px 0;border-bottom:1px solid #eef1f5}.person .avatar{width:30px;height:30px;font-size:11px;background:var(--primary-soft)}
.person .who{flex:1;min-width:0}.person .who b{display:block;font-size:13.5px}.person select{width:auto;padding:4px 6px}
.link-card{border:1px solid var(--line);border-radius:8px;padding:10px;margin-bottom:8px;font-size:12.5px}
.share-link{flex:1;padding:7px 9px;background:var(--bg);border:1px solid var(--line);border-radius:6px;font-family:ui-monospace,Consolas,monospace;font-size:12px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}
.switch-row{display:flex;justify-content:space-between;align-items:center;padding:8px 10px;background:var(--bg);border-radius:7px;margin-bottom:6px;gap:10px}
.switch{position:relative;width:44px;height:24px;flex-shrink:0}.switch input{opacity:0;width:0;height:0}
.slider{position:absolute;cursor:pointer;inset:0;background:#c3ccd8;transition:.25s;border-radius:24px}
.slider:before{position:absolute;content:"";height:18px;width:18px;left:3px;bottom:3px;background:#fff;transition:.25s;border-radius:50%}
.switch input:checked+.slider{background:var(--primary)}.switch input:checked+.slider:before{transform:translateX(20px)}
.switch input:focus-visible+.slider{outline:3px solid rgba(11,92,173,.3)}
.comment{padding:9px 0;border-bottom:1px solid #eef1f5;font-size:13.5px}.comment .by{font-size:12px;color:var(--muted)}.comment p{white-space:pre-wrap;overflow-wrap:anywhere}
.steps{list-style:none;margin:8px 0}.steps li{display:flex;gap:10px;padding:7px 0;border-bottom:1px dashed #e3e8ef;font-size:13px}
.st{font-size:10.5px;font-weight:800;text-transform:uppercase;padding:2px 7px;border-radius:99px;background:#eef1f5;color:var(--muted);white-space:nowrap;height:fit-content}
.st.pending{background:#fff4e0;color:#8a5000}.st.approved,.st.signed,.st.reviewed,.st.Approved,.st.Signed,.st.Reviewed{background:#e7f6ec;color:var(--success)}
.st.rejected,.st.Rejected{background:#fdecea;color:var(--danger)}.st.cancelled,.st.Cancelled{background:#eceff3;color:#69707d}.st.In{background:#e8f1fb;color:var(--primary)}
code.hash{font-size:11px;word-break:break-all;background:var(--bg);padding:1px 4px;border-radius:4px}
.ai-box{background:linear-gradient(135deg,#f3f8ff,#f7f3ff);border:1px solid #d9e3f5;border-radius:10px;padding:12px;margin-bottom:12px}
.ai-box h4{font-size:14px;margin-bottom:6px}.ai-box ul{padding-left:18px;font-size:13.5px}.ai-box li{margin:5px 0}
.kw{display:inline-block;background:#fff;border:1px solid #d9e3f5;border-radius:99px;padding:1px 9px;margin:2px;font-size:12px}
.passage{background:#fff;border:1px solid var(--line);border-radius:8px;padding:9px 11px;margin:8px 0;font-size:13.5px}.passage a{font-size:12px;font-weight:600;cursor:pointer}
mark{background:#fff3a3;padding:0 1px}
.task-card{border:1px solid var(--line);border-radius:10px;padding:14px;margin-bottom:12px;display:flex;gap:14px;align-items:flex-start}
.task-card .ti{font-size:28px}.task-card .tb{flex:1;min-width:0}.task-card h4{font-size:15px}
.ws-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:14px}
.ws-card{border:1px solid var(--line);border-radius:10px;padding:14px;cursor:pointer;background:#fff;transition:.15s;text-align:left}
.ws-card:hover{border-color:var(--primary);box-shadow:var(--shadow)}
.ws-card-wrap{position:relative}.ws-card-wrap>.ws-card{width:100%;height:100%}.ws-more{position:absolute;top:8px;right:8px;font-size:18px;line-height:1}
.btn-danger-ghost{color:var(--danger)}.btn-danger-ghost:hover{background:#fdecea;border-color:#f3b9b4}
.ws-card .wi{font-size:26px}.ws-card h4{font-size:15.5px;margin:4px 0 2px}.ws-card dl{display:grid;grid-template-columns:auto 1fr;gap:2px 10px;font-size:12px;color:var(--muted);margin-top:8px}
.ws-card dt{font-weight:700}
.ws-banner{display:flex;gap:14px;align-items:center;background:linear-gradient(120deg,#eef5ff,#f6f3ff);border:1px solid #d9e3f5;border-radius:10px;padding:12px 14px;margin-bottom:14px;flex-wrap:wrap}
.ws-banner .wi{font-size:30px}.ws-banner .wb{flex:1;min-width:200px}.ws-banner dl{display:flex;gap:16px;flex-wrap:wrap;font-size:12.5px;color:var(--muted)}.ws-banner dt{font-weight:700;display:inline}.ws-banner dd{display:inline;margin-left:4px;color:var(--ink)}
.scen-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:8px;margin-bottom:12px}
.scen{border:2px solid var(--line);border-radius:9px;padding:10px;background:#fff;cursor:pointer;text-align:center;font-size:13px;font-weight:600}
.scen span{display:block;font-size:24px}.scen.on{border-color:var(--primary);background:var(--primary-soft)}
.tabs{display:flex;gap:4px;border-bottom:1px solid var(--line);margin-bottom:14px;flex-wrap:wrap}
.tab{border:0;background:transparent;padding:8px 12px;font-weight:700;color:var(--muted);cursor:pointer;border-bottom:3px solid transparent}.tab.active{color:var(--primary);border-bottom-color:var(--primary)}
/* modal */
.modal{display:none;position:fixed;inset:0;background:rgba(14,22,38,.5);z-index:200;align-items:center;justify-content:center;padding:16px}
.modal.active{display:flex}
.modal-content{background:#fff;border-radius:12px;padding:22px;max-width:540px;width:100%;max-height:92vh;overflow-y:auto;position:relative}
.modal-content.wide{max-width:1000px}
.modal-header{display:flex;justify-content:space-between;align-items:center;margin-bottom:14px;gap:10px}
.modal-title{font-size:19px;font-weight:700}
.modal-close{background:none;border:0;font-size:24px;cursor:pointer;color:var(--muted);line-height:1}
.dlg-actions{display:flex;justify-content:flex-end;gap:8px;margin-top:14px;flex-wrap:wrap}
.msg{min-height:18px;font-size:13px;margin-top:6px}.msg.err{color:var(--danger)}.msg.ok{color:var(--success)}
.tree{border:1px solid var(--line);border-radius:8px;max-height:300px;overflow:auto;padding:4px}
.tree button{display:block;width:100%;text-align:left;border:0;background:none;padding:6px 8px;border-radius:6px;cursor:pointer;font-size:13.5px}
.tree button.on{background:var(--primary-soft);color:var(--primary);font-weight:700}.tree button:hover{background:#f2f5f9}
.menu{position:fixed;background:#fff;border:1px solid var(--line);border-radius:9px;box-shadow:0 12px 30px rgba(15,40,80,.18);min-width:220px;z-index:180;padding:5px}
.menu button{display:flex;gap:8px;width:100%;text-align:left;border:0;background:none;padding:7px 10px;border-radius:6px;cursor:pointer;font-size:13.5px}
.menu button:hover{background:var(--primary-soft)}.menu hr{border:0;border-top:1px solid var(--line);margin:4px 0}.menu .danger{color:var(--danger)}
/* notifications */
.notification{position:fixed;top:78px;right:20px;background:#fff;padding:12px 16px;border-radius:8px;box-shadow:0 6px 18px rgba(0,0,0,.16);z-index:300;display:none;align-items:center;gap:10px;min-width:280px;max-width:440px;border-left:4px solid var(--success)}
.notification.show{display:flex;animation:slideIn .25s ease-out}.notification.error{border-left-color:var(--danger)}.notification.warning{border-left-color:var(--warning)}
@keyframes slideIn{from{transform:translateX(400px);opacity:0}to{transform:none;opacity:1}}
.notif-list .ni{padding:9px 4px;border-bottom:1px solid #eef1f5;font-size:13.5px;cursor:pointer}.notif-list .ni.new{font-weight:600}.notif-list .ni:hover{background:#f7f9fc}
.upload-tray{position:fixed;right:18px;bottom:18px;width:360px;max-height:50vh;overflow:auto;background:#fff;border:1px solid var(--line);border-radius:10px;box-shadow:0 12px 40px rgba(0,0,0,.18);z-index:190;padding:10px 12px}
.upload-tray h4{display:flex;justify-content:space-between;font-size:13px;margin-bottom:4px}
.up-row{font-size:12.5px;margin:7px 0}.up-row .bar{height:5px;margin:3px 0 0}.up-row.ok .bar>span{background:var(--success)}.up-row.err{color:var(--danger)}.up-row.err .bar>span{background:var(--danger)}
.timeout-warn{position:fixed;left:50%;top:12px;transform:translateX(-50%);background:var(--warning);color:#fff;padding:10px 16px;border-radius:8px;z-index:400;display:flex;gap:12px;align-items:center;box-shadow:var(--shadow)}
/* editor */
.editor{width:100%;min-height:58vh;font:13px/1.55 ui-monospace,Consolas,monospace;padding:12px;border:1px solid var(--line);border-radius:8px;resize:vertical;tab-size:4}
/* sign-in */
.lock-screen{position:fixed;inset:0;z-index:500;background:linear-gradient(140deg,#08345f,#0b5cad 55%,#1f86d8);display:flex;align-items:center;justify-content:center;padding:20px;overflow:auto}
.lock-card{background:#fff;border-radius:14px;box-shadow:0 20px 60px rgba(0,0,0,.3);padding:26px;width:100%;max-width:560px}
.lock-brand{display:flex;align-items:center;gap:10px;color:var(--primary);font-size:22px;font-weight:800}.lock-brand svg{width:34px;height:34px}
.lock-card .sub{color:var(--muted);font-size:13px;margin:2px 0 16px}
.use-notice{font-size:11.5px;line-height:1.5;color:#4a5466;background:#f6f8fb;border:1px solid var(--line);border-radius:8px;padding:10px 12px;margin-bottom:14px;max-height:150px;overflow:auto}
.use-notice div{white-space:pre-wrap;margin-top:4px}
.ack{display:flex;gap:9px;align-items:flex-start;font-size:12.5px;font-weight:600;margin:8px 0}.ack input{width:auto;margin-top:3px}
.code-input{font-size:24px!important;letter-spacing:10px;text-align:center;max-width:240px}
.qr-row{display:flex;gap:16px;align-items:center;flex-wrap:wrap;margin:6px 0 12px}.qr{border:1px solid var(--line);border-radius:10px;padding:6px;min-width:120px;min-height:120px;display:flex;align-items:center;justify-content:center}
.qr img{display:block;image-rendering:pixelated}
code.secret{display:inline-block;font:600 14px/1.4 ui-monospace,Consolas,monospace;background:var(--primary-soft);color:var(--primary);border-radius:6px;padding:4px 8px;letter-spacing:1px;word-break:break-all;user-select:all}
.user-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(140px,1fr));gap:8px;margin-bottom:10px}
.user-btn{border:2px solid var(--line);background:#fff;border-radius:10px;padding:10px;cursor:pointer;text-align:center}.user-btn:hover{border-color:var(--primary);background:var(--primary-soft)}
.user-btn .avatar{margin:0 auto 6px;background:var(--primary);color:#fff}.user-btn .rl{font-size:11px;color:var(--muted)}
.demo-box{border:2px dashed #e0a100;background:#fffaf0;border-radius:10px;padding:10px 12px;margin-bottom:12px}
.demo-tag{display:inline-block;background:#b42318;color:#fff;font-size:11px;font-weight:800;padding:2px 9px;border-radius:99px;margin-bottom:6px}
.pill{display:inline-block;font-size:10.5px;font-weight:800;padding:2px 7px;border-radius:99px;background:#eef1f5;color:var(--muted);margin:0 3px 3px 0;text-transform:uppercase}
.due-rel{font-size:11.5px;font-weight:700;color:var(--muted)}.due-rel.warn{color:#8a5000}.due-rel.bad{color:var(--danger)}
.asg-table tr.late td{background:#fff6f5}.asg-table tr.late:hover td{background:#fdeceb}.asg-table select.asg-status{width:auto;padding:3px 6px;font-size:12.5px}
.stat-card.on{box-shadow:0 0 0 2px var(--primary) inset}
.cred-table tr.late td{background:#fff6f5}.cred-table tr.soon td{background:#fffaf0}.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.5px}
.book-meta{display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin:-4px 0 14px}.book-meta .chip{font-size:11.5px;padding:3px 9px}.chip.late{background:#fdecea;color:var(--danger)}
.pipeline{display:flex;gap:6px;flex-wrap:wrap;margin:-8px 0 18px}.pipe{flex:1;min-width:92px;border:1px solid var(--line);border-radius:8px;padding:6px 10px;background:#fff;display:flex;gap:7px;align-items:baseline}
.pipe b{font-size:17px}.pipe span{font-size:12px;color:var(--muted)}.pipe.warn b{color:#8a5000}.pipe.ok b{color:var(--success)}
.book-table tr.late td{background:#fff6f5}.book-table select.asg-status{width:auto;padding:3px 6px;font-size:12.5px}
.phase-head{display:flex;justify-content:space-between;align-items:baseline;border-bottom:1px solid var(--line);padding:10px 2px 5px;margin-top:4px}
.task-row{display:flex;gap:10px;align-items:center;padding:7px 4px;border-bottom:1px solid #eef1f5;cursor:pointer}.task-row:hover{background:#f7f9fc}
.task-row input[type=checkbox]{width:17px;height:17px;flex:none;cursor:pointer}.task-row .tt{flex:1;min-width:0;font-size:13.5px}.task-row .tt .chip{margin-left:6px}
.task-row .tm{display:flex;flex-direction:column;align-items:flex-end;gap:1px;white-space:nowrap}.task-row.done .tt>span:first-child{text-decoration:line-through;color:var(--muted)}
.task-row.late{background:#fff6f5}.chip.fmt-ebook{background:#e8f1fb;color:var(--primary)}.chip.fmt-print{background:#fff4e0;color:#8a5000}
.pill.ok{background:#e7f6ec;color:var(--success)}.pill.warn{background:#fff4e0;color:#8a5000}.pill.bad{background:#fdecea;color:var(--danger)}
.mini td,.mini th{font-size:12.5px;padding:6px 7px}.mini select,.mini input{padding:4px 6px;width:auto}
.audit-wrap{max-height:52vh;overflow:auto}.row-fail td{background:#fff6f5}
.perm-table td{text-align:center}.perm-table td:first-child{text-align:left}.yes{color:var(--success);font-weight:800}.no{color:#a0a6b2}
.settings-group{grid-column:1/-1;margin:8px 0 6px;padding-top:8px;border-top:1px solid var(--line);color:var(--primary);font-weight:800;font-size:13px}
.check-row{display:flex;gap:9px;align-items:flex-start;margin-bottom:10px;font-size:13px}.check-row input{width:auto;margin-top:3px}
footer.app{text-align:center;color:var(--muted);font-size:11.5px;padding:16px}
@media(max-width:980px){.dashboard{grid-template-columns:1fr}.sidebar{position:static;max-height:none;display:flex;gap:10px;overflow-x:auto;padding:8px}.sidebar-section{margin:0;display:flex;gap:4px}.sidebar h3,.storage{display:none}.nav-item{white-space:nowrap;width:auto}.two-col{grid-template-columns:1fr}.gsearch label{display:none}}
@media(max-width:640px){.stats-grid{grid-template-columns:1fr 1fr}.top-in{flex-wrap:wrap}.gsearch{order:3;max-width:none;flex-basis:100%}.user-profile .nm,.user-profile .rl{display:none}.container{padding:0 10px}.main-content{padding:14px}.grid2,.grid3{grid-template-columns:1fr}.files-grid{grid-template-columns:repeat(auto-fill,minmax(140px,1fr))}.list .hide-sm{display:none}}
@media print{header.top,.sidebar,.toolbar,.drawer,.upload-area{display:none!important}.dashboard{display:block}}

--FSN-ASSET:body.html--
<div class="sec-banner" role="note"><strong id="bannerMarking">CONTROLLED — AUTHORIZED USERS ONLY</strong> — Sign-ins, file access, sharing, and administrative actions are recorded in a tamper-evident audit log.</div>

<!-- ════════════ SIGN-IN / LOCK ════════════ -->
<div class="lock-screen" id="lockScreen">
  <div class="lock-card">
    <div class="lock-brand"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><polyline points="13 2 13 9 20 9"/><path d="M9 15l2 2 4-4"/></svg>FileShareNow</div>
    <div class="sub">Secure file sharing, collaboration, and content management</div>
    <div id="loadingPanel" class="sub">Connecting to the secure server…</div>
    <div class="use-notice" id="useNotice" hidden><b>System use notification</b><div id="bannerText"></div></div>

    <form id="setupPanel" hidden autocomplete="off">
      <p class="hint">No accounts exist yet. Create the first <b>Administrator</b>. The administrator then adds Content Managers, Members, and Viewers in Admin → Users.</p>
      <div class="grid2">
        <div class="field"><label for="suName">Full name *</label><input id="suName" required maxlength="80" autocomplete="name"></div>
        <div class="field"><label for="suUser">Username *</label><input id="suUser" required maxlength="40" autocomplete="username" pattern="[A-Za-z0-9._\-]{3,40}"></div>
        <div class="field"><label for="suTitle">Title</label><input id="suTitle" maxlength="80"></div>
        <div class="field"><label for="suEmail">Email</label><input id="suEmail" type="email" maxlength="120"></div>
        <div class="field"><label for="suPass">Password *<span class="demo-only" hidden style="color:#b46600"> (optional in demo mode)</span></label><input id="suPass" type="password" required maxlength="128" autocomplete="new-password"></div>
        <div class="field"><label for="suPass2">Confirm password *<span class="demo-only" hidden style="color:#b46600"> (optional in demo mode)</span></label><input id="suPass2" type="password" required maxlength="128" autocomplete="new-password"></div>
      </div>
      <p class="tiny muted pw-rules"></p>
      <label class="ack"><input type="checkbox" id="setupAck"> I have read and agree to the system use notification above.</label>
      <div class="msg err" id="setupMsg" aria-live="polite"></div>
      <div class="dlg-actions"><button type="submit" class="btn btn-primary">Create administrator</button></div>
    </form>

    <form id="loginPanel" hidden>
      <div class="demo-box demo-only" hidden><span class="demo-tag">DEMO MODE</span><p class="small muted">Click a user to sign in — no password or MFA. Or type a username below and leave the password blank.</p><div class="user-grid" id="demoGrid"></div></div>
      <div class="field"><label for="loginUser">Username</label><input id="loginUser" required maxlength="40" autocomplete="username" autocapitalize="off" spellcheck="false"></div>
      <div class="field"><label for="loginPass">Password<span class="demo-only" hidden style="color:#b46600"> (optional in demo mode)</span></label><input id="loginPass" type="password" required maxlength="128" autocomplete="current-password"></div>
      <label class="ack"><input type="checkbox" id="loginAck"> I have read and agree to the system use notification above.</label>
      <div class="msg err" id="loginMsg" aria-live="polite"></div>
      <div class="dlg-actions"><button type="submit" class="btn btn-primary" id="loginBtn">Sign in</button></div>
      <p class="tiny muted" style="margin-top:10px">Forgot your password or lost your authenticator? Contact an administrator.</p>
    </form>

    <form id="mfaPanel" hidden autocomplete="off">
      <div id="mfaEnroll" hidden>
        <p class="hint"><b>Multi-factor authentication is required.</b> Scan this code with an authenticator app (Microsoft Authenticator, Google Authenticator, Authy, 1Password), then enter the 6-digit code.</p>
        <div class="qr-row"><div class="qr" id="mfaQr"></div><div><span class="small muted">Can't scan? Enter this key:</span><div style="margin:6px 0"><code class="secret" id="mfaSecret"></code></div><span class="tiny muted">Time-based • 6 digits • 30 seconds</span></div></div>
      </div>
      <p class="sub" id="mfaVerifyHint">Enter the 6-digit code from your authenticator app.</p>
      <div class="field"><label for="mfaCode">Authentication code</label><input id="mfaCode" class="code-input" inputmode="numeric" autocomplete="one-time-code" maxlength="6" required></div>
      <div class="msg err" id="mfaMsg" aria-live="polite"></div>
      <div class="dlg-actions"><button type="button" class="btn" id="mfaCancel">Cancel</button><button type="submit" class="btn btn-primary">Verify</button></div>
    </form>

    <form id="changePwPanel" hidden autocomplete="off">
      <p class="hint">An administrator set a temporary password, or your password expired. Choose a new password to continue.</p>
      <div class="field"><label for="fpCur">Current / temporary password</label><input id="fpCur" type="password" required maxlength="128" autocomplete="current-password"></div>
      <div class="grid2"><div class="field"><label for="fpNew">New password</label><input id="fpNew" type="password" required maxlength="128" autocomplete="new-password"></div>
      <div class="field"><label for="fpNew2">Confirm new password</label><input id="fpNew2" type="password" required maxlength="128" autocomplete="new-password"></div></div>
      <p class="tiny muted pw-rules"></p>
      <div class="msg err" id="fpMsg" aria-live="polite"></div>
      <div class="dlg-actions"><button type="button" class="btn" id="fpSignOut">Sign out</button><button type="submit" class="btn btn-primary">Update password</button></div>
    </form>

    <form id="unlockPanel" hidden>
      <input type="text" autocomplete="username" hidden aria-hidden="true">
      <div class="row" style="margin-bottom:12px"><div class="avatar" id="ulAvatar" style="background:var(--primary);color:#fff"></div><div><b id="ulName"></b><div class="tiny muted" id="ulRole"></div></div></div>
      <p class="sub">This session is locked. Enter your password to continue — your work is preserved.</p>
      <div class="field"><label for="ulPass">Password<span class="demo-only" hidden style="color:#b46600"> (optional in demo mode)</span></label><input id="ulPass" type="password" required maxlength="128" autocomplete="current-password"></div>
      <div class="msg err" id="ulMsg" aria-live="polite"></div>
      <div class="dlg-actions"><button type="button" class="btn" id="ulSignOut">Sign out</button><button type="submit" class="btn btn-primary">Unlock</button></div>
    </form>
  </div>
</div>

<!-- ════════════ APPLICATION ════════════ -->
<div id="appShell" hidden>
  <header class="top">
    <div class="top-in">
      <a class="logo" href="#/dashboard"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><polyline points="13 2 13 9 20 9"/></svg><span>FileShareNow<small>Secure content &amp; collaboration</small></span></a>
      <form class="gsearch" id="searchForm" role="search">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.35-4.35"/></svg>
        <input id="searchBox" type="search" placeholder="Search files, folders, tags, workspaces…" aria-label="Search" maxlength="100" autocomplete="off">
        <label title="Also search inside documents"><input type="checkbox" id="searchContent" checked> inside files</label>
        <button type="submit">Search</button>
      </form>
      <div class="user-menu">
        <button class="icon-top" id="assistBtn" type="button" title="Content assistant" aria-label="Content assistant"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 3l1.9 4.6L18.5 9.5 13.9 11.4 12 16l-1.9-4.6L5.5 9.5l4.6-1.9z"/><path d="M19 15l.9 2.1L22 18l-2.1.9L19 21l-.9-2.1L16 18l2.1-.9z"/></svg></button>
        <button class="icon-top" id="notifBtn" type="button" title="Notifications" aria-label="Notifications"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></svg><span class="badge-dot" id="notifCount" hidden>0</span></button>
        <button class="user-profile" id="userBtn" type="button"><div class="avatar" id="chipAvatar">--</div><div><div class="nm" id="chipName"></div><div class="rl" id="chipRole"></div></div></button>
      </div>
    </div>
  </header>
  <div class="container">
    <div class="dashboard">
      <aside class="sidebar" aria-label="Navigation">
        <div class="sidebar-section">
          <h3>Navigation</h3>
          <a class="nav-item" href="#/dashboard" data-view="dashboard"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/></svg><span>Dashboard</span></a>
          <a class="nav-item" href="#/files" data-view="files"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg><span>My Files</span></a>
          <a class="nav-item" href="#/workspaces" data-view="workspaces"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="7" width="20" height="14" rx="2"/><path d="M16 21V5a2 2 0 0 0-2-2h-4a2 2 0 0 0-2 2v16"/></svg><span>Workspaces</span></a>
          <a class="nav-item" href="#/shared" data-view="shared"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg><span>Shared</span></a>
          <a class="nav-item" href="#/favorites" data-view="favorites"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg><span>Favorites</span></a>
          <a class="nav-item" href="#/recent" data-view="recent"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg><span>Recent</span></a>
          <a class="nav-item" href="#/tasks" data-view="tasks"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 11l3 3L22 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/></svg><span>Tasks &amp; Workflows</span><span class="cnt" id="taskCount" hidden>0</span></a>
          <a class="nav-item" href="#/recycle" data-view="recycle"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6M14 11v6"/><path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/></svg><span>Recycle bin</span></a>
          <a class="nav-item" href="#/admin" data-view="admin" id="navAdmin" hidden><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg><span>Administration</span></a>
        </div>
        <div class="sidebar-section">
          <h3>Storage</h3>
          <div class="storage"><div class="bar" id="quotaBar"><span></span></div><div class="tiny muted" id="quotaText">—</div></div>
        </div>
        <div class="sidebar-section"><button class="nav-item" id="helpBtn" type="button"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg><span>Help</span></button></div>
      </aside>
      <main class="main-content" id="view" tabindex="-1" aria-live="polite"></main>
    </div>
    <footer class="app">FileShareNow v1.5 • Secure multi-user content workspace (PHP / SQLite, AES-256-GCM encrypted at rest) • Developed by John H. Hinson III, PhD</footer>
  </div>
</div>

<!-- Details drawer -->
<aside class="drawer" id="drawer" aria-label="Item details" aria-hidden="true">
  <div class="drawer-head"><button class="modal-close drawer-close" id="drawerClose" type="button" aria-label="Close details">&times;</button><h3 id="dTitle"></h3><div class="chips" id="dChips"></div></div>
  <div class="dtabs" id="dTabs" role="tablist"></div>
  <div class="drawer-body" id="dBody"></div>
</aside>

<div class="modal" id="dlg"><div class="modal-content" id="dlgCard" role="dialog" aria-modal="true"></div></div>
<div class="notification" id="notification" role="status"><span id="notificationText"></span></div>
<div class="timeout-warn" id="timeoutWarn" hidden role="alert"><span id="timeoutText">Your session will lock soon.</span><button type="button" class="btn btn-sm" id="stayBtn">Stay signed in</button></div>
<input type="file" id="fileInput" multiple hidden><input type="file" id="folderInput" webkitdirectory directory multiple hidden>
<input type="file" id="versionInput" hidden>

--FSN-ASSET:qrcode.js--
/*! qrcode-generator 1.4.4 | (c) 2009 Kazuhiko Arase | MIT License | github.com/kazuhikoarase/qrcode-generator */
var qrcode=function(){var t=function(t,r){var e=t,n=g[r],o=null,i=0,a=null,u=[],f={},c=function(t,r){o=function(t){for(var r=new Array(t),e=0;e<t;e+=1){r[e]=new Array(t);for(var n=0;n<t;n+=1)r[e][n]=null}return r}(i=4*e+17),l(0,0),l(i-7,0),l(0,i-7),s(),h(),d(t,r),e>=7&&v(t),null==a&&(a=p(e,n,u)),w(a,r)},l=function(t,r){for(var e=-1;e<=7;e+=1)if(!(t+e<=-1||i<=t+e))for(var n=-1;n<=7;n+=1)r+n<=-1||i<=r+n||(o[t+e][r+n]=0<=e&&e<=6&&(0==n||6==n)||0<=n&&n<=6&&(0==e||6==e)||2<=e&&e<=4&&2<=n&&n<=4)},h=function(){for(var t=8;t<i-8;t+=1)null==o[t][6]&&(o[t][6]=t%2==0);for(var r=8;r<i-8;r+=1)null==o[6][r]&&(o[6][r]=r%2==0)},s=function(){for(var t=B.getPatternPosition(e),r=0;r<t.length;r+=1)for(var n=0;n<t.length;n+=1){var i=t[r],a=t[n];if(null==o[i][a])for(var u=-2;u<=2;u+=1)for(var f=-2;f<=2;f+=1)o[i+u][a+f]=-2==u||2==u||-2==f||2==f||0==u&&0==f}},v=function(t){for(var r=B.getBCHTypeNumber(e),n=0;n<18;n+=1){var a=!t&&1==(r>>n&1);o[Math.floor(n/3)][n%3+i-8-3]=a}for(n=0;n<18;n+=1){a=!t&&1==(r>>n&1);o[n%3+i-8-3][Math.floor(n/3)]=a}},d=function(t,r){for(var e=n<<3|r,a=B.getBCHTypeInfo(e),u=0;u<15;u+=1){var f=!t&&1==(a>>u&1);u<6?o[u][8]=f:u<8?o[u+1][8]=f:o[i-15+u][8]=f}for(u=0;u<15;u+=1){f=!t&&1==(a>>u&1);u<8?o[8][i-u-1]=f:u<9?o[8][15-u-1+1]=f:o[8][15-u-1]=f}o[i-8][8]=!t},w=function(t,r){for(var e=-1,n=i-1,a=7,u=0,f=B.getMaskFunction(r),c=i-1;c>0;c-=2)for(6==c&&(c-=1);;){for(var g=0;g<2;g+=1)if(null==o[n][c-g]){var l=!1;u<t.length&&(l=1==(t[u]>>>a&1)),f(n,c-g)&&(l=!l),o[n][c-g]=l,-1==(a-=1)&&(u+=1,a=7)}if((n+=e)<0||i<=n){n-=e,e=-e;break}}},p=function(t,r,e){for(var n=A.getRSBlocks(t,r),o=b(),i=0;i<e.length;i+=1){var a=e[i];o.put(a.getMode(),4),o.put(a.getLength(),B.getLengthInBits(a.getMode(),t)),a.write(o)}var u=0;for(i=0;i<n.length;i+=1)u+=n[i].dataCount;if(o.getLengthInBits()>8*u)throw"code length overflow. ("+o.getLengthInBits()+">"+8*u+")";for(o.getLengthInBits()+4<=8*u&&o.put(0,4);o.getLengthInBits()%8!=0;)o.putBit(!1);for(;!(o.getLengthInBits()>=8*u||(o.put(236,8),o.getLengthInBits()>=8*u));)o.put(17,8);return function(t,r){for(var e=0,n=0,o=0,i=new Array(r.length),a=new Array(r.length),u=0;u<r.length;u+=1){var f=r[u].dataCount,c=r[u].totalCount-f;n=Math.max(n,f),o=Math.max(o,c),i[u]=new Array(f);for(var g=0;g<i[u].length;g+=1)i[u][g]=255&t.getBuffer()[g+e];e+=f;var l=B.getErrorCorrectPolynomial(c),h=k(i[u],l.getLength()-1).mod(l);for(a[u]=new Array(l.getLength()-1),g=0;g<a[u].length;g+=1){var s=g+h.getLength()-a[u].length;a[u][g]=s>=0?h.getAt(s):0}}var v=0;for(g=0;g<r.length;g+=1)v+=r[g].totalCount;var d=new Array(v),w=0;for(g=0;g<n;g+=1)for(u=0;u<r.length;u+=1)g<i[u].length&&(d[w]=i[u][g],w+=1);for(g=0;g<o;g+=1)for(u=0;u<r.length;u+=1)g<a[u].length&&(d[w]=a[u][g],w+=1);return d}(o,n)};f.addData=function(t,r){var e=null;switch(r=r||"Byte"){case"Numeric":e=M(t);break;case"Alphanumeric":e=x(t);break;case"Byte":e=m(t);break;case"Kanji":e=L(t);break;default:throw"mode:"+r}u.push(e),a=null},f.isDark=function(t,r){if(t<0||i<=t||r<0||i<=r)throw t+","+r;return o[t][r]},f.getModuleCount=function(){return i},f.make=function(){if(e<1){for(var t=1;t<40;t++){for(var r=A.getRSBlocks(t,n),o=b(),i=0;i<u.length;i++){var a=u[i];o.put(a.getMode(),4),o.put(a.getLength(),B.getLengthInBits(a.getMode(),t)),a.write(o)}var g=0;for(i=0;i<r.length;i++)g+=r[i].dataCount;if(o.getLengthInBits()<=8*g)break}e=t}c(!1,function(){for(var t=0,r=0,e=0;e<8;e+=1){c(!0,e);var n=B.getLostPoint(f);(0==e||t>n)&&(t=n,r=e)}return r}())},f.createTableTag=function(t,r){t=t||2;var e="";e+='<table style="',e+=" border-width: 0px; border-style: none;",e+=" border-collapse: collapse;",e+=" padding: 0px; margin: "+(r=void 0===r?4*t:r)+"px;",e+='">',e+="<tbody>";for(var n=0;n<f.getModuleCount();n+=1){e+="<tr>";for(var o=0;o<f.getModuleCount();o+=1)e+='<td style="',e+=" border-width: 0px; border-style: none;",e+=" border-collapse: collapse;",e+=" padding: 0px; margin: 0px;",e+=" width: "+t+"px;",e+=" height: "+t+"px;",e+=" background-color: ",e+=f.isDark(n,o)?"#000000":"#ffffff",e+=";",e+='"/>';e+="</tr>"}return e+="</tbody>",e+="</table>"},f.createSvgTag=function(t,r,e,n){var o={};"object"==typeof arguments[0]&&(t=(o=arguments[0]).cellSize,r=o.margin,e=o.alt,n=o.title),t=t||2,r=void 0===r?4*t:r,(e="string"==typeof e?{text:e}:e||{}).text=e.text||null,e.id=e.text?e.id||"qrcode-description":null,(n="string"==typeof n?{text:n}:n||{}).text=n.text||null,n.id=n.text?n.id||"qrcode-title":null;var i,a,u,c,g=f.getModuleCount()*t+2*r,l="";for(c="l"+t+",0 0,"+t+" -"+t+",0 0,-"+t+"z ",l+='<svg version="1.1" xmlns="http://www.w3.org/2000/svg"',l+=o.scalable?"":' width="'+g+'px" height="'+g+'px"',l+=' viewBox="0 0 '+g+" "+g+'" ',l+=' preserveAspectRatio="xMinYMin meet"',l+=n.text||e.text?' role="img" aria-labelledby="'+y([n.id,e.id].join(" ").trim())+'"':"",l+=">",l+=n.text?'<title id="'+y(n.id)+'">'+y(n.text)+"</title>":"",l+=e.text?'<description id="'+y(e.id)+'">'+y(e.text)+"</description>":"",l+='<rect width="100%" height="100%" fill="white" cx="0" cy="0"/>',l+='<path d="',a=0;a<f.getModuleCount();a+=1)for(u=a*t+r,i=0;i<f.getModuleCount();i+=1)f.isDark(a,i)&&(l+="M"+(i*t+r)+","+u+c);return l+='" stroke="transparent" fill="black"/>',l+="</svg>"},f.createDataURL=function(t,r){t=t||2,r=void 0===r?4*t:r;var e=f.getModuleCount()*t+2*r,n=r,o=e-r;return I(e,e,(function(r,e){if(n<=r&&r<o&&n<=e&&e<o){var i=Math.floor((r-n)/t),a=Math.floor((e-n)/t);return f.isDark(a,i)?0:1}return 1}))},f.createImgTag=function(t,r,e){t=t||2,r=void 0===r?4*t:r;var n=f.getModuleCount()*t+2*r,o="";return o+="<img",o+=' src="',o+=f.createDataURL(t,r),o+='"',o+=' width="',o+=n,o+='"',o+=' height="',o+=n,o+='"',e&&(o+=' alt="',o+=y(e),o+='"'),o+="/>"};var y=function(t){for(var r="",e=0;e<t.length;e+=1){var n=t.charAt(e);switch(n){case"<":r+="&lt;";break;case">":r+="&gt;";break;case"&":r+="&amp;";break;case'"':r+="&quot;";break;default:r+=n}}return r};return f.createASCII=function(t,r){if((t=t||1)<2)return function(t){t=void 0===t?2:t;var r,e,n,o,i,a=1*f.getModuleCount()+2*t,u=t,c=a-t,g={"██":"█","█ ":"▀"," █":"▄","  ":" "},l={"██":"▀","█ ":"▀"," █":" ","  ":" "},h="";for(r=0;r<a;r+=2){for(n=Math.floor((r-u)/1),o=Math.floor((r+1-u)/1),e=0;e<a;e+=1)i="█",u<=e&&e<c&&u<=r&&r<c&&f.isDark(n,Math.floor((e-u)/1))&&(i=" "),u<=e&&e<c&&u<=r+1&&r+1<c&&f.isDark(o,Math.floor((e-u)/1))?i+=" ":i+="█",h+=t<1&&r+1>=c?l[i]:g[i];h+="\n"}return a%2&&t>0?h.substring(0,h.length-a-1)+Array(a+1).join("▀"):h.substring(0,h.length-1)}(r);t-=1,r=void 0===r?2*t:r;var e,n,o,i,a=f.getModuleCount()*t+2*r,u=r,c=a-r,g=Array(t+1).join("██"),l=Array(t+1).join("  "),h="",s="";for(e=0;e<a;e+=1){for(o=Math.floor((e-u)/t),s="",n=0;n<a;n+=1)i=1,u<=n&&n<c&&u<=e&&e<c&&f.isDark(o,Math.floor((n-u)/t))&&(i=0),s+=i?g:l;for(o=0;o<t;o+=1)h+=s+"\n"}return h.substring(0,h.length-1)},f.renderTo2dContext=function(t,r){r=r||2;for(var e=f.getModuleCount(),n=0;n<e;n++)for(var o=0;o<e;o++)t.fillStyle=f.isDark(n,o)?"black":"white",t.fillRect(n*r,o*r,r,r)},f};t.stringToBytes=(t.stringToBytesFuncs={default:function(t){for(var r=[],e=0;e<t.length;e+=1){var n=t.charCodeAt(e);r.push(255&n)}return r}}).default,t.createStringToBytes=function(t,r){var e=function(){for(var e=S(t),n=function(){var t=e.read();if(-1==t)throw"eof";return t},o=0,i={};;){var a=e.read();if(-1==a)break;var u=n(),f=n()<<8|n();i[String.fromCharCode(a<<8|u)]=f,o+=1}if(o!=r)throw o+" != "+r;return i}(),n="?".charCodeAt(0);return function(t){for(var r=[],o=0;o<t.length;o+=1){var i=t.charCodeAt(o);if(i<128)r.push(i);else{var a=e[t.charAt(o)];"number"==typeof a?(255&a)==a?r.push(a):(r.push(a>>>8),r.push(255&a)):r.push(n)}}return r}};var r,e,n,o,i,a=1,u=2,f=4,c=8,g={L:1,M:0,Q:3,H:2},l=0,h=1,s=2,v=3,d=4,w=5,p=6,y=7,B=(r=[[],[6,18],[6,22],[6,26],[6,30],[6,34],[6,22,38],[6,24,42],[6,26,46],[6,28,50],[6,30,54],[6,32,58],[6,34,62],[6,26,46,66],[6,26,48,70],[6,26,50,74],[6,30,54,78],[6,30,56,82],[6,30,58,86],[6,34,62,90],[6,28,50,72,94],[6,26,50,74,98],[6,30,54,78,102],[6,28,54,80,106],[6,32,58,84,110],[6,30,58,86,114],[6,34,62,90,118],[6,26,50,74,98,122],[6,30,54,78,102,126],[6,26,52,78,104,130],[6,30,56,82,108,134],[6,34,60,86,112,138],[6,30,58,86,114,142],[6,34,62,90,118,146],[6,30,54,78,102,126,150],[6,24,50,76,102,128,154],[6,28,54,80,106,132,158],[6,32,58,84,110,136,162],[6,26,54,82,110,138,166],[6,30,58,86,114,142,170]],e=1335,n=7973,i=function(t){for(var r=0;0!=t;)r+=1,t>>>=1;return r},(o={}).getBCHTypeInfo=function(t){for(var r=t<<10;i(r)-i(e)>=0;)r^=e<<i(r)-i(e);return 21522^(t<<10|r)},o.getBCHTypeNumber=function(t){for(var r=t<<12;i(r)-i(n)>=0;)r^=n<<i(r)-i(n);return t<<12|r},o.getPatternPosition=function(t){return r[t-1]},o.getMaskFunction=function(t){switch(t){case l:return function(t,r){return(t+r)%2==0};case h:return function(t,r){return t%2==0};case s:return function(t,r){return r%3==0};case v:return function(t,r){return(t+r)%3==0};case d:return function(t,r){return(Math.floor(t/2)+Math.floor(r/3))%2==0};case w:return function(t,r){return t*r%2+t*r%3==0};case p:return function(t,r){return(t*r%2+t*r%3)%2==0};case y:return function(t,r){return(t*r%3+(t+r)%2)%2==0};default:throw"bad maskPattern:"+t}},o.getErrorCorrectPolynomial=function(t){for(var r=k([1],0),e=0;e<t;e+=1)r=r.multiply(k([1,C.gexp(e)],0));return r},o.getLengthInBits=function(t,r){if(1<=r&&r<10)switch(t){case a:return 10;case u:return 9;case f:case c:return 8;default:throw"mode:"+t}else if(r<27)switch(t){case a:return 12;case u:return 11;case f:return 16;case c:return 10;default:throw"mode:"+t}else{if(!(r<41))throw"type:"+r;switch(t){case a:return 14;case u:return 13;case f:return 16;case c:return 12;default:throw"mode:"+t}}},o.getLostPoint=function(t){for(var r=t.getModuleCount(),e=0,n=0;n<r;n+=1)for(var o=0;o<r;o+=1){for(var i=0,a=t.isDark(n,o),u=-1;u<=1;u+=1)if(!(n+u<0||r<=n+u))for(var f=-1;f<=1;f+=1)o+f<0||r<=o+f||0==u&&0==f||a==t.isDark(n+u,o+f)&&(i+=1);i>5&&(e+=3+i-5)}for(n=0;n<r-1;n+=1)for(o=0;o<r-1;o+=1){var c=0;t.isDark(n,o)&&(c+=1),t.isDark(n+1,o)&&(c+=1),t.isDark(n,o+1)&&(c+=1),t.isDark(n+1,o+1)&&(c+=1),0!=c&&4!=c||(e+=3)}for(n=0;n<r;n+=1)for(o=0;o<r-6;o+=1)t.isDark(n,o)&&!t.isDark(n,o+1)&&t.isDark(n,o+2)&&t.isDark(n,o+3)&&t.isDark(n,o+4)&&!t.isDark(n,o+5)&&t.isDark(n,o+6)&&(e+=40);for(o=0;o<r;o+=1)for(n=0;n<r-6;n+=1)t.isDark(n,o)&&!t.isDark(n+1,o)&&t.isDark(n+2,o)&&t.isDark(n+3,o)&&t.isDark(n+4,o)&&!t.isDark(n+5,o)&&t.isDark(n+6,o)&&(e+=40);var g=0;for(o=0;o<r;o+=1)for(n=0;n<r;n+=1)t.isDark(n,o)&&(g+=1);return e+=Math.abs(100*g/r/r-50)/5*10},o),C=function(){for(var t=new Array(256),r=new Array(256),e=0;e<8;e+=1)t[e]=1<<e;for(e=8;e<256;e+=1)t[e]=t[e-4]^t[e-5]^t[e-6]^t[e-8];for(e=0;e<255;e+=1)r[t[e]]=e;var n={glog:function(t){if(t<1)throw"glog("+t+")";return r[t]},gexp:function(r){for(;r<0;)r+=255;for(;r>=256;)r-=255;return t[r]}};return n}();function k(t,r){if(void 0===t.length)throw t.length+"/"+r;var e=function(){for(var e=0;e<t.length&&0==t[e];)e+=1;for(var n=new Array(t.length-e+r),o=0;o<t.length-e;o+=1)n[o]=t[o+e];return n}(),n={getAt:function(t){return e[t]},getLength:function(){return e.length},multiply:function(t){for(var r=new Array(n.getLength()+t.getLength()-1),e=0;e<n.getLength();e+=1)for(var o=0;o<t.getLength();o+=1)r[e+o]^=C.gexp(C.glog(n.getAt(e))+C.glog(t.getAt(o)));return k(r,0)},mod:function(t){if(n.getLength()-t.getLength()<0)return n;for(var r=C.glog(n.getAt(0))-C.glog(t.getAt(0)),e=new Array(n.getLength()),o=0;o<n.getLength();o+=1)e[o]=n.getAt(o);for(o=0;o<t.getLength();o+=1)e[o]^=C.gexp(C.glog(t.getAt(o))+r);return k(e,0).mod(t)}};return n}var A=function(){var t=[[1,26,19],[1,26,16],[1,26,13],[1,26,9],[1,44,34],[1,44,28],[1,44,22],[1,44,16],[1,70,55],[1,70,44],[2,35,17],[2,35,13],[1,100,80],[2,50,32],[2,50,24],[4,25,9],[1,134,108],[2,67,43],[2,33,15,2,34,16],[2,33,11,2,34,12],[2,86,68],[4,43,27],[4,43,19],[4,43,15],[2,98,78],[4,49,31],[2,32,14,4,33,15],[4,39,13,1,40,14],[2,121,97],[2,60,38,2,61,39],[4,40,18,2,41,19],[4,40,14,2,41,15],[2,146,116],[3,58,36,2,59,37],[4,36,16,4,37,17],[4,36,12,4,37,13],[2,86,68,2,87,69],[4,69,43,1,70,44],[6,43,19,2,44,20],[6,43,15,2,44,16],[4,101,81],[1,80,50,4,81,51],[4,50,22,4,51,23],[3,36,12,8,37,13],[2,116,92,2,117,93],[6,58,36,2,59,37],[4,46,20,6,47,21],[7,42,14,4,43,15],[4,133,107],[8,59,37,1,60,38],[8,44,20,4,45,21],[12,33,11,4,34,12],[3,145,115,1,146,116],[4,64,40,5,65,41],[11,36,16,5,37,17],[11,36,12,5,37,13],[5,109,87,1,110,88],[5,65,41,5,66,42],[5,54,24,7,55,25],[11,36,12,7,37,13],[5,122,98,1,123,99],[7,73,45,3,74,46],[15,43,19,2,44,20],[3,45,15,13,46,16],[1,135,107,5,136,108],[10,74,46,1,75,47],[1,50,22,15,51,23],[2,42,14,17,43,15],[5,150,120,1,151,121],[9,69,43,4,70,44],[17,50,22,1,51,23],[2,42,14,19,43,15],[3,141,113,4,142,114],[3,70,44,11,71,45],[17,47,21,4,48,22],[9,39,13,16,40,14],[3,135,107,5,136,108],[3,67,41,13,68,42],[15,54,24,5,55,25],[15,43,15,10,44,16],[4,144,116,4,145,117],[17,68,42],[17,50,22,6,51,23],[19,46,16,6,47,17],[2,139,111,7,140,112],[17,74,46],[7,54,24,16,55,25],[34,37,13],[4,151,121,5,152,122],[4,75,47,14,76,48],[11,54,24,14,55,25],[16,45,15,14,46,16],[6,147,117,4,148,118],[6,73,45,14,74,46],[11,54,24,16,55,25],[30,46,16,2,47,17],[8,132,106,4,133,107],[8,75,47,13,76,48],[7,54,24,22,55,25],[22,45,15,13,46,16],[10,142,114,2,143,115],[19,74,46,4,75,47],[28,50,22,6,51,23],[33,46,16,4,47,17],[8,152,122,4,153,123],[22,73,45,3,74,46],[8,53,23,26,54,24],[12,45,15,28,46,16],[3,147,117,10,148,118],[3,73,45,23,74,46],[4,54,24,31,55,25],[11,45,15,31,46,16],[7,146,116,7,147,117],[21,73,45,7,74,46],[1,53,23,37,54,24],[19,45,15,26,46,16],[5,145,115,10,146,116],[19,75,47,10,76,48],[15,54,24,25,55,25],[23,45,15,25,46,16],[13,145,115,3,146,116],[2,74,46,29,75,47],[42,54,24,1,55,25],[23,45,15,28,46,16],[17,145,115],[10,74,46,23,75,47],[10,54,24,35,55,25],[19,45,15,35,46,16],[17,145,115,1,146,116],[14,74,46,21,75,47],[29,54,24,19,55,25],[11,45,15,46,46,16],[13,145,115,6,146,116],[14,74,46,23,75,47],[44,54,24,7,55,25],[59,46,16,1,47,17],[12,151,121,7,152,122],[12,75,47,26,76,48],[39,54,24,14,55,25],[22,45,15,41,46,16],[6,151,121,14,152,122],[6,75,47,34,76,48],[46,54,24,10,55,25],[2,45,15,64,46,16],[17,152,122,4,153,123],[29,74,46,14,75,47],[49,54,24,10,55,25],[24,45,15,46,46,16],[4,152,122,18,153,123],[13,74,46,32,75,47],[48,54,24,14,55,25],[42,45,15,32,46,16],[20,147,117,4,148,118],[40,75,47,7,76,48],[43,54,24,22,55,25],[10,45,15,67,46,16],[19,148,118,6,149,119],[18,75,47,31,76,48],[34,54,24,34,55,25],[20,45,15,61,46,16]],r=function(t,r){var e={};return e.totalCount=t,e.dataCount=r,e},e={};return e.getRSBlocks=function(e,n){var o=function(r,e){switch(e){case g.L:return t[4*(r-1)+0];case g.M:return t[4*(r-1)+1];case g.Q:return t[4*(r-1)+2];case g.H:return t[4*(r-1)+3];default:return}}(e,n);if(void 0===o)throw"bad rs block @ typeNumber:"+e+"/errorCorrectionLevel:"+n;for(var i=o.length/3,a=[],u=0;u<i;u+=1)for(var f=o[3*u+0],c=o[3*u+1],l=o[3*u+2],h=0;h<f;h+=1)a.push(r(c,l));return a},e}(),b=function(){var t=[],r=0,e={getBuffer:function(){return t},getAt:function(r){var e=Math.floor(r/8);return 1==(t[e]>>>7-r%8&1)},put:function(t,r){for(var n=0;n<r;n+=1)e.putBit(1==(t>>>r-n-1&1))},getLengthInBits:function(){return r},putBit:function(e){var n=Math.floor(r/8);t.length<=n&&t.push(0),e&&(t[n]|=128>>>r%8),r+=1}};return e},M=function(t){var r=a,e=t,n={getMode:function(){return r},getLength:function(t){return e.length},write:function(t){for(var r=e,n=0;n+2<r.length;)t.put(o(r.substring(n,n+3)),10),n+=3;n<r.length&&(r.length-n==1?t.put(o(r.substring(n,n+1)),4):r.length-n==2&&t.put(o(r.substring(n,n+2)),7))}},o=function(t){for(var r=0,e=0;e<t.length;e+=1)r=10*r+i(t.charAt(e));return r},i=function(t){if("0"<=t&&t<="9")return t.charCodeAt(0)-"0".charCodeAt(0);throw"illegal char :"+t};return n},x=function(t){var r=u,e=t,n={getMode:function(){return r},getLength:function(t){return e.length},write:function(t){for(var r=e,n=0;n+1<r.length;)t.put(45*o(r.charAt(n))+o(r.charAt(n+1)),11),n+=2;n<r.length&&t.put(o(r.charAt(n)),6)}},o=function(t){if("0"<=t&&t<="9")return t.charCodeAt(0)-"0".charCodeAt(0);if("A"<=t&&t<="Z")return t.charCodeAt(0)-"A".charCodeAt(0)+10;switch(t){case" ":return 36;case"$":return 37;case"%":return 38;case"*":return 39;case"+":return 40;case"-":return 41;case".":return 42;case"/":return 43;case":":return 44;default:throw"illegal char :"+t}};return n},m=function(r){var e=f,n=t.stringToBytes(r),o={getMode:function(){return e},getLength:function(t){return n.length},write:function(t){for(var r=0;r<n.length;r+=1)t.put(n[r],8)}};return o},L=function(r){var e=c,n=t.stringToBytesFuncs.SJIS;if(!n)throw"sjis not supported.";!function(t,r){var e=n("友");if(2!=e.length||38726!=(e[0]<<8|e[1]))throw"sjis not supported."}();var o=n(r),i={getMode:function(){return e},getLength:function(t){return~~(o.length/2)},write:function(t){for(var r=o,e=0;e+1<r.length;){var n=(255&r[e])<<8|255&r[e+1];if(33088<=n&&n<=40956)n-=33088;else{if(!(57408<=n&&n<=60351))throw"illegal char at "+(e+1)+"/"+n;n-=49472}n=192*(n>>>8&255)+(255&n),t.put(n,13),e+=2}if(e<r.length)throw"illegal char at "+(e+1)}};return i},D=function(){var t=[],r={writeByte:function(r){t.push(255&r)},writeShort:function(t){r.writeByte(t),r.writeByte(t>>>8)},writeBytes:function(t,e,n){e=e||0,n=n||t.length;for(var o=0;o<n;o+=1)r.writeByte(t[o+e])},writeString:function(t){for(var e=0;e<t.length;e+=1)r.writeByte(t.charCodeAt(e))},toByteArray:function(){return t},toString:function(){var r="";r+="[";for(var e=0;e<t.length;e+=1)e>0&&(r+=","),r+=t[e];return r+="]"}};return r},S=function(t){var r=t,e=0,n=0,o=0,i={read:function(){for(;o<8;){if(e>=r.length){if(0==o)return-1;throw"unexpected end of file./"+o}var t=r.charAt(e);if(e+=1,"="==t)return o=0,-1;t.match(/^\s$/)||(n=n<<6|a(t.charCodeAt(0)),o+=6)}var i=n>>>o-8&255;return o-=8,i}},a=function(t){if(65<=t&&t<=90)return t-65;if(97<=t&&t<=122)return t-97+26;if(48<=t&&t<=57)return t-48+52;if(43==t)return 62;if(47==t)return 63;throw"c:"+t};return i},I=function(t,r,e){for(var n=function(t,r){var e=t,n=r,o=new Array(t*r),i={setPixel:function(t,r,n){o[r*e+t]=n},write:function(t){t.writeString("GIF87a"),t.writeShort(e),t.writeShort(n),t.writeByte(128),t.writeByte(0),t.writeByte(0),t.writeByte(0),t.writeByte(0),t.writeByte(0),t.writeByte(255),t.writeByte(255),t.writeByte(255),t.writeString(","),t.writeShort(0),t.writeShort(0),t.writeShort(e),t.writeShort(n),t.writeByte(0);var r=a(2);t.writeByte(2);for(var o=0;r.length-o>255;)t.writeByte(255),t.writeBytes(r,o,255),o+=255;t.writeByte(r.length-o),t.writeBytes(r,o,r.length-o),t.writeByte(0),t.writeString(";")}},a=function(t){for(var r=1<<t,e=1+(1<<t),n=t+1,i=u(),a=0;a<r;a+=1)i.add(String.fromCharCode(a));i.add(String.fromCharCode(r)),i.add(String.fromCharCode(e));var f,c,g,l=D(),h=(f=l,c=0,g=0,{write:function(t,r){if(t>>>r!=0)throw"length over";for(;c+r>=8;)f.writeByte(255&(t<<c|g)),r-=8-c,t>>>=8-c,g=0,c=0;g|=t<<c,c+=r},flush:function(){c>0&&f.writeByte(g)}});h.write(r,n);var s=0,v=String.fromCharCode(o[s]);for(s+=1;s<o.length;){var d=String.fromCharCode(o[s]);s+=1,i.contains(v+d)?v+=d:(h.write(i.indexOf(v),n),i.size()<4095&&(i.size()==1<<n&&(n+=1),i.add(v+d)),v=d)}return h.write(i.indexOf(v),n),h.write(e,n),h.flush(),l.toByteArray()},u=function(){var t={},r=0,e={add:function(n){if(e.contains(n))throw"dup key:"+n;t[n]=r,r+=1},size:function(){return r},indexOf:function(r){return t[r]},contains:function(r){return void 0!==t[r]}};return e};return i}(t,r),o=0;o<r;o+=1)for(var i=0;i<t;i+=1)n.setPixel(i,o,e(i,o));var a=D();n.write(a);for(var u=function(){var t=0,r=0,e=0,n="",o={},i=function(t){n+=String.fromCharCode(a(63&t))},a=function(t){if(t<0);else{if(t<26)return 65+t;if(t<52)return t-26+97;if(t<62)return t-52+48;if(62==t)return 43;if(63==t)return 47}throw"n:"+t};return o.writeByte=function(n){for(t=t<<8|255&n,r+=8,e+=1;r>=6;)i(t>>>r-6),r-=6},o.flush=function(){if(r>0&&(i(t<<6-r),t=0,r=0),e%3!=0)for(var o=3-e%3,a=0;a<o;a+=1)n+="="},o.toString=function(){return n},o}(),f=a.toByteArray(),c=0;c<f.length;c+=1)u.writeByte(f[c]);return u.flush(),"data:image/gif;base64,"+u};return t}();qrcode.stringToBytesFuncs["UTF-8"]=function(t){return function(t){for(var r=[],e=0;e<t.length;e++){var n=t.charCodeAt(e);n<128?r.push(n):n<2048?r.push(192|n>>6,128|63&n):n<55296||n>=57344?r.push(224|n>>12,128|n>>6&63,128|63&n):(e++,n=65536+((1023&n)<<10|1023&t.charCodeAt(e)),r.push(240|n>>18,128|n>>12&63,128|n>>6&63,128|63&n))}return r}(t)},function(t){"function"==typeof define&&define.amd?define([],t):"object"==typeof exports&&(module.exports=t())}((function(){return qrcode}));

--FSN-ASSET:app.js--
/* ═══════════════════════════════════════════════════
   FileShareNow v1.5 — client
   Security layer carried over from ProposalGatewayHub-FED.
   All rendering uses DOM APIs (textContent), never HTML strings from data.
   ═══════════════════════════════════════════════════ */
(function antiClickjack(){if(self===top){const s=document.getElementById('antiClickjack');if(s)s.remove();}else{try{top.location=self.location}catch(e){}}})();
(function secureDOMPurify(){
  if(typeof DOMPurify==='undefined'||!DOMPurify.isSupported)return;
  const CFG={FORBID_TAGS:['script','iframe','object','embed','form','base','link','meta','style'],FORBID_ATTR:['formaction','srcdoc'],ALLOWED_URI_REGEXP:/^(?:https?:|mailto:|#|\?)/i};
  const d=Object.getOwnPropertyDescriptor(Element.prototype,'innerHTML');
  if(d&&d.set)Object.defineProperty(Element.prototype,'innerHTML',{set:function(v){if(typeof v==='string'&&v.length)v=DOMPurify.sanitize(v,CFG);d.set.call(this,v)},get:d.get,configurable:true});
})();
console.log('%c⚠ SECURITY WARNING%c\nThis console is for authorized developers only. Do not paste code here from untrusted sources. Activity is recorded in a server audit log.','color:#b42318;font-size:18px;font-weight:bold','color:#1a1a2e;font-size:13px');

(()=>{'use strict';
const $=(s,p=document)=>p.querySelector(s),$$=(s,p=document)=>[...p.querySelectorAll(s)];
function el(tag,props={},...kids){const e=document.createElement(tag);for(const[k,v]of Object.entries(props||{})){if(v==null||v===false)continue;if(k==='class')e.className=v;else if(k==='text')e.textContent=v;else if(k.startsWith('on'))e[k]=v;else if(k==='checked'||k==='disabled'||k==='selected'||k==='value')e[k]=v;else e.setAttribute(k,v===true?'':v)}kids.flat().forEach(k=>{if(k==null||k===false)return;e.append(k.nodeType?k:document.createTextNode(String(k)))});return e}
function svgIcon(paths){const ns='http://www.w3.org/2000/svg',s=document.createElementNS(ns,'svg');s.setAttribute('viewBox','0 0 24 24');s.setAttribute('width','18');s.setAttribute('height','18');s.setAttribute('aria-hidden','true');s.setAttribute('fill','none');s.setAttribute('stroke','currentColor');s.setAttribute('stroke-width','2');paths.forEach(d=>{const p=document.createElementNS(ns,'path');p.setAttribute('d',d);s.append(p)});return s}

/* ── Server API ── */
let CSRF=document.querySelector('meta[name="csrf-token"]').content;
const API='?api=1';
const localDay=(d=new Date())=>d.getFullYear()+'-'+String(d.getMonth()+1).padStart(2,'0')+'-'+String(d.getDate()).padStart(2,'0');
class ApiError extends Error{constructor(m,s,d){super(m);this.status=s;this.data=d||{}}}
async function api(action,params={},opts={}){
  let r;try{r=await fetch(API,{method:'POST',credentials:'same-origin',cache:'no-store',headers:{'Content-Type':'application/json','X-CSRF-Token':CSRF},body:JSON.stringify({action,today:localDay(),...params})})}
  catch(e){throw new ApiError('Cannot reach the server. Check your connection.',0)}
  let d;try{d=await r.json()}catch(e){throw new ApiError('Server error ('+r.status+').',r.status)}
  if(d&&d.csrf)CSRF=d.csrf;
  if(!d.ok){const err=new ApiError(d.error||'Request failed',r.status,d);
    if(!opts.raw&&ACTIVE){if(r.status===401)signedOut(d.reason);else if(r.status===423)showUnlock();else if(r.status===403&&d.mustChangePassword)showPanel('changePwPanel');}
    throw err}
  return d;
}
function lsGet(k){try{return localStorage.getItem(k)}catch(e){return null}}
function lsSet(k,v){try{localStorage.setItem(k,v)}catch(e){}}

/* ── State ── */
let ACTIVE=null,CAPS={},ROLES={},PERMS={},CLASSES=[],DOC_TYPES=[],SCENARIOS={},ROLE_CAPS={},settings={marking:'',timeoutMin:15,pwMinLen:12},appInfo={},previousLogin='',sessionInfo=null,started=false;
const can=c=>!!(CAPS&&CAPS[c]);
const PERM_NAMES={1:'Viewer',2:'Commenter',3:'Editor',4:'Manager'};

/* ── Formatting ── */
function fmtSize(n){n=+n||0;if(n<1024)return n+' B';if(n<1048576)return(n/1024).toFixed(1)+' KB';if(n<1073741824)return(n/1048576).toFixed(1)+' MB';return(n/1073741824).toFixed(2)+' GB'}
function fmtWhen(iso){return iso?new Date(iso).toLocaleString([], {dateStyle:'medium',timeStyle:'short'}):'—'}
function fmtRel(iso){if(!iso)return'—';const d=new Date(iso),s=(Date.now()-d)/1000;if(s<60)return'Just now';if(s<3600)return Math.floor(s/60)+' min ago';if(s<86400)return Math.floor(s/3600)+' hours ago';if(s<172800)return'Yesterday';if(s<604800)return Math.floor(s/86400)+' days ago';return d.toLocaleDateString([], {month:'short',day:'numeric',year:d.getFullYear()===new Date().getFullYear()?undefined:'numeric'})}
function initials(n){const p=String(n||'').trim().split(/\s+/);return((p[0]||'?')[0]+((p[1]||'')[0]||'')).toUpperCase()}
function fileIcon(it){if(it.type==='folder')return it.workspaceId&&!it.parentId?'🗂️':'📁';const e=(it.ext||'').toLowerCase();
  if(['doc','docx','dotx','rtf','odt'].includes(e))return'📘';if(['xls','xlsx','xlsm','csv','ods','tsv'].includes(e))return'📗';if(['ppt','pptx','odp'].includes(e))return'📙';if(e==='pdf')return'📕';
  if(['png','jpg','jpeg','gif','webp','bmp','svg','tif','tiff','psd','ai'].includes(e))return'🖼️';if(['zip','7z','rar','gz','tar'].includes(e))return'🗜️';if(['mp4','mov','avi','wmv','mkv'].includes(e))return'🎞️';
  if(['mp3','wav','m4a','aac'].includes(e))return'🎵';if(['msg','eml'].includes(e))return'✉️';if(['txt','md','log','json','xml'].includes(e))return'📄';return'📄'}
const TEXT_EDIT=['txt','md','csv','log','json','xml'];

/* ── Toast ── */
let toastTimer;function toast(msg,type='success'){const n=$('#notification');n.className='notification '+type+' show';$('#notificationText').textContent=msg;clearTimeout(toastTimer);toastTimer=setTimeout(()=>n.classList.remove('show'),3800)}
function oops(e){toast(e.message||String(e),'error')}

/* ════════════ SIGN-IN FLOW (AC-7, AC-8, AC-11, IA-2(1)) ════════════ */
const PANELS=['loadingPanel','setupPanel','loginPanel','mfaPanel','changePwPanel','unlockPanel'];
function showPanel(id,msg){
  $('#appShell').hidden=true;$('#lockScreen').hidden=false;closeDrawer();closeDlg();$('#timeoutWarn').hidden=true;
  PANELS.forEach(p=>$('#'+p).hidden=p!==id);$('#useNotice').hidden=!(id==='setupPanel'||id==='loginPanel');
  $$('#lockScreen .msg').forEach(m=>{m.textContent='';m.className='msg err'});
  if(msg){const m=$('#'+id+' .msg');if(m)m.textContent=msg}
  if(id==='loginPanel'&&settings.demoMode)loadDemoUsers();
  const f=$('#'+id+' input:not([type=checkbox]):not([hidden])');if(f)setTimeout(()=>f.focus(),60);
}
function applyDemoUI(){const d=!!settings.demoMode;document.body.classList.toggle('demo',d);['#loginPass','#suPass','#suPass2','#ulPass'].forEach(s=>$(s).required=!d);$$('.demo-only').forEach(e=>e.hidden=!d);
  $('#bannerMarking').textContent=(settings.marking||'')+(d?' • DEMO MODE: passwords, MFA, and lockouts are OFF — sample data only':'')}
async function loadDemoUsers(){const g=$('#demoGrid');g.textContent='';let d;try{d=await api('auth.demoUsers',{},{raw:true})}catch(e){return}
  d.users.forEach(u=>g.append(el('button',{type:'button',class:'user-btn',onclick:async()=>{try{applyStatus(await api('auth.login',{username:u.username,password:'',ack:1},{raw:true}))}catch(e){$('#loginMsg').textContent=e.message}}},el('div',{class:'avatar',text:initials(u.name)}),el('div',{text:u.name}),el('div',{class:'rl',text:ROLES[u.role]||u.role}))))}
function applyStatus(s){
  if(s.roles)ROLES=s.roles;if(s.perms)PERMS=s.perms;if(s.classifications)CLASSES=s.classifications;if(s.docTypes)DOC_TYPES=s.docTypes;if(s.scenarios)SCENARIOS=s.scenarios;if(s.roleCaps)ROLE_CAPS=s.roleCaps;
  if(s.settings)settings={...settings,...s.settings};if(s.app)appInfo=s.app;
  applyDemoUI();$('#bannerText').textContent=settings.loginBanner||'';$$('.pw-rules').forEach(e=>e.textContent=`At least ${settings.pwMinLen} characters with upper-case, lower-case, a number, and a special character. Avoid common words and your name.`);
  if(s.previousLogin!==undefined)previousLogin=s.previousLogin;
  if(s.user){ACTIVE=s.user;CAPS=s.caps||{};sessionInfo=s.session||null}
  switch(s.state){
    case'active':return enterApp();
    case'locked':return showUnlock();
    case'mustChange':return showPanel('changePwPanel');
    case'mfa':return showMfa(s.mfa);
    default:{const R={expired:'Your session ended after inactivity or reaching its maximum length. Please sign in again.',revoked:'Your session was ended by an administrator or a password change.',disabled:'Your account is no longer active.',fingerprint:'Your session was ended for security reasons.','mfa-expired':'Sign-in took too long. Please start again.'};
      ACTIVE=null;CAPS={};showPanel(s.setupRequired?'setupPanel':'loginPanel',R[s.reason]||'')}
  }
}
function signedOut(reason){if(!ACTIVE)return;ACTIVE=null;CAPS={};stopPing();showPanel('loginPanel',{expired:'Your session ended. Sign in again to continue.',revoked:'Your session was ended by an administrator.',disabled:'Your account is no longer active.'}[reason]||'Your session has ended. Sign in again to continue.')}
function renderQr(box,uri){box.textContent='';try{const q=qrcode(0,'M');q.addData(uri);q.make();box.append(el('img',{src:q.createDataURL(5,2),alt:'QR code for your authenticator app',width:q.getModuleCount()*5+20,height:q.getModuleCount()*5+20}))}catch(e){box.textContent='QR unavailable — use the key.'}}
function showMfa(m){showPanel('mfaPanel');const en=m&&m.mode==='enroll';$('#mfaEnroll').hidden=!en;$('#mfaVerifyHint').hidden=en;$('#mfaCode').value='';if(en){renderQr($('#mfaQr'),m.uri);$('#mfaSecret').textContent=(m.secret||'').replace(/(.{4})/g,'$1 ').trim()}}
function showUnlock(){if(!ACTIVE)return;stopPing();showPanel('unlockPanel');$('#ulAvatar').textContent=initials(ACTIVE.name);$('#ulName').textContent=ACTIVE.name;$('#ulRole').textContent=(ROLES[ACTIVE.role]||ACTIVE.role)+' • '+ACTIVE.username;if(settings.demoMode){$('#ulMsg').className='msg';$('#ulMsg').textContent='Demo mode: click Unlock to continue.'}}
async function lockNow(reason){if(!ACTIVE)return;try{await api('auth.lock',{},{raw:true})}catch(e){}showUnlock();if(reason==='timeout')$('#ulMsg').textContent='Session locked after inactivity.'}
async function signOut(){try{await api('auth.logout',{},{raw:true})}catch(e){}location.hash='';location.reload()}
function wireAuth(){
  $('#loginPanel').onsubmit=async e=>{e.preventDefault();const m=$('#loginMsg');if(!$('#loginAck').checked){m.textContent='You must acknowledge the system use notification.';return}
    $('#loginBtn').disabled=true;m.className='msg';m.textContent='Signing in…';
    try{const d=await api('auth.login',{username:$('#loginUser').value.trim(),password:$('#loginPass').value,ack:1},{raw:true});$('#loginPass').value='';applyStatus(d)}catch(err){m.className='msg err';m.textContent=err.message;$('#loginPass').value=''}
    $('#loginBtn').disabled=false};
  $('#setupPanel').onsubmit=async e=>{e.preventDefault();const m=$('#setupMsg');if(!$('#setupAck').checked){m.textContent='You must acknowledge the system use notification.';return}
    if($('#suPass').value!==$('#suPass2').value){m.textContent='Passwords do not match.';return}
    try{applyStatus(await api('auth.setup',{name:$('#suName').value.trim(),username:$('#suUser').value.trim(),title:$('#suTitle').value.trim(),email:$('#suEmail').value.trim(),password:$('#suPass').value,password2:$('#suPass2').value,ack:1},{raw:true}))}catch(err){m.textContent=err.message}};
  $('#mfaPanel').onsubmit=async e=>{e.preventDefault();const m=$('#mfaMsg');m.className='msg';m.textContent='Verifying…';
    try{applyStatus(await api('auth.mfa',{code:$('#mfaCode').value},{raw:true}))}catch(err){m.className='msg err';m.textContent=err.message;$('#mfaCode').value='';if(err.status===401)setTimeout(()=>showPanel('loginPanel',err.message),1500)}};
  $('#changePwPanel').onsubmit=async e=>{e.preventDefault();const m=$('#fpMsg');try{const d=await api('auth.changePassword',{current:$('#fpCur').value,password:$('#fpNew').value,password2:$('#fpNew2').value},{raw:true});e.target.reset();toast('Password updated.');applyStatus(d)}catch(err){m.textContent=err.message;if(err.status===401)applyStatus({state:'anon'})}};
  $('#unlockPanel').onsubmit=async e=>{e.preventDefault();const m=$('#ulMsg');m.className='msg';m.textContent='Verifying…';
    try{const d=await api('auth.unlock',{password:$('#ulPass').value},{raw:true});$('#ulPass').value='';applyStatus(d)}catch(err){m.className='msg err';m.textContent=err.message;$('#ulPass').value='';if(err.status===401){ACTIVE=null;setTimeout(()=>showPanel('loginPanel',err.message),1500)}}};
  $('#mfaCancel').onclick=async()=>{try{await api('auth.logout',{},{raw:true})}catch(e){}showPanel('loginPanel')};
  $('#fpSignOut').onclick=signOut;$('#ulSignOut').onclick=signOut;
  $('#mfaCode').addEventListener('input',e=>{e.target.value=e.target.value.replace(/\D/g,'').slice(0,6)});
}

/* ── AC-11/AC-12: inactivity lock (server enforces the same limits) ── */
let lastTouch=Date.now(),warned=false,userActive=false;
function touch(){if(!ACTIVE)return;userActive=true;const n=Date.now();if(n-lastTouch<3000)return;lastTouch=n;if(warned){warned=false;$('#timeoutWarn').hidden=true}}
['mousedown','keydown','scroll','touchstart','pointermove','wheel'].forEach(ev=>document.addEventListener(ev,touch,{passive:true,capture:true}));
setInterval(()=>{if(!ACTIVE||$('#appShell').hidden){if(warned){warned=false;$('#timeoutWarn').hidden=true}return}
  const idle=Date.now()-lastTouch,limit=settings.timeoutMin*60000;
  if(idle>=limit){warned=false;$('#timeoutWarn').hidden=true;lockNow('timeout');return}
  if(idle>=limit-120000&&!warned){warned=true;$('#timeoutWarn').hidden=false}
  if(warned){const s=Math.max(0,Math.ceil((limit-idle)/1000));$('#timeoutText').textContent=`Your session will lock in ${Math.floor(s/60)}:${String(s%60).padStart(2,'0')} due to inactivity.`}},1000);
let pingTimer=null;
function startPing(){stopPing();pingTimer=setInterval(ping,30000);ping()}
function stopPing(){clearInterval(pingTimer);pingTimer=null}
async function ping(){if(!ACTIVE)return;let d;try{d=await api('session.ping',{active:userActive?1:0})}catch(e){return}userActive=false;if(d.locked)return showUnlock();
  if(d.role&&d.role!==ACTIVE.role){ACTIVE.role=d.role;CAPS=d.caps||{};applyChrome();toast('Your role was changed by an administrator.','warning')}
  const nc=$('#notifCount');nc.hidden=!d.unread;nc.textContent=d.unread>99?'99+':d.unread;const tc=$('#taskCount');tc.hidden=!d.pendingTasks;tc.textContent=d.pendingTasks;updateQuota(d)}

/* ════════════ DIALOGS, MENUS ════════════ */
function closeDlg(){$('#dlg').classList.remove('active');$('#dlgCard').textContent='';$('#dlgCard').classList.remove('wide')}
/** fields: {name,label,type,value,required,full,hint,max,options:[[value,label]]} */
function openDialog({title,fields=[],body=null,submit='Save',danger=false,wide=false,onSubmit=null,cancel='Cancel'}){
  return new Promise(resolve=>{
    const card=$('#dlgCard');card.textContent='';card.classList.toggle('wide',!!wide);
    const form=el('form',{autocomplete:'off'});
    form.append(el('div',{class:'modal-header'},el('div',{class:'modal-title',text:title}),el('button',{type:'button',class:'modal-close','aria-label':'Close',text:'×',onclick:()=>{closeDlg();resolve(false)}})));
    if(body)form.append(body);
    const grid=el('div',{class:'grid2'});
    fields.forEach(f=>{
      const id='dlg_'+f.name;let inp;
      if(f.type==='select'){inp=el('select',{id});(f.options||[]).forEach(([v,l])=>inp.add(new Option(l,v,false,String(v)===String(f.value??''))))}
      else if(f.type==='textarea')inp=el('textarea',{id,maxlength:String(f.max||5000)});
      else if(f.type==='checkbox')inp=el('input',{id,type:'checkbox',checked:!!f.value});
      else inp=el('input',{id,type:f.type||'text',maxlength:String(f.max||300)});
      inp.name=f.name;if(f.required)inp.required=true;if(f.min!=null)inp.min=f.min;if(f.step!=null)inp.step=f.step;if(f.maxv!=null)inp.max=f.maxv;if(f.placeholder)inp.placeholder=f.placeholder;
      if(f.type==='checkbox'){grid.append(el('label',{class:'check-row',style:'grid-column:1/-1'},inp,el('span',{text:f.label})));return}
      if(f.type!=='select'&&f.value!=null)inp.value=f.value;
      const w=el('div',{class:'field',style:f.full?'grid-column:1/-1':null},el('label',{for:id,text:f.label+(f.required?' *':'')}),inp);
      if(f.hint)w.append(el('span',{class:'tiny muted',text:f.hint}));grid.append(w);
    });
    if(fields.length)form.append(grid);
    const msg=el('div',{class:'msg err','aria-live':'polite'});form.append(msg);
    const ok=el('button',{type:'submit',class:'btn '+(danger?'btn-danger':'btn-primary'),text:submit});
    form.append(el('div',{class:'dlg-actions'},el('button',{type:'button',class:'btn',text:cancel,onclick:()=>{closeDlg();resolve(false)}}),submit?ok:null));
    form.onsubmit=async e=>{e.preventDefault();const v={};fields.forEach(f=>{const i=form.elements[f.name];v[f.name]=f.type==='checkbox'?i.checked:i.value});
      if(!onSubmit){closeDlg();resolve(v);return}ok.disabled=true;msg.textContent='';
      try{const r=await onSubmit(v,form);closeDlg();resolve(r===undefined?true:r)}catch(err){msg.textContent=err.message}finally{ok.disabled=false}};
    card.append(form);$('#dlg').classList.add('active');
    setTimeout(()=>{const i=form.querySelector('input:not([type=checkbox]):not([type=hidden]),select,textarea');if(i)i.focus()},50);
  });
}
function choose(title,message,buttons){return new Promise(resolve=>{const card=$('#dlgCard');card.textContent='';
  card.append(el('div',{class:'modal-header'},el('div',{class:'modal-title',text:title})),el('p',{text:message,style:'white-space:pre-wrap'}));
  card.append(el('div',{class:'dlg-actions'},...buttons.map(b=>el('button',{type:'button',class:'btn '+(b.cls||''),text:b.label,onclick:()=>{closeDlg();resolve(b.value)}}))));$('#dlg').classList.add('active')})}
const confirmDanger=(t,m,label='Delete')=>choose(t,m,[{label:'Cancel',value:false},{label,value:true,cls:'btn-danger'}]);
let menuEl=null;function closeMenu(){if(menuEl){menuEl.remove();menuEl=null}}
function showMenu(anchor,items){closeMenu();const m=el('div',{class:'menu',role:'menu'});items.filter(Boolean).forEach(i=>{if(i==='-'){m.append(el('hr'));return}m.append(el('button',{type:'button',class:i.danger?'danger':'',role:'menuitem',onclick:e=>{e.stopPropagation();closeMenu();i.act()}},el('span',{text:i.icon||''}),el('span',{text:i.label})))});
  document.body.append(m);const r=anchor.getBoundingClientRect();let x=r.right-m.offsetWidth,y=r.bottom+4;if(x<8)x=8;if(y+m.offsetHeight>innerHeight-8)y=Math.max(8,r.top-m.offsetHeight-4);m.style.left=x+'px';m.style.top=y+'px';menuEl=m;const f=m.querySelector('button');if(f)f.focus()}

/* ════════════ ROUTING ════════════ */
let route={view:'dashboard',arg:''},curFolder=null,curItems=[],sel=new Set(),sortKey=lsGet('fsn.sort')||'name',sortDesc=false,viewMode=lsGet('fsn.view')||'grid',filterText='',reloadView=()=>{};
function parseHash(){const h=location.hash.replace(/^#\/?/,'');const [v,...rest]=h.split('/');const q=h.indexOf('?')>=0?new URLSearchParams(h.slice(h.indexOf('?')+1)):new URLSearchParams();return{view:(v||'dashboard').split('?')[0],arg:decodeURIComponent((rest[0]||'').split('?')[0]),q}}
function go(h){if(location.hash==='#/'+h)navigate();else location.hash='#/'+h}
async function navigate(){
  if(!ACTIVE)return;closeMenu();route=parseHash();sel.clear();filterText='';
  $$('.nav-item[data-view]').forEach(a=>a.classList.toggle('active',a.dataset.view===route.view||(route.view==='folder'&&a.dataset.view==='files')||(['assignments','book','credentials'].includes(route.view)&&a.dataset.view==='workspaces')));
  const v=$('#view');v.textContent='';
  const R={item:async v=>{v.append(el('p',{class:'muted',text:'Opening…'}));await openNode(route.arg)},dashboard:viewDashboard,files:viewFiles,folder:viewFiles,workspaces:viewWorkspaces,assignments:viewAssignments,book:viewBook,credentials:viewCredentials,shared:viewShared,favorites:viewFavorites,recent:viewRecent,tasks:viewTasks,recycle:viewRecycle,search:viewSearch,admin:viewAdmin};
  const fn=R[route.view]||viewDashboard;reloadView=async()=>{const y=scrollY;v.textContent='';try{await fn(v)}catch(e){oops(e)}scrollTo(0,y)};
  try{await fn(v)}catch(e){if(e.status!==401&&e.status!==423){v.append(el('div',{class:'empty'},el('div',{class:'big',text:'⚠️'}),el('b',{text:'This page could not be loaded'}),el('p',{text:e.message})),el('div',{class:'row',style:'justify-content:center'},el('a',{class:'btn',href:'#/files',text:'Go to My Files'})))}}
  ping();
}
function pageHead(v,title,sub,actions){const h=el('div',{class:'action-bar'},el('div',{},el('h2',{class:'pg',text:title}),sub?el('div',{class:'pg-sub',text:sub,style:'margin:0'}):null));if(actions)h.append(el('div',{class:'row'},...actions));v.append(h);return h}
function updateQuota(d){if(d.quotaBytes==null)return;{const pct=d.quotaBytes?Math.min(100,d.usedBytes/d.quotaBytes*100):0;const b=$('#quotaBar');b.firstChild.style.width=pct.toFixed(1)+'%';b.className='bar'+(pct>90?' bad':pct>75?' warn':'');$('#quotaText').textContent=`${fmtSize(d.usedBytes)} of ${fmtSize(d.quotaBytes)} used`}}

/* ════════════ DASHBOARD ════════════ */
const EVENT_TEXT={CREDENTIAL_ADDED:['🪪','added the credential'],CREDENTIAL_UPDATED:['🪪','updated the credential'],CREDENTIAL_RENEWED:['✅','renewed the credential'],CREDENTIAL_DELETED:['🗑️','deleted the credential'],CREDENTIAL_REMINDER:['⏰','sent a renewal reminder for'],CREDENTIAL_EXPIRED:['⚠️','flagged as expired:'],BOOK_CHAPTER_ADDED:['📖','added the chapter'],BOOK_CHAPTER_UPDATED:['📖','updated the chapter'],BOOK_CHAPTER_DELETED:['🗑️','deleted the chapter'],BOOK_TASK_ADDED:['☑️','added the book task'],BOOK_TASK_UPDATED:['☑️','updated the book task'],BOOK_TASK_DONE:['✅','completed the book task'],BOOK_TASK_REOPENED:['↩️','reopened the book task'],BOOK_TASK_DELETED:['🗑️','deleted the book task'],BOOK_DETAILS_UPDATED:['📖','updated the book details for'],ASSIGNMENT_ADDED:['📚','added the assignment'],ASSIGNMENT_UPDATED:['📚','updated the assignment'],ASSIGNMENT_DELETED:['🗑️','deleted the assignment'],FILE_UPLOADED:['⬆️','uploaded'],FILE_NEW_VERSION:['🔄','uploaded a new version of'],FILE_EDITED:['✏️','edited'],FILE_CREATED:['🆕','created'],FILE_DOWNLOADED:['⬇️','downloaded'],FILE_VIEWED:['👁️','viewed'],
  ITEM_RENAMED:['✏️','renamed'],ITEM_MOVED:['📦','moved'],ITEM_COPIED:['📑','copied'],ITEM_DELETED:['🗑️','deleted'],ITEM_RESTORED:['♻️','restored'],FOLDER_CREATED:['📁','created folder'],
  SHARE_GRANTED:['🤝','shared'],SHARE_REMOVED:['🚫','removed sharing on'],LINK_CREATED:['🔗','created a public link for'],LINK_REVOKED:['⛔','turned off a link for'],LINK_DOWNLOADED:['🌐','(external) downloaded'],LINK_OPENED:['🌐','(external) opened'],
  COMMENT_ADDED:['💬','commented on'],WORKFLOW_STARTED:['🔁','started a workflow on'],WORKFLOW_COMPLETED:['✅','completed a workflow on'],DOCUMENT_SIGNED:['✍️','signed'],TASK_APPROVED:['✅','approved'],TASK_REJECTED:['❌','rejected'],TASK_REVIEWED:['📋','reviewed'],
  PROPERTIES_UPDATED:['🏷️','updated properties of'],LEGAL_HOLD_APPLIED:['⚖️','placed a legal hold on'],LEGAL_HOLD_RELEASED:['⚖️','released the legal hold on'],WORKSPACE_CREATED:['🗂️','created workspace'],ITEM_OPENED:['📂','opened'],FILE_VERSION_RESTORED:['⏪','restored a version of']};
async function viewDashboard(v){
  const d=await api('dashboard');
  pageHead(v,'Good '+(new Date().getHours()<12?'morning':new Date().getHours()<17?'afternoon':'evening')+', '+ACTIVE.name.split(' ')[0],'Your content, tasks, and recent activity at a glance.',[can('upload')?el('button',{class:'btn btn-primary',onclick:()=>{go('files');setTimeout(()=>$('#fileInput').click(),300)}},'⬆ Upload files'):null,can('createWorkspace')?el('button',{class:'btn',onclick:newWorkspace},'+ New workspace'):null]);
  const stat=(val,label,cls,h)=>el('button',{type:'button',class:'stat-card '+(cls||''),onclick:()=>go(h)},el('div',{class:'stat-value',text:String(val)}),el('div',{class:'stat-label',text:label}));
  v.append(el('div',{class:'stats-grid'},stat(d.myFiles,'My files',null,'files'),stat(d.sharedWithMe,'Shared with me','c-green','shared'),stat(d.sharedByMe,'Items I shared','c-purple','shared'),stat(d.collaborators,'Collaborators','c-amber','shared'),stat(d.pendingTasks,'Tasks waiting for me',d.pendingTasks?'c-red':'','tasks'),stat(d.workspaces,'Workspaces',null,'workspaces')));
  const left=el('div'),right=el('div');v.append(el('div',{class:'two-col'},left,right));
  const feed=el('div',{class:'panel'},el('h3',{},'Recent activity',el('span',{class:'tiny muted',text:'Items you can access'})));
  if(!d.activity.length)feed.append(el('p',{class:'muted small',text:'No activity yet. Upload a file to get started.'}));
  d.activity.forEach(a=>{const [ic,verb]=EVENT_TEXT[a.event]||['•',a.event.toLowerCase().replace(/_/g,' ')];
    const link=el('a',{text:a.detail.split(/ \(| →| —|: /)[0]||'item',onclick:()=>openNode(a.nodeId,a.nodeType)});
    feed.append(el('div',{class:'activity-item'},el('div',{class:'activity-icon',text:ic}),el('div',{},el('div',{class:'activity-text'},el('strong',{text:a.user||'Someone'}),' '+verb+' ',link),el('div',{class:'activity-time',text:fmtRel(a.ts)}))))});
  left.append(feed);
  const rec=el('div',{class:'panel'},el('h3',{},'Recently opened',el('a',{href:'#/recent',class:'tiny',text:'See all'})));
  if(!d.recent.length)rec.append(el('p',{class:'muted small',text:'Nothing opened yet.'}));
  d.recent.forEach(it=>rec.append(el('div',{class:'activity-item',style:'cursor:pointer',onclick:()=>openNode(it.id,it.type)},el('div',{class:'activity-icon',text:fileIcon(it)}),el('div',{style:'min-width:0'},el('div',{class:'activity-text',style:'font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap',text:it.name}),el('div',{class:'activity-time',text:fmtRel(it.openedAt)})))));
  if(d.assignments&&d.assignments.length){const ap=el('div',{class:'panel'},el('h3',{},'Upcoming deadlines',el('span',{class:'tiny muted',text:'Due soon and overdue'})));
    d.assignments.forEach(a=>{const di=dueInfo(a);ap.append(el('div',{class:'activity-item',style:'cursor:pointer',onclick:()=>go(a.route||'assignments/'+a.wsId)},el('div',{class:'activity-icon',text:a.icon||'🎓'}),
      el('div',{style:'min-width:0;flex:1'},el('div',{class:'activity-text',style:'font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap',text:a.title}),
        el('div',{class:'activity-time'},(a.course||a.wsName)+' · '+di.text+' ',el('span',{class:'due-rel '+di.cls,text:di.rel})))))});
    right.append(ap)}
  right.append(rec);
  const nt=el('div',{class:'panel'},el('h3',{},'Notifications',el('button',{class:'btn btn-sm',onclick:showNotifications},'Open')));
  if(!d.notifications.length)nt.append(el('p',{class:'muted small',text:'You are all caught up.'}));
  d.notifications.forEach(n=>nt.append(el('div',{class:'activity-item',style:'cursor:pointer',onclick:()=>followLink(n.link)},el('div',{class:'activity-icon',text:'🔔'}),el('div',{},el('div',{class:'activity-text',text:n.text,style:n.seen?'':'font-weight:600'}),el('div',{class:'activity-time',text:fmtRel(n.ts)})))));
  right.append(nt);
  const wf=d.myWorkflows||{};if(Object.keys(wf).length)right.append(el('div',{class:'panel'},el('h3',{text:'Workflows I started'}),el('div',{class:'row'},...Object.entries(wf).map(([k,c])=>el('span',{class:'st '+k.split(' ')[0],text:`${k}: ${c}`})))));
}
function followLink(l){if(!l)return;closeDlg();if(l==='tasks')return go('tasks');if(l.startsWith('node:'))openNode(l.slice(5))}
async function openNode(id,type){try{const d=await api('nodes.get',{id});const it=d.item;if(it.type==='folder')go('folder/'+it.id);else{go(it.parentId?'folder/'+it.parentId:'files');setTimeout(()=>openDetails(it.id),350)}}catch(e){oops(e);if(route.view==='item')go('dashboard')}}

/* ════════════ FILE BROWSER (My Files, folders, workspaces) ════════════ */
async function viewFiles(v){
  const fid=route.view==='folder'?route.arg:'';
  const d=await api('nodes.list',{parentId:fid});
  curFolder={id:fid,perm:d.perm,folder:d.folder,workspace:d.workspace};curItems=d.items;
  const crumbs=el('div',{class:'crumbs'});
  const rootHref={files:'files',shared:'shared',workspaces:'workspaces',other:'files'}[d.path.root.kind]||'files';
  crumbs.append(el('a',{href:'#/'+rootHref,text:d.path.root.name}));
  d.path.items.forEach((p,i)=>{crumbs.append(el('span',{class:'sep',text:'›'}));if(i===d.path.items.length-1)crumbs.append(el('span',{text:p.name}));else crumbs.append(el('a',{href:'#/folder/'+p.id,text:p.name}))});
  const head=el('div',{class:'action-bar'},crumbs);v.append(head);
  if(d.folder)head.append(el('div',{class:'row'},el('button',{class:'btn btn-sm',onclick:()=>openDetails(d.folder.id)},'ⓘ Folder details'),el('button',{class:'btn btn-sm',onclick:()=>openDetails(d.folder.id,'notify')},'🔔 Notifications'),d.folder.perm>=4?el('button',{class:'btn btn-sm',onclick:()=>openDetails(d.folder.id,'share')},'🤝 Share folder'):null));
  if(d.workspace)v.append(wsBanner(d.workspace));
  const canAdd=d.perm>=3&&can('upload');
  const tb=el('div',{class:'toolbar'});
  if(canAdd){tb.append(el('button',{class:'btn btn-primary',onclick:()=>$('#fileInput').click()},svgIcon(['M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4','M17 8l-5-5-5 5','M12 3v12']),'Upload'),
    el('button',{class:'btn',onclick:()=>$('#folderInput').click(),title:'Upload a whole folder, including its subfolders'},svgIcon(['M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z','M12 17v-6','M9 14l3-3 3 3']),'Upload folder'),
    el('button',{class:'btn',onclick:newFolder},svgIcon(['M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z']),'New folder'),
    el('button',{class:'btn',onclick:newTextDoc},'📝 New document'))}
  tb.append(...selectionButtons().filter(Boolean));
  tb.append(el('span',{class:'grow'}),filterBox(),viewToggle());
  v.append(tb);
  if(canAdd){const ua=el('div',{class:'upload-area',id:'uploadArea',tabindex:'0',role:'button','aria-label':'Upload files'},el('strong',{text:'Click to upload'}),' or drag and drop files or entire folders here',el('div',{class:'tiny',text:`Any document type except blocked executables • up to ${settings.maxUploadMB} MB each • encrypted at rest`}));
    ua.onclick=()=>$('#fileInput').click();ua.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();$('#fileInput').click()}};wireDrop(ua);v.append(ua)}
  v.append(el('div',{class:'sel-info',id:'selInfo'}));
  const host=el('div',{id:'itemsHost'});v.append(host);renderItems();
  if(canAdd)wireDrop(host);
}
function wsBanner(w){const b=el('div',{class:'ws-banner'},el('div',{class:'wi',text:w.icon}),el('div',{class:'wb'},el('b',{text:w.name}),el('div',{class:'tiny muted',text:w.scenarioLabel+' workspace'+(w.description?' — '+w.description:'')}),
  el('dl',{},el('div',{},el('dt',{text:w.refLabel+':'}),el('dd',{text:w.reference||'—'})),el('div',{},el('dt',{text:'Status:'}),el('dd',{text:w.status})),el('div',{},el('dt',{text:'Owner:'}),el('dd',{text:w.owner})),el('div',{},el('dt',{text:'Members:'}),el('dd',{text:String(w.members)})),el('div',{},el('dt',{text:'Documents:'}),el('dd',{text:String(w.files)})))));
  const acts=[];
  if(w.tracker==='credentials'){const c=w.creds||{};acts.push(el('button',{class:'btn btn-sm btn-primary',onclick:()=>go('credentials/'+w.id)},`🪪 Credentials (${c.total||0}`+(c.expiring?` · ${c.expiring} expiring`:'')+(c.expired?` · ${c.expired} expired`:'')+')'))}
  if(w.tracker==='book'){const b=w.book||{};acts.push(el('button',{class:'btn btn-sm btn-primary',onclick:()=>go('book/'+w.id)},`📖 Book plan (${(b.words||0).toLocaleString()} words · ${b.tasksDone||0}/${b.tasks||0} tasks)`))}
  if(w.tracker==='assignments'){const c=w.assignments||{};acts.push(el('button',{class:'btn btn-sm btn-primary',onclick:()=>go('assignments/'+w.id)},'📚 Assignments'+(c.open?` (${c.open} open${c.overdue?', '+c.overdue+' overdue':''})`:'')))}
  if(w.perm>=4)acts.push(el('button',{class:'btn btn-sm',onclick:()=>openDetails(w.rootId,'share')},'👥 Members'),el('button',{class:'btn btn-sm',onclick:()=>editWorkspace(w)},'Edit'),el('button',{class:'btn btn-sm btn-danger-ghost',onclick:()=>deleteWorkspace(w)},'🗑 Delete'));
  if(acts.length)b.append(el('div',{class:'row'},...acts));
  return b}
function filterBox(){const i=el('input',{type:'search',placeholder:'Filter this view',value:filterText,'aria-label':'Filter items'});i.oninput=()=>{filterText=i.value;renderItems()};return el('div',{class:'filter-box'},svgIcon(['M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16z','M21 21l-4.35-4.35']),i)}
function viewToggle(){const g=el('button',{class:'view-btn'+(viewMode==='grid'?' active':''),title:'Grid view','aria-label':'Grid view',onclick:()=>{viewMode='grid';lsSet('fsn.view','grid');renderItems();refreshToggle()}},svgIcon(['M3 3h7v7H3z','M14 3h7v7h-7z','M14 14h7v7h-7z','M3 14h7v7H3z']));
  const l=el('button',{class:'view-btn'+(viewMode==='list'?' active':''),title:'List view','aria-label':'List view',onclick:()=>{viewMode='list';lsSet('fsn.view','list');renderItems();refreshToggle()}},svgIcon(['M8 6h13','M8 12h13','M8 18h13','M3 6h.01','M3 12h.01','M3 18h.01']));
  function refreshToggle(){g.classList.toggle('active',viewMode==='grid');l.classList.toggle('active',viewMode==='list')}
  return el('div',{class:'view-toggle'},g,l)}
function selectionButtons(){return[
  el('button',{class:'btn sel-btn',onclick:()=>downloadSel(),disabled:true},'⬇ Download'),
  el('button',{class:'btn sel-btn',onclick:()=>{const it=selItems()[0];if(it)openDetails(it.id,'share')},disabled:true,'data-one':'1'},'🤝 Share'),
  can('sendEmail')?el('button',{class:'btn sel-btn',onclick:()=>composeEmail({items:selItems()}),disabled:true,title:'E-mail links to the selected items'},'✉ Email'):null,
  el('button',{class:'btn sel-btn',onclick:e=>showMenu(e.currentTarget,[{icon:'📦',label:'Move to…',act:()=>moveDialog(false)},{icon:'📑',label:'Copy to…',act:()=>moveDialog(true)},{icon:'✏️',label:'Rename',act:()=>{const it=selItems()[0];if(it)renameItem(it)}},'-',{icon:'🗑️',label:'Delete',danger:true,act:deleteSel}]),disabled:true},'More ▾')]}
const visibleItems=()=>{const q=filterText.trim().toLowerCase(),k=sortKey,dir=sortDesc?-1:1;
  return curItems.filter(x=>!q||[x.name,x.tags,x.description,x.docType].join(' ').toLowerCase().includes(q)).sort((a,b)=>{if(a.type!==b.type)return a.type==='folder'?-1:1;
    const av=k==='size'?a.size:String(a[k]||'').toLowerCase(),bv=k==='size'?b.size:String(b[k]||'').toLowerCase();return av<bv?-dir:av>bv?dir:0})};
const selItems=()=>curItems.filter(x=>sel.has(x.id));
function itemChips(it){const c=el('div',{class:'chips'});if(it.classification&&it.classification!=='Internal')c.append(el('span',{class:'chip '+it.classification,text:it.classification}));if(it.legalHold)c.append(el('span',{class:'chip hold',text:'⚖ Hold'}));
  if(it.shareCount||it.linkCount)c.append(el('span',{class:'chip share',text:'🤝 '+(it.shareCount+it.linkCount)}));if(it.workflow)c.append(el('span',{class:'chip wf',text:it.workflow}));if(it.pii)c.append(el('span',{class:'chip Restricted',text:'PII'}));return c}
function itemMenu(it){const items=[
  it.type==='folder'?{icon:'📂',label:'Open',act:()=>go('folder/'+it.id)}:{icon:'👁',label:it.inline?'Preview':'Open',act:()=>openFile(it)},
  it.type==='file'&&TEXT_EDIT.includes(it.ext)?{icon:'✏️',label:it.perm>=3?'Edit in browser':'View text',act:()=>editText(it)}:null,
  {icon:'⬇',label:'Download',act:()=>it.type==='file'?downloadFile(it):zipDownload([it.id])},
  {icon:'ⓘ',label:'Details',act:()=>openDetails(it.id)},
  it.perm>=4?{icon:'🤝',label:'Share…',act:()=>openDetails(it.id,'share')}:null,
  can('sendEmail')?{icon:'✉',label:'Email a link…',act:()=>composeEmail({items:[it]})}:null,
  it.type==='folder'?{icon:'🔔',label:'Notifications…',act:()=>openDetails(it.id,'notify')}:null,
  {icon:it.favorite?'★':'☆',label:it.favorite?'Remove from favorites':'Add to favorites',act:()=>toggleFav(it)},
  it.type==='file'?{icon:'✨',label:'Summarize (assistant)',act:()=>openDetails(it.id,'assist')}:null,
  it.type==='file'&&it.perm>=3&&can('startWorkflow')?{icon:'🔁',label:'Start workflow…',act:()=>startWorkflow(it)}:null,
  it.type==='file'&&it.perm>=3?{icon:'🔄',label:'Upload new version',act:()=>uploadVersion(it)}:null,
  '-',
  it.perm>=3?{icon:'✏️',label:'Rename',act:()=>renameItem(it)}:null,
  it.perm>=4?{icon:'📦',label:'Move to…',act:()=>{sel=new Set([it.id]);moveDialog(false)}}:null,
  {icon:'📑',label:'Copy to…',act:()=>{sel=new Set([it.id]);moveDialog(true)}},
  it.perm>=4?{icon:'🗑️',label:'Delete',danger:true,act:()=>{sel=new Set([it.id]);deleteSel()}}:null];
  return items}
function renderItems(){
  const host=$('#itemsHost');if(!host)return;host.textContent='';const items=visibleItems();
  if(!curItems.length){host.append(el('div',{class:'empty'},el('div',{class:'big',text:'☁️'}),el('b',{text:'This folder is empty'}),el('p',{text:curFolder&&curFolder.perm>=3?'Drag files here or use Upload.':'Nothing has been added here yet.'})));updateSel();return}
  if(viewMode==='grid'){const g=el('div',{class:'files-grid'});
    items.forEach(it=>{const ck=el('input',{type:'checkbox',class:'ck','aria-label':'Select '+it.name,checked:sel.has(it.id)});ck.onclick=e=>{e.stopPropagation();ck.checked?sel.add(it.id):sel.delete(it.id);renderItems()};
      const mb=el('button',{class:'icon-btn',title:'Actions','aria-label':'Actions for '+it.name,text:'⋮'});mb.onclick=e=>{e.stopPropagation();showMenu(mb,itemMenu(it))};
      const card=el('div',{class:'file-card'+(sel.has(it.id)?' sel':''),tabindex:'0',role:'button','aria-label':it.name},ck,it.favorite?el('span',{class:'fav',text:'★',title:'Favorite'}):null,el('div',{class:'file-actions'},mb),
        el('div',{class:'file-icon',text:fileIcon(it)}),el('div',{class:'file-name',text:it.name,title:it.name}),el('div',{class:'file-meta'},el('span',{text:it.type==='folder'?it.items+' item'+(it.items===1?'':'s'):fmtSize(it.size)}),el('span',{text:fmtRel(it.updatedAt)})),itemChips(it));
      card.onclick=()=>openItem(it);card.onkeydown=e=>{if(e.key==='Enter')openItem(it)};card.oncontextmenu=e=>{e.preventDefault();showMenu(mb,itemMenu(it))};g.append(card)});
    host.append(g);
  }else{
    const t=el('table',{class:'list'}),hr=el('tr');const all=el('input',{type:'checkbox','aria-label':'Select all',checked:items.length&&items.every(i=>sel.has(i.id))});all.onclick=()=>{items.forEach(i=>all.checked?sel.add(i.id):sel.delete(i.id));renderItems()};
    hr.append(el('th',{class:'ck'},all),el('th',{class:'ic'}));
    [['name','Name'],['updatedAt','Modified'],['updatedBy','Modified by'],['size','Size'],['classification','Classification']].forEach(([k,l])=>{const th=el('th',{'data-sort':k,class:(sortKey===k?'sorted'+(sortDesc?' desc':''):'')+(k==='updatedBy'||k==='classification'?' hide-sm':''),text:l});th.onclick=()=>{sortDesc=sortKey===k?!sortDesc:false;sortKey=k;lsSet('fsn.sort',k);renderItems()};hr.append(th)});
    hr.append(el('th'));t.append(el('thead',{},hr));const tb=el('tbody');
    items.forEach(it=>{const ck=el('input',{type:'checkbox','aria-label':'Select '+it.name,checked:sel.has(it.id)});ck.onclick=e=>{e.stopPropagation();ck.checked?sel.add(it.id):sel.delete(it.id);renderItems()};
      const mb=el('button',{class:'icon-btn','aria-label':'Actions for '+it.name,text:'⋮'});mb.onclick=e=>{e.stopPropagation();showMenu(mb,itemMenu(it))};
      const tr=el('tr',{class:sel.has(it.id)?'sel':''},el('td',{class:'ck'},ck),el('td',{class:'ic',text:fileIcon(it)}),el('td',{class:'nm',title:it.name},(it.favorite?'★ ':'')+it.name,itemChips(it)),
        el('td',{text:fmtRel(it.updatedAt)}),el('td',{class:'hide-sm',text:it.updatedBy}),el('td',{class:'num',text:it.type==='folder'?it.items+' items':fmtSize(it.size)}),el('td',{class:'hide-sm',text:it.classification}),el('td',{},mb));
      tr.querySelector('.chips').style.justifyContent='flex-start';tr.onclick=()=>openItem(it);tr.oncontextmenu=e=>{e.preventDefault();showMenu(mb,itemMenu(it))};tb.append(tr)});
    t.append(tb);host.append(el('div',{class:'table-wrap'},t));
  }
  updateSel();
}
function updateSel(){const n=sel.size,info=$('#selInfo');if(info)info.textContent=n?`${n} selected — `+selItems().map(i=>i.name).slice(0,3).join(', ')+(n>3?'…':''):`${curItems.length} item${curItems.length===1?'':'s'}`;
  $$('.sel-btn').forEach(b=>{b.disabled=!n||(b.dataset.one&&n!==1)})}
function openItem(it){if(it.type==='folder')go('folder/'+it.id);else openDetails(it.id)}
function openFile(it){if(TEXT_EDIT.includes(it.ext))return editText(it);if(it.inline)window.open('?dl='+encodeURIComponent(it.id)+'&inline=1','_blank','noopener');else downloadFile(it)}
function downloadFile(it,verId){const a=el('a',{href:'?dl='+encodeURIComponent(it.id)+(verId?'&v='+verId:''),rel:'noopener'});document.body.append(a);a.click();a.remove()}
async function zipDownload(ids){toast('Preparing ZIP…');try{const d=await api('files.zipPrepare',{ids});const a=el('a',{href:'?zip='+d.token});document.body.append(a);a.click();a.remove();toast(`ZIP with ${d.count} document(s) is downloading.`)}catch(e){oops(e)}}
function downloadSel(){const it=selItems();if(it.length===1&&it[0].type==='file')downloadFile(it[0]);else zipDownload(it.map(i=>i.id))}
async function toggleFav(it){try{await api('nodes.favorite',{id:it.id,on:it.favorite?0:1});it.favorite=!it.favorite;toast(it.favorite?'Added to favorites.':'Removed from favorites.');if(route.view==='favorites')reloadView();else renderItems()}catch(e){oops(e)}}
async function newFolder(){await openDialog({title:'Create new folder',submit:'Create',fields:[{name:'name',label:'Folder name',required:true,full:1,max:180}],onSubmit:async v=>{await api('nodes.newFolder',{parentId:curFolder.id,name:v.name});toast(`Folder “${v.name}” created.`);reloadView()}})}
async function renameItem(it){await openDialog({title:'Rename',fields:[{name:'name',label:'Name',required:true,full:1,value:it.name,max:180}],onSubmit:async v=>{await api('nodes.rename',{id:it.id,name:v.name});toast('Renamed.');reloadView();if(drawerId===it.id)openDetails(it.id)}})}
async function deleteSel(){const its=selItems();if(!its.length)return;
  if(!await confirmDanger('Delete',`Move ${its.length===1?'“'+its[0].name+'”':its.length+' items'} to the recycle bin?${its.some(i=>i.type==='folder')?' Folders are deleted with everything inside them.':''} You can restore items for ${settings.recycleDays} days.`))return;
  try{const d=await api('nodes.delete',{ids:its.map(i=>i.id)});toast(`${d.count} item(s) moved to the recycle bin.`);sel.clear();closeDrawer();reloadView()}catch(e){oops(e)}}
async function moveDialog(copy){const its=selItems();if(!its.length)return;let d;try{d=await api('nodes.tree')}catch(e){return oops(e)}
  let target=null;const box=el('div',{class:'tree'});const byParent={};d.folders.forEach(f=>{(byParent[f.parentId]=byParent[f.parentId]||[]).push(f)});
  const ids=new Set(d.folders.map(f=>f.id));const roots=d.folders.filter(f=>!ids.has(f.parentId));
  const draw=()=>{box.textContent='';const add=(id,label,depth)=>box.append(el('button',{type:'button',class:target===id?'on':'',style:`padding-left:${8+depth*16}px`,text:label,onclick:()=>{target=id;draw()}}));
    if(can('upload'))add('','🏠 My Files',0);
    const walk=(f,depth)=>{if(!copy&&its.some(i=>i.id===f.id))return;add(f.id,(d.workspaceRoots[f.id]?'🗂️ ':'📁 ')+f.name,depth);(byParent[f.id]||[]).sort((a,b)=>a.name.localeCompare(b.name)).forEach(c=>walk(c,depth+1))};
    roots.sort((a,b)=>(!!d.workspaceRoots[a.id])-(!!d.workspaceRoots[b.id])||a.name.localeCompare(b.name)).forEach(r=>walk(r,1))};draw();
  await openDialog({title:(copy?'Copy':'Move')+` ${its.length} item(s) to…`,submit:copy?'Copy here':'Move here',wide:false,body:el('div',{},el('p',{class:'hint',text:'Only folders where you can add content are listed.'}),box),onSubmit:async()=>{if(target===null)throw new Error('Choose a destination folder.');
    const r=await api('nodes.move',{ids:its.map(i=>i.id),targetId:target,copy:copy?1:0});toast(`${r.count} item(s) ${copy?'copied':'moved'}.`);sel.clear();reloadView()}})}

/* ── Uploads (chunked, any size up to the limit) ── */
let tray=null,upQueue=Promise.resolve();
function trayRow(name){if(!tray){tray=el('div',{class:'upload-tray'},el('h4',{},'Uploads',el('button',{class:'icon-btn','aria-label':'Close',text:'✕',onclick:()=>{tray.remove();tray=null}})));document.body.append(tray)}
  const bar=el('span');const row=el('div',{class:'up-row'},el('div',{text:name}),el('div',{class:'bar'},bar));tray.append(row);
  return{set:p=>bar.style.width=Math.round(p*100)+'%',ok:t=>{row.classList.add('ok');bar.style.width='100%';row.firstChild.textContent=t},err:t=>{row.classList.add('err');row.firstChild.textContent=name+' — '+t}}}
async function sendChunk(uid,i,blob){let r;try{r=await fetch(API+'&chunk='+encodeURIComponent(uid)+'&i='+i,{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/octet-stream','X-CSRF-Token':CSRF},body:blob})}catch(e){throw new Error('Connection lost during upload.')}
  const d=await r.json().catch(()=>({ok:false,error:'Server error ('+r.status+')'}));if(d.csrf)CSRF=d.csrf;if(!d.ok){if(r.status===401)signedOut();else if(r.status===423)showUnlock();throw new Error(d.error||'Upload failed')}return d}
function uploadFiles(files,opt={}){
  if(!can('upload'))return toast('Your role cannot upload files.','error');
  const defParent=opt.parentId!=null?opt.parentId:(curFolder?curFolder.id:'');let applyAll=null;
  [...files].forEach(file=>{upQueue=upQueue.then(async()=>{const t=trayRow(file._fsnLabel||file.name);const parentId=file._fsnParent!=null?file._fsnParent:defParent;if(file._fsnSkip){t.err('skipped — '+file._fsnSkip);return}
    try{if(file.size>(settings.maxUploadMB||250)*1048576)throw new Error(`larger than the ${settings.maxUploadMB} MB limit`);
      let init=await api('files.uploadInit',{parentId,name:file.name,size:file.size,replaceId:opt.replaceId||''});
      if(init.conflict){let mode=applyAll;if(!mode){mode=await choose('A file with this name already exists',`“${init.name}” already exists here. Upload it as a new version, or keep both?`,[{label:'Skip',value:'skip'},{label:'Keep both',value:'keep'},{label:'New version',value:'replace',cls:'btn-primary'}]);if(files.length>1&&mode!=='skip')applyAll=mode}
        if(mode==='skip'){t.err('skipped');return}init=await api('files.uploadInit',{parentId,name:file.name,size:file.size,mode})}
      const cs=init.chunkSize,n=Math.max(1,Math.ceil(file.size/cs));
      if(file.size>0)for(let i=0;i<n;i++){await sendChunk(init.uploadId,i,file.slice(i*cs,Math.min(file.size,(i+1)*cs)));t.set((i+1)/n*.95)}
      const fin=await api('files.uploadFinish',{uploadId:init.uploadId});t.ok((file._fsnLabel?file._fsnLabel.replace(/[^/]*$/,''):'')+fin.item.name+' ✓'+(fin.pii?' — personal data detected, classified Restricted':''));
      if(fin.pii)toast(`“${fin.item.name}” contains personal data (SSN or card number) and was classified Restricted.`,'warning');
    }catch(e){t.err(e.message)}})});
  upQueue=upQueue.then(()=>{if(['files','folder'].includes(route.view))reloadView();if(opt.replaceId&&drawerId===opt.replaceId)openDetails(opt.replaceId,'versions');ping();
    const tr=tray;if(tr&&!tr.querySelector('.up-row.err'))setTimeout(()=>{if(tray===tr){tr.remove();tray=null}},3500)});
}
function uploadVersion(it){const i=$('#versionInput');i.value='';i.onchange=()=>{if(i.files[0])uploadFiles([i.files[0]],{replaceId:it.id,parentId:it.parentId})};i.click()}
function wireDrop(zone){let n=0;zone.addEventListener('dragenter',e=>{if(![...(e.dataTransfer.types||[])].includes('Files'))return;e.preventDefault();n++;zone.classList.add('drag-over')});
  zone.addEventListener('dragover',e=>{if([...(e.dataTransfer.types||[])].includes('Files'))e.preventDefault()});
  zone.addEventListener('dragleave',()=>{if(--n<=0){n=0;zone.classList.remove('drag-over')}});
  zone.addEventListener('drop',e=>{e.preventDefault();e.stopPropagation();n=0;zone.classList.remove('drag-over');
    const entries=[...(e.dataTransfer.items||[])].filter(i=>i.kind==='file').map(i=>i.webkitGetAsEntry?i.webkitGetAsEntry():null);
    if(entries.length&&entries.every(Boolean)&&entries.some(x=>x.isDirectory))dropTree(entries);
    else if(e.dataTransfer.files.length)uploadFiles(e.dataTransfer.files)})}

/* ── Folder uploads (drag-and-drop folders or "Upload folder") ── */
const JUNK_FILES=/^(\.ds_store|thumbs\.db|desktop\.ini|\._.*|~\$.*)$/i;
const readDir=dir=>new Promise((res,rej)=>{const r=dir.createReader(),out=[];const next=()=>r.readEntries(b=>{if(!b.length)return res(out);out.push(...b);next()},rej);next()});
const entryFile=en=>new Promise((res,rej)=>en.file(res,rej));
async function dropTree(entries){const items=[],dirs=[];let n=0;
  try{const walk=async(en,path)=>{if(++n>20000)throw new Error('Too many items — drop fewer than 20,000 files at a time.');
      if(en.isDirectory){const p=path?path+'/'+en.name:en.name;dirs.push(p);for(const c of await readDir(en))await walk(c,p)}
      else if(en.isFile){const f=await entryFile(en);items.push({file:f,dir:path})}};
    for(const en of entries)await walk(en,'')}catch(err){return toast(err.message||'Could not read the dropped folder.','error')}
  uploadTree(items,dirs)}
async function uploadTree(items,dirs){
  if(!can('upload'))return toast('Your role cannot upload files.','error');
  const skipped=items.filter(i=>JUNK_FILES.test(i.file.name)||i.dir.split('/').some(p=>p.startsWith('.')));items=items.filter(i=>!skipped.includes(i));
  const tooBig=items.filter(i=>i.file.size>(settings.maxUploadMB||250)*1048576);
  const allDirs=[...new Set([...dirs.filter(d=>!d.split('/').some(p=>p.startsWith('.'))),...items.map(i=>i.dir).filter(Boolean)])].sort((a,b)=>a.split('/').length-b.split('/').length||a.localeCompare(b));
  if(!items.length&&!allDirs.length)return toast('Nothing to upload in that folder.','warning');
  const bytes=items.reduce((a,i)=>a+i.file.size,0),top=[...new Set(allDirs.map(d=>d.split('/')[0]))];
  const where=curFolder&&curFolder.folder?'“'+curFolder.folder.name+'”':'My Files';
  const msg=`Upload ${top.length===1?'the folder “'+top[0]+'”':top.length+' folders'} to ${where}?\n\n`+
    `${items.length} file${items.length===1?'':'s'} (${fmtSize(bytes)}) in ${allDirs.length} folder${allDirs.length===1?'':'s'}. The folder structure is kept; folders that already exist here are merged.`+
    (tooBig.length?`\n\n${tooBig.length} file${tooBig.length===1?' is':'s are'} over the ${settings.maxUploadMB} MB limit and will be skipped.`:'')+
    (skipped.length?`\n${skipped.length} system/hidden file${skipped.length===1?'':'s'} (e.g., .DS_Store) will be skipped.`:'');
  if(!await choose('Upload folder',msg,[{label:'Cancel',value:false},{label:'Upload',value:true,cls:'btn-primary'}]))return;
  const base=curFolder?curFolder.id:'',ids={'':base};
  upQueue=upQueue.then(async()=>{const t=trayRow('Creating '+allDirs.length+' folder'+(allDirs.length===1?'':'s')+'…');let made=0;
    try{for(const d of allDirs){if(ids[d]!=null)continue;const parts=d.split('/'),parent=parts.slice(0,-1).join('/');
        const r=await api('nodes.ensurePath',{parentId:ids[parent]!=null?ids[parent]:base,path:ids[parent]!=null?[parts[parts.length-1]]:parts});ids[d]=r.id;made+=r.created;t.set(Object.keys(ids).length/(allDirs.length+1))}
      t.ok(`Folders ready (${made} new${allDirs.length-made?`, ${allDirs.length-made} existing`:''}) ✓`)}
    catch(err){t.err(err.message);items.forEach(i=>i.file._fsnSkip='folder could not be created');return}
    items.forEach(i=>{i.file._fsnParent=ids[i.dir]!=null?ids[i.dir]:base;i.file._fsnLabel=i.dir?i.dir+'/'+i.file.name:i.file.name})});
  uploadFiles(items.map(i=>i.file),{parentId:base})}

/* ── Text documents created and edited in the browser ── */
async function newTextDoc(){await openDialog({title:'New document',submit:'Create and edit',fields:[{name:'name',label:'File name',required:true,full:1,value:'Notes.md',max:170,hint:'Use .md (Markdown), .txt, or .csv.'}],
  onSubmit:async v=>{let n=v.name.trim();if(!/\.(md|txt|csv)$/i.test(n))n+='.md';const d=await api('files.createText',{parentId:curFolder?curFolder.id:'',name:n,content:''});reloadView();setTimeout(()=>editText(d.item),200)}})}
async function editText(it){let d;try{d=await api('files.readText',{id:it.id})}catch(e){return oops(e)}
  const ta=el('textarea',{class:'editor',spellcheck:'true','aria-label':'Document text'});ta.value=d.content;ta.readOnly=!d.canEdit;let dirty=false;ta.oninput=()=>{dirty=true};
  ta.onkeydown=e=>{if(e.key==='Tab'&&d.canEdit){e.preventDefault();ta.setRangeText('\t',ta.selectionStart,ta.selectionEnd,'end');dirty=true}if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='s'){e.preventDefault();ta.form.requestSubmit()}};
  let base=d.version;
  await openDialog({title:(d.canEdit?'Edit — ':'View — ')+it.name,wide:true,submit:d.canEdit?'Save new version':'',cancel:'Close',body:el('div',{},el('p',{class:'tiny muted',text:`Version ${d.version} • Saving keeps the previous version in Version history.`}),ta),
    onSubmit:async(v,form)=>{let r=await api('files.saveText',{id:it.id,content:ta.value,baseVersion:base});
      if(r.conflict){const c=await choose('Someone saved a newer version',`${r.updatedBy} saved version ${r.version} while you were editing. Overwrite it? (Their version stays in the history.)`,[{label:'Cancel',value:false},{label:'Overwrite',value:true,cls:'btn-primary'}]);
        if(!c)throw new Error('Not saved.');r=await api('files.saveText',{id:it.id,content:ta.value,baseVersion:base,force:1})}
      toast(`Saved as version ${r.version}.`);reloadView()}})}

/* ════════════ DETAILS DRAWER ════════════ */
let drawerId=null,drawerItem=null;
function closeDrawer(){$('#drawer').classList.remove('open');$('#drawer').setAttribute('aria-hidden','true');drawerId=null}
async function openDetails(id,tab='info'){let d;try{d=await api('nodes.get',{id,open:1})}catch(e){return oops(e)}
  const it=d.item;drawerId=id;drawerItem=it;$('#dTitle').textContent=fileIcon(it)+' '+it.name;const ch=$('#dChips');ch.textContent='';ch.append(...itemChips(it).childNodes);
  const tabs=[['info','Details'],['share','Sharing'],it.type==='file'?['versions','Versions']:null,['comments','Comments'],it.type==='file'?['workflow','Workflow']:null,it.type==='file'?['assist','✨ Assistant']:null,it.type==='folder'?['notify','🔔 Notifications']:null,['activity','Activity']].filter(Boolean);
  const tb=$('#dTabs');tb.textContent='';tabs.forEach(([k,l])=>tb.append(el('button',{type:'button',class:'dtab'+(k===tab?' active':''),role:'tab',text:l,onclick:e=>{$$('.dtab',tb).forEach(b=>b.classList.toggle('active',b===e.currentTarget));showTab(k)}})));
  $('#drawer').classList.add('open');$('#drawer').setAttribute('aria-hidden','false');showTab(tabs.some(t=>t[0]===tab)?tab:'info');}
async function showTab(k){const b=$('#dBody');b.textContent='';const it=drawerItem;
  try{await ({info:tabInfo,share:tabShare,versions:tabVersions,comments:tabComments,workflow:tabWorkflow,assist:tabAssist,notify:tabNotify,activity:tabActivity})[k](b,it)}catch(e){b.append(el('p',{class:'msg err',text:e.message}))}}
async function refreshDrawer(tab){if(drawerId)await openDetails(drawerId,tab)}
function tabInfo(b,it){
  if(it.type==='file'&&['png','jpg','jpeg','gif','webp','bmp'].includes(it.ext))b.append(el('div',{class:'preview'},el('img',{src:'?dl='+encodeURIComponent(it.id)+'&inline=1',alt:'Preview of '+it.name})));
  if(it.type==='file'&&it.ext==='pdf')b.append(el('div',{class:'preview'},el('iframe',{src:'?dl='+encodeURIComponent(it.id)+'&inline=1',title:'PDF preview'})));
  const acts=el('div',{class:'d-actions'});
  if(it.type==='folder')acts.append(el('button',{class:'btn btn-primary btn-sm',onclick:()=>{closeDrawer();go('folder/'+it.id)}},'Open folder'),el('button',{class:'btn btn-sm',onclick:()=>zipDownload([it.id])},'⬇ Download ZIP'));
  else{if(it.inline||TEXT_EDIT.includes(it.ext))acts.append(el('button',{class:'btn btn-primary btn-sm',onclick:()=>openFile(it)},TEXT_EDIT.includes(it.ext)&&it.perm>=3?'✏️ Edit':'👁 View'));acts.append(el('button',{class:'btn btn-sm',onclick:()=>downloadFile(it)},'⬇ Download'));if(it.perm>=3)acts.append(el('button',{class:'btn btn-sm',onclick:()=>uploadVersion(it)},'🔄 New version'))}
  acts.append(el('button',{class:'btn btn-sm',onclick:async()=>{await toggleFav(it);refreshDrawer('info')}},it.favorite?'★ Favorite':'☆ Favorite'));
  if(it.perm>=4)acts.append(el('button',{class:'btn btn-sm',onclick:()=>openDetails(it.id,'share')},'🤝 Share'));
  if(can('sendEmail'))acts.append(el('button',{class:'btn btn-sm',onclick:()=>composeEmail({items:[it]})},'✉ Email link'));
  b.append(acts);
  const kv=el('dl',{class:'kv'});const row=(k,v)=>kv.append(el('dt',{text:k}),el('dd',{text:v||'—'}));
  row('Location',it.location);row('Owner',it.owner);if(it.type==='file'){row('Type',(it.ext||'file').toUpperCase());row('Size',fmtSize(it.size)+` (${Number(it.size).toLocaleString()} bytes)`);row('Version',String(it.version));row('SHA-256',(it.sha256||'').slice(0,32)+'…')}else row('Contains',it.items+' item(s)');
  row('Created',fmtWhen(it.createdAt)+' by '+it.createdBy);row('Modified',fmtWhen(it.updatedAt)+' by '+it.updatedBy);row('Your permission',PERM_NAMES[it.perm]);b.append(kv);
  /* Metadata + governance */
  const ro=it.perm<3;const f=el('form',{class:'panel'});f.append(el('h3',{text:'Properties & governance'}));
  const desc=el('textarea',{id:'pDesc',maxlength:'2000',disabled:ro});desc.value=it.description;
  const tags=el('input',{id:'pTags',maxlength:'500',disabled:ro,value:it.tags,placeholder:'comma, separated, tags'});
  const dt=el('select',{id:'pType',disabled:ro});DOC_TYPES.forEach(t=>dt.add(new Option(t||'—',t,false,t===it.docType)));
  const cls=el('select',{id:'pCls',disabled:ro});CLASSES.forEach(c=>cls.add(new Option(c,c,false,c===it.classification)));
  const ret=el('input',{id:'pRet',type:'date',disabled:ro,value:it.retainUntil});
  f.append(el('div',{class:'field'},el('label',{for:'pDesc',text:'Description'}),desc),el('div',{class:'field'},el('label',{for:'pTags',text:'Tags'}),tags),
    el('div',{class:'grid2'},el('div',{class:'field'},el('label',{for:'pType',text:'Document type'}),dt),el('div',{class:'field'},el('label',{for:'pCls',text:'Classification'}),cls)),
    el('div',{class:'field'},el('label',{for:'pRet',text:'Retain until (cannot be deleted before this date)'}),ret));
  if(it.pii)f.append(el('p',{class:'hint warn',text:'Personal data (SSN or payment card number) was detected automatically. This item is Restricted: it cannot have public links, and only Administrators and Content Managers can lower its classification.'}));
  f.append(el('p',{class:'tiny muted',text:'Public: anyone may see. Internal: staff only. Confidential: public links need a password. Restricted: no public links (existing links are turned off).'}));
  const msg=el('div',{class:'msg'});
  if(!ro)f.append(el('div',{class:'d-actions'},el('button',{type:'submit',class:'btn btn-primary btn-sm'},'Save properties')),msg);
  f.onsubmit=async e=>{e.preventDefault();msg.className='msg';try{await api('nodes.properties',{id:it.id,description:desc.value,tags:tags.value,docType:dt.value,classification:cls.value,retainUntil:ret.value});toast('Properties saved.');refreshDrawer('info');if(['files','folder'].includes(route.view))reloadView()}catch(err){msg.className='msg err';msg.textContent=err.message}};
  b.append(f);
  if(can('legalHold'))b.append(el('div',{class:'panel'},el('h3',{text:'⚖ Legal hold'}),el('p',{class:'small muted',text:it.legalHold?'This item is under legal hold: it cannot be changed, deleted, or purged until the hold is released.':'A legal hold prevents changes, deletion, and purging'+(it.type==='folder'?' of this folder and everything in it.':'.')}),
    el('button',{class:'btn btn-sm '+(it.legalHold?'':'btn-danger'),onclick:async()=>{if(!it.legalHold){await openDialog({title:'Apply legal hold',submit:'Apply hold',danger:true,fields:[{name:'reason',label:'Matter / reason',required:true,full:1,max:300}],onSubmit:async v=>{await api('nodes.legalHold',{id:it.id,on:1,reason:v.reason});toast('Legal hold applied.')}})}
      else if(await choose('Release legal hold',`Release the legal hold on “${it.name}”?`,[{label:'Cancel',value:false},{label:'Release',value:true,cls:'btn-primary'}])){try{await api('nodes.legalHold',{id:it.id,on:0});toast('Legal hold released.')}catch(e){return oops(e)}}refreshDrawer('info');reloadView()}},it.legalHold?'Release hold':'Apply legal hold')));
}
async function tabShare(b,it){
  const d=await api('share.list',{id:it.id});
  b.append(el('h4',{text:'People with access',style:'margin-bottom:4px'}));
  b.append(el('div',{class:'person'},el('div',{class:'avatar',text:initials(d.owner)}),el('div',{class:'who'},el('b',{text:d.owner}),el('span',{class:'tiny muted',text:'Owner'}))));
  d.direct.forEach(p=>{const s=el('select',{'aria-label':'Permission for '+p.name,disabled:d.perm<4});Object.entries(PERM_NAMES).forEach(([k,l])=>s.add(new Option(l,k,false,+k===p.perm)));
    s.onchange=async()=>{try{await api('share.set',{id:it.id,userId:p.userId,perm:+s.value});toast('Permission updated.')}catch(e){oops(e);s.value=p.perm}};
    b.append(el('div',{class:'person'},el('div',{class:'avatar',text:initials(p.name)}),el('div',{class:'who'},el('b',{text:p.name+(p.disabled?' (disabled)':'')}),el('span',{class:'tiny muted',text:p.username+' • '+(ROLES[p.role]||p.role)+(p.perm>p.cap?' — limited to '+PERM_NAMES[p.cap]+' by account role':'')})),s,
      d.perm>=4?el('button',{class:'icon-btn',title:'Remove access','aria-label':'Remove '+p.name,text:'✕',onclick:async()=>{try{await api('share.remove',{id:it.id,userId:p.userId});toast('Access removed.');refreshDrawer('share')}catch(e){oops(e)}}}):null))});
  d.inherited.forEach(p=>b.append(el('div',{class:'person'},el('div',{class:'avatar',text:initials(p.name)}),el('div',{class:'who'},el('b',{text:p.name}),el('span',{class:'tiny muted',text:`${PERM_NAMES[p.perm]} — inherited from “${p.from}”`})))));
  if(d.perm>=4){
    const have=new Set(d.direct.map(x=>x.userId).concat([d.ownerId]));const us=el('select',{class:'inp','aria-label':'Person'});us.add(new Option('Choose a person…',''));d.users.filter(u=>!have.has(u.id)).forEach(u=>us.add(new Option(`${u.name} (${u.username})`,u.id)));
    const pm=el('select',{class:'inp','aria-label':'Permission',style:'width:auto'});Object.entries(PERM_NAMES).forEach(([k,l])=>pm.add(new Option(l,k,false,k==='1')));
    const note=el('input',{class:'inp',placeholder:'Optional message',maxlength:'300'});
    b.append(el('div',{class:'panel',style:'margin-top:12px'},el('h3',{text:'Share with people'}),el('div',{class:'row',style:'flex-wrap:nowrap'},us,pm),el('div',{style:'margin:8px 0'},note),
      el('button',{class:'btn btn-primary btn-sm',onclick:async()=>{if(!us.value)return toast('Choose a person.','warning');try{await api('share.set',{id:it.id,userId:us.value,perm:+pm.value,message:note.value});toast('Shared. They will see it under Shared.');refreshDrawer('share')}catch(e){oops(e)}}},'Share'),
      el('p',{class:'tiny muted',style:'margin-top:8px',text:'Viewer: view and download. Commenter: also comment. Editor: also upload, edit, rename. Manager: also share, move, delete. A person’s account role caps what they can do.'})));
    /* Public links */
    const lp=el('div',{class:'panel'},el('h3',{text:'🔗 Get link (external sharing)'}));
    if(!d.externalAllowed)lp.append(el('p',{class:'small muted',text:d.classification==='Restricted'?'Restricted items cannot be shared with a public link.':!settings.externalSharing?'External sharing is turned off by your administrator.':'Your role cannot create public links.'}));
    else{
      const pwOn=el('input',{type:'checkbox',checked:settings.linkRequirePassword||d.classification==='Confidential',disabled:settings.linkRequirePassword||d.classification==='Confidential'});
      const pw=el('input',{class:'inp',type:'text',placeholder:'Link password (8+ characters)',maxlength:'128',autocomplete:'off'});pw.hidden=!pwOn.checked;pwOn.onchange=()=>{pw.hidden=!pwOn.checked};
      const expOn=el('input',{type:'checkbox',checked:true,disabled:true});const days=el('input',{class:'inp',type:'number',min:'1',max:String(settings.linkMaxDays),value:String(Math.min(7,settings.linkMaxDays)),style:'width:90px'});
      const view=el('input',{type:'checkbox'});const maxd=el('input',{class:'inp',type:'number',min:'0',value:'0',style:'width:90px','aria-label':'Maximum downloads'});const lnote=el('input',{class:'inp',maxlength:'200',placeholder:'Note shown to recipients (optional)'});
      const sw=(label,inp,extra)=>el('div',{class:'switch-row'},el('span',{},label,extra||null),el('label',{class:'switch'},inp,el('span',{class:'slider'})));
      lp.append(sw('Password protect',pwOn),pw,sw('Set expiration date',expOn,el('span',{class:'tiny muted',text:` (max ${settings.linkMaxDays} days)`})),el('div',{class:'row',style:'margin:4px 0 8px'},el('span',{class:'small',text:'Expires in'}),days,el('span',{class:'small',text:'days'})),
        sw('View only (no download)',view),el('div',{class:'row',style:'margin:4px 0 8px'},el('span',{class:'small',text:'Download limit (0 = none)'}),maxd),lnote,
        el('div',{class:'d-actions'},el('button',{class:'btn btn-primary btn-sm',onclick:async()=>{try{const r=await api('links.create',{id:it.id,password:pwOn.checked?pw.value:'',days:+days.value,viewOnly:view.checked?1:0,maxDownloads:+maxd.value,note:lnote.value});
          try{await navigator.clipboard.writeText(r.link.url);toast('Link created and copied to the clipboard.')}catch(e){toast('Link created.')}refreshDrawer('share')}catch(e){oops(e)}}},'Create link')));
    }
    if(d.links.length){lp.append(el('h4',{text:'Links',style:'margin:10px 0 6px'}));
      d.links.forEach(l=>{const card=el('div',{class:'link-card'},el('div',{class:'row',style:'flex-wrap:nowrap'},el('div',{class:'share-link',text:l.url,title:l.url}),l.state==='Active'?el('button',{class:'btn btn-sm',onclick:async()=>{try{await navigator.clipboard.writeText(l.url);toast('Link copied to clipboard!')}catch(e){toast('Copy failed — select the link and copy it.','error')}}},'Copy'):null),
        el('div',{class:'tiny muted',style:'margin-top:5px'},el('span',{class:'pill '+(l.state==='Active'?'ok':'bad'),text:l.state}),`${l.password?'🔒 password • ':''}${l.allowDownload?'download':'view only'} • expires ${fmtWhen(l.expiresAt)} • ${l.views} view(s), ${l.downloads}${l.maxDownloads?'/'+l.maxDownloads:''} download(s)${l.note?' • “'+l.note+'”':''}`));
        if(l.state==='Active'&&can('sendEmail'))card.append(el('button',{class:'btn btn-sm',style:'margin:6px 6px 0 0',onclick:()=>composeEmail({items:[],publicUrl:l.url,subject:it.name,message:`I shared “${it.name}” with you.${l.password?' I will send you the password separately.':''}`+(l.expiresAt?` The link expires ${fmtWhen(l.expiresAt)}.`:'')})},'✉ Email this link'));
        if(l.state==='Active')card.append(el('button',{class:'btn btn-sm btn-danger',style:'margin-top:6px',onclick:async()=>{try{await api('links.revoke',{linkId:l.id});toast('Link turned off.');refreshDrawer('share')}catch(e){oops(e)}}},'Turn off link'));lp.append(card)})}
    b.append(lp);
  }else b.append(el('p',{class:'small muted',style:'margin-top:10px',text:'Only Managers of this item can change sharing.'}));
}
async function tabVersions(b,it){const d=await api('versions.list',{id:it.id});
  b.append(el('p',{class:'hint',text:'Every upload, edit, or restore keeps the previous version. Restoring makes a copy of an old version the newest version.'}));
  if(it.perm>=3)b.append(el('div',{class:'d-actions'},el('button',{class:'btn btn-primary btn-sm',onclick:()=>uploadVersion(it)},'🔄 Upload new version')));
  const ul=el('ul',{class:'steps'});ul.append(el('li',{},el('span',{class:'st approved',text:'v'+d.current.version}),el('div',{},el('b',{text:'Current version'}),el('div',{class:'tiny muted',text:`${fmtWhen(d.current.updatedAt)} by ${d.current.updatedBy} • ${fmtSize(d.current.size)}`}))));
  d.versions.forEach(v=>ul.append(el('li',{},el('span',{class:'st',text:'v'+v.version}),el('div',{style:'flex:1'},el('div',{class:'tiny muted',text:`${fmtWhen(v.updatedAt)} by ${v.updatedBy} • ${fmtSize(v.size)}`}),el('div',{class:'row',style:'margin-top:4px'},
    el('button',{class:'btn btn-sm',onclick:()=>downloadFile(it,v.id)},'Download'),it.perm>=3?el('button',{class:'btn btn-sm',onclick:async()=>{if(!await choose('Restore version',`Make version ${v.version} the current version? The current version is kept in the history.`,[{label:'Cancel',value:false},{label:'Restore',value:true,cls:'btn-primary'}]))return;try{const r=await api('versions.restore',{versionId:v.id});toast(`Restored as version ${r.version}.`);refreshDrawer('versions');reloadView()}catch(e){oops(e)}}},'Restore'):null,
    it.perm>=4?el('button',{class:'btn btn-sm btn-danger',onclick:async()=>{if(!await confirmDanger('Delete version',`Permanently delete version ${v.version}?`))return;try{await api('versions.delete',{versionId:v.id});toast('Version deleted.');refreshDrawer('versions')}catch(e){oops(e)}}},'Delete'):null)))));
  if(!d.versions.length)ul.append(el('li',{class:'muted small',text:'No earlier versions yet.'}));b.append(ul)}
async function tabComments(b,it){const d=await api('comments.list',{id:it.id});
  if(!d.comments.length)b.append(el('p',{class:'muted small',text:'No comments yet.'}));
  d.comments.forEach(c=>b.append(el('div',{class:'comment'},el('div',{class:'by'},el('b',{text:c.author}),' • '+fmtRel(c.createdAt),(c.mine||it.perm>=4)?el('button',{class:'icon-btn',title:'Delete comment',text:'🗑',onclick:async()=>{try{await api('comments.delete',{commentId:c.id});refreshDrawer('comments')}catch(e){oops(e)}}}):null),el('p',{text:c.body}))));
  if(d.canComment){const ta=el('textarea',{class:'inp',rows:'3',maxlength:'4000',placeholder:'Add a comment. Type @username to notify someone.','aria-label':'Comment'});
    b.append(el('div',{style:'margin-top:12px'},ta,el('div',{class:'d-actions'},el('button',{class:'btn btn-primary btn-sm',onclick:async()=>{try{await api('comments.add',{id:it.id,body:ta.value});refreshDrawer('comments')}catch(e){oops(e)}}},'Post comment'))))}
  else b.append(el('p',{class:'tiny muted',text:'You need Commenter permission to comment.'}))}
async function tabWorkflow(b,it){const d=await api('wf.forNode',{id:it.id});
  if(it.perm>=3&&can('startWorkflow'))b.append(el('div',{class:'d-actions'},el('button',{class:'btn btn-primary btn-sm',onclick:()=>startWorkflow(it)},'🔁 Start a workflow')));
  b.append(el('p',{class:'hint',text:'Approval and review route the document to people in order. Signature workflows collect digital signatures: each signer types their name and re-enters their password, and the signature is bound to the document’s SHA-256 fingerprint.'}));
  if(!d.workflows.length)b.append(el('p',{class:'muted small',text:'No workflows on this document yet.'}));
  d.workflows.forEach(w=>b.append(wfCard(w,true)))}
function wfCard(w,inDrawer){const box=el('div',{class:'panel'},el('h3',{},el('span',{text:w.title}),el('span',{class:'st '+w.status.split(' ')[0],text:w.status})),
  el('div',{class:'tiny muted',text:`${w.type} • sent by ${w.sender} ${fmtRel(w.createdAt)} • document v${w.nodeVersion}${w.due?' • due '+w.due:''}`}),w.message?el('p',{class:'small',style:'margin-top:6px;white-space:pre-wrap',text:w.message}):null);
  const ul=el('ul',{class:'steps'});w.steps.forEach(s=>ul.append(el('li',{},el('span',{class:'st '+s.status,text:s.status}),el('div',{},el('b',{text:`${s.step}. ${s.assignee}`}),el('span',{class:'tiny muted',text:` — ${s.action}${s.actedAt?' • '+fmtWhen(s.actedAt):''}`}),
    s.comment?el('div',{class:'small',text:'“'+s.comment+'”'}):null,s.sigHash?el('div',{class:'tiny'},'✍ Signed as ',el('b',{text:s.signName}),' • signature ',el('code',{class:'hash',text:s.sigHash})):null))));box.append(ul);
  const acts=el('div',{class:'row'});if(!inDrawer)acts.append(el('button',{class:'btn btn-sm',onclick:()=>openNode(w.nodeId,'file')},'Open document'));
  if(w.status==='In progress'&&w.mine)acts.append(el('button',{class:'btn btn-sm btn-danger',onclick:async()=>{if(!await confirmDanger('Cancel workflow',`Cancel “${w.title}”?`,'Cancel workflow'))return;try{await api('wf.cancel',{id:w.id});toast('Workflow cancelled.');inDrawer?refreshDrawer('workflow'):reloadView()}catch(e){oops(e)}}},'Cancel workflow'));
  if(acts.childNodes.length)box.append(acts);return box}
async function startWorkflow(it){let dir;try{dir=await api('directory.users')}catch(e){return oops(e)}
  const chosen=[];const list=el('ol',{class:'small',style:'margin:6px 0 6px 20px'});const pick=el('select',{class:'inp','aria-label':'Add a person'});pick.add(new Option('Add a person…',''));dir.users.filter(u=>u.id!==ACTIVE.id).forEach(u=>pick.add(new Option(`${u.name} (${u.username})`,u.id)));
  const draw=()=>{list.textContent='';chosen.forEach((id,i)=>{const u=dir.users.find(x=>x.id===id);list.append(el('li',{},u.name+' ',el('button',{type:'button',class:'icon-btn',text:'✕','aria-label':'Remove '+u.name,onclick:()=>{chosen.splice(i,1);draw()}})))});if(!chosen.length)list.append(el('li',{class:'muted',text:'Nobody yet'}))};
  pick.onchange=()=>{if(pick.value&&!chosen.includes(pick.value)){chosen.push(pick.value);draw()}pick.value=''};draw();
  await openDialog({title:'Start a workflow — '+it.name,submit:'Start',body:el('div',{},el('div',{class:'field'},el('label',{text:'People, in order'}),pick,list)),
    fields:[{name:'type',label:'Workflow type',type:'select',options:[['Approval','Approval (approve / reject)'],['Review','Review (mark reviewed / reject)'],['Signature','Digital signature']],value:'Approval'},{name:'due',label:'Due date',type:'date'},{name:'title',label:'Title',full:1,max:200,placeholder:'e.g., Approve Q4 report'},{name:'message',label:'Message',type:'textarea',full:1,max:2000}],
    onSubmit:async v=>{if(!chosen.length)throw new Error('Add at least one person.');await api('wf.start',{id:it.id,type:v.type,due:v.due,title:v.title,message:v.message,assignees:chosen});toast('Workflow started. The first person has been notified.');if(drawerId===it.id)refreshDrawer('workflow');reloadView()}})}
async function tabAssist(b,it){
  b.append(el('p',{class:'hint',text:'The built-in content assistant runs on this server — your documents never leave it. It reads Word, Excel, PowerPoint, PDF (text-based), and text files.'}));
  const out=el('div');const len=el('select',{class:'inp',style:'width:auto','aria-label':'Summary length'});[['3','Short'],['5','Medium'],['8','Long']].forEach(([v,l])=>len.add(new Option(l,v,false,v==='5')));
  const run=async()=>{out.textContent='Reading the document…';try{const d=await api('assist.summarize',{id:it.id,length:+len.value});out.textContent='';
    const box=el('div',{class:'ai-box'},el('h4',{text:'✨ Summary'}),el('ul',{},...d.summary.map(s=>el('li',{text:s}))));out.append(box);
    out.append(el('div',{class:'ai-box'},el('h4',{text:'Key terms'}),el('div',{},...d.keywords.map(k=>el('span',{class:'kw',text:k})))));
    const ents=Object.entries(d.entities).filter(([,v])=>v.length);if(ents.length)out.append(el('div',{class:'ai-box'},el('h4',{text:'Found in the document'}),el('dl',{class:'kv'},...ents.flatMap(([k,v])=>[el('dt',{text:k}),el('dd',{text:v.join(', ')})]))));
    out.append(el('p',{class:'tiny muted',text:`${d.words.toLocaleString()} words • about ${d.minutes} min read`}))}catch(e){out.textContent='';out.append(el('p',{class:'msg err',text:e.message}))}};
  b.append(el('div',{class:'row'},el('button',{class:'btn btn-primary btn-sm',onclick:run},'✨ Summarize'),len),out);
  const q=el('input',{class:'inp',placeholder:'Ask about this document…',maxlength:'300'});const qa=el('div');
  b.append(el('div',{class:'panel',style:'margin-top:14px'},el('h3',{text:'Ask this document'}),el('form',{class:'row',style:'flex-wrap:nowrap',onsubmit:async e=>{e.preventDefault();await askInto(qa,q.value,it.id)}},q,el('button',{class:'btn btn-sm',type:'submit'},'Ask')),qa));
  const other=el('div',{class:'panel'},el('h3',{text:'Compare with another document'}));const sel2=el('select',{class:'inp'});sel2.add(new Option('Choose a document in this folder…',''));
  (curItems||[]).filter(x=>x.type==='file'&&x.id!==it.id&&x.hasText).forEach(x=>sel2.add(new Option(x.name,x.id)));const cmp=el('div');
  other.append(el('div',{class:'row',style:'flex-wrap:nowrap'},sel2,el('button',{class:'btn btn-sm',onclick:async()=>{if(!sel2.value)return;cmp.textContent='Comparing…';try{const d=await api('assist.compare',{a:it.id,b:sel2.value});cmp.textContent='';
    cmp.append(el('p',{class:'small',text:`Vocabulary similarity: ${d.similarity}%`}),el('div',{class:'ai-box'},el('h4',{text:`Only in “${it.name}” (${d.removed.length})`}),el('ul',{},...d.removed.slice(0,20).map(s=>el('li',{text:s})))),el('div',{class:'ai-box'},el('h4',{text:`Only in the other document (${d.added.length})`}),el('ul',{},...d.added.slice(0,20).map(s=>el('li',{text:s})))))}catch(e){cmp.textContent=e.message}}},'Compare')),cmp);
  b.append(other)}
function highlight(text,terms){const p=el('span');if(!terms.length){p.textContent=text;return p}const re=new RegExp('('+terms.map(t=>t.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')).join('|')+')','ig');
  text.split(re).forEach((s,i)=>p.append(i%2?el('mark',{text:s}):document.createTextNode(s)));return p}
async function askInto(box,question,scope){box.textContent='Searching…';try{const d=await api('assist.ask',{question,scope:scope||''});box.textContent='';
  if(!d.passages.length){box.append(el('p',{class:'small muted',text:`No passages matched in ${d.searched} document(s). Try different key words.`}));return}
  box.append(el('p',{class:'tiny muted',text:`Best-matching passages from ${d.searched} document(s) you can access:`}));
  d.passages.forEach(p=>box.append(el('div',{class:'passage'},highlight(p.text,d.terms),el('div',{},el('a',{text:'📄 '+p.name,onclick:()=>{closeDlg();openNode(p.nodeId,'file')}})))))}catch(e){box.textContent='';box.append(el('p',{class:'msg err',text:e.message}))}}
async function tabActivity(b,it){const d=await api('activity.node',{id:it.id});if(!d.rows.length)b.append(el('p',{class:'muted small',text:'No activity recorded.'}));
  const ul=el('ul',{class:'steps'});d.rows.forEach(r=>{const [ic,verb]=EVENT_TEXT[r.event]||['•',r.event.toLowerCase().replace(/_/g,' ')];ul.append(el('li',{},el('span',{text:ic}),el('div',{},el('b',{text:r.username||'system'}),' '+verb,el('div',{class:'tiny muted',text:fmtWhen(r.ts)+(r.detail?' — '+r.detail:'')}))))});b.append(ul)}

/* ════════════ OTHER VIEWS ════════════ */
function simpleList(v,items,{emptyIcon='📭',emptyTitle='Nothing here yet',emptyText='',extra}={}){curItems=items;curFolder={id:'',perm:0};
  const tb=el('div',{class:'toolbar'},...selectionButtons().filter(Boolean),el('span',{class:'grow'}),filterBox(),viewToggle());v.append(tb,el('div',{class:'sel-info',id:'selInfo'}));
  const host=el('div',{id:'itemsHost'});v.append(host);
  if(!items.length){host.append(el('div',{class:'empty'},el('div',{class:'big',text:emptyIcon}),el('b',{text:emptyTitle}),el('p',{text:emptyText})));updateSel()}else renderItems()}
async function viewShared(v){const d=await api('views.shared');const tab=route.arg||'with';
  pageHead(v,'Shared','Items people shared with you, and items you shared with people or public links.');
  const t=el('div',{class:'tabs'},el('button',{class:'tab'+(tab==='with'?' active':''),onclick:()=>go('shared/with')},`Shared with me (${d.withMe.length})`),el('button',{class:'tab'+(tab==='by'?' active':''),onclick:()=>go('shared/by')},`Shared by me (${d.byMe.length})`));v.append(t);
  simpleList(v,tab==='by'?d.byMe:d.withMe,{emptyIcon:'🤝',emptyTitle:tab==='by'?'You have not shared anything yet':'Nothing has been shared with you yet',emptyText:tab==='by'?'Open an item’s details and use Sharing.':''})}
async function viewFavorites(v){const d=await api('views.favorites');pageHead(v,'Favorites','Quick access to items you starred.');simpleList(v,d.items,{emptyIcon:'⭐',emptyTitle:'No favorites yet',emptyText:'Use ☆ Favorite on any file or folder.'})}
async function viewRecent(v){const d=await api('views.recent');pageHead(v,'Recent','Files and folders you opened recently.');simpleList(v,d.items,{emptyIcon:'🕒',emptyTitle:'Nothing opened yet'})}
async function viewSearch(v){const q=route.q.get('q')||'',content=route.q.get('c')!=='0',type=route.q.get('t')||'',cls=route.q.get('cls')||'';
  pageHead(v,'Search results',q?`Results for “${q}”${content?' (names, tags, descriptions, and text inside documents)':''}`:'');
  const tsel=el('select',{class:'inp',style:'width:auto','aria-label':'Type'});[['','All types'],['folder','Folders'],['file','Documents'],['pdf','PDF'],['docx','Word'],['xlsx','Excel'],['pptx','PowerPoint'],['txt','Text']].forEach(([k,l])=>tsel.add(new Option(l,k,false,k===type)));
  const csel=el('select',{class:'inp',style:'width:auto','aria-label':'Classification'});csel.add(new Option('Any classification',''));CLASSES.forEach(c=>csel.add(new Option(c,c,false,c===cls)));
  const refine=()=>go(`search?q=${encodeURIComponent(q)}&c=${content?1:0}&t=${tsel.value}&cls=${csel.value}`);tsel.onchange=refine;csel.onchange=refine;
  v.append(el('div',{class:'row',style:'margin-bottom:10px'},tsel,csel));
  let d;try{d=await api('search',{q,content:content?1:0,type,classification:cls})}catch(e){v.append(el('p',{class:'msg err',text:e.message}));return}
  if(!d.hits.length){v.append(el('div',{class:'empty'},el('div',{class:'big',text:'🔎'}),el('b',{text:'No results'}),el('p',{text:'Try other words, or ask the content assistant.'})));return}
  const t=el('table',{class:'list'},el('thead',{},el('tr',{},el('th',{class:'ic'}),el('th',{text:'Name'}),el('th',{class:'hide-sm',text:'Location'}),el('th',{text:'Modified'}),el('th',{class:'hide-sm',text:'Match'}))));const tb=el('tbody');
  d.hits.forEach(h=>{const nm=el('td',{class:'nm'},h.name,itemChips(h));if(h.snippet)nm.append(el('div',{class:'tiny muted',style:'white-space:normal;font-weight:400'},highlight('…'+h.snippet+'…',[q])));nm.querySelector('.chips').style.justifyContent='flex-start';
    tb.append(el('tr',{onclick:()=>openNode(h.id,h.type)},el('td',{class:'ic',text:fileIcon(h)}),nm,el('td',{class:'hide-sm small',text:h.location}),el('td',{text:fmtRel(h.updatedAt)}),el('td',{class:'hide-sm small',text:h.match==='content'?'Inside document':'Name / metadata'})))});
  t.append(tb);v.append(el('div',{class:'table-wrap'},t))}

/* ── Workspaces (business workspaces from business scenarios) ── */
async function viewWorkspaces(v){const d=await api('ws.list');
  pageHead(v,'Business workspaces','Governed workspaces that group the content, people, and tasks for a project, case, contract, or customer.',[can('createWorkspace')?el('button',{class:'btn btn-primary',onclick:newWorkspace},'+ New workspace'):null]);
  if(!d.items.length){v.append(el('div',{class:'empty'},el('div',{class:'big',text:'🗂️'}),el('b',{text:'No workspaces yet'}),el('p',{text:can('createWorkspace')?'Create one from a business scenario: Project, Sales Opportunity, Contract, Employee File, Customer Case, Proposal, Course / School Assignments, Ebook / Paper Book Project, or Certifications & Licenses.':'You will see workspaces here when someone adds you to one.'})));return}
  const q=el('input',{class:'inp',placeholder:'Filter workspaces','aria-label':'Filter workspaces',style:'max-width:320px;margin-bottom:12px'});v.append(q);
  const g=el('div',{class:'ws-grid'});v.append(g);
  const draw=()=>{g.textContent='';d.items.filter(w=>!q.value||[w.name,w.reference,w.scenarioLabel,w.status].join(' ').toLowerCase().includes(q.value.toLowerCase())).forEach(w=>g.append(wsCardWrap(w,el('button',{type:'button',class:'ws-card',onclick:()=>go('folder/'+w.rootId)},el('div',{class:'wi',text:w.icon}),el('h4',{text:w.name}),
    el('div',{class:'tiny muted',text:w.scenarioLabel}),el('dl',{},el('dt',{text:w.refLabel}),el('dd',{text:w.reference||'—'}),el('dt',{text:'Status'}),el('dd',{text:w.status}),el('dt',{text:'Owner'}),el('dd',{text:w.owner}),el('dt',{text:'Members'}),el('dd',{text:String(w.members)}),el('dt',{text:'Documents'}),el('dd',{text:String(w.files)}),
    w.tracker==='assignments'?el('dt',{text:'Assignments'}):null,w.tracker==='assignments'?el('dd',{text:`${w.assignments.open} open`+(w.assignments.overdue?` · ${w.assignments.overdue} overdue`:'')+(w.assignments.grade!=null?` · ${w.assignments.grade}%`:''),style:w.assignments.overdue?'color:var(--danger);font-weight:700':null}):null,
    w.tracker==='credentials'?el('dt',{text:'Credentials'}):null,w.tracker==='credentials'?el('dd',{text:`${w.creds.total} tracked`+(w.creds.expiring?` · ${w.creds.expiring} expiring`:'')+(w.creds.expired?` · ${w.creds.expired} expired`:'')+(!w.creds.expiring&&!w.creds.expired&&w.creds.next?` · next ${w.creds.next.date}`:''),style:w.creds.expired?'color:var(--danger);font-weight:700':w.creds.expiring?'color:#8a5000;font-weight:700':null}):null,
    w.tracker==='book'?el('dt',{text:'Progress'}):null,w.tracker==='book'?el('dd',{text:`${w.book.words.toLocaleString()} words`+(w.book.wordPct!=null?` (${w.book.wordPct}%)`:'')+` · ${w.book.tasksDone}/${w.book.tasks} tasks`,style:w.book.overdue?'color:var(--danger);font-weight:700':null}):null)))))};
  q.oninput=draw;draw()}
async function newWorkspace(){if(!can('createWorkspace'))return;let dir;try{dir=await api('directory.users')}catch(e){return oops(e)}
  let scen='project';const sg=el('div',{class:'scen-grid'});const drawS=()=>{sg.textContent='';Object.entries(SCENARIOS).forEach(([k,s])=>sg.append(el('button',{type:'button',class:'scen'+(k===scen?' on':''),onclick:()=>{scen=k;drawS();$('label[for=dlg_reference]').textContent=SCENARIOS[k].ref}},el('span',{text:s.icon}),s.label)))};drawS();
  const members=[];const ml=el('div');const pick=el('select',{class:'inp'});pick.add(new Option('Add a member…',''));dir.users.filter(u=>u.id!==ACTIVE.id).forEach(u=>pick.add(new Option(`${u.name} (${u.username})`,u.id)));
  const drawM=()=>{ml.textContent='';members.forEach((m,i)=>{const u=dir.users.find(x=>x.id===m.userId);const s=el('select',{'aria-label':'Permission'});Object.entries(PERM_NAMES).forEach(([k,l])=>s.add(new Option(l,k,false,+k===m.perm)));s.onchange=()=>m.perm=+s.value;
    ml.append(el('div',{class:'person'},el('div',{class:'avatar',text:initials(u.name)}),el('div',{class:'who'},el('b',{text:u.name})),s,el('button',{type:'button',class:'icon-btn',text:'✕',onclick:()=>{members.splice(i,1);drawM()}})))})};
  pick.onchange=()=>{if(pick.value&&!members.some(m=>m.userId===pick.value)){members.push({userId:pick.value,perm:3});drawM()}pick.value=''};
  const pr=openDialog({title:'New business workspace',wide:true,submit:'Create workspace',body:el('div',{},el('p',{class:'small muted',style:'margin-bottom:8px',text:'Choose a business scenario. It sets up the folder structure for you.'}),sg),
    fields:[{name:'name',label:'Workspace name',required:true,max:180},{name:'reference',label:SCENARIOS.project.ref,max:120},{name:'classification',label:'Classification',type:'select',options:CLASSES.map(c=>[c,c]),value:'Internal'},{name:'description',label:'Description',type:'textarea',full:1,max:2000}],
    onSubmit:async(v,form)=>{const r=await api('ws.create',{scenario:scen,name:v.name,reference:v.reference,classification:v.classification,description:v.description,members});toast('Workspace created.');go('folder/'+r.rootId)}});
  const dlg=$('#dlgCard form');if(dlg){const anchor=dlg.querySelector('.msg');dlg.insertBefore(el('div',{class:'field'},el('label',{text:'Members (Editors by default)'}),pick,ml),anchor)}
  await pr}
function wsCardWrap(w,card){if(w.perm<4&&!w.tracker)return card;
  const more=el('button',{type:'button',class:'icon-btn ws-more','aria-label':'Actions for '+w.name,text:'⋯',onclick:e=>{e.stopPropagation();showMenu(e.currentTarget,[
    {icon:'📂',label:'Open',act:()=>go('folder/'+w.rootId)},w.tracker==='assignments'?{icon:'📚',label:'Assignments',act:()=>go('assignments/'+w.id)}:null,w.tracker==='book'?{icon:'📖',label:'Book plan',act:()=>go('book/'+w.id)}:null,w.tracker==='credentials'?{icon:'🪪',label:'Credentials',act:()=>go('credentials/'+w.id)}:null,
    w.perm>=4?{icon:'✏️',label:'Edit',act:()=>editWorkspace(w)}:null,w.perm>=4?'-':null,w.perm>=4?{icon:'🗑️',label:'Delete workspace',danger:true,act:()=>deleteWorkspace(w)}:null])}});
  return el('div',{class:'ws-card-wrap'},card,more)}
async function deleteWorkspace(w){if(w.perm<4)return;
  const parts=[w.files+' document'+(w.files===1?'':'s')];if(w.tracker==='assignments'&&w.assignments)parts.push(w.assignments.total+' assignment'+(w.assignments.total===1?'':'s'));if(w.tracker==='credentials'&&w.creds)parts.push(w.creds.total+' credential'+(w.creds.total===1?'':'s'));if(w.tracker==='book'&&w.book)parts.push(w.book.chapters+' chapter'+(w.book.chapters===1?'':'s'),w.book.tasks+' checklist task'+(w.book.tasks===1?'':'s'));if(w.members>1)parts.push((w.members-1)+' other member'+(w.members===2?'':'s'));
  const body=el('div',{},el('p',{text:`“${w.name}” and everything in it (${parts.join(', ')}) will move to the recycle bin. Members lose access right away.`}),
    el('p',{class:'small muted',text:`You or an administrator can restore it from the Recycle bin within ${settings.recycleDays||93} days; after that it is permanently deleted. Items under legal hold or retention block deletion.`}));
  await openDialog({title:'Delete workspace',danger:true,submit:'Delete workspace',body,fields:[{name:'confirm',label:'Type the workspace name to confirm',required:true,full:1,max:200,placeholder:w.name}],
    onSubmit:async v=>{if(v.confirm.trim().toLowerCase()!==w.name.toLowerCase())throw new Error('The name does not match. Type “'+w.name+'” to confirm.');
      await api('ws.delete',{id:w.id});toast('Workspace moved to the recycle bin.');go('workspaces')}})}
async function editWorkspace(w){await openDialog({title:'Edit workspace — '+w.name,submit:'Save',fields:[{name:'reference',label:w.refLabel,value:w.reference,max:120},{name:'status',label:'Status',type:'select',options:['Active','On hold','Closed','Archived'].map(s=>[s,s]),value:w.status},{name:'description',label:'Description',type:'textarea',full:1,value:w.description,max:2000}],
  onSubmit:async v=>{await api('ws.update',{id:w.id,...v});toast('Workspace updated.');reloadView()}});
}

/* ── Credentials (Certifications & Licenses workspaces) ── */
const CRED_PILL={Current:'ok','No expiration':'ok',Expiring:'warn',Expired:'bad',Pending:'',Retired:''};
const fmtDay=d=>{if(!d)return'—';const[y,m,dd]=d.split('-').map(Number);return new Date(y,m-1,dd).toLocaleDateString(undefined,{month:'short',day:'numeric',year:'numeric'})};
function credRel(c){if(c.daysLeft==null||c.state==='Retired')return'';const n=c.daysLeft;return n<0?`expired ${-n} day${n===-1?'':'s'} ago`:n===0?'expires today':`in ${n} day${n===1?'':'s'}`}
const fmtMoney=n=>n==null?'':(+n).toLocaleString(undefined,{style:'currency',currency:'USD'});
let credFilter='all';
async function viewCredentials(v){
  const wsId=route.arg;const d=await api('cred.list',{wsId});const w=d.workspace,s=d.summary;
  pageHead(v,w.icon+' '+w.name,'Certifications & licenses'+(w.reference?' — '+w.reference:''),[el('button',{class:'btn',onclick:()=>go('folder/'+w.rootId)},'📁 Files'),
    d.items.length?el('button',{class:'btn',onclick:()=>credCsv(d)},'⬇ Export CSV'):null,d.canEdit?el('button',{class:'btn btn-primary',onclick:()=>editCredential(d,null)},'+ Add credential'):null]);
  let setF=()=>{};
  const stat=(val,label,cls,f)=>el('button',{type:'button',class:'stat-card '+(cls||'')+(f===credFilter?' on':''),'data-f':f,onclick:()=>setF(f)},el('div',{class:'stat-value',text:String(val)}),el('div',{class:'stat-label',text:label}));
  const ceBar=s.ceRequired?el('div',{class:'bar',style:'margin:8px 0 0'},el('span',{style:'width:'+Math.min(100,s.ceEarned/s.ceRequired*100)+'%'})):null;
  v.append(el('div',{class:'stats-grid'},stat(s.total,'Credentials tracked','','all'),stat(s.current+s.noExpiry,'Current','c-green','current'),
    stat(s.expiring,'Renewal due (in reminder window)',s.expiring?'c-amber':'','expiring'),stat(s.expired,'Expired',s.expired?'c-red':'','expired'),
    el('div',{class:'stat-card c-purple',style:'cursor:default'},el('div',{class:'stat-value',style:'font-size:19px',text:s.next?fmtDay(s.next.date):'—'}),el('div',{class:'stat-label',text:s.next?'Next expiration: '+s.next.name+(s.next.holder?' ('+s.next.holder+')':''):'No upcoming expirations'})),
    s.ceRequired?el('div',{class:'stat-card',style:'cursor:default'},el('div',{class:'stat-value',text:`${+s.ceEarned.toFixed(1)} / ${+s.ceRequired.toFixed(1)}`}),el('div',{class:'stat-label',text:'Continuing-education credits'+(s.fees?` · ${fmtMoney(s.fees)} fees due within a year`:'')}),ceBar):null));
  v.append(el('p',{class:'tiny muted',style:'margin:-10px 0 14px',text:`Reminders go to this workspace's owner and members when a credential enters its renewal window and again if it expires — in the app${d.emailOn?' and by e-mail':' (e-mail reminders start once e-mail is set up in Administration)'}.`}));
  if(!d.items.length){v.append(el('div',{class:'empty'},el('div',{class:'big',text:'🪪'}),el('b',{text:'No credentials yet'}),el('p',{text:d.canEdit?'Add certifications, licenses, registrations, clearances, and trainings with their expiration dates. Renewals due and expired items are flagged, and members get reminders.':'Credentials will appear here when a workspace editor adds them.'}),
    d.canEdit?el('button',{class:'btn btn-primary',onclick:()=>editCredential(d,null)},'+ Add the first credential'):null));return}
  const holders=[...new Set(d.items.map(c=>c.holder).filter(Boolean))].sort();
  const hsel=el('select',{class:'inp',style:'width:auto','aria-label':'Holder'});hsel.add(new Option('Everyone',''));holders.forEach(h=>hsel.add(new Option(h,h)));
  const ksel=el('select',{class:'inp',style:'width:auto','aria-label':'Type'});ksel.add(new Option('All types',''));d.kinds.forEach(k=>ksel.add(new Option(k,k)));
  const q=el('input',{class:'inp',type:'search',placeholder:'Filter credentials','aria-label':'Filter credentials',style:'max-width:260px'});
  v.append(el('div',{class:'row',style:'margin-bottom:10px'},holders.length>1?hsel:null,ksel,q));
  const host=el('div');v.append(host);
  const match=c=>{switch(credFilter){case'current':return c.state==='Current'||c.state==='No expiration';case'expiring':return c.state==='Expiring';case'expired':return c.state==='Expired';default:return true}};
  setF=f=>{credFilter=f;draw()};
  function draw(){host.textContent='';$$('.stats-grid .stat-card[data-f]',v).forEach(x=>x.classList.toggle('on',x.dataset.f===credFilter));
    const rows=d.items.filter(c=>match(c)&&(!hsel.value||c.holder===hsel.value)&&(!ksel.value||c.kind===ksel.value)&&(!q.value||[c.name,c.issuer,c.holder,c.kind,c.notes,c.docName].join(' ').toLowerCase().includes(q.value.toLowerCase())));
    if(!rows.length){host.append(el('p',{class:'muted small',style:'padding:14px 4px',text:'No credentials match this view.'}));return}
    const t=el('table',{class:'list cred-table'},el('thead',{},el('tr',{},el('th',{text:'Credential'}),el('th',{text:'Holder'}),el('th',{class:'hide-sm',text:'Number'}),el('th',{text:'Expires'}),el('th',{text:'Status'}),el('th',{class:'hide-sm',text:'Credits'}),el('th',{class:'hide-sm',text:'Document'}),el('th',{class:'ic'}))));const tb=el('tbody');
    rows.forEach(c=>{const rel=credRel(c);
      const more=el('button',{type:'button',class:'icon-btn','aria-label':'More actions for '+c.name,text:'⋯',onclick:e=>{e.stopPropagation();showMenu(e.currentTarget,[
        {icon:d.canEdit?'✏️':'👁',label:d.canEdit?'Edit':'View details',act:()=>editCredential(d,c)},
        d.canEdit&&c.expiresOn&&c.state!=='Retired'?{icon:'✅',label:'Record renewal…',act:()=>renewCredential(d,c)}:null,
        c.verifyUrl?{icon:'🔎',label:'Open verification site',act:()=>window.open(c.verifyUrl,'_blank','noopener,noreferrer')}:null,
        c.docId?{icon:'📄',label:'Open certificate',act:()=>openNode(c.docId,'file')}:null,
        d.canEdit?'-':null,d.canEdit?{icon:'🗑️',label:'Delete',danger:true,act:async()=>{if(!await confirmDanger('Delete credential',`Delete “${c.name}”${c.holder?' for '+c.holder:''}? Linked documents are not affected.`))return;try{await api('cred.delete',{wsId,id:c.id});toast('Credential deleted.');reloadView()}catch(err){oops(err)}}}:null])}});
      tb.append(el('tr',{class:c.state==='Expired'?'late':c.state==='Expiring'?'soon':'',onclick:()=>editCredential(d,c)},
        el('td',{class:'nm'},c.name,el('div',{class:'tiny muted',style:'font-weight:400',text:[c.kind,c.issuer].filter(Boolean).join(' · ')})),
        el('td',{class:'small',text:c.holder||'—'}),el('td',{class:'hide-sm small mono',text:c.numberMasked||'—'}),
        el('td',{style:'white-space:nowrap'},el('div',{class:'small',text:c.expiresOn?fmtDay(c.expiresOn):'No expiration'}),rel?el('div',{class:'due-rel '+(c.state==='Expired'?'bad':c.state==='Expiring'?'warn':''),text:rel}):null),
        el('td',{},el('span',{class:'pill '+(CRED_PILL[c.state]||''),text:c.state==='Expiring'?'Renewal due':c.state}),c.status!=='Active'&&!['Retired','Pending'].includes(c.state)?el('div',{class:'tiny muted',text:c.status}):null),
        el('td',{class:'hide-sm small'},c.ceRequired?el('div',{},el('div',{text:`${+(c.ceEarned||0)} / ${+c.ceRequired} ${c.ceUnit}`}),el('div',{class:'bar',style:'height:4px;margin:3px 0 0;min-width:70px'},el('span',{style:'width:'+c.cePct+'%'}))):el('span',{class:'muted',text:'—'})),
        el('td',{class:'hide-sm small'},c.docId?el('a',{text:c.docName,onclick:e=>{e.stopPropagation();openNode(c.docId,'file')}}):el('span',{class:'muted',text:'—'})),el('td',{class:'ic'},more)))});
    t.append(tb);host.append(el('div',{class:'table-wrap'},t))}
  hsel.onchange=draw;ksel.onchange=draw;q.oninput=draw;draw()}
async function editCredential(d,c){const ro=!d.canEdit,wsId=d.workspace.id;
  const r=await openDialog({title:ro?'Credential — '+c.name:c?'Edit credential':'New credential',wide:true,submit:ro?'':(c?'Save':'Add credential'),cancel:ro?'Close':'Cancel',
    fields:[{name:'name',label:'Credential',required:true,full:1,max:200,value:c?.name||'',placeholder:'e.g., PMP, Georgia LPC license, CompTIA Security+'},
      {name:'kind',label:'Type',type:'select',options:d.kinds.map(k=>[k,k]),value:c?.kind||'Certification'},{name:'issuer',label:'Issuing body',max:160,value:c?.issuer||'',placeholder:'e.g., PMI, state licensing board'},
      {name:'holder',label:'Holder',max:120,value:c?c.holder:(d.workspace.reference||ACTIVE.name)},{name:'number',label:'Credential / license number',max:120,value:c?.number||'',hint:'Stored encrypted. Viewers see only the last 4 characters.'},
      {name:'issuedOn',label:'Issued / last renewed',type:'date',value:c?.issuedOn||''},{name:'expiresOn',label:'Expires',type:'date',value:c?.expiresOn||'',hint:'Leave blank if it never expires.'},
      {name:'leadDays',label:'Remind this many days before',type:'number',min:0,maxv:730,value:c?.leadDays??60},{name:'status',label:'Status',type:'select',options:d.statuses.map(k=>[k,k]),value:c?.status||'Active'},
      {name:'ceRequired',label:'Credits required per cycle',type:'number',min:0,step:'any',value:c?.ceRequired??''},{name:'ceEarned',label:'Credits earned so far',type:'number',min:0,step:'any',value:c?.ceEarned??''},
      {name:'ceUnit',label:'Credit unit',type:'select',options:d.ceUnits.map(k=>[k,k]),value:c?.ceUnit||'Hours'},{name:'renewalFee',label:'Renewal fee (USD)',type:'number',min:0,step:'any',value:c?.renewalFee??''},
      {name:'verifyUrl',label:'Verification link',type:'url',full:1,max:500,value:c?.verifyUrl||'',placeholder:'https://…  (registry or badge page)'},
      {name:'docId',label:'Certificate / license document',type:'select',full:1,options:[['','— None —'],...d.docs.map(x=>[x.id,x.name])],value:c?.docId||''},
      {name:'notes',label:'Notes / renewal requirements',type:'textarea',full:1,max:4000,value:c?.notes||''}],
    onSubmit:ro?null:async v=>{await api('cred.save',{wsId,id:c?.id||'',...v});toast(c?'Credential saved.':'Credential added.');reloadView()}});
  return r}
async function renewCredential(d,c){const wsId=d.workspace.id;let next='';
  if(c.expiresOn&&c.issuedOn){const[a,b]=[c.issuedOn,c.expiresOn].map(x=>new Date(x+'T00:00:00'));const e=new Date(b);e.setTime(b.getTime()+(b-a));next=localDay(e)}
  await openDialog({title:'Record renewal — '+c.name,submit:'Save renewal',body:el('p',{class:'small muted',text:`Currently expires ${fmtDay(c.expiresOn)}. Saving sets the status to Active`+(c.ceRequired?', starts a new credit cycle,':'')+' and re-arms reminders for the new date.'}),
    fields:[{name:'expiresOn',label:'New expiration date',type:'date',required:true,value:next},{name:'issuedOn',label:'Renewed on',type:'date',value:localDay()},
      c.ceRequired?{name:'keepCredits',label:'Keep the credits earned so far (do not reset to 0)',type:'checkbox',value:false}:null].filter(Boolean),
    onSubmit:async v=>{await api('cred.renew',{wsId,id:c.id,...v});toast('Renewal recorded.');reloadView()}})}
function credCsv(d){const esc=x=>{x=x==null?'':String(x);if(/^[=+\-@\t\r]/.test(x))x="'"+x;return /[",\n]/.test(x)?'"'+x.replace(/"/g,'""')+'"':x};
  const head=['Credential','Type','Issuer','Holder','Number (masked)','Issued','Expires','Status','State','Credits earned','Credits required','Credit unit','Renewal fee','Verification link','Document','Notes'];
  const rows=d.items.map(c=>[c.name,c.kind,c.issuer,c.holder,c.numberMasked,c.issuedOn,c.expiresOn,c.status,c.state,c.ceEarned,c.ceRequired,c.ceUnit,c.renewalFee,c.verifyUrl,c.docName,c.notes]);
  const blob=new Blob(['\ufeff'+[head,...rows].map(r=>r.map(esc).join(',')).join('\r\n')],{type:'text/csv;charset=utf-8'});
  const u=URL.createObjectURL(blob);const l=el('a',{href:u,download:d.workspace.name.replace(/[^\w .-]+/g,'_')+' - credentials.csv'});document.body.append(l);l.click();l.remove();setTimeout(()=>URL.revokeObjectURL(u),2000)}

/* ── Book project (Ebook / Paper Book Project workspaces) ── */
const fmtN=n=>(+n||0).toLocaleString();
const bookDue=(date,open)=>dueInfo({dueDate:date,dueTime:'',status:open?'Not started':'Done'});
const BOOK_STATUS_CLS={Outline:'',Drafting:'warn',Revising:'warn',Editing:'warn',Proofread:'ok',Final:'ok'};
let bookFmtFilter='';
async function viewBook(v){
  const wsId=route.arg;const d=await api('book.get',{wsId});const w=d.workspace,m=d.meta,s=d.summary,L=d.lists;
  pageHead(v,w.icon+' '+w.name,'Book project'+(m.author?' by '+m.author:'')+(w.reference?' — '+w.reference:''),[el('button',{class:'btn',onclick:()=>go('folder/'+w.rootId)},'📁 Book files'),
    d.chapters.length?el('button',{class:'btn',onclick:()=>bookCsv(d)},'⬇ Export outline'):null,d.canEdit?el('button',{class:'btn',onclick:()=>editBookMeta(d)},'⚙ Book details'):null,
    d.canEdit?el('button',{class:'btn btn-primary',onclick:()=>editChapter(d,null)},'+ Add chapter'):null]);
  const pub=m.publishDate?bookDue(m.publishDate,true):null;
  v.append(el('div',{class:'book-meta'},el('span',{class:'chip',text:m.formatsLabel}),m.genre?el('span',{class:'chip',text:m.genre}):null,m.trimSize?el('span',{class:'chip',text:'Trim '+m.trimSize}):null,
    pub?el('span',{class:'chip'+(pub.cls==='bad'?' late':''),text:'Target publish: '+pub.text+(pub.rel?' · '+pub.rel.replace('Due ','').replace('late','past'):'')}):el('span',{class:'tiny muted',text:d.canEdit?'Set the word target, formats, and publish date in ⚙ Book details.':''})));
  const card=(val,label,cls,extra)=>el('div',{class:'stat-card '+(cls||''),style:'cursor:default'},el('div',{class:'stat-value',text:String(val)}),el('div',{class:'stat-label',text:label}),extra||null);
  const bar=pct=>el('div',{class:'bar',style:'margin:8px 0 0'},el('span',{style:'width:'+Math.min(100,pct||0)+'%'}));
  v.append(el('div',{class:'stats-grid'},
    card(fmtN(s.words),s.targetWords?`Words · ${s.wordPct}% of ${fmtN(s.targetWords)} target`:'Words written (no target set)',s.wordPct>=100?'c-green':'',s.targetWords?bar(s.wordPct):null),
    card('≈ '+fmtN(s.pages),'Print pages (≈'+L.wordsPerPage+' words/page)','c-purple'),
    card(s.chaptersFinal+' / '+s.chapters,'Chapters final','c-green',s.chapters?bar(s.chaptersFinal/s.chapters*100):null),
    card(s.tasksDone+' / '+s.tasks,'Production checklist','c-amber',s.tasks?bar(s.tasksDone/s.tasks*100):null),
    card(s.overdue,'Overdue items',s.overdue?'c-red':'')));
  if(s.chapters)v.append(el('div',{class:'pipeline'},...L.statuses.map(st=>el('div',{class:'pipe '+(BOOK_STATUS_CLS[st]||'')},el('b',{text:String(s.byStatus[st]||0)}),el('span',{text:st})))));

  /* Manuscript */
  const mp=el('div',{class:'panel'},el('h3',{},'Manuscript',d.canEdit?el('button',{class:'btn btn-sm',onclick:()=>editChapter(d,null)},'+ Add chapter'):null));v.append(mp);
  if(!d.chapters.length)mp.append(el('p',{class:'muted small',text:d.canEdit?'Add chapters (and front or back matter such as a preface or appendix). Link each one to its manuscript file in this workspace to count words automatically.':'No chapters yet.'}));
  else{const t=el('table',{class:'list book-table'},el('thead',{},el('tr',{},el('th',{class:'num',text:'#'}),el('th',{text:'Chapter'}),el('th',{text:'Status'}),el('th',{class:'num',text:'Words'}),el('th',{class:'hide-sm',text:'Writer'}),el('th',{text:'Due'}),el('th',{class:'hide-sm',text:'Document'}),el('th',{class:'ic'}))));const tb=el('tbody');
    let n=0;d.chapters.forEach((c,i)=>{const di=bookDue(c.dueDate,c.status!=='Final');if(c.part==='Body')n++;
      const st=d.canEdit?el('select',{class:'inp asg-status','aria-label':'Status for '+c.title,onclick:e=>e.stopPropagation()}):el('span',{class:'pill '+(BOOK_STATUS_CLS[c.status]||''),text:c.status});
      if(d.canEdit){L.statuses.forEach(x=>st.add(new Option(x,x,false,x===c.status)));st.onchange=async()=>{try{await api('book.chapter.save',{wsId,...chFields(c),status:st.value});toast('Status updated.');reloadView()}catch(e){oops(e);st.value=c.status}}}
      const pct=c.targetWords?Math.min(100,c.words/c.targetWords*100):null;
      const more=el('button',{type:'button',class:'icon-btn','aria-label':'More actions for '+c.title,text:'⋯',onclick:e=>{e.stopPropagation();showMenu(e.currentTarget,[
        {icon:d.canEdit?'✏️':'👁',label:d.canEdit?'Edit':'View details',act:()=>editChapter(d,c)},
        d.canEdit&&c.docId?{icon:'🔢',label:'Count words from document',act:()=>countWords(wsId,c)}:null,
        d.canEdit&&i>0?{icon:'⬆',label:'Move up',act:()=>moveChapter(wsId,c,'up')}:null,d.canEdit&&i<d.chapters.length-1?{icon:'⬇',label:'Move down',act:()=>moveChapter(wsId,c,'down')}:null,
        c.docId?{icon:'📄',label:'Open document',act:()=>openNode(c.docId,'file')}:null,
        d.canEdit?'-':null,d.canEdit?{icon:'🗑️',label:'Delete',danger:true,act:async()=>{if(!await confirmDanger('Delete chapter',`Delete “${c.title}” from the outline? The linked document is not affected.`))return;try{await api('book.chapter.delete',{wsId,id:c.id});toast('Chapter deleted.');reloadView()}catch(err){oops(err)}}}:null])}});
      tb.append(el('tr',{class:c.overdue?'late':'',onclick:()=>editChapter(d,c)},el('td',{class:'num muted',text:c.part==='Body'?String(n):'—'}),
        el('td',{class:'nm'},c.title,c.part!=='Body'?el('span',{class:'chip',style:'margin-left:6px',text:c.part}):null),el('td',{},st),
        el('td',{class:'num'},el('div',{text:fmtN(c.words)+(c.targetWords?' / '+fmtN(c.targetWords):'')}),pct!=null?el('div',{class:'bar',style:'height:4px;margin:3px 0 0;min-width:70px'},el('span',{style:'width:'+pct+'%'})):null),
        el('td',{class:'hide-sm small',text:c.writer||'—'}),el('td',{style:'white-space:nowrap'},el('div',{class:'small',text:c.dueDate?di.text:'—'}),di.rel?el('div',{class:'due-rel '+di.cls,text:di.rel}):null),
        el('td',{class:'hide-sm small'},c.docId?el('a',{text:c.docName,onclick:e=>{e.stopPropagation();openNode(c.docId,'file')}}):el('span',{class:'muted',text:'—'})),el('td',{class:'ic'},more)))});
    t.append(tb);mp.append(el('div',{class:'table-wrap'},t))}

  /* Production checklist */
  const skip=m.formats==='ebook'?'Print':m.formats==='print'?'Ebook':'';
  const cp=el('div',{class:'panel'});v.append(cp);
  const fsel=el('select',{class:'inp',style:'width:auto;font-size:13px;padding:4px 8px','aria-label':'Show tasks for'});[['','All formats'],['Ebook','Ebook tasks'],['Print','Print tasks']].forEach(([k,l])=>fsel.add(new Option(l,k,false,k===bookFmtFilter)));
  cp.append(el('h3',{},'Production checklist',el('div',{class:'row'},fsel,d.canEdit?el('button',{class:'btn btn-sm',onclick:()=>editBookTask(d,null)},'+ Add task'):null)));
  const host=el('div');cp.append(host);
  const drawTasks=()=>{host.textContent='';const vis=d.tasks.filter(t=>t.format!==skip&&(!bookFmtFilter||t.format===bookFmtFilter||t.format==='Both'));
    const hidden=d.tasks.filter(t=>t.format===skip).length;if(hidden)host.append(el('p',{class:'tiny muted',style:'margin-bottom:8px',text:`${hidden} ${skip.toLowerCase()}-only task${hidden===1?' is':'s are'} hidden because this book is ${m.formatsLabel.toLowerCase()}. Change it in ⚙ Book details.`}));
    if(!vis.length){host.append(el('p',{class:'muted small',text:'No tasks.'}));return}
    L.phases.concat([...new Set(vis.map(t=>t.phase))].filter(p=>!L.phases.includes(p))).forEach(ph=>{const ts=vis.filter(t=>t.phase===ph);if(!ts.length)return;
      host.append(el('div',{class:'phase-head'},el('b',{text:ph}),el('span',{class:'tiny muted',text:ts.filter(t=>t.done).length+' / '+ts.length+' done'})));
      ts.forEach(t=>{const di=bookDue(t.dueDate,!t.done);const cb=el('input',{type:'checkbox',checked:t.done,disabled:!d.canEdit,'aria-label':'Done: '+t.title});
        cb.onclick=e=>e.stopPropagation();cb.onchange=async()=>{try{await api('book.task.toggle',{wsId,id:t.id,done:cb.checked});reloadView()}catch(e){oops(e);cb.checked=!cb.checked}};
        const more=d.canEdit?el('button',{type:'button',class:'icon-btn','aria-label':'More actions for '+t.title,text:'⋯',onclick:e=>{e.stopPropagation();showMenu(e.currentTarget,[{icon:'✏️',label:'Edit',act:()=>editBookTask(d,t)},'-',
          {icon:'🗑️',label:'Delete',danger:true,act:async()=>{if(!await confirmDanger('Delete task',`Delete “${t.title}” from the checklist?`))return;try{await api('book.task.delete',{wsId,id:t.id});toast('Task deleted.');reloadView()}catch(err){oops(err)}}}])}}):null;
        host.append(el('div',{class:'task-row'+(t.done?' done':'')+(t.overdue?' late':''),onclick:()=>d.canEdit?editBookTask(d,t):null},cb,
          el('div',{class:'tt'},el('span',{text:t.title}),t.format!=='Both'?el('span',{class:'chip fmt-'+t.format.toLowerCase(),text:t.format}):null,t.notes?el('div',{class:'tiny muted',text:t.notes}):null),
          el('div',{class:'tm'},t.owner?el('span',{class:'tiny muted',text:t.owner}):null,t.done?el('span',{class:'tiny muted',text:'✓ '+(t.doneBy||'')+' '+fmtRel(t.doneAt)}):t.dueDate?el('span',{class:'due-rel '+di.cls,text:di.rel||di.text}):null),more||el('span')))})})};
  fsel.onchange=()=>{bookFmtFilter=fsel.value;drawTasks()};drawTasks()}
const chFields=c=>({id:c.id,part:c.part,title:c.title,status:c.status,words:c.words,targetWords:c.targetWords,writer:c.writer,dueDate:c.dueDate,docId:c.docId,notes:c.notes});
async function editChapter(d,c){const ro=!d.canEdit,wsId=d.workspace.id,L=d.lists;
  return openDialog({title:ro?'Chapter — '+c.title:c?'Edit chapter':'New chapter',wide:true,submit:ro?'':(c?'Save':'Add chapter'),cancel:ro?'Close':'Cancel',
    fields:[{name:'title',label:'Title',required:true,full:1,max:200,value:c?.title||'',placeholder:'e.g., Chapter 1 — The Call'},
      {name:'part',label:'Section',type:'select',options:L.parts.map(x=>[x,x]),value:c?.part||'Body'},{name:'status',label:'Status',type:'select',options:L.statuses.map(x=>[x,x]),value:c?.status||'Outline'},
      {name:'words',label:'Words written',type:'number',min:0,value:c?.words??0,hint:c?.docId?'Or use ⋯ → Count words from document.':'Link a document below to count words automatically.'},{name:'targetWords',label:'Target words',type:'number',min:0,value:c?.targetWords||''},
      {name:'writer',label:'Writer / owner',max:120,value:c?.writer||''},{name:'dueDate',label:'Due date',type:'date',value:c?.dueDate||''},
      {name:'docId',label:'Manuscript document',type:'select',full:1,options:[['','— None —'],...d.docs.map(x=>[x.id,x.name])],value:c?.docId||''},
      {name:'notes',label:'Notes / synopsis',type:'textarea',full:1,max:4000,value:c?.notes||''}],
    onSubmit:ro?null:async v=>{await api('book.chapter.save',{wsId,id:c?.id||'',...v});toast(c?'Chapter saved.':'Chapter added.');reloadView()}})}
async function countWords(wsId,c){try{const r=await api('book.chapter.count',{wsId,id:c.id});toast(`${c.title}: ${fmtN(r.words)} words`+(r.truncated?' (document text was truncated; count may be low)':''));reloadView()}catch(e){oops(e)}}
async function moveChapter(wsId,c,dir){try{await api('book.chapter.move',{wsId,id:c.id,dir});reloadView()}catch(e){oops(e)}}
async function editBookTask(d,t){const wsId=d.workspace.id,L=d.lists;
  return openDialog({title:t?'Edit task':'New checklist task',wide:true,submit:t?'Save':'Add task',
    fields:[{name:'title',label:'Task',required:true,full:1,max:200,value:t?.title||''},{name:'phase',label:'Phase',type:'select',options:L.phases.map(x=>[x,x]),value:t?.phase||'Planning'},
      {name:'format',label:'Applies to',type:'select',options:L.taskFormats.map(x=>[x,x==='Both'?'Ebook and print':x+' only']),value:t?.format||'Both'},
      {name:'dueDate',label:'Due date',type:'date',value:t?.dueDate||''},{name:'owner',label:'Owner',max:120,value:t?.owner||'',placeholder:'e.g., cover designer'},
      {name:'notes',label:'Notes',type:'textarea',full:1,max:4000,value:t?.notes||''}],
    onSubmit:async v=>{await api('book.task.save',{wsId,id:t?.id||'',...v});toast(t?'Task saved.':'Task added.');reloadView()}})}
async function editBookMeta(d){const m=d.meta,L=d.lists;
  return openDialog({title:'Book details',wide:true,submit:'Save',
    fields:[{name:'author',label:'Author',max:120,value:m.author},{name:'genre',label:'Genre / category',max:80,value:m.genre,placeholder:'e.g., Christian living, memoir'},
      {name:'formats',label:'Formats',type:'select',options:Object.entries(L.formats),value:m.formats},{name:'trimSize',label:'Print trim size',max:40,value:m.trimSize,placeholder:'e.g., 6 x 9 in'},
      {name:'targetWords',label:'Word-count target (whole book)',type:'number',min:0,value:m.targetWords||'',hint:'Leave blank to use the sum of the chapter targets.'},{name:'publishDate',label:'Target publish date',type:'date',value:m.publishDate}],
    onSubmit:async v=>{await api('book.meta',{wsId:d.workspace.id,...v});toast('Book details saved.');reloadView()}})}
function bookCsv(d){const esc=x=>{x=x==null?'':String(x);if(/^[=+\-@\t\r]/.test(x))x="'"+x;return /[",\n]/.test(x)?'"'+x.replace(/"/g,'""')+'"':x};
  const head=['Order','Section','Title','Status','Words','Target words','Writer','Due date','Document','Notes'];
  const rows=d.chapters.map((c,i)=>[i+1,c.part,c.title,c.status,c.words,c.targetWords||'',c.writer,c.dueDate,c.docName,c.notes]);
  const blob=new Blob(['\ufeff'+[head,...rows].map(r=>r.map(esc).join(',')).join('\r\n')],{type:'text/csv;charset=utf-8'});
  const u=URL.createObjectURL(blob);const l=el('a',{href:u,download:d.workspace.name.replace(/[^\w .-]+/g,'_')+' - outline.csv'});document.body.append(l);l.click();l.remove();setTimeout(()=>URL.revokeObjectURL(u),2000)}

/* ── Assignment tracker (Course / School Assignments workspaces) ── */
function fmtTime(t){const[h,m]=t.split(':').map(Number);return new Date(2000,0,1,h,m).toLocaleTimeString(undefined,{hour:'numeric',minute:'2-digit'})}
const asgOpen=a=>a.status==='Not started'||a.status==='In progress';
function dueInfo(a){if(!a.dueDate)return{text:'No due date',rel:'',cls:'',days:null};
  const[y,m,d]=a.dueDate.split('-').map(Number);const due=new Date(y,m-1,d);const t=new Date();t.setHours(0,0,0,0);const days=Math.round((due-t)/86400000);
  const text=due.toLocaleDateString(undefined,{weekday:'short',month:'short',day:'numeric',year:due.getFullYear()!==t.getFullYear()?'numeric':undefined})+(a.dueTime?' · '+fmtTime(a.dueTime):'');
  let rel='',cls='';if(asgOpen(a)){rel=days<0?(days===-1?'1 day late':-days+' days late'):days===0?'Due today':days===1?'Due tomorrow':'In '+days+' days';cls=days<0?'bad':days<=2?'warn':''}
  return{text,rel,cls,days}}
function letterGrade(p){return p==null?'':p>=93?'A':p>=90?'A-':p>=87?'B+':p>=83?'B':p>=80?'B-':p>=77?'C+':p>=73?'C':p>=70?'C-':p>=67?'D+':p>=60?'D':'F'}
const ASG_PILL={'Not started':'','In progress':'warn','Submitted':'ok','Graded':'ok','Excused':''};
const asgFields=a=>({id:a.id,title:a.title,kind:a.kind,course:a.course,dueDate:a.dueDate,dueTime:a.dueTime,status:a.status,priority:a.priority,points:a.points??'',maxPoints:a.maxPoints??'',weight:a.weight??'',docId:a.docId,notes:a.notes});
let asgFilter='open';
async function viewAssignments(v){
  const wsId=route.arg;const d=await api('asg.list',{wsId});const w=d.workspace,s=d.summary;
  pageHead(v,w.icon+' '+w.name,'Assignment tracker'+(w.reference?' — '+w.reference:''),[el('button',{class:'btn',onclick:()=>go('folder/'+w.rootId)},'📁 Course files'),
    d.items.length?el('button',{class:'btn',onclick:()=>asgCsv(d)},'⬇ Export CSV'):null,d.canEdit?el('button',{class:'btn btn-primary',onclick:()=>editAssignment(d,null)},'+ Add assignment'):null]);
  let setFilter=()=>{};
  const stat=(val,label,cls,f)=>el('button',{type:'button',class:'stat-card '+(cls||'')+(f===asgFilter?' on':''),'data-f':f,onclick:()=>setFilter(f)},el('div',{class:'stat-value',text:String(val)}),el('div',{class:'stat-label',text:label}));
  v.append(el('div',{class:'stats-grid'},stat(s.open,'Open','', 'open'),stat(s.dueSoon,'Due in the next 7 days',s.dueSoon?'c-amber':'','soon'),stat(s.overdue,'Overdue',s.overdue?'c-red':'','overdue'),
    stat(s.submitted,'Submitted, awaiting grade','c-purple','submitted'),stat(s.graded,'Graded','c-green','graded'),
    el('div',{class:'stat-card c-green',style:'cursor:default'},el('div',{class:'stat-value',text:s.grade==null?'—':s.grade+'%'+(letterGrade(s.grade)?' '+letterGrade(s.grade):'')}),
      el('div',{class:'stat-label',text:s.grade==null?'Current grade (no graded work yet)':'Current grade'+(s.gradeBasis==='weighted'?' (weighted)':` (${+s.earned.toFixed(2)} / ${+s.possible.toFixed(2)} pts)`)}))));
  if(!d.items.length){v.append(el('div',{class:'empty'},el('div',{class:'big',text:'📚'}),el('b',{text:'No assignments yet'}),el('p',{text:d.canEdit?'Add homework, papers, projects, quizzes, and exams with their due dates. Overdue work is flagged, and grades roll up into a running course grade.':'Assignments will appear here when a workspace editor adds them.'}),
    d.canEdit?el('button',{class:'btn btn-primary',onclick:()=>editAssignment(d,null)},'+ Add the first assignment'):null));return}
  const sel=el('select',{class:'inp',style:'width:auto','aria-label':'Show'});[['open','Open'],['soon','Due in the next 7 days'],['overdue','Overdue'],['submitted','Submitted'],['graded','Graded'],['all','All assignments']].forEach(([k,l])=>sel.add(new Option(l,k,false,k===asgFilter)));
  const kind=el('select',{class:'inp',style:'width:auto','aria-label':'Type'});kind.add(new Option('All types',''));d.kinds.forEach(k=>kind.add(new Option(k,k)));
  const q=el('input',{class:'inp',type:'search',placeholder:'Filter assignments','aria-label':'Filter assignments',style:'max-width:260px'});
  v.append(el('div',{class:'row',style:'margin-bottom:10px'},sel,kind,q));
  const host=el('div');v.append(host);
  const match=a=>{const di=dueInfo(a);switch(asgFilter){case'open':return asgOpen(a);case'soon':return asgOpen(a)&&di.days!=null&&di.days>=0&&di.days<=7;case'overdue':return asgOpen(a)&&di.days!=null&&di.days<0;case'submitted':return a.status==='Submitted';case'graded':return a.status==='Graded';default:return true}};
  setFilter=f=>{asgFilter=f;sel.value=f;draw()};
  function draw(){host.textContent='';$$('.stats-grid .stat-card',v).forEach(c=>c.classList.toggle('on',c.dataset.f===asgFilter));
    const rows=d.items.filter(a=>match(a)&&(!kind.value||a.kind===kind.value)&&(!q.value||[a.title,a.course,a.kind,a.notes,a.docName].join(' ').toLowerCase().includes(q.value.toLowerCase())));
    if(!rows.length){host.append(el('p',{class:'muted small',style:'padding:14px 4px',text:'No assignments match this view.'}));return}
    const t=el('table',{class:'list asg-table'},el('thead',{},el('tr',{},el('th',{text:'Due'}),el('th',{text:'Assignment'}),el('th',{class:'hide-sm',text:'Type'}),el('th',{text:'Status'}),el('th',{class:'num',text:'Grade'}),el('th',{class:'num hide-sm',text:'Weight'}),el('th',{class:'hide-sm',text:'Document'}),el('th',{class:'ic'}))));const tb=el('tbody');
    rows.forEach(a=>{const di=dueInfo(a);
      const st=d.canEdit?el('select',{class:'inp asg-status','aria-label':'Status for '+a.title,onclick:e=>e.stopPropagation()}):el('span',{class:'pill '+(ASG_PILL[a.status]||''),text:a.status});
      if(d.canEdit){d.statuses.forEach(x=>st.add(new Option(x,x,false,x===a.status)));st.onchange=async()=>{try{await api('asg.save',{wsId,...asgFields(a),status:st.value});toast('Status updated.');reloadView()}catch(e){oops(e);st.value=a.status}}}
      const doc=a.docId?el('a',{text:a.docName,onclick:e=>{e.stopPropagation();openNode(a.docId,'file')}}):el('span',{class:'muted',text:'—'});
      const more=el('button',{type:'button',class:'icon-btn','aria-label':'More actions for '+a.title,text:'⋯',onclick:e=>{e.stopPropagation();showMenu(e.currentTarget,[
        {icon:d.canEdit?'✏️':'👁',label:d.canEdit?'Edit':'View details',act:()=>editAssignment(d,a)},
        d.canEdit&&asgOpen(a)?{icon:'📤',label:'Mark submitted',act:async()=>{try{await api('asg.save',{wsId,...asgFields(a),status:'Submitted'});toast('Marked submitted.');reloadView()}catch(err){oops(err)}}}:null,
        d.canEdit&&a.status!=='Graded'?{icon:'🅰️',label:'Enter grade…',act:()=>editAssignment(d,{...a,status:'Graded'})}:null,
        a.docId?{icon:'📄',label:'Open document',act:()=>openNode(a.docId,'file')}:null,
        d.canEdit?'-':null,d.canEdit?{icon:'🗑️',label:'Delete',danger:true,act:async()=>{if(!await confirmDanger('Delete assignment',`Delete “${a.title}”? This cannot be undone. Linked documents are not affected.`))return;try{await api('asg.delete',{wsId,id:a.id});toast('Assignment deleted.');reloadView()}catch(err){oops(err)}}}:null])}});
      tb.append(el('tr',{class:a.overdue||di.cls==='bad'?'late':'',onclick:()=>editAssignment(d,a)},
        el('td',{style:'white-space:nowrap'},el('div',{text:di.text}),di.rel?el('div',{class:'due-rel '+di.cls,text:di.rel}):null),
        el('td',{class:'nm'},(a.priority==='High'?'❗ ':'')+a.title,a.course&&a.course!==w.reference?el('div',{class:'tiny muted',style:'font-weight:400',text:a.course}):null),
        el('td',{class:'hide-sm small',text:a.kind}),el('td',{},st),
        el('td',{class:'num',text:a.points!=null?`${+a.points} / ${+a.maxPoints} (${a.pct}%)`:a.maxPoints!=null?`— / ${+a.maxPoints}`:'—'}),
        el('td',{class:'num hide-sm',text:a.weight!=null?a.weight+'%':'—'}),el('td',{class:'hide-sm small'},doc),el('td',{class:'ic'},more)))});
    t.append(tb);host.append(el('div',{class:'table-wrap'},t))}
  sel.onchange=()=>{asgFilter=sel.value;draw()};kind.onchange=draw;q.oninput=draw;draw()}
async function editAssignment(d,a){const ro=!d.canEdit,wsId=d.workspace.id;
  const r=await openDialog({title:ro?'Assignment — '+a.title:a&&a.id?'Edit assignment':'New assignment',wide:true,submit:ro?'':(a&&a.id?'Save':'Add assignment'),cancel:ro?'Close':'Cancel',
    fields:[{name:'title',label:'Title',required:true,full:1,max:200,value:a?.title||'',placeholder:'e.g., Chapter 4 problem set'},
      {name:'kind',label:'Type',type:'select',options:d.kinds.map(k=>[k,k]),value:a?.kind||'Homework'},{name:'course',label:'Course / class',max:120,value:a?a.course:d.workspace.reference||''},
      {name:'dueDate',label:'Due date',type:'date',value:a?.dueDate||''},{name:'dueTime',label:'Due time',type:'time',value:a?.dueTime||''},
      {name:'status',label:'Status',type:'select',options:d.statuses.map(k=>[k,k]),value:a?.status||'Not started'},{name:'priority',label:'Priority',type:'select',options:d.priorities.map(k=>[k,k]),value:a?.priority||'Normal'},
      {name:'points',label:'Points earned',type:'number',min:0,step:'any',value:a?.points??'',hint:'Leave blank until graded.'},{name:'maxPoints',label:'Points possible',type:'number',min:0,step:'any',value:a?.maxPoints??''},
      {name:'weight',label:'Weight (% of course grade)',type:'number',min:0,maxv:100,step:'any',value:a?.weight??'',hint:'Optional. When set, the course grade is a weighted average.'},
      {name:'docId',label:'Linked document',type:'select',options:[['','— None —'],...d.docs.map(x=>[x.id,x.name])],value:a?.docId||''},
      {name:'notes',label:'Notes / instructions',type:'textarea',full:1,max:4000,value:a?.notes||''}],
    onSubmit:ro?null:async v=>{await api('asg.save',{wsId,id:a?.id||'',...v});toast(a&&a.id?'Assignment saved.':'Assignment added.');reloadView()}});
  return r}
function asgCsv(d){const esc=x=>{x=x==null?'':String(x);if(/^[=+\-@\t\r]/.test(x))x="'"+x;return /[",\n]/.test(x)?'"'+x.replace(/"/g,'""')+'"':x};
  const head=['Title','Type','Course','Due date','Due time','Status','Priority','Points earned','Points possible','Percent','Weight %','Linked document','Notes'];
  const rows=d.items.map(a=>[a.title,a.kind,a.course,a.dueDate,a.dueTime,a.status,a.priority,a.points,a.maxPoints,a.pct,a.weight,a.docName,a.notes]);
  const blob=new Blob(['\ufeff'+[head,...rows].map(r=>r.map(esc).join(',')).join('\r\n')],{type:'text/csv;charset=utf-8'});
  const u=URL.createObjectURL(blob);const l=el('a',{href:u,download:d.workspace.name.replace(/[^\w .-]+/g,'_')+' - assignments.csv'});document.body.append(l);l.click();l.remove();setTimeout(()=>URL.revokeObjectURL(u),2000)}

/* ── Tasks & workflows ── */
async function viewTasks(v){const d=await api('tasks.list');const tab=route.arg||'mine';
  pageHead(v,'Tasks & workflows','Approvals, reviews, and signatures waiting for you, and workflows you started.');
  const pend=d.tasks.filter(t=>t.status==='pending');
  v.append(el('div',{class:'tabs'},el('button',{class:'tab'+(tab==='mine'?' active':''),onclick:()=>go('tasks/mine')},`My tasks (${pend.length})`),el('button',{class:'tab'+(tab==='done'?' active':''),onclick:()=>go('tasks/done')},'Completed'),el('button',{class:'tab'+(tab==='started'?' active':''),onclick:()=>go('tasks/started')},`Workflows I started (${d.started.length})`)));
  if(tab==='started'){if(!d.started.length)v.append(el('div',{class:'empty'},el('div',{class:'big',text:'🔁'}),el('b',{text:'No workflows yet'}),el('p',{text:'Open a document, choose Workflow, and start an approval, review, or signature.'})));d.started.forEach(w=>v.append(wfCard(w,false)));return}
  const list=tab==='mine'?pend:d.tasks.filter(t=>t.status!=='pending');
  if(!list.length){v.append(el('div',{class:'empty'},el('div',{class:'big',text:'✅'}),el('b',{text:tab==='mine'?'No tasks waiting for you':'No completed tasks'})));return}
  list.forEach(t=>{const ic={approve:'✅',review:'📋',sign:'✍️'}[t.action];const card=el('div',{class:'task-card'},el('div',{class:'ti',text:ic}),el('div',{class:'tb'},el('h4',{text:t.title}),
    el('div',{class:'tiny muted',text:`${t.type} from ${t.sender} • ${fmtRel(t.sentAt)}${t.due?' • due '+t.due:''}`}),t.message?el('p',{class:'small',style:'white-space:pre-wrap;margin:6px 0',text:t.message}):null,
    el('div',{class:'row',style:'margin-top:6px'},el('button',{class:'btn btn-sm',onclick:()=>openNode(t.nodeId,'file')},fileIcon(t)+' '+t.doc),el('button',{class:'btn btn-sm',onclick:()=>downloadFile({id:t.nodeId})},'⬇ Download'),
      t.status==='pending'?el('button',{class:'btn btn-primary btn-sm',onclick:()=>actTask(t)},t.action==='sign'?'✍ Review & sign':t.action==='review'?'Complete review':'Approve / reject'):el('span',{class:'st '+t.status,text:t.status+(t.actedAt?' '+fmtRel(t.actedAt):'')}))));v.append(card)})}
async function actTask(t){
  if(t.action==='sign'){const body=el('div',{},el('p',{class:'hint',text:`By signing, you confirm you reviewed “${t.doc}”. Your signature is recorded with the date, time, your account, and the document’s SHA-256 fingerprint, and cannot be changed.`}));
    const r=await openDialog({title:'Sign — '+t.doc,submit:'Sign document',body,fields:[{name:'signName',label:`Type your full name (${ACTIVE.name})`,required:true,full:1,max:80},...(settings.demoMode?[]:[{name:'password',label:'Your password (re-authentication)',type:'password',required:true,full:1,max:128}]),{name:'comment',label:'Comment (optional)',type:'textarea',full:1,max:2000}],
      onSubmit:async v=>{await api('wf.act',{taskId:t.id,decision:'sign',signName:v.signName,password:v.password||'',comment:v.comment});toast('Document signed.')}});
    if(r){reloadView();ping()}
    return}
  const dec=await choose(t.title,`${t.action==='review'?'Mark this document as reviewed':'Approve this document'}, or reject it with a comment?`,[{label:'Cancel',value:''},{label:'Reject…',value:'reject',cls:'btn-danger'},{label:t.action==='review'?'Mark reviewed':'Approve',value:'approve',cls:'btn-primary'}]);
  if(!dec)return;
  await openDialog({title:dec==='reject'?'Reject — '+t.doc:(t.action==='review'?'Mark reviewed — ':'Approve — ')+t.doc,submit:dec==='reject'?'Reject':'Confirm',danger:dec==='reject',fields:[{name:'comment',label:dec==='reject'?'Reason (required)':'Comment (optional)',type:'textarea',full:1,required:dec==='reject',max:2000}],
    onSubmit:async v=>{await api('wf.act',{taskId:t.id,decision:dec,comment:v.comment});toast('Done.');reloadView();ping()}})}

/* ── Recycle bin ── */
async function viewRecycle(v){const all=route.arg==='all'&&ACTIVE.role==='admin';const d=await api('recycle.list',{all:all?1:0});
  pageHead(v,'Recycle bin',`Deleted items stay here for ${d.retentionDays} days, then are permanently deleted (items under legal hold or retention are kept).`,[ACTIVE.role==='admin'?el('button',{class:'btn btn-sm',onclick:()=>go(all?'recycle':'recycle/all')},all?'Show my items':'Show everyone’s items'):null]);
  if(!d.items.length){v.append(el('div',{class:'empty'},el('div',{class:'big',text:'🗑️'}),el('b',{text:'The recycle bin is empty'})));return}
  const chosen=new Set();const restore=el('button',{class:'btn',disabled:true,onclick:async()=>{try{const r=await api('recycle.restore',{ids:[...chosen]});toast(`${r.count} item(s) restored.`);reloadView()}catch(e){oops(e)}}},'♻ Restore');
  const purge=el('button',{class:'btn btn-danger',disabled:true,onclick:async()=>{if(!await confirmDanger('Delete permanently',`Permanently delete ${chosen.size} item(s)? This cannot be undone.`,'Delete permanently'))return;try{const r=await api('recycle.purge',{ids:[...chosen]});toast(`${r.count} item(s) permanently deleted.`);reloadView()}catch(e){oops(e)}}},'Delete permanently');
  const upd=()=>{restore.disabled=purge.disabled=!chosen.size};v.append(el('div',{class:'toolbar'},restore,purge));
  const t=el('table',{class:'list'},el('thead',{},el('tr',{},el('th',{class:'ck'}),el('th',{class:'ic'}),el('th',{text:'Name'}),el('th',{class:'hide-sm',text:'Original location'}),el('th',{text:'Deleted'}),el('th',{class:'hide-sm',text:'Deleted by'}),el('th',{class:'hide-sm',text:'Owner'}))));const tb=el('tbody');
  d.items.forEach(i=>{const ck=el('input',{type:'checkbox','aria-label':'Select '+i.name});ck.onchange=()=>{ck.checked?chosen.add(i.id):chosen.delete(i.id);upd()};
    tb.append(el('tr',{onclick:e=>{if(e.target!==ck){ck.checked=!ck.checked;ck.onchange()}}},el('td',{class:'ck'},ck),el('td',{class:'ic',text:fileIcon(i)}),el('td',{class:'nm'},i.name,i.legalHold?el('span',{class:'chip hold',text:'⚖ Hold'}):null),el('td',{class:'hide-sm',text:i.location}),el('td',{text:fmtWhen(i.deletedAt)}),el('td',{class:'hide-sm',text:i.deletedBy}),el('td',{class:'hide-sm',text:i.owner})))});
  t.append(tb);v.append(el('div',{class:'table-wrap'},t))}

/* ════════════ ADMINISTRATION / ACCOUNT ════════════ */
async function viewAdmin(v){const tab=route.arg||'account';
  const tabs=[['account','My account',true],['overview','Overview',can('viewAudit')],['users','Users & roles',can('manageUsers')],['sessions','Active sessions',can('manageUsers')],['links','Public links',can('viewAudit')],['mail','Email & notifications',can('manageNotifications')||can('manageSettings')],['audit','Audit log',can('viewAudit')],['settings','Settings',can('manageSettings')]].filter(t=>t[2]);
  pageHead(v,'Administration & account','Your account, security controls, and system administration.');
  v.append(el('div',{class:'tabs',role:'tablist'},...tabs.map(([k,l])=>el('button',{class:'tab'+(k===tab?' active':''),role:'tab',onclick:()=>go('admin/'+k)},l))));
  const box=el('div');v.append(box);
  ({account:admAccount,overview:admOverview,mail:admMail,users:admUsers,sessions:admSessions,links:admLinks,audit:admAudit,settings:admSettings}[tabs.some(t=>t[0]===tab)?tab:'account'])(box)}
function genPassword(){const sets=['ABCDEFGHJKLMNPQRSTUVWXYZ','abcdefghijkmnopqrstuvwxyz','23456789','!@#$%^&*-_=+?'],all=sets.join(''),len=Math.max(16,settings.pwMinLen+2);const rnd=n=>{const a=new Uint32Array(1);crypto.getRandomValues(a);return a[0]%n};
  let p=sets.map(s=>s[rnd(s.length)]);while(p.length<len)p.push(all[rnd(all.length)]);for(let i=p.length-1;i>0;i--){const j=rnd(i+1);[p[i],p[j]]=[p[j],p[i]]}return p.join('')}
function secretMsg(box,label,val){box.textContent='';box.className='msg ok';box.append(label+' ',el('code',{class:'secret',text:val}),' — share it privately; it will not be shown again.')}
function admAccount(box){
  const kv=el('dl',{class:'kv'});[['Name',ACTIVE.name],['Username',ACTIVE.username],['Role',ROLES[ACTIVE.role]],['Email',ACTIVE.email],['Signed in',sessionInfo?fmtWhen(sessionInfo.startedAt):'—'],['Previous sign-in',previousLogin?fmtWhen(previousLogin):'—'],['Multi-factor authentication',ACTIVE.mfaEnabled?'Enabled':'Not registered'],['Inactivity lock',settings.timeoutMin+' minutes'],['Encryption at rest',appInfo.encryptionAtRest?'AES-256-GCM':'Unavailable on this server']].forEach(([k,v])=>kv.append(el('dt',{text:k}),el('dd',{text:v||'—'})));
  box.append(el('div',{class:'panel'},el('h3',{text:'Account'}),kv,settings.mailReady&&settings.emailUserNotices?el('p',{class:'tiny muted',text:ACTIVE.email?`Personal notices (items shared with you, tasks, mentions) are also e-mailed to ${ACTIVE.email}.`:'Add an e-mail address to your profile to receive personal notices by e-mail.'}):null));
  const pf=el('form',{class:'panel'},el('h3',{text:'Profile'}));const pn=el('input',{class:'inp',value:ACTIVE.name,maxlength:'80','aria-label':'Name'}),pt=el('input',{class:'inp',value:ACTIVE.title||'',maxlength:'80','aria-label':'Title'}),pe=el('input',{class:'inp',type:'email',value:ACTIVE.email||'',maxlength:'120','aria-label':'Email'});const pm=el('div',{class:'msg'});
  pf.append(el('div',{class:'grid3'},el('div',{class:'field'},el('label',{text:'Name'}),pn),el('div',{class:'field'},el('label',{text:'Title'}),pt),el('div',{class:'field'},el('label',{text:'Email'}),pe)),el('button',{class:'btn btn-primary btn-sm',type:'submit'},'Save profile'),pm);
  pf.onsubmit=async e=>{e.preventDefault();try{const d=await api('account.profile',{name:pn.value,title:pt.value,email:pe.value});ACTIVE=d.user;applyChrome();pm.className='msg ok';pm.textContent='Profile saved.'}catch(err){pm.className='msg err';pm.textContent=err.message}};box.append(pf);
  const cf=el('form',{class:'panel',autocomplete:'off'},el('h3',{text:'Change my password'}));const c1=el('input',{class:'inp',type:'password',autocomplete:'current-password','aria-label':'Current password'}),c2=el('input',{class:'inp',type:'password',autocomplete:'new-password','aria-label':'New password'}),c3=el('input',{class:'inp',type:'password',autocomplete:'new-password','aria-label':'Confirm new password'});const cm=el('div',{class:'msg'});
  cf.append(el('div',{class:'grid3'},el('div',{class:'field'},el('label',{text:'Current password'}),c1),el('div',{class:'field'},el('label',{text:'New password'}),c2),el('div',{class:'field'},el('label',{text:'Confirm new password'}),c3)),el('p',{class:'tiny muted',text:`At least ${settings.pwMinLen} characters with upper-case, lower-case, a number, and a special character.`}),el('button',{class:'btn btn-primary btn-sm',type:'submit'},'Update password'),cm);
  cf.onsubmit=async e=>{e.preventDefault();try{await api('auth.changePassword',{current:c1.value,password:c2.value,password2:c3.value});cf.reset();ACTIVE.hasPassword=true;cm.className='msg ok';cm.textContent='Password updated. Your other sessions were signed out.'}catch(err){cm.className='msg err';cm.textContent=err.message}};box.append(cf);
  const mf=el('div',{class:'panel'},el('h3',{text:'Authenticator app (MFA)'}),el('p',{class:'small muted',text:'Register a new phone or authenticator app. The current one keeps working until the new one is confirmed.'}));
  const mp=el('input',{class:'inp',type:'password',placeholder:'Confirm with your password',style:'max-width:280px',autocomplete:'current-password'}),mq=el('div',{class:'qr'}),ms=el('code',{class:'secret'}),mc=el('input',{class:'inp code-input',inputmode:'numeric',maxlength:'6','aria-label':'6-digit code'}),mm=el('div',{class:'msg'});
  const step2=el('div',{hidden:true},el('div',{class:'qr-row'},mq,el('div',{},el('div',{class:'tiny muted',text:'Manual key'}),ms,el('div',{class:'row',style:'margin-top:8px'},mc,el('button',{class:'btn btn-primary btn-sm',onclick:async()=>{try{const d=await api('account.mfaConfirm',{code:mc.value});ACTIVE=d.user;mm.className='msg ok';mm.textContent='Authenticator registered.';step2.hidden=true}catch(e){mm.className='msg err';mm.textContent=e.message}}},'Confirm')))));
  mf.append(el('div',{class:'row'},mp,el('button',{class:'btn btn-sm',onclick:async()=>{try{const d=await api('account.mfaBegin',{password:mp.value});mp.value='';step2.hidden=false;renderQr(mq,d.uri);ms.textContent=d.secret.replace(/(.{4})/g,'$1 ').trim();mm.className='msg';mm.textContent='Scan the code, then enter the 6-digit code.'}catch(e){mm.className='msg err';mm.textContent=e.message}}},'Register new authenticator')),step2,mm);box.append(mf);
  const pt2=el('table',{class:'list mini perm-table'});const h=el('tr',{},el('th',{text:'Capability'}),...Object.values(ROLES).map(r=>el('th',{text:r})));pt2.append(el('thead',{},h));const ptb=el('tbody');
  const CL={upload:'Upload and create content',createWorkspace:'Create business workspaces',shareExternal:'Create public (external) links',startWorkflow:'Start approval / signature workflows',sendEmail:'E-mail links; set folder notifications',manageNotifications:'Manage notification groups',legalHold:'Apply legal holds; lower retention or classification',viewAudit:'View audit log, reports, public links',manageUsers:'Manage users and sessions',manageSettings:'Security settings'};
  Object.entries(CL).forEach(([c,l])=>ptb.append(el('tr',{},el('td',{text:l}),...Object.keys(ROLES).map(r=>{const y=!!(ROLE_CAPS[r]&&ROLE_CAPS[r][c]);return el('td',{class:y?'yes':'no',text:y?'✓':'—'})}))));
  pt2.append(ptb);box.append(el('div',{class:'panel'},el('h3',{text:'Role permissions'}),el('div',{class:'table-wrap'},pt2),el('p',{class:'tiny muted',style:'margin-top:6px',text:'Within an item, sharing permission (Viewer, Commenter, Editor, Manager) decides what each person can do; the account role sets the ceiling (Viewers can at most comment).'})))}
async function admOverview(box){const d=await api('admin.stats');const s=(v,l,c)=>el('div',{class:'stat-card '+(c||'')},el('div',{class:'stat-value',text:String(v)}),el('div',{class:'stat-label',text:l}));
  box.append(el('div',{class:'stats-grid'},s(d.activeUsers+' / '+d.users,'Active users'),s(d.files,'Documents','c-green'),s(d.folders,'Folders'),s(d.workspaces,'Workspaces','c-purple'),s(d.versions,'Stored versions'),s(fmtSize(d.storedBytes),'Encrypted storage','c-amber'),s(fmtSize(d.dbBytes),'Database size'),s(d.activeLinks,'Active public links','c-amber'),s(d.openWorkflows,'Open workflows'),s(d.legalHolds,'Items on legal hold','c-red'),s(d.pii,'Items with personal data','c-red'),s(d.recycle,'In recycle bins')));
  box.append(el('div',{class:'panel'},el('h3',{text:'Documents by classification'}),el('div',{class:'row'},...CLASSES.map(c=>el('span',{class:'chip '+c,style:'font-size:13px;padding:4px 12px',text:`${c}: ${d.classifications[c]||0}`})))));
  box.append(el('div',{class:'panel'},el('h3',{text:'Backup'}),el('p',{class:'small',text:'Everything lives in the one data folder next to index.php (or the folder set in FSN_DATA_DIR): fileshare.db, files/, .app-key.php, and security.log. Back up the whole folder. Without .app-key.php the encrypted files and fields cannot be read.'})))}
async function admUsers(box){const msg=el('div',{class:'msg'});box.append(msg);let d;try{d=await api('users.list')}catch(e){return oops(e)}
  const t=el('table',{class:'list mini'},el('thead',{},el('tr',{},...['Name / username','Role','Storage','Status','Actions'].map(h=>el('th',{text:h})))));const tb=el('tbody');
  d.users.forEach(u=>{const role=el('select',{'aria-label':'Role for '+u.name});Object.entries(ROLES).forEach(([k,l])=>role.add(new Option(l,k,false,k===u.role)));
    role.onchange=async()=>{try{await api('users.update',{id:u.id,role:role.value});toast('Role updated.');if(u.id===ACTIVE.id)location.reload()}catch(e){oops(e);role.value=u.role}};
    const st=el('td');[[u.disabled?'Disabled'+(u.disabledReason?' ('+u.disabledReason+')':''):u.locked?'Locked':'Active',u.disabled||u.locked?'bad':'ok'],[u.mfaEnabled?'MFA':'No MFA',u.mfaEnabled?'ok':'warn']].concat(u.mustChange?[['Temp password','warn']]:[]).concat(u.hasPassword?[]:[['No password (demo)','warn']]).forEach(([x,c])=>st.append(el('span',{class:'pill '+c,text:x})));
    st.append(el('div',{class:'tiny muted',text:'Last sign-in: '+fmtWhen(u.lastLogin)}));
    const ac=el('td',{class:'row'});const b=(l,c,f)=>ac.append(el('button',{class:'btn btn-sm '+(c||''),onclick:f},l));
    if(u.locked)b('Unlock','',async()=>{try{await api('users.unlock',{id:u.id});toast('Unlocked.');reloadView()}catch(e){oops(e)}});
    b('Reset password','',async()=>{if(!await choose('Reset password',`Issue a temporary password for ${u.name}? They must change it at next sign-in, and their sessions end now.`,[{label:'Cancel',value:false},{label:'Reset',value:true,cls:'btn-primary'}]))return;const pw=genPassword();try{await api('users.resetPassword',{id:u.id,password:pw});secretMsg(msg,`Temporary password for ${u.username}:`,pw)}catch(e){oops(e)}});
    if(u.mfaEnabled)b('Reset MFA','',async()=>{if(!await confirmDanger('Reset MFA',`${u.name} will register a new authenticator at next sign-in.`,'Reset MFA'))return;try{await api('users.resetMfa',{id:u.id});toast('MFA reset.');reloadView()}catch(e){oops(e)}});
    b('Quota','',async()=>openDialog({title:'Storage quota — '+u.name,fields:[{name:'q',label:'Quota in MB (0 = system default)',type:'number',value:u.quotaMb,min:0}],onSubmit:async v=>{await api('users.update',{id:u.id,quotaMb:+v.q});toast('Quota updated.');reloadView()}}));
    if(u.id!==ACTIVE.id){b(u.disabled?'Enable':'Disable','',async()=>{try{await api('users.update',{id:u.id,disabled:!u.disabled});toast(u.disabled?'User enabled.':'User disabled and signed out.');reloadView()}catch(e){oops(e)}});
      b('Delete','btn-danger',async()=>openDialog({title:'Delete user — '+u.name,danger:true,submit:'Delete user',body:el('p',{class:'hint warn',text:'Their files and workspaces are transferred to the person you choose. Their public links are turned off. Audit history is kept.'}),
        fields:[{name:'to',label:'Transfer content to',type:'select',options:d.users.filter(x=>x.id!==u.id&&!x.disabled).map(x=>[x.id,x.name]),value:ACTIVE.id,full:1}],onSubmit:async v=>{await api('users.delete',{id:u.id,transferTo:v.to});toast('User deleted.');reloadView()}}))}
    tb.append(el('tr',{},el('td',{},el('b',{text:u.name}),el('div',{class:'tiny muted',text:u.username+(u.email?' • '+u.email:'')})),el('td',{},role),el('td',{class:'small',text:`${fmtSize(u.usedBytes)} / ${fmtSize(u.quotaBytes)}`}),st,ac))});
  t.append(tb);box.append(el('div',{class:'table-wrap'},t));
  const f=el('form',{class:'panel',style:'margin-top:16px',autocomplete:'off'},el('h3',{text:'Add user'}));const fm=el('div',{class:'msg'});
  const n=el('input',{class:'inp',required:true,maxlength:'80'}),un=el('input',{class:'inp',required:true,maxlength:'40',pattern:'[A-Za-z0-9._\\-]{3,40}',autocapitalize:'off'}),r=el('select',{class:'inp'}),ti=el('input',{class:'inp',maxlength:'80'}),em=el('input',{class:'inp',type:'email',maxlength:'120'}),pw=el('input',{class:'inp',type:'text',maxlength:'128',placeholder:'blank = generate',autocomplete:'off'});
  Object.entries(ROLES).forEach(([k,l])=>r.add(new Option(l,k,false,k==='member')));
  const fld=(l,i)=>el('div',{class:'field'},el('label',{text:l}),i);
  f.append(el('div',{class:'grid3'},fld('Full name *',n),fld('Username *',un),fld('Role *',r),fld('Title',ti),fld('Email',em),fld('Temporary password',pw)),el('button',{class:'btn btn-primary btn-sm',type:'submit'},'Add user'),el('p',{class:'tiny muted',style:'margin-top:6px',text:'New users change the temporary password and register an authenticator at first sign-in.'}),fm);
  if(settings.demoMode)pw.placeholder='blank = demo user (no password)';
  f.onsubmit=async e=>{e.preventDefault();const demoUser=settings.demoMode&&!pw.value;const p=demoUser?'':(pw.value||genPassword());
    try{await api('users.create',{name:n.value,username:un.value,role:r.value,title:ti.value,email:em.value,password:p});const u0=un.value;f.reset();
      if(demoUser){fm.className='msg ok';fm.textContent=`Demo user ${u0} added. They sign in by picking their name on the sign-in page (demo mode). Set a password before demo mode is turned off.`;setTimeout(()=>reloadView(),2500)}
      else{secretMsg(fm,`User added. Temporary password for ${u0}:`,p);setTimeout(()=>reloadView(),6000)}}catch(err){fm.className='msg err';fm.textContent=err.message}};
  if(settings.demoMode)f.append(el('div',{class:'demo-box',style:'margin-top:12px'},el('span',{class:'demo-tag',text:'DEMO MODE'}),el('p',{class:'small',text:'Add one sample user for each role (Content Manager, Member, Viewer) so you can demonstrate sharing, workflows, and signatures. They sign in by picking their name.'}),
    el('button',{type:'button',class:'btn btn-sm',onclick:async()=>{try{const d=await api('admin.demoUsers');toast(d.created.length?`Added ${d.created.join(', ')}.`:'The sample users already exist.');reloadView()}catch(e){oops(e)}}},'+ Add sample demo users')));
  box.append(f)}
async function admSessions(box){const d=await api('sessions.list');const t=el('table',{class:'list mini'},el('thead',{},el('tr',{},...['User','IP address','Browser','Signed in','Last seen',''].map(h=>el('th',{text:h})))));const tb=el('tbody');
  d.sessions.forEach(s=>tb.append(el('tr',{},el('td',{},el('b',{text:s.name}),el('div',{class:'tiny muted',text:s.username})),el('td',{text:s.ip}),el('td',{class:'small',title:s.userAgent,text:s.userAgent.replace(/^Mozilla\/5\.0\s*/,'').slice(0,60)}),el('td',{text:fmtWhen(s.createdAt)}),el('td',{text:fmtWhen(s.lastSeen)}),
    el('td',{},s.current?el('span',{class:'tiny muted',text:'(this session)'}):el('button',{class:'btn btn-sm btn-danger',onclick:async()=>{try{await api('sessions.revoke',{sid:s.sid});toast('Session ended.');reloadView()}catch(e){oops(e)}}},'End session')))));
  t.append(tb);box.append(el('div',{class:'table-wrap'},t))}
async function admLinks(box){const d=await api('admin.links');box.append(el('p',{class:'hint',text:'Every public link created in the system. Turn off any link that should no longer work.'}));
  const t=el('table',{class:'list mini'},el('thead',{},el('tr',{},...['Item','Created by','State','Protection','Use','Expires',''].map(h=>el('th',{text:h})))));const tb=el('tbody');
  d.links.forEach(l=>tb.append(el('tr',{},el('td',{class:'nm',text:l.name}),el('td',{text:l.createdByName}),el('td',{},el('span',{class:'pill '+(l.state==='Active'?'ok':'bad'),text:l.state})),el('td',{class:'small',text:(l.password?'🔒 password':'none')+(l.allowDownload?'':' • view only')}),
    el('td',{class:'small',text:`${l.views} views, ${l.downloads}${l.maxDownloads?'/'+l.maxDownloads:''} downloads`}),el('td',{class:'small',text:fmtWhen(l.expiresAt)}),el('td',{},l.state==='Active'?el('button',{class:'btn btn-sm btn-danger',onclick:async()=>{try{await api('admin.revokeLink',{id:l.id});toast('Link turned off.');reloadView()}catch(e){oops(e)}}},'Turn off'):null))));
  if(!d.links.length)tb.append(el('tr',{},el('td',{colspan:'7',class:'muted',text:'No public links yet.'})));t.append(tb);box.append(el('div',{class:'table-wrap'},t))}
function csvCell(v){let s=String(v??'');if(/^[=+\-@\t\r]/.test(s))s="'"+s;return'"'+s.replace(/"/g,'""')+'"'}
async function admAudit(box){let off=0;const q=el('input',{class:'inp',placeholder:'Filter by user, event, outcome, detail, or IP',style:'max-width:340px'});const cnt=el('span',{class:'tiny muted'});const vm=el('div',{class:'msg'});
  const tb=el('tbody');const more=el('button',{class:'btn btn-sm',hidden:true},'Load more');
  const load=async reset=>{if(reset){off=0;tb.textContent=''}const d=await api('audit.list',{q:q.value,limit:200,offset:off});d.rows.forEach(a=>tb.append(el('tr',{class:a.outcome!=='success'?'row-fail':''},...[fmtWhen(a.ts),a.username||'—',a.role||'—',a.event,a.outcome,a.detail,a.ip].map(x=>el('td',{text:x})))));off+=d.rows.length;cnt.textContent=`${d.total} entries • showing ${off}`;more.hidden=off>=d.total};
  let tm;q.oninput=()=>{clearTimeout(tm);tm=setTimeout(()=>load(true),300)};more.onclick=()=>load(false);
  box.append(el('div',{class:'row',style:'margin-bottom:8px'},q,el('button',{class:'btn btn-sm',onclick:async()=>{try{const d=await api('audit.export',{q:q.value});const lines=[['ID','Timestamp (UTC)','User','Role','Event','Outcome','Detail','IP','User agent'].map(csvCell).join(',')].concat(d.rows.map(a=>[a.id,a.ts,a.username,a.role,a.event,a.outcome,a.detail,a.ip,a.user_agent].map(csvCell).join(',')));
      const a=el('a',{href:URL.createObjectURL(new Blob(['﻿'+lines.join('\r\n')],{type:'text/csv'})),download:'FileShareNow_Audit_'+new Date().toISOString().slice(0,10)+'.csv'});document.body.append(a);a.click();a.remove();toast('Audit log exported.')}catch(e){oops(e)}}},'Export CSV'),
    el('button',{class:'btn btn-sm',onclick:async()=>{try{const d=await api('audit.verify');vm.className='msg '+(d.intact?'ok':'err');vm.textContent=d.intact?`Integrity verified: all ${d.count} entries match the SHA-256 hash chain.`:`WARNING: the chain is broken at entry #${d.brokenAt}. The log may have been altered outside the application.`;load(true)}catch(e){oops(e)}}},'Verify integrity'),cnt),vm);
  const t=el('table',{class:'list mini'},el('thead',{},el('tr',{},...['Time','User','Role','Event','Outcome','Detail','IP'].map(h=>el('th',{text:h})))),tb);box.append(el('div',{class:'table-wrap audit-wrap'},t),more,el('p',{class:'tiny muted',style:'margin-top:8px',text:'The audit log is append-only (the database rejects edits and deletions) and every entry is chained with SHA-256 so tampering can be detected. Security events are also written to data/security.log.'}));
  await load(true)}
async function admSettings(box){const d=await api('settings.get');const s=d.settings;const f=el('form',{autocomplete:'off'});const g=el('div',{class:'grid3'});f.append(g);
  const num=(k,l)=>{const i=el('input',{class:'inp',type:'number',id:'set_'+k,value:String(s[k])});const r=d.rules[k];if(r){i.min=r[0];i.max=r[1]}g.append(el('div',{class:'field'},el('label',{for:'set_'+k,text:l}),i))};
  const chk=(k,l)=>{const i=el('input',{type:'checkbox',id:'set_'+k,checked:!!s[k]});g.append(el('label',{class:'check-row',style:'grid-column:1/-1'},i,el('span',{text:l})))};
  const grp=t=>g.append(el('div',{class:'settings-group',text:t}));
  const mk=el('input',{class:'inp',id:'set_marking',maxlength:'80',value:s.marking}),bn=el('textarea',{class:'inp',id:'set_loginBanner',maxlength:'2000',rows:'4'});bn.value=s.loginBanner;
  g.append(el('div',{class:'field',style:'grid-column:1/-1'},el('label',{for:'set_marking',text:'Banner / marking'}),mk),el('div',{class:'field',style:'grid-column:1/-1'},el('label',{for:'set_loginBanner',text:'System use notification (shown before sign-in — AC-8)'}),bn));
  grp('Sessions (AC-11, AC-12)');num('timeoutMin','Inactivity lock (minutes)');num('terminateMin','Terminate idle session (minutes)');num('absoluteHours','Maximum session length (hours)');
  grp('Sign-in attempts (AC-7)');num('maxFails','Failed attempts before lockout (0 = off)');num('failWindowMin','…within (minutes)');num('lockMin','Lockout duration (minutes)');
  grp('Authenticators and accounts (IA-2, IA-5, AC-2)');num('pwMinLen','Minimum password length');num('pwHistory','Password history (cannot reuse last N)');num('pwMaxAgeDays','Password maximum age (days, 0 = off)');num('inactiveDays','Disable unused accounts after (days, 0 = off)');
  chk('mfaRequired','Require multi-factor authentication for every user (FedRAMP IA-2(1)/(2)).');
  grp('Content and storage');num('maxUploadMB','Largest file (MB)');num('quotaMB','Default storage quota per user (MB)');num('maxVersions','Versions kept per document');num('recycleDays','Recycle-bin retention (days)');
  const be=el('input',{class:'inp',id:'set_blockedExt',maxlength:'1000',value:s.blockedExt});g.append(el('div',{class:'field',style:'grid-column:1/-1'},el('label',{for:'set_blockedExt',text:'Blocked file types (comma-separated extensions)'}),be));
  chk('autoClassify','Automatically classify documents that contain SSNs or payment card numbers as Restricted.');
  grp('External sharing');chk('externalSharing','Allow public links (external sharing).');chk('linkRequirePassword','Require a password on every public link.');num('linkMaxDays','Longest a public link can last (days)');
  grp('Demo mode');chk('demoMode','Demo mode — sign in by picking a name, no password, MFA, or lockouts. Sample data only; turn it off before real use.');
  const m=el('div',{class:'msg'});f.append(el('button',{class:'btn btn-primary',type:'submit'},'Save settings'),m);
  f.onsubmit=async e=>{e.preventDefault();const body={marking:mk.value,loginBanner:bn.value,blockedExt:be.value};Object.keys(d.rules).forEach(k=>body[k]=parseInt($('#set_'+k).value,10));['mfaRequired','autoClassify','externalSharing','linkRequirePassword','demoMode'].forEach(k=>body[k]=$('#set_'+k).checked?1:0);
    if(!body.mfaRequired&&s.mfaRequired&&!await choose('Turn off MFA?','Turning off required MFA does not meet FedRAMP IA-2(1)/(2). Continue?',[{label:'Cancel',value:false},{label:'Turn off',value:true,cls:'btn-danger'}]))return;
    if(body.demoMode&&!s.demoMode&&!await choose('Turn on demo mode?','Anyone who can reach this site will be able to sign in as any user without a password. Use only with sample data.',[{label:'Cancel',value:false},{label:'Turn on',value:true,cls:'btn-danger'}]))return;
    try{const r=await api('settings.save',body);settings={...settings,...r.settings};applyDemoUI();m.className='msg ok';m.textContent='Settings saved and recorded in the audit log.'}catch(err){m.className='msg err';m.textContent=err.message}};
  box.append(f)}

/* ════════════ E-MAIL & NOTIFICATIONS (ported from ProposalGatewayHub-FED) ════════════ */
const splitEmails=s=>String(s||'').split(/[\s,;]+/).map(x=>x.trim()).filter(Boolean);
const emailOk=e=>/^[^\s@<>"',;]+@[^\s@<>"',;]+\.[^\s@<>"',;]{2,}$/.test(e);
/** Compose an e-mail with links to items (never attachments), or a public link. */
async function composeEmail(opts={}){
  if(!can('sendEmail'))return toast('Your role cannot send e-mail.','error');
  if(!settings.mailReady)return toast('E-mail is not set up yet. An Administrator can configure it in Administration → Email & notifications.','warning');
  let groups=[],dir={users:[]};try{[groups,dir]=await Promise.all([api('ngroups.list').then(d=>d.groups.filter(g=>g.enabled)),api('directory.users')])}catch(e){return oops(e)}
  const items=opts.items||[];const body=el('div');
  if(groups.length){const gb=el('div',{class:'chk-list',id:'cmpGroups'});groups.forEach(g=>gb.append(el('label',{class:'check-row',style:'margin:0 0 4px'},el('input',{type:'checkbox',value:g.id}),el('span',{},g.name+' ',el('span',{class:'tiny muted',text:`(${g.count})`})))));body.append(el('div',{class:'field'},el('label',{text:'Notification groups'}),gb))}
  const people=[];const pl=el('div',{class:'row',style:'gap:4px;margin-top:4px'});const pick=el('select',{class:'inp','aria-label':'Add a person'});pick.add(new Option('Add a FileShareNow user…',''));dir.users.filter(u=>u.id!==ACTIVE.id).forEach(u=>pick.add(new Option(`${u.name} (${u.username})`,u.id)));
  const drawP=()=>{pl.textContent='';people.forEach((id,i)=>{const u=dir.users.find(x=>x.id===id);pl.append(el('span',{class:'chip share',style:'font-size:12px'},u.name+' ',el('button',{type:'button',class:'icon-btn',style:'padding:0 3px;font-size:11px','aria-label':'Remove '+u.name,text:'✕',onclick:()=>{people.splice(i,1);drawP()}})))})};
  pick.onchange=()=>{if(pick.value&&!people.includes(pick.value)){people.push(pick.value);drawP()}pick.value=''};
  body.append(el('div',{class:'field'},el('label',{text:'People'}),pick,pl));
  if(items.length)body.append(el('div',{class:'field'},el('label',{text:'Links to (recipients sign in to open — files are never attached)'}),el('ul',{class:'small',style:'padding-left:18px'},...items.map(i=>el('li',{text:fileIcon(i)+' '+i.name})))));
  if(opts.publicUrl)body.append(el('div',{class:'field'},el('label',{text:'Public link'}),el('div',{class:'share-link',text:opts.publicUrl})));
  const pr=openDialog({title:'✉ Email',wide:true,submit:'Send',body,fields:[{name:'to',label:'Other e-mail addresses (comma-separated)',full:1,max:4000},{name:'subject',label:'Subject',required:true,full:1,max:200,value:opts.subject||(items.length===1?items[0].name:items.length?`${items.length} items from FileShareNow`:'')},{name:'message',label:'Message',type:'textarea',full:1,max:10000,value:opts.message||''}],
    onSubmit:async v=>{const to=splitEmails(v.to),bad=to.filter(x=>!emailOk(x));if(bad.length)throw new Error('Check these addresses: '+bad.join(', '));
      const gids=$$('#cmpGroups input:checked').map(i=>i.value);if(!to.length&&!gids.length&&!people.length)throw new Error('Choose a group or person, or enter an address.');
      const d=await api('mail.send',{to,groupIds:gids,userIds:people,subject:v.subject,message:v.message,ids:items.map(i=>i.id),publicUrl:opts.publicUrl||''});toast(`E-mail sent to ${d.count} recipient${d.count===1?'':'s'}.`)}});
  await pr}
/** Folder / workspace notification settings (drawer tab). */
async function tabNotify(b,it){const d=await api('notify.get',{id:it.id});const c=d.config,ed=d.canEdit;
  if(!d.mailReady)b.append(el('p',{class:'hint warn',text:can('manageSettings')?'E-mail is not set up yet. Configure the mail server in Administration → Email & notifications. Choices made here are saved and take effect once e-mail is on.':'E-mail is not set up yet. An Administrator must configure the mail server. Choices made here take effect once e-mail is on.'}));
  const en=el('input',{type:'checkbox',checked:c.enabled,disabled:!ed});
  b.append(el('label',{class:'check-row'},en,el('span',{},el('b',{text:'Send e-mail notifications for this '+(it.workspaceId&&!it.parentId?'workspace':'folder')+'. '}),`Covers everything inside it. Activity is grouped into one summary e-mail after ${Math.max(1,Math.round(d.batchSec/60))} minute(s) without new activity.`)));
  const gl=el('div');if(!d.groups.length)gl.append(el('p',{class:'tiny muted',text:'No notification groups exist yet.'+(can('manageNotifications')?' Create them in Administration → Email & notifications.':'')}));
  d.groups.forEach(g=>gl.append(el('label',{class:'check-row',style:'margin-bottom:4px'+(g.enabled?'':';opacity:.6')},el('input',{type:'checkbox',value:g.id,checked:c.groupIds.includes(g.id),disabled:!ed,class:'ngc'}),el('span',{},g.name+' ',el('span',{class:'tiny muted',text:`(${g.count}${g.enabled?'':', off'}${g.isDefault?', default':''})`})))));
  const extra=el('textarea',{class:'inp',rows:'3',maxlength:'20000',disabled:!ed,placeholder:'Additional addresses, one per line'});extra.value=c.extraEmails.join('\n');
  const evl=el('div');Object.entries(d.events).forEach(([k,l])=>evl.append(el('label',{class:'check-row',style:'margin-bottom:4px'},el('input',{type:'checkbox',value:k,checked:c.events.includes(k),disabled:!ed,class:'nev'}),el('span',{text:l}))));
  const m=el('div',{class:'msg'});
  b.append(el('div',{class:'panel'},el('h3',{text:'Notification groups'}),gl,el('div',{class:'field',style:'margin-top:8px'},el('label',{text:'Additional addresses for this folder only'}),extra)),el('div',{class:'panel'},el('h3',{text:'Send a notification when…'}),evl));
  if(ed)b.append(el('div',{class:'d-actions'},el('button',{class:'btn btn-primary btn-sm',onclick:async()=>{m.className='msg err';const ex=splitEmails(extra.value),bad=ex.filter(x=>!emailOk(x));if(bad.length){m.textContent='Check these addresses: '+bad.join(', ');return}
    try{await api('notify.save',{id:it.id,enabled:en.checked?1:0,groupIds:$$('.ngc:checked',b).map(i=>i.value),extraEmails:ex,events:$$('.nev:checked',b).map(i=>i.value)});toast('Notification settings saved.');refreshDrawer('notify')}catch(e){m.textContent=e.message}}},'Save notification settings'),
    can('sendEmail')?el('button',{class:'btn btn-sm',onclick:()=>composeEmail({items:[it]})},'✉ Email a link'):null),m);
  else b.append(el('p',{class:'tiny muted',text:'Only Managers of this folder can change its notifications.'}));
  b.append(el('div',{class:'panel'},el('h3',{text:`Who receives notifications (${d.recipientCount})`}),d.recipients.length?el('div',{class:'row',style:'gap:4px'},...d.recipients.map(e=>el('span',{class:'chip',style:'font-size:11.5px',text:e}))):el('p',{class:'tiny muted',text:c.enabled?(d.recipientCount?`${d.recipientCount} address(es).`:'Nobody yet — choose a group or add addresses.'):'Notifications are off for this folder.'}),
    d.pending?el('p',{class:'tiny muted',text:`${d.pending} update(s) waiting for the next summary e-mail.`}):null));
  if(d.log.length){const ul=el('ul',{class:'steps'});d.log.forEach(r=>ul.append(el('li',{},el('span',{class:'st '+(r.status==='sent'?'approved':'rejected'),text:r.status}),el('div',{},el('b',{class:'small',text:r.subject}),el('div',{class:'tiny muted',text:fmtWhen(r.ts)+' • '+r.to+(r.error?' • '+r.error:'')})))));b.append(el('div',{class:'panel'},el('h3',{text:'Recent e-mails'}),ul))}}
/** Administration → Email & notifications: mail server, notification groups, mail log. */
async function admMail(box){
  if(can('manageSettings')){let s;try{s=(await api('settings.get')).settings}catch(e){return oops(e)}
    const f=el('form',{class:'panel',autocomplete:'off'},el('h3',{text:'Mail server'}),el('p',{class:'hint',text:'Leave “SMTP server” blank to use the hosting account’s built-in mail (PHP mail(); on GatorHost/cPanel, create the From mailbox in cPanel → Email Accounts). For Microsoft 365 use smtp.office365.com, port 587, STARTTLS, with an account allowed to send as the From address.'}));
    const g=el('div',{class:'grid3'});f.append(g);const fld=(l,i,full)=>{g.append(el('div',{class:'field',style:full?'grid-column:1/-1':null},el('label',{text:l}),i));return i};
    const en=el('input',{type:'checkbox',checked:!!s.mailEnabled});g.append(el('label',{class:'check-row',style:'grid-column:1/-1'},en,el('span',{},el('b',{text:'Turn on e-mail and notifications'}))));
    const host=fld('SMTP server (blank = hosting mail)',el('input',{class:'inp',maxlength:'253',value:s.smtpHost||'',placeholder:'smtp.office365.com'}));
    const port=fld('Port',el('input',{class:'inp',type:'number',min:'1',max:'65535',value:String(s.smtpPort||587)}));
    const sec=fld('Encryption',el('select',{class:'inp'}));[['tls','STARTTLS (port 587)'],['ssl','SSL/TLS (port 465)'],['none','None (not recommended)']].forEach(([v,l])=>sec.add(new Option(l,v,false,v===s.smtpSecure)));
    const user=fld('SMTP user name',el('input',{class:'inp',maxlength:'254',value:s.smtpUser||'',autocomplete:'off'}));
    const pass=fld('SMTP password'+(s.smtpPassSet?' (saved — blank keeps it)':''),el('input',{class:'inp',type:'password',maxlength:'500',autocomplete:'new-password',placeholder:s.smtpPassSet?'••••••••':''}));
    const from=fld('From address *',el('input',{class:'inp',type:'email',maxlength:'254',value:s.mailFrom||'',placeholder:'fileshare@yourdomain.com'}));
    const fromN=fld('From name',el('input',{class:'inp',maxlength:'80',value:s.mailFromName||''}));
    const batch=fld('Group activity into one e-mail after (seconds)',el('input',{class:'inp',type:'number',min:'0',max:'3600',value:String(s.notifyBatchSec??120)}));
    const base=fld('Site address for links in e-mails (blank = detect)',el('input',{class:'inp',maxlength:'300',value:s.baseUrl||'',placeholder:location.origin+location.pathname}));
    const ver=el('input',{type:'checkbox',checked:s.smtpVerify!==false});g.append(el('label',{class:'check-row',style:'grid-column:1/-1'},ver,el('span',{text:'Verify the mail server’s TLS certificate (SC-8)'})));
    const un=el('input',{type:'checkbox',checked:!!s.emailUserNotices});g.append(el('label',{class:'check-row',style:'grid-column:1/-1'},un,el('span',{text:'Also e-mail personal notices (shared with you, tasks waiting, @mentions, workflow results) to each user’s profile address'})));
    const clr=el('input',{type:'checkbox'});if(s.smtpPassSet)g.append(el('label',{class:'check-row',style:'grid-column:1/-1'},clr,el('span',{text:'Remove the saved SMTP password'})));
    const m=el('div',{class:'msg'});const testTo=el('input',{class:'inp',type:'email',placeholder:'Send a test to…',value:ACTIVE.email||'',style:'max-width:260px'});
    f.append(el('div',{class:'row'},el('button',{type:'submit',class:'btn btn-primary btn-sm'},'Save mail settings'),testTo,el('button',{type:'button',class:'btn btn-sm',onclick:async()=>{m.className='msg';m.textContent='Sending…';try{await api('mail.test',{to:testTo.value});m.className='msg ok';m.textContent='Test e-mail sent to '+testTo.value+'. Check the inbox and the junk folder.'}catch(e){m.className='msg err';m.textContent=e.message}}},'Send test e-mail')),m,
      el('p',{class:'tiny muted',style:'margin-top:8px',text:'Recommended: add a cPanel cron job every 5 minutes so notifications go out even when nobody is using the site:'}),el('code',{class:'hash',style:'display:block;padding:8px;font-size:12px',text:`curl -s "${s.cronUrl}" >/dev/null`}));
    f.onsubmit=async e=>{e.preventDefault();m.className='msg err';if(en.checked&&!emailOk(from.value.trim())){m.textContent='Enter a valid From address.';return}
      const body={mailEnabled:en.checked?1:0,smtpHost:host.value.trim(),smtpPort:parseInt(port.value,10)||587,smtpSecure:sec.value,smtpUser:user.value.trim(),smtpVerify:ver.checked?1:0,emailUserNotices:un.checked?1:0,mailFrom:from.value.trim(),mailFromName:fromN.value.trim(),notifyBatchSec:parseInt(batch.value,10)||0,baseUrl:base.value.trim()};
      if(pass.value)body.smtpPass=pass.value;if(clr.checked)body.smtpPassClear=1;
      try{const d=await api('settings.save',body);settings.mailReady=!!(d.settings.mailEnabled&&emailOk(d.settings.mailFrom||''));settings.emailUserNotices=!!d.settings.emailUserNotices;pass.value='';m.className='msg ok';m.textContent='Mail settings saved and recorded in the audit log.'}catch(err){m.textContent=err.message}};
    box.append(f)}
  if(can('manageNotifications')){let d;try{d=await api('ngroups.list')}catch(e){return oops(e)}
    const gw=el('div',{class:'panel'},el('h3',{},el('span',{text:'Notification groups'}),el('button',{class:'btn btn-primary btn-sm',onclick:()=>editGroup(null)},'+ New group')),el('p',{class:'hint',text:'A notification group is a named list of e-mail addresses (a team, managers, a distribution list). Folders and workspaces choose which groups get their activity e-mails. Default groups are pre-selected when someone turns on notifications for a folder.'}));
    const t=el('table',{class:'list mini'},el('thead',{},el('tr',{},...['Group','Addresses','Default','Status','Updated',''].map(h=>el('th',{text:h})))));const tb=el('tbody');
    if(!d.groups.length)tb.append(el('tr',{},el('td',{colspan:'6',class:'muted',text:'No groups yet.'})));
    d.groups.forEach(g=>tb.append(el('tr',{},el('td',{},el('b',{text:g.name}),g.description?el('div',{class:'tiny muted',text:g.description}):null),el('td',{class:'small',style:'white-space:normal',text:g.emails.length?g.emails.slice(0,6).join(', ')+(g.emails.length>6?` … (+${g.emails.length-6})`:''):'—'}),el('td',{text:g.isDefault?'Yes':''}),el('td',{},el('span',{class:'pill '+(g.enabled?'ok':'bad'),text:g.enabled?'On':'Off'})),el('td',{class:'small',text:fmtWhen(g.updatedAt)+(g.updatedBy?' by '+g.updatedBy:'')}),
      el('td',{class:'row',style:'flex-wrap:nowrap'},el('button',{class:'btn btn-sm',onclick:()=>editGroup(g)},'Edit'),el('button',{class:'btn btn-sm',onclick:async()=>{try{await api('ngroups.duplicate',{id:g.id});toast('Group duplicated.');reloadView()}catch(e){oops(e)}}},'Duplicate'),
        el('button',{class:'btn btn-sm btn-danger',onclick:async()=>{if(!await confirmDanger('Delete notification group',`Delete “${g.name}”? Folders using it stop sending to its addresses.`))return;try{await api('ngroups.delete',{id:g.id});toast('Group deleted.');reloadView()}catch(e){oops(e)}}},'Delete')))));
    t.append(tb);gw.append(el('div',{class:'table-wrap'},t));box.append(gw);
    async function editGroup(g){const body=el('div');if(d.users.length){const pk=el('select',{class:'inp'});pk.add(new Option('Add a user’s e-mail…',''));d.users.forEach(u=>pk.add(new Option(`${u.name} <${u.email}>`,u.email)));pk.onchange=()=>{const ta=$('#dlg_emails');const l=splitEmails(ta.value);if(pk.value&&!l.includes(pk.value.toLowerCase())){l.push(pk.value);ta.value=l.join('\n')}pk.value=''};body.append(el('div',{class:'field'},pk))}
      await openDialog({title:g?'Edit notification group':'New notification group',wide:true,body,fields:[{name:'name',label:'Group name',required:true,full:1,max:100,value:g?g.name:''},{name:'description',label:'Description',full:1,max:300,value:g?g.description:''},{name:'emails',label:'E-mail addresses (one per line or comma-separated)',type:'textarea',full:1,max:30000,value:g?g.emails.join('\n'):''},
        {name:'isDefault',label:'Default group — pre-selected when notifications are turned on for a folder',type:'checkbox',value:g?g.isDefault:false},{name:'enabled',label:'Group is on (uncheck to pause e-mails to this group)',type:'checkbox',value:g?g.enabled:true}],
        onSubmit:async v=>{const l=splitEmails(v.emails),bad=l.filter(x=>!emailOk(x));if(bad.length)throw new Error('Check these addresses: '+bad.slice(0,5).join(', '));await api('ngroups.save',{id:g?g.id:'',name:v.name,description:v.description,emails:l,isDefault:v.isDefault?1:0,enabled:v.enabled?1:0});toast(g?'Group updated.':'Group created.');reloadView()}})}}
  if(can('viewAudit')){let L;try{L=await api('mail.log')}catch(e){return}
    const lw=el('div',{class:'panel'},el('h3',{},el('span',{text:'Mail log'}),el('span',{class:'row'},L.pending?el('span',{class:'tiny muted',text:L.pending+' update(s) queued'}):null,L.pending&&can('manageNotifications')?el('button',{class:'btn btn-sm',onclick:async()=>{try{const r=await api('mail.dispatchNow');toast(r.sent+' summary e-mail(s) sent.');reloadView()}catch(e){oops(e)}}},'Send queued now'):null)));
    const t=el('table',{class:'list mini'},el('thead',{},el('tr',{},...['Sent','Type','Item','Subject','Recipients','Status'].map(h=>el('th',{text:h})))));const tb=el('tbody');
    if(!L.rows.length)tb.append(el('tr',{},el('td',{colspan:'6',class:'muted',text:'Nothing sent yet.'})));
    L.rows.slice(0,150).forEach(r=>tb.append(el('tr',{},el('td',{class:'small',text:fmtWhen(r.ts)}),el('td',{text:{notify:'Notification',message:'Message',test:'Test'}[r.kind]||r.kind}),el('td',{class:'small',text:r.item}),el('td',{class:'small',text:r.subject}),el('td',{class:'small',style:'white-space:normal',text:r.to}),el('td',{},el('span',{class:'pill '+(r.status==='sent'?'ok':'bad'),text:r.status}),r.error?el('div',{class:'tiny muted',text:r.error}):null))));
    t.append(tb);lw.append(el('div',{class:'table-wrap audit-wrap'},t));box.append(lw)}}

/* ════════════ HEADER: notifications, assistant, user menu, help ════════════ */
async function showNotifications(){let d;try{d=await api('notifications.list')}catch(e){return oops(e)}$('#notifCount').hidden=true;
  const list=el('div',{class:'notif-list'});if(!d.items.length)list.append(el('p',{class:'muted',text:'No notifications.'}));
  d.items.forEach(n=>list.append(el('div',{class:'ni'+(n.seen?'':' new'),onclick:()=>followLink(n.link)},el('div',{text:n.text}),el('div',{class:'tiny muted',text:fmtRel(n.ts)}))));
  openDialog({title:'Notifications',body:list,submit:'',cancel:'Close'})}
function showAssistant(){const q=el('input',{class:'inp',placeholder:'e.g., What is the contract ceiling value?',maxlength:'300','aria-label':'Question'});const out=el('div');
  const scope=el('select',{class:'inp',style:'width:auto','aria-label':'Where to look'});scope.add(new Option('All documents I can access',''));if(curFolder&&curFolder.id&&['folder'].includes(route.view))scope.add(new Option('This folder only',curFolder.id,true,true));
  const body=el('div',{},el('p',{class:'hint',text:'Ask a question in plain language. The assistant finds the most relevant passages across your documents (Word, Excel, PowerPoint, text-based PDF, text). It runs on this server — nothing is sent to an outside AI service.'}),
    el('form',{class:'row',style:'flex-wrap:nowrap',onsubmit:async e=>{e.preventDefault();await askInto(out,q.value,scope.value)}},q,scope,el('button',{class:'btn btn-primary',type:'submit'},'Ask')),out);
  openDialog({title:'✨ Content assistant',wide:true,body,submit:'',cancel:'Close'})}
function showUserMenu(e){showMenu(e.currentTarget,[{icon:'👤',label:'My account',act:()=>go('admin/account')},can('viewAudit')||can('manageUsers')?{icon:'🛡️',label:'Administration',act:()=>go('admin/overview')}:null,'-',{icon:'🔒',label:'Lock now',act:()=>lockNow('manual')},{icon:'↪',label:'Sign out',act:signOut}])}
function showHelp(){const ul=(...li)=>el('ul',{style:'padding-left:18px;font-size:13.5px;line-height:1.6'},...li.map(x=>el('li',{text:x})));
  openDialog({title:'How to use FileShareNow',wide:true,submit:'',cancel:'Close',body:el('div',{},
    el('h4',{text:'Content'}),ul('My Files is your personal space. Upload with the Upload button or by dragging files onto the page — drag a whole folder (or use Upload folder) to upload it with all its subfolders; every file is encrypted at rest and fingerprinted (SHA-256).','Click a file to open its Details: preview, properties, sharing, versions, comments, workflow, assistant, and activity.','Uploading a file with the same name, or using “New version”, keeps the earlier versions; restore any of them from Versions.','Create .md, .txt, or .csv documents and edit them in the browser with “New document”.','Deleted items go to the Recycle bin and can be restored until the retention period ends.'),
    el('h4',{text:'Business workspaces'}),ul('A workspace groups content, people, and tasks for a project, contract, opportunity, case, employee file, proposal, or course. Pick a business scenario and the folder structure is created for you.','A Course / School Assignments workspace adds an assignment tracker (📚 Assignments on the workspace banner): due dates, status, points, weights, a running grade, overdue alerts, and CSV export. Upcoming and overdue work also appears on the Dashboard.','An Ebook / Paper Book Project workspace adds a book plan (📖 Book plan on the banner): chapters with status and word counts (counted from the linked manuscript file), progress toward the word target and estimated page count, and a production checklist for ebook and print — editing, cover, formatting, ISBN, upload, and launch.','A Certifications & Licenses workspace adds a credentials tracker (🪪 Credentials on the banner): holder, issuer, credential number (encrypted; Viewers see only the last 4 characters), issue and expiration dates, continuing-education credits, renewal fees, verification links, and the certificate file. Workspace members get a reminder (in the app, and by e-mail when it is set up) when a credential enters its renewal window and again if it expires.','Workspace members are managed from the workspace banner (👥 Members). Managers can delete a workspace from its banner or the ⋯ menu on the Workspaces page; it goes to the recycle bin, and restoring it brings the workspace back with its members and assignments.'),
    el('h4',{text:'Sharing'}),ul('Share with people as Viewer, Commenter, Editor, or Manager. Folder sharing applies to everything inside.','“Get link” creates a public link for people outside the system, with optional password, expiration date, view-only mode, and download limit. Every view and download is logged.','Confidential items need a password on public links. Restricted items cannot have public links.'),
    el('h4',{text:'Workflows and signatures'}),ul('Start an approval, review, or digital-signature workflow on any document. People act in order from Tasks & Workflows.','Signing requires typing your full name and re-entering your password; the signature is bound to the document fingerprint and recorded in the audit log.'),
    el('h4',{text:'E-mail and notifications'}),ul('✉ Email sends links to selected items (never attachments) to people, notification groups, or any address; recipients sign in to open them. “Email this link” sends a public link.','On a folder or workspace, 🔔 Notifications chooses which notification groups and addresses get a summary e-mail, and for which activity (uploads, edits, deletions, comments, sharing, public-link downloads, workflows, governance changes). Activity is grouped into one e-mail.','Personal notices — items shared with you, tasks waiting for you, @mentions — are also e-mailed to the address on your profile.','Administrators set up the mail server and notification groups in Administration → Email & notifications.'),
    el('h4',{text:'Demo mode'}),ul('In demo mode, people sign in by picking their name — no password, MFA, or lockout. Administrators can add users without a password, or add one sample user per role. Use sample data only, and set real passwords before turning demo mode off.'),
    el('h4',{text:'Governance'}),ul('Classify items Public, Internal, Confidential, or Restricted. Documents containing SSNs or payment card numbers are classified Restricted automatically.','Retention dates prevent deletion before a date. Administrators and Content Managers can place legal holds that block changes and deletion.'),
    el('h4',{text:'Security'}),ul('Strong passwords plus an authenticator-app code, lockout after repeated failures, a '+settings.timeoutMin+'-minute inactivity lock, and session termination.','Role-based access enforced on the server, CSRF protection, strict Content-Security-Policy, and a tamper-evident (hash-chained) audit log.'),
    el('p',{class:'tiny muted',style:'margin-top:10px',text:'FileShareNow v1.5 • Designed and developed by John H. Hinson III, PhD • Feature model inspired by OpenText Core Content Management; not affiliated with OpenText.'}))})}

/* ════════════ START ════════════ */
function applyChrome(){$('#chipAvatar').textContent=initials(ACTIVE.name);$('#chipName').textContent=ACTIVE.name;$('#chipRole').textContent=ROLES[ACTIVE.role]||ACTIVE.role;$('#navAdmin').hidden=!(can('viewAudit')||can('manageUsers'))}
function enterApp(){applyChrome();$('#lockScreen').hidden=true;$('#appShell').hidden=false;lastTouch=Date.now();
  if(!started){started=true;if(previousLogin)toast('Welcome, '+ACTIVE.name.split(' ')[0]+'. Previous sign-in: '+fmtWhen(previousLogin))}
  navigate();startPing()}
function init(){
  wireAuth();
  $('#searchForm').onsubmit=e=>{e.preventDefault();const q=$('#searchBox').value.trim();if(q.length<2)return toast('Enter at least 2 characters.','warning');go(`search?q=${encodeURIComponent(q)}&c=${$('#searchContent').checked?1:0}`)};
  $('#notifBtn').onclick=showNotifications;$('#assistBtn').onclick=showAssistant;$('#userBtn').onclick=showUserMenu;$('#helpBtn').onclick=showHelp;
  $('#drawerClose').onclick=closeDrawer;$('#stayBtn').onclick=()=>{lastTouch=0;touch();ping()};
  $('#fileInput').onchange=e=>{if(e.target.files.length)uploadFiles(e.target.files);e.target.value=''};
  $('#folderInput').onchange=e=>{const fs=[...e.target.files];e.target.value='';if(!fs.length)return;
    uploadTree(fs.map(f=>({file:f,dir:(f.webkitRelativePath||f.name).split('/').slice(0,-1).join('/')})),[])};
  $('#dlg').addEventListener('mousedown',e=>{if(e.target.id==='dlg')closeDlg()});
  document.addEventListener('click',e=>{if(menuEl&&!menuEl.contains(e.target))closeMenu()});
  document.addEventListener('keydown',e=>{if(e.key==='Escape'){if(menuEl)closeMenu();else if($('#dlg').classList.contains('active'))closeDlg();else closeDrawer()}
    if(e.key==='Delete'&&sel.size&&!['INPUT','TEXTAREA','SELECT'].includes(document.activeElement.tagName)&&['files','folder'].includes(route.view))deleteSel()});
  window.addEventListener('dragover',e=>e.preventDefault());window.addEventListener('drop',e=>e.preventDefault());
  window.addEventListener('hashchange',()=>{closeDrawer();navigate()});
  document.addEventListener('visibilitychange',()=>{if(!document.hidden&&ACTIVE)ping()});
  api('auth.status',{},{raw:true}).then(applyStatus).catch(e=>{showPanel('loadingPanel');$('#loadingPanel').textContent='Unable to reach the server: '+e.message});
}
init();
})();
