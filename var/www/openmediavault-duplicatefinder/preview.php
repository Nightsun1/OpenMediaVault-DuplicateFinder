<?php
/**
 * Lightweight, secure file preview & HTTP Range streamer for OMV Duplicate Finder (v1.6.0).
 * Copyright (C) 2026 Armando Novara — License: GNU GPLv3+
 */
require_once("openmediavault/env.inc");
require_once("openmediavault/globals.inc");
require_once("openmediavault/functions.inc");
require_once("openmediavault/autoloader.inc");

$token = trim((string)($_SERVER['HTTP_X_DF_TOKEN'] ?? ($_COOKIE['omv_df_token'] ?? ($_GET['token'] ?? ''))));
$jobId = trim((string)($_GET['job_id'] ?? ''));
$targetPath = (string)($_GET['path'] ?? '');
$mode = (string)($_GET['mode'] ?? 'media'); // media | text | download | probe

$adminContext = ['username' => 'admin', 'role' => OMV_ROLE_ADMINISTRATOR];
$rpcMode = \OMV\Rpc\Rpc::MODE_REMOTE;

function sendJsonError($code, $msg) {
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['error' => $msg], JSON_UNESCAPED_UNICODE);
    exit;
}

try {
    $auth = \OMV\Rpc\Rpc::call('DuplicateFinder', 'authStatus', ['token' => $token], $adminContext, $rpcMode);
    if (empty($auth['authenticated'])) {
        sendJsonError(401, 'Autenticazione richiesta.');
    }
    if (!empty($auth['must_change_password'])) {
        sendJsonError(403, 'Cambio password obbligatorio prima di accedere alle anteprime.');
    }

    $info = \OMV\Rpc\Rpc::call('DuplicateFinder', 'validatePreviewPath', [
        'job_id' => $jobId,
        'path' => $targetPath,
    ], $adminContext, $rpcMode);
} catch (\Throwable $e) {
    sendJsonError(403, $e->getMessage());
}

$realPath = $info['path'];
$fileName = $info['name'] ?: basename($realPath);
$fileSize = (int)$info['size'];

if (!is_file($realPath) || !is_readable($realPath)) {
    sendJsonError(403, 'Permessi insufficienti per leggere il file dal server web (utente openmediavault-webgui).');
}

if ($mode === 'probe') {
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode(['ok' => true, 'readable' => true, 'size' => $fileSize], JSON_UNESCAPED_UNICODE);
    exit;
}

// Text preview mode: return first 256 KiB as JSON
if ($mode === 'text') {
    $maxBytes = 262144;
    $fh = @fopen($realPath, 'rb');
    if (!$fh) {
        sendJsonError(403, 'Impossibile aprire il file in lettura.');
    }
    $chunk = fread($fh, $maxBytes);
    fclose($fh);
    if ($chunk === false) {
        $chunk = '';
    }
    $text = mb_convert_encoding($chunk, 'UTF-8', 'UTF-8, ISO-8859-1, Windows-1252');
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode([
        'name' => $fileName,
        'size' => $fileSize,
        'truncated' => $fileSize > $maxBytes,
        'preview_bytes' => strlen($chunk),
        'text' => $text,
    ], JSON_UNESCAPED_UNICODE);
    exit;
}

$ext = strtolower(pathinfo($fileName, PATHINFO_EXTENSION));
$mimeMap = [
    'jpg' => 'image/jpeg', 'jpeg' => 'image/jpeg', 'png' => 'image/png',
    'gif' => 'image/gif', 'webp' => 'image/webp', 'bmp' => 'image/bmp',
    'avif' => 'image/avif', 'ico' => 'image/x-icon', 'svg' => 'image/svg+xml',
    'mp4' => 'video/mp4', 'm4v' => 'video/mp4', 'webm' => 'video/webm',
    'ogv' => 'video/ogg', 'mov' => 'video/quicktime', 'mkv' => 'video/x-matroska',
    'avi' => 'video/x-msvideo',
    'mp3' => 'audio/mpeg', 'ogg' => 'audio/ogg', 'wav' => 'audio/wav',
    'flac' => 'audio/flac', 'm4a' => 'audio/mp4', 'aac' => 'audio/aac',
    'pdf' => 'application/pdf',
];
$mime = $mimeMap[$ext] ?? 'application/octet-stream';
if ($mime === 'application/octet-stream' && function_exists('mime_content_type')) {
    $detected = @mime_content_type($realPath);
    if (is_string($detected) && $detected !== '') {
        $mime = $detected;
    }
}

header('X-Content-Type-Options: nosniff');
if (in_array($ext, ['svg', 'html', 'htm', 'xhtml', 'xml'], true)) {
    header('Content-Security-Policy: sandbox');
}
header('Accept-Ranges: bytes');
header('Cache-Control: private, max-age=60');

if ($mode === 'download') {
    header('Content-Type: ' . $mime);
    header('Content-Disposition: attachment; filename="' . str_replace('"', '', $fileName) . '"');
} else {
    header('Content-Type: ' . $mime);
    header('Content-Disposition: inline; filename="' . str_replace('"', '', $fileName) . '"');
}

$start = 0;
$end = max(0, $fileSize - 1);
$isRange = false;

if ($fileSize > 0 && !empty($_SERVER['HTTP_RANGE']) && preg_match('/bytes=(\d*)-(\d*)/i', $_SERVER['HTTP_RANGE'], $m)) {
    $isRange = true;
    if ($m[1] !== '') {
        $start = (int)$m[1];
    }
    if ($m[2] !== '') {
        $end = min($fileSize - 1, (int)$m[2]);
    }
    if ($m[1] === '' && $m[2] !== '') {
        $suffix = (int)$m[2];
        $start = max(0, $fileSize - $suffix);
        $end = $fileSize - 1;
    }
    if ($start > $end || $start >= $fileSize) {
        http_response_code(416);
        header("Content-Range: bytes */{$fileSize}");
        exit;
    }
    http_response_code(206);
    header("Content-Range: bytes {$start}-{$end}/{$fileSize}");
}

$length = $fileSize > 0 ? ($end - $start + 1) : 0;
header('Content-Length: ' . $length);

if ($length === 0 || $_SERVER['REQUEST_METHOD'] === 'HEAD') {
    exit;
}

$fh = @fopen($realPath, 'rb');
if (!$fh) {
    exit;
}
if ($start > 0) {
    fseek($fh, $start);
}

$remaining = $length;
$bufSize = 65536;
while ($remaining > 0 && !feof($fh) && connection_status() === CONNECTION_NORMAL) {
    $readLen = min($bufSize, $remaining);
    $buf = fread($fh, $readLen);
    if ($buf === false || $buf === '') {
        break;
    }
    echo $buf;
    flush();
    $remaining -= strlen($buf);
}
fclose($fh);
