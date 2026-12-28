<?php
/**
 * Export scan & deletion history as a downloadable UTF-8 text file (v1.3.0).
 * Copyright (C) 2026 Armando Novara — License: GNU GPLv3+
 *
 * Runs behind OMV PHP-FPM and verifies an active OMV authenticated session.
 */
require_once("openmediavault/env.inc");
require_once("openmediavault/globals.inc");
require_once("openmediavault/functions.inc");
require_once("openmediavault/autoloader.inc");

$session = &\OMV\Session::getInstance();
$session->start();
if (!$session->isAuthenticated()) {
    http_response_code(401);
    header('Content-Type: text/plain; charset=utf-8');
    echo "Sessione OpenMediaVault non autenticata. Effettua prima il login.";
    exit;
}

$cmd = ['/usr/bin/omv-duplicatefinder', 'export-history'];
$descriptors = [
    0 => ['pipe', 'r'],
    1 => ['pipe', 'w'],
    2 => ['pipe', 'w'],
];
$proc = proc_open($cmd, $descriptors, $pipes);
if (!is_resource($proc)) {
    http_response_code(500);
    header('Content-Type: text/plain; charset=utf-8');
    echo "Impossibile avviare il motore Duplicate Finder.";
    exit;
}
fclose($pipes[0]);
$stdout = stream_get_contents($pipes[1]);
fclose($pipes[1]);
$stderr = stream_get_contents($pipes[2]);
fclose($pipes[2]);
$code = proc_close($proc);

if ($code !== 0) {
    http_response_code(500);
    header('Content-Type: text/plain; charset=utf-8');
    echo "Errore esportazione cronologia: " . $stderr;
    exit;
}

$data = json_decode($stdout, true);
$filename = $data['filename'] ?? 'omv-duplicatefinder-cronologia.txt';
$content = $data['content'] ?? '';

header('Content-Type: text/plain; charset=utf-8');
header('Content-Disposition: attachment; filename="' . basename($filename) . '"');
header('Content-Length: ' . strlen($content));
header('Cache-Control: no-store');
echo $content;
