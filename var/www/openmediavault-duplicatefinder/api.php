<?php
/**
 * Dedicated API bridge for OpenMediaVault Duplicate Finder Web UI (v1.3.0).
 * Copyright (C) 2026 Armando Novara — License: GNU GPLv3+
 *
 * Enforces DuplicateFinder user/password authentication & first-login
 * forced password change, then delegates authorized calls to omv-engined.
 */
require_once("openmediavault/env.inc");
require_once("openmediavault/globals.inc");
require_once("openmediavault/functions.inc");
require_once("openmediavault/autoloader.inc");

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['response' => null, 'error' => ['code' => 405, 'message' => 'Method Not Allowed']]);
    exit;
}

$raw = file_get_contents('php://input');
$req = json_decode($raw ?: '{}', true);
if (!is_array($req) || empty($req['method'])) {
    http_response_code(400);
    echo json_encode(['response' => null, 'error' => ['code' => 400, 'message' => 'Richiesta JSON non valida.']]);
    exit;
}

$service = (string)($req['service'] ?? 'DuplicateFinder');
$method = (string)$req['method'];
$params = is_array($req['params'] ?? null) ? $req['params'] : [];
$token = trim((string)($_SERVER['HTTP_X_DF_TOKEN'] ?? ''));

$allowedMethods = [
    'authStatus',
    'authLogin',
    'authChangePassword',
    'authLogout',
    'getSettings',
    'getAlgorithms',
    'listDirectories',
    'getSharedFolders',
    'startScan',
    'getStatus',
    'pauseScan',
    'resumeScan',
    'cancelScan',
    'getResults',
    'getHistory',
    'clearAllHistory',
    'exportHistory',
    'getNotifications',
    'dismissNotification',
    'deleteFiles',
    'clearJob',
];

if ($service !== 'DuplicateFinder' || !in_array($method, $allowedMethods, true)) {
    http_response_code(403);
    echo json_encode(['response' => null, 'error' => ['code' => 403, 'message' => 'Metodo non consentito.']]);
    exit;
}

$adminContext = ['username' => 'admin', 'role' => OMV_ROLE_ADMINISTRATOR];
$rpcMode = \OMV\Rpc\Rpc::MODE_REMOTE;

try {
    if ($method === 'authStatus') {
        $resp = \OMV\Rpc\Rpc::call('DuplicateFinder', 'authStatus', ['token' => $token], $adminContext, $rpcMode);
        if (!empty($resp['authenticated']) && $token !== '' && empty($_COOKIE['omv_df_token'])) {
            setcookie('omv_df_token', $token, [
                'expires' => time() + 86400,
                'path' => '/',
                'httponly' => true,
                'samesite' => 'Strict',
            ]);
        }
        echo json_encode(['response' => $resp, 'error' => null], JSON_UNESCAPED_UNICODE);
        exit;
    }

    if ($method === 'authLogin') {
        $resp = \OMV\Rpc\Rpc::call('DuplicateFinder', 'authLogin', $params, $adminContext, $rpcMode);
        if (!empty($resp['token'])) {
            setcookie('omv_df_token', $resp['token'], [
                'expires' => time() + 86400,
                'path' => '/',
                'httponly' => true,
                'samesite' => 'Strict',
            ]);
        }
        echo json_encode(['response' => $resp, 'error' => null], JSON_UNESCAPED_UNICODE);
        exit;
    }

    // All other methods require a valid session token
    $auth = \OMV\Rpc\Rpc::call('DuplicateFinder', 'authStatus', ['token' => $token], $adminContext, $rpcMode);
    if (empty($auth['authenticated'])) {
        http_response_code(401);
        echo json_encode(['response' => null, 'error' => ['code' => 401, 'message' => 'Autenticazione richiesta.']]);
        exit;
    }

    if ($method === 'authChangePassword') {
        $params['token'] = $token;
        $resp = \OMV\Rpc\Rpc::call('DuplicateFinder', 'authChangePassword', $params, $adminContext, $rpcMode);
        echo json_encode(['response' => $resp, 'error' => null], JSON_UNESCAPED_UNICODE);
        exit;
    }

    if ($method === 'authLogout') {
        $resp = \OMV\Rpc\Rpc::call('DuplicateFinder', 'authLogout', ['token' => $token], $adminContext, $rpcMode);
        setcookie('omv_df_token', '', [
            'expires' => time() - 3600,
            'path' => '/',
            'httponly' => true,
            'samesite' => 'Strict',
        ]);
        echo json_encode(['response' => $resp, 'error' => null], JSON_UNESCAPED_UNICODE);
        exit;
    }

    // Block access to app endpoints until default password has been changed
    if (!empty($auth['must_change_password'])) {
        http_response_code(403);
        echo json_encode([
            'response' => null,
            'error' => [
                'code' => 4031,
                'message' => 'PASSWORD_CHANGE_REQUIRED: Al primo accesso è obbligatorio cambiare la password predefinita.',
            ],
        ], JSON_UNESCAPED_UNICODE);
        exit;
    }

    $resp = \OMV\Rpc\Rpc::call('DuplicateFinder', $method, $params, $adminContext, $rpcMode);
    echo json_encode(['response' => $resp, 'error' => null], JSON_UNESCAPED_UNICODE);
} catch (\Throwable $e) {
    $msg = $e->getMessage();
    $code = stripos($msg, 'Credenziali non valide') !== false ? 401 : 500;
    http_response_code($code);
    echo json_encode(['response' => null, 'error' => ['code' => $code, 'message' => $msg]], JSON_UNESCAPED_UNICODE);
}
