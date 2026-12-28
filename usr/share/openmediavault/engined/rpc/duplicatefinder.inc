<?php
/**
 * OpenMediaVault Duplicate Finder - RPC Service (v1.6.0)
 *
 * Copyright (C) 2026 Armando Novara
 * License: GNU General Public License v3.0 or later (GPL-3.0-or-later)
 *
 * Exposes the DuplicateFinder RPC service to OpenMediaVault Workbench
 * and the integrated web UI under /duplicatefinder/.
 */

class OMVRpcServiceDuplicateFinder extends \OMV\Rpc\ServiceAbstract {

    private $engineCmd = '/usr/bin/omv-duplicatefinder';
    private $stateDir = '/var/lib/openmediavault-duplicatefinder';
    private $nginxPortConf = '/etc/nginx/conf.d/openmediavault-duplicatefinder-port.conf';

    /**
     * Get the RPC service name.
     */
    public function getName() {
        return 'DuplicateFinder';
    }

    /**
     * Initialize and register RPC methods.
     */
    public function initialize() {
        $this->registerMethod('getSettings');
        $this->registerMethod('setSettings');
        $this->registerMethod('getStatusForm');
        $this->registerMethod('getSslCertificates');
        $this->registerMethod('authStatus');
        $this->registerMethod('authLogin');
        $this->registerMethod('authChangePassword');
        $this->registerMethod('authLogout');
        $this->registerMethod('authResetDefault');
        $this->registerMethod('getAlgorithms');
        $this->registerMethod('listDirectories');
        $this->registerMethod('getSharedFolders');
        $this->registerMethod('startScan');
        $this->registerMethod('getStatus');
        $this->registerMethod('getStatusText');
        $this->registerMethod('pauseScan');
        $this->registerMethod('resumeScan');
        $this->registerMethod('cancelScan');
        $this->registerMethod('getResults');
        $this->registerMethod('getHistory');
        $this->registerMethod('getHistoryList');
        $this->registerMethod('clearAllHistory');
        $this->registerMethod('exportHistory');
        $this->registerMethod('downloadHistory');
        $this->registerMethod('downloadHistoryWithDuplicates');
        $this->registerMethod('getNotifications');
        $this->registerMethod('dismissNotification');
        $this->registerMethod('deleteFiles');
        $this->registerMethod('clearJob');
        $this->registerMethod('validatePreviewPath');
    }

    /**
     * Execute the Python duplicate scanner engine with optional JSON stdin.
     *
     * @param array $args CLI arguments (without binary path).
     * @param array|null $stdinData Optional associative array passed via stdin JSON.
     * @return array Decoded JSON response.
     * @throws \OMV\ExecException
     */
    private function runEngine(array $args, $stdinData = null) {
        $cmd = array_merge([$this->engineCmd], $args);
        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];
        $proc = proc_open($cmd, $descriptors, $pipes);
        if (!is_resource($proc)) {
            throw new \OMV\Exception(
                'Impossibile avviare il motore Duplicate Finder.'
            );
        }

        if ($stdinData !== null) {
            fwrite($pipes[0], json_encode($stdinData, JSON_UNESCAPED_UNICODE));
        }
        fclose($pipes[0]);

        $stdout = stream_get_contents($pipes[1]);
        fclose($pipes[1]);

        $stderr = stream_get_contents($pipes[2]);
        fclose($pipes[2]);

        $exitCode = proc_close($proc);
        if ($exitCode !== 0) {
            $errMsg = trim($stderr);
            $decoded = json_decode($errMsg, true);
            if (is_array($decoded) && isset($decoded['error'])) {
                throw new \OMV\Exception($decoded['error']);
            }
            throw new \OMV\Exception(
                sprintf('Errore motore Duplicate Finder (exit %d): %s', $exitCode, $errMsg)
            );
        }

        $data = json_decode($stdout, true);
        if (!is_array($data)) {
            throw new \OMV\Exception('Risposta JSON non valida dal motore Duplicate Finder.');
        }
        return $data;
    }

    /**
     * Helper to collect OMV Shared Folders & Mount Points as quick shortcuts.
     */
    private function collectOmvLocations() {
        $locations = [];
        try {
            $db = \OMV\Config\Database::getInstance();

            // Shared folders
            $sfs = $db->get('conf.system.sharedfolder');
            foreach ($sfs as $sf) {
                $uuid = $sf->get('uuid');
                $name = $sf->get('name');
                try {
                    $path = \OMV\Rpc\Rpc::call(
                        'ShareMgmt',
                        'getPath',
                        ['uuid' => $uuid],
                        $this->getAdminContext()
                    );
                    if (is_string($path) && is_dir($path)) {
                        $locations[] = [
                            'type' => 'sharedfolder',
                            'label' => $name,
                            'path' => $path,
                            'description' => sprintf('Cartella condivisa: %s', $name),
                        ];
                    }
                } catch (\Throwable $e) {
                    // Ignore unresolvable shared folders
                }
            }

            // Mounted filesystems
            $mnts = $db->get('conf.system.filesystem.mountpoint');
            foreach ($mnts as $mnt) {
                $dir = $mnt->get('dir');
                if (is_string($dir) && is_dir($dir) && $dir !== '/') {
                    $comment = $mnt->get('comment');
                    $locations[] = [
                        'type' => 'mountpoint',
                        'label' => $comment ? $comment : basename($dir),
                        'path' => $dir,
                        'description' => sprintf('Punto di montaggio: %s', $dir),
                    ];
                }
            }
        } catch (\Throwable $e) {
            // Safe fallback if confdb queries fail
        }
        return $locations;
    }

    /**
     * Read plugin settings from settings.json with safe defaults.
     */
    private function loadSettings() {
        $defaults = [
            'enable' => true,
            'port' => 8089,
            'sslcertificateref' => '',
        ];
        $path = $this->stateDir . '/settings.json';
        if (!file_exists($path)) {
            return $defaults;
        }
        $raw = file_get_contents($path);
        $data = json_decode($raw, true);
        if (!is_array($data)) {
            return $defaults;
        }
        return [
            'enable' => isset($data['enable']) ? (bool)$data['enable'] : true,
            'port' => isset($data['port']) ? (int)$data['port'] : 8089,
            'sslcertificateref' => isset($data['sslcertificateref']) ? (string)$data['sslcertificateref'] : '',
        ];
    }

    /**
     * Detect OMV's PHP-FPM Unix socket path across OMV 6/7/8.
     */
    private function detectPhpFpmSocket() {
        $candidates = glob('/run/php/*openmediavault-webgui*.sock');
        if (!empty($candidates) && is_string($candidates[0])) {
            return $candidates[0];
        }
        $fallback = glob('/var/run/php/*openmediavault-webgui*.sock');
        if (!empty($fallback) && is_string($fallback[0])) {
            return $fallback[0];
        }
        return '/run/php/php-fpm-openmediavault-webgui.sock';
    }

    /**
     * Build and apply Nginx virtual server configuration for the configured port & SSL cert.
     */
    private function applyNginxConfig(array $settings) {
        $enabled = !empty($settings['enable']);
        $port = (int)($settings['port'] ?? 8089);
        $certRef = trim((string)($settings['sslcertificateref'] ?? ''));

        $prevConf = file_exists($this->nginxPortConf) ? file_get_contents($this->nginxPortConf) : null;

        if (!$enabled) {
            $conf = "# OpenMediaVault Duplicate Finder dedicated port disabled by user.\n";
        } else {
            $sock = $this->detectPhpFpmSocket();
            $sslLines = '';
            $listenSuffix = '';
            if ($certRef !== '') {
                if (!preg_match('/^[a-f0-9-]+$/i', $certRef)) {
                    throw new \OMV\Exception('Riferimento certificato SSL non valido.');
                }
                $crt = sprintf('/etc/ssl/certs/openmediavault-%s.crt', $certRef);
                $key = sprintf('/etc/ssl/private/openmediavault-%s.key', $certRef);
                if (!file_exists($crt) || !file_exists($key)) {
                    throw new \OMV\Exception(
                        sprintf('Certificato SSL non trovato su disco (%s).', $crt)
                    );
                }
                $listenSuffix = ' ssl';
                $sslLines = sprintf(
                    "    ssl_certificate %s;\n    ssl_certificate_key %s;\n    ssl_protocols TLSv1.2 TLSv1.3;\n",
                    $crt,
                    $key
                );
            }

            $conf = "# OpenMediaVault Duplicate Finder - Dedicated Port Server\n"
                . "server {\n"
                . "    listen {$port}{$listenSuffix};\n"
                . "    listen [::]:{$port}{$listenSuffix};\n"
                . $sslLines
                . "    server_name _;\n\n"
                . "    root /var/www/openmediavault-duplicatefinder;\n"
                . "    index index.html;\n\n"
                . "    add_header X-Content-Type-Options \"nosniff\" always;\n"
                . "    add_header X-Frame-Options \"SAMEORIGIN\" always;\n"
                . "    add_header Referrer-Policy \"same-origin\" always;\n\n"
                . "    location = /duplicatefinder {\n"
                . "        return 301 /;\n"
                . "    }\n\n"
                . "    location ^~ /duplicatefinder/ {\n"
                . "        alias /var/www/openmediavault-duplicatefinder/;\n"
                . "        index index.html;\n"
                . "        try_files \$uri \$uri/ =404;\n"
                . "    }\n\n"
                . "    location = /api.php {\n"
                . "        include fastcgi_params;\n"
                . "        fastcgi_param SCRIPT_FILENAME /var/www/openmediavault-duplicatefinder/api.php;\n"
                . "        fastcgi_read_timeout 90s;\n"
                . "        fastcgi_pass unix:{$sock};\n"
                . "    }\n\n"
                . "    location = /duplicatefinder/api.php {\n"
                . "        include fastcgi_params;\n"
                . "        fastcgi_param SCRIPT_FILENAME /var/www/openmediavault-duplicatefinder/api.php;\n"
                . "        fastcgi_read_timeout 90s;\n"
                . "        fastcgi_pass unix:{$sock};\n"
                . "    }\n\n"
                . "    location = /export.php {\n"
                . "        include fastcgi_params;\n"
                . "        fastcgi_param SCRIPT_FILENAME /var/www/openmediavault-duplicatefinder/export.php;\n"
                . "        fastcgi_pass unix:{$sock};\n"
                . "    }\n\n"
                . "    location = /duplicatefinder/export.php {\n"
                . "        include fastcgi_params;\n"
                . "        fastcgi_param SCRIPT_FILENAME /var/www/openmediavault-duplicatefinder/export.php;\n"
                . "        fastcgi_pass unix:{$sock};\n"
                . "    }\n\n"
                . "    location = /preview.php {\n"
                . "        include fastcgi_params;\n"
                . "        fastcgi_param SCRIPT_FILENAME /var/www/openmediavault-duplicatefinder/preview.php;\n"
                . "        fastcgi_buffering off;\n"
                . "        fastcgi_read_timeout 180s;\n"
                . "        fastcgi_pass unix:{$sock};\n"
                . "    }\n\n"
                . "    location = /duplicatefinder/preview.php {\n"
                . "        include fastcgi_params;\n"
                . "        fastcgi_param SCRIPT_FILENAME /var/www/openmediavault-duplicatefinder/preview.php;\n"
                . "        fastcgi_buffering off;\n"
                . "        fastcgi_read_timeout 180s;\n"
                . "        fastcgi_pass unix:{$sock};\n"
                . "    }\n\n"
                . "    location = /rpc.php {\n"
                . "        include fastcgi_params;\n"
                . "        fastcgi_param SCRIPT_FILENAME /var/www/openmediavault/rpc.php;\n"
                . "        fastcgi_read_timeout 90s;\n"
                . "        fastcgi_pass unix:{$sock};\n"
                . "    }\n\n"
                . "    location / {\n"
                . "        try_files \$uri \$uri/ /index.html;\n"
                . "    }\n"
                . "}\n";
        }

        if (@file_put_contents($this->nginxPortConf, $conf) === false) {
            throw new \OMV\Exception('Impossibile scrivere la configurazione Nginx per la porta selezionata.');
        }

        exec('nginx -t 2>&1', $out, $ret);
        if ($ret !== 0) {
            if ($prevConf === null) {
                @unlink($this->nginxPortConf);
            } else {
                @file_put_contents($this->nginxPortConf, $prevConf);
            }
            throw new \OMV\Exception(
                'Configurazione Nginx non valida (porta già in uso o certificato non valido): ' . implode(' ', $out)
            );
        }

        exec('systemctl reload nginx 2>&1', $reloadOut, $reloadRet);
        if ($reloadRet !== 0) {
            throw new \OMV\Exception('Errore durante il reload di Nginx: ' . implode(' ', $reloadOut));
        }
    }

    /**
     * Build external Web UI URL using the NAS primary IP/hostname and configured port.
     */
    private function buildWebUiUrl(array $settings) {
        $port = (int)($settings['port'] ?? 8089);
        $proto = !empty($settings['sslcertificateref']) ? 'https' : 'http';
        $host = trim((string)@shell_exec("hostname -I 2>/dev/null | awk '{print \$1}'"));
        if ($host === '') {
            $host = gethostbyname(gethostname());
        }
        if ($host === '' || $host === '127.0.0.1') {
            $host = gethostname() ?: 'localhost';
        }
        return sprintf('%s://%s:%d/', $proto, $host, $port);
    }

    /**
     * Get plugin settings (enable, port, sslcertificateref, webui_url).
     */
    public function getSettings($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        $settings = $this->loadSettings();
        $settings['webui_url'] = $this->buildWebUiUrl($settings);
        $settings['new_password'] = '';
        $settings['new_password_confirm'] = '';
        return $settings;
    }

    /**
     * Update plugin settings, optional Web UI password, and reconfigure Nginx.
     */
    public function setSettings($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        $this->validateMethodParams($params, 'rpc.duplicatefinder.setsettings');

        $newPass = (string)($params['new_password'] ?? '');
        $newPassConfirm = (string)($params['new_password_confirm'] ?? '');
        if ($newPass !== '' || $newPassConfirm !== '') {
            if ($newPass !== $newPassConfirm) {
                throw new \OMV\Exception('Le due nuove password non coincidono.');
            }
            if (strlen($newPass) < 8) {
                throw new \OMV\Exception('La nuova password deve contenere almeno 8 caratteri.');
            }
        }

        $settings = [
            'enable' => !empty($params['enable']),
            'port' => (int)$params['port'],
            'sslcertificateref' => trim((string)($params['sslcertificateref'] ?? '')),
        ];

        $this->applyNginxConfig($settings);

        if (!is_dir($this->stateDir)) {
            @mkdir($this->stateDir, 0750, true);
        }
        $path = $this->stateDir . '/settings.json';
        @file_put_contents($path, json_encode($settings, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));

        if ($newPass !== '') {
            $this->runEngine(['auth-set-password'], ['new_password' => $newPass]);
        }

        $settings['webui_url'] = $this->buildWebUiUrl($settings);
        $settings['new_password'] = '';
        $settings['new_password_confirm'] = '';
        return $settings;
    }

    /**
     * Return status & access details for the OMV Workbench formPage.
     */
    public function getStatusForm($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        $settings = $this->loadSettings();
        return [
            'webui_url' => $this->buildWebUiUrl($settings),
            'status_summary' => $this->getStatusText($params, $context),
        ];
    }

    /**
     * List available OMV SSL certificates (including "None / HTTP" option).
     */
    public function getSslCertificates($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        $list = [
            [
                'uuid' => '',
                'name' => 'Nessuno (HTTP - senza certificato SSL)',
            ],
        ];
        try {
            $db = \OMV\Config\Database::getInstance();
            $certs = $db->get('conf.system.certificate.ssl');
            foreach ($certs as $cert) {
                $uuid = (string)$cert->get('uuid');
                $comment = trim((string)$cert->get('comment'));
                $list[] = [
                    'uuid' => $uuid,
                    'name' => $comment !== '' ? $comment : $uuid,
                ];
            }
        } catch (\Throwable $e) {
            // Safe fallback if no certificates configured
        }
        return $list;
    }

    /**
     * Return available duplicate detection algorithms.
     */
    public function getAlgorithms($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        return $this->runEngine(['algorithms']);
    }

    /**
     * Browse Linux filesystem directories plus OMV shortcuts.
     */
    public function listDirectories($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        $this->validateMethodParams($params, 'rpc.duplicatefinder.listdirectories');

        $path = (!empty($params['path']) && is_string($params['path'])) ? $params['path'] : '/';
        $args = ['list-dirs', '--path', $path];
        if (!empty($params['show_hidden'])) {
            $args[] = '--show-hidden';
        }
        $result = $this->runEngine($args);
        $result['omv_locations'] = $this->collectOmvLocations();
        return $result;
    }

    /**
     * Return OMV shared folders and mount points directly.
     */
    public function getSharedFolders($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        return ['locations' => $this->collectOmvLocations()];
    }

    /**
     * Start a detached background duplicate scan job.
     */
    public function startScan($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        $this->validateMethodParams($params, 'rpc.duplicatefinder.startscan');
        $settings = $this->loadSettings();
        if (empty($settings['enable'])) {
            throw new \OMV\Exception(
                'Il servizio Ricerca Duplicati è disabilitato. Abilitalo in Servizi -> Ricerca Duplicati -> Impostazioni.'
            );
        }
        return $this->runEngine(['start'], $params);
    }

    /**
     * Return live background scan status & progress percentage.
     */
    public function getStatus($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        $this->validateMethodParams($params, 'rpc.duplicatefinder.getstatus');

        $args = ['status'];
        if (!empty($params['job_id'])) {
            $args[] = '--job-id';
            $args[] = $params['job_id'];
        }
        return $this->runEngine($args);
    }

    /**
     * Formatted text summary for the native OMV Workbench textPage tab.
     */
    public function getStatusText($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        $st = $this->runEngine(['status']);
        $notif = $this->runEngine(['notifications']);

        $settings = $this->loadSettings();
        $enabled = !empty($settings['enable']);
        $port = (int)($settings['port'] ?? 8089);
        $proto = !empty($settings['sslcertificateref']) ? 'https' : 'http';
        $directUrl = $this->buildWebUiUrl($settings);
        $hostOnly = parse_url($directUrl, PHP_URL_HOST) ?: 'IP-OMV';

        $lines = [];
        $lines[] = '=== OpenMediaVault - Ricerca File Duplicati (v1.6.0) ===';
        $lines[] = 'Copyright (C) 2026 Armando Novara — Licenza Open Source GNU GPLv3';
        $lines[] = '';
        $lines[] = 'Servizio abilitato: ' . ($enabled ? 'Sì' : 'No (disabilitato)');
        $lines[] = sprintf('Porta dedicata    : %d (%s)', $port, strtoupper($proto));
        $lines[] = 'URL diretto       : ' . ($enabled ? $directUrl : 'Non attivo (servizio disabilitato)');
        $lines[] = sprintf('URL su porta OMV  : http://%s/duplicatefinder/', $hostOnly);
        $lines[] = '';
        $lines[] = '--- Accesso Web UI Ricerca Duplicati ---';
        $lines[] = 'Utente predefinito       : admin';
        $lines[] = 'Password predefinita     : openmediavault';
        $lines[] = 'Nota sicurezza           : Al primo accesso verra forzato il cambio password.';
        $lines[] = '';
        $state = $st['status'] ?? 'idle';
        $stateMap = [
            'idle' => 'In attesa (nessuna scansione avviata)',
            'running' => 'In esecuzione in background',
            'completed' => 'Completata',
            'cancelled' => 'Annullata',
            'error' => 'Errore',
        ];
        $lines[] = 'Stato attuale     : ' . ($stateMap[$state] ?? $state);
        if (!empty($st['job_id'])) {
            $lines[] = 'ID Job            : ' . $st['job_id'];
            $lines[] = 'Algoritmo         : ' . ($st['algorithm_name'] ?? $st['algorithm'] ?? '-');
            $lines[] = 'Avanzamento       : ' . number_format((float)($st['percent'] ?? 0), 1) . ' %';
            $lines[] = 'Fase              : ' . ($st['phase_label'] ?? '-');
            $lines[] = 'File analizzati   : ' . (int)($st['files_scanned'] ?? 0);
            $lines[] = 'Gruppi duplicati  : ' . (int)($st['groups_found'] ?? 0);
            $lines[] = 'File duplicati    : ' . (int)($st['duplicate_files_found'] ?? 0);
            $lines[] = 'Spazio recuperabile: ' . ($st['wasted_bytes_human'] ?? '0 B');
            if (!empty($st['paths'])) {
                $lines[] = 'Percorsi          : ' . implode(', ', $st['paths']);
            }
            if (!empty($st['current_file']) && $state === 'running') {
                $lines[] = 'File corrente     : ' . $st['current_file'];
            }
        }
        $lines[] = '';
        $lines[] = 'Notifiche non lette: ' . (int)($notif['unread_count'] ?? 0);
        if (!empty($notif['items'])) {
            $lines[] = '';
            $lines[] = '--- Ultime notifiche ---';
            $slice = array_slice($notif['items'], 0, 5);
            foreach ($slice as $n) {
                $mark = empty($n['read']) ? '[NUOVA] ' : '        ';
                $lines[] = sprintf(
                    '%s%s: %s (%s)',
                    $mark,
                    $n['title'] ?? '',
                    $n['message'] ?? '',
                    $n['created_at'] ?? ''
                );
            }
        }
        $lines[] = '';
        $lines[] = 'Apri l\'interfaccia completa per selezionare percorsi, scegliere l\'algoritmo,';
        $lines[] = 'monitorare il progresso live e gestire/eliminare i duplicati: /duplicatefinder/';
        return implode("\n", $lines);
    }

    /**
     * Request pausing an active background scan.
     */
    public function pauseScan($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        $this->validateMethodParams($params, 'rpc.duplicatefinder.cancelscan');

        $args = ['pause'];
        if (!empty($params['job_id'])) {
            $args[] = '--job-id';
            $args[] = $params['job_id'];
        }
        return $this->runEngine($args);
    }

    /**
     * Resume a paused background scan.
     */
    public function resumeScan($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        $this->validateMethodParams($params, 'rpc.duplicatefinder.cancelscan');

        $args = ['resume'];
        if (!empty($params['job_id'])) {
            $args[] = '--job-id';
            $args[] = $params['job_id'];
        }
        return $this->runEngine($args);
    }

    /**
     * Request cancellation of an active background scan.
     */
    public function cancelScan($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        $this->validateMethodParams($params, 'rpc.duplicatefinder.cancelscan');

        $args = ['cancel'];
        if (!empty($params['job_id'])) {
            $args[] = '--job-id';
            $args[] = $params['job_id'];
        }
        return $this->runEngine($args);
    }

    /**
     * Retrieve duplicate groups & directory statistics for a completed job.
     */
    public function getResults($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        $this->validateMethodParams($params, 'rpc.duplicatefinder.getresults');
        return $this->runEngine(['results', '--stdin-json'], $params);
    }

    /**
     * Retrieve scan history and deletion audit log.
     */
    public function getHistory($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        return $this->runEngine(['history']);
    }

    /**
     * Paginated list format for native OMV Workbench datatablePage.
     */
    public function getHistoryList($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        $this->validateMethodParams($params, 'rpc.common.getlist');

        $hist = $this->runEngine(['history']);
        $jobs = $hist['jobs'] ?? [];
        $rows = [];
        foreach ($jobs as $j) {
            $rows[] = [
                'job_id' => $j['job_id'] ?? '',
                'started_at' => $j['started_at'] ?? '',
                'status' => $j['status'] ?? '',
                'algorithm_name' => $j['algorithm_name'] ?? ($j['algorithm'] ?? ''),
                'paths' => implode(', ', $j['paths'] ?? []),
                'percent' => (float)($j['percent'] ?? 0),
                'files_scanned' => (int)($j['files_scanned'] ?? 0),
                'groups_found' => (int)($j['groups_found'] ?? 0),
                'duplicate_files_found' => (int)($j['duplicate_files_found'] ?? 0),
                'wasted_bytes_human' => $j['wasted_bytes_human'] ?? '0 B',
                'wasted_bytes' => (int)($j['wasted_bytes'] ?? 0),
            ];
        }
        return $this->applyFilter(
            $rows,
            $params['start'],
            $params['limit'],
            $params['sortfield'],
            $params['sortdir']
        );
    }

    /**
     * Remove all non-running scan history and deletion audit records.
     */
    public function clearAllHistory($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        return $this->runEngine(['clear-history']);
    }

    /**
     * Export scan & deletion history as formatted plain text.
     */
    public function exportHistory($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        $args = ['export-history'];
        if (!empty($params['include_duplicates'])) {
            $args[] = '--include-duplicates';
        }
        if (!empty($params['job_id']) && is_string($params['job_id'])) {
            $args[] = '--job-id';
            $args[] = $params['job_id'];
        }
        return $this->runEngine($args);
    }

    /**
     * Download handler for OMV /download?service=DuplicateFinder&method=downloadHistory
     */
    public function downloadHistory($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        $res = $this->runEngine(['export-history']);
        return [
            'filename' => $res['filename'] ?? 'omv-duplicatefinder-cronologia.txt',
            'content' => $res['content'] ?? '',
            'contentType' => 'text/plain; charset=utf-8',
            'unlink' => false,
        ];
    }

    /**
     * Download handler including duplicate file paths for OMV Workbench.
     */
    public function downloadHistoryWithDuplicates($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        $res = $this->runEngine(['export-history', '--include-duplicates']);
        return [
            'filename' => $res['filename'] ?? 'omv-duplicatefinder-cronologia-duplicati.txt',
            'content' => $res['content'] ?? '',
            'contentType' => 'text/plain; charset=utf-8',
            'unlink' => false,
        ];
    }

    /**
     * Retrieve notifications.
     */
    public function getNotifications($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        return $this->runEngine(['notifications']);
    }

    /**
     * Mark one or all notifications as read.
     */
    public function dismissNotification($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        $this->validateMethodParams($params, 'rpc.duplicatefinder.dismissnotification');

        $args = ['dismiss-notification'];
        if (!empty($params['all'])) {
            $args[] = '--all';
        } elseif (!empty($params['id'])) {
            $args[] = '--id';
            $args[] = $params['id'];
        }
        return $this->runEngine($args);
    }

    /**
     * Safely delete selected duplicate files (with server-side all-copies guard).
     */
    public function deleteFiles($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        $this->validateMethodParams($params, 'rpc.duplicatefinder.deletefiles');
        return $this->runEngine(['delete'], $params);
    }

    /**
     * Web UI Auth: check session token status.
     */
    public function authStatus($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        return $this->runEngine(['auth-status'], ['token' => (string)($params['token'] ?? '')]);
    }

    /**
     * Web UI Auth: login with username & password.
     */
    public function authLogin($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        return $this->runEngine(['auth-login'], [
            'username' => (string)($params['username'] ?? ''),
            'password' => (string)($params['password'] ?? ''),
        ]);
    }

    /**
     * Web UI Auth: change password (required on first login).
     */
    public function authChangePassword($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        return $this->runEngine(['auth-change-password'], [
            'token' => (string)($params['token'] ?? ''),
            'current_password' => (string)($params['current_password'] ?? ''),
            'new_password' => (string)($params['new_password'] ?? ''),
            'new_username' => (string)($params['new_username'] ?? ''),
        ]);
    }

    /**
     * Web UI Auth: logout current session token.
     */
    public function authLogout($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        return $this->runEngine(['auth-logout'], ['token' => (string)($params['token'] ?? '')]);
    }

    /**
     * Web UI Auth: reset credentials back to admin / openmediavault.
     */
    public function authResetDefault($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        return $this->runEngine(['auth-reset']);
    }

    /**
     * Validate that a file path belongs to a scan job for safe preview streaming.
     */
    public function validatePreviewPath($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        return $this->runEngine(['validate-preview'], [
            'job_id' => (string)($params['job_id'] ?? ''),
            'path' => (string)($params['path'] ?? ''),
        ]);
    }

    /**
     * Remove a finished job and its cached results.
     */
    public function clearJob($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        $this->validateMethodParams($params, 'rpc.duplicatefinder.clearjob');
        return $this->runEngine(['clear-job', '--job-id', $params['job_id']]);
    }
}
