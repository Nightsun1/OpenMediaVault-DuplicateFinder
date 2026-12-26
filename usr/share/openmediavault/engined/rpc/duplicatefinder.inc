<?php
/**
 * OpenMediaVault Duplicate Finder - RPC Service
 *
 * Exposes the DuplicateFinder RPC service to OpenMediaVault Workbench
 * and the integrated web UI under /duplicatefinder/.
 *
 * License: GPLv3
 */

class OMVRpcServiceDuplicateFinder extends \OMV\Rpc\ServiceAbstract {

    private $engineCmd = '/usr/bin/omv-duplicatefinder';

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
        $this->registerMethod('getAlgorithms');
        $this->registerMethod('listDirectories');
        $this->registerMethod('getSharedFolders');
        $this->registerMethod('startScan');
        $this->registerMethod('getStatus');
        $this->registerMethod('getStatusText');
        $this->registerMethod('cancelScan');
        $this->registerMethod('getResults');
        $this->registerMethod('getHistory');
        $this->registerMethod('getHistoryList');
        $this->registerMethod('getNotifications');
        $this->registerMethod('dismissNotification');
        $this->registerMethod('deleteFiles');
        $this->registerMethod('clearJob');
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

        $lines = [];
        $lines[] = '=== OpenMediaVault - Ricerca File Duplicati ===';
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
     * Remove a finished job and its cached results.
     */
    public function clearJob($params, $context) {
        $this->validateMethodContext($context, ['role' => OMV_ROLE_ADMINISTRATOR]);
        $this->validateMethodParams($params, 'rpc.duplicatefinder.clearjob');
        return $this->runEngine(['clear-job', '--job-id', $params['job_id']]);
    }
}
