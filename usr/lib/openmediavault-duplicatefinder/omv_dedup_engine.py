#!/usr/bin/env python3
"""OpenMediaVault Duplicate Finder - Backend Engine.

Copyright (C) 2026 Armando Novara
License: GNU General Public License v3.0 or later (GPL-3.0-or-later)

Zero external dependencies (Python 3.9+ stdlib only).
Supports multiple duplicate detection algorithms, detached background scanning
with accurate byte-weighted progress tracking, cancellation, notifications,
filesystem browsing, and server-validated safe file deletion.
"""

from __future__ import annotations

APP_VERSION = "1.6.0"
APP_AUTHOR = "Armando Novara"
APP_LICENSE = "GNU GPLv3"

import argparse
import base64
import errno
import fnmatch
import hashlib
import hmac
import json
import os
import secrets
import signal
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

DEFAULT_STATE_DIR = os.environ.get(
    "OMV_DEDUP_STATE_DIR", "/var/lib/openmediavault-duplicatefinder"
)
CHUNK_SIZE = 1024 * 1024  # 1 MiB streaming buffer
PARTIAL_SAMPLE_SIZE = 64 * 1024  # 64 KiB head / mid / tail
BYTE_CMP_CHUNK = 64 * 1024  # 64 KiB simultaneous comparison chunk
PROGRESS_INTERVAL_SEC = 0.35
LIVE_RESULTS_INTERVAL_SEC = 3.0

ALGORITHMS: List[Dict[str, Any]] = [
    {
        "id": "size_partial_sha256",
        "name": "Dimensione + Hash Parziale + SHA-256",
        "short_name": "Ibrido SHA-256",
        "description": (
            "Consigliato: raggruppa per dimensione, scarta i file diversi con un hash parziale "
            "(inizio, centro, fine) e conferma i candidati con SHA-256 completo."
        ),
        "speed": "Veloce",
        "speed_level": 4,
        "accuracy": "Crittografica (100%)",
        "risk": "none",
        "recommended": True,
        "reads_full_content": True,
        "uses_partial_prefilter": True,
    },
    {
        "id": "blake2b",
        "name": "BLAKE2b Completo",
        "short_name": "BLAKE2b",
        "description": (
            "Raggruppa per dimensione e calcola BLAKE2b (512-bit) completo. "
            "Algoritmo crittografico moderno, molto veloce su CPU a 64 bit."
        ),
        "speed": "Veloce",
        "speed_level": 4,
        "accuracy": "Crittografica (100%)",
        "risk": "none",
        "recommended": False,
        "reads_full_content": True,
        "uses_partial_prefilter": False,
    },
    {
        "id": "sha256",
        "name": "SHA-256 Completo",
        "short_name": "SHA-256",
        "description": (
            "Raggruppa per dimensione e calcola l'hash SHA-256 sull'intero contenuto di ogni candidato. "
            "Standard industriale affidabile."
        ),
        "speed": "Media",
        "speed_level": 3,
        "accuracy": "Crittografica (100%)",
        "risk": "none",
        "recommended": False,
        "reads_full_content": True,
        "uses_partial_prefilter": False,
    },
    {
        "id": "sha512",
        "name": "SHA-512 Completo",
        "short_name": "SHA-512",
        "description": (
            "Raggruppa per dimensione e calcola SHA-512 (512-bit) completo. "
            "Massima robustezza crittografica contro collisioni."
        ),
        "speed": "Media",
        "speed_level": 3,
        "accuracy": "Massima (512-bit)",
        "risk": "none",
        "recommended": False,
        "reads_full_content": True,
        "uses_partial_prefilter": False,
    },
    {
        "id": "md5",
        "name": "MD5 Completo",
        "short_name": "MD5",
        "description": (
            "Raggruppa per dimensione e calcola MD5 completo. Molto diffuso e rapido, "
            "ma non sicuro contro collisioni costruite ad arte."
        ),
        "speed": "Veloce",
        "speed_level": 4,
        "accuracy": "Alta (legacy)",
        "risk": "low",
        "recommended": False,
        "reads_full_content": True,
        "uses_partial_prefilter": False,
    },
    {
        "id": "sha1",
        "name": "SHA-1 Completo",
        "short_name": "SHA-1",
        "description": (
            "Raggruppa per dimensione e calcola SHA-1 completo. Più robusto di MD5, "
            "ma considerato obsoleto per usi crittografici."
        ),
        "speed": "Media",
        "speed_level": 3,
        "accuracy": "Alta (legacy)",
        "risk": "low",
        "recommended": False,
        "reads_full_content": True,
        "uses_partial_prefilter": False,
    },
    {
        "id": "byte_by_byte",
        "name": "Confronto Byte-per-Byte Esatto",
        "short_name": "Byte-per-Byte",
        "description": (
            "Confronta direttamente i byte dei file della stessa dimensione senza affidarsi a un hash: "
            "zero rischio teorico di collisione. Si ferma al primo byte diverso."
        ),
        "speed": "Lenta su molti candidati",
        "speed_level": 2,
        "accuracy": "Assoluta (bit-a-bit)",
        "risk": "none",
        "recommended": False,
        "reads_full_content": True,
        "uses_partial_prefilter": False,
    },
    {
        "id": "partial_only",
        "name": "Solo Dimensione + Hash Parziale",
        "short_name": "Hash Parziale",
        "description": (
            "Legge solo i primi, centrali e ultimi 64 KB dei file della stessa dimensione. "
            "Estremamente veloce su archivi enormi, ma NON garantisce l'identità completa."
        ),
        "speed": "Molto veloce",
        "speed_level": 5,
        "accuracy": "Euristica (possibili falsi positivi)",
        "risk": "medium",
        "recommended": False,
        "reads_full_content": False,
        "uses_partial_prefilter": True,
    },
    {
        "id": "name_size",
        "name": "Solo Nome file + Dimensione",
        "short_name": "Nome + Dimensione",
        "description": (
            "Confronta solo il nome del file e la dimensione in byte, senza leggere il contenuto. "
            "Istantaneo, ma alto rischio di falsi positivi."
        ),
        "speed": "Istantanea",
        "speed_level": 5,
        "accuracy": "Bassa (nessuna verifica contenuto)",
        "risk": "high",
        "recommended": False,
        "reads_full_content": False,
        "uses_partial_prefilter": False,
    },
]

ALGORITHM_MAP = {a["id"]: a for a in ALGORITHMS}


class ScanCancelledError(Exception):
    """Raised internally when the user cancels a running scan."""


@dataclass
class FileEntry:
    path: str
    name: str
    directory: str
    size: int
    mtime: float
    dev: int
    ino: int
    nlink: int


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def format_bytes(num_bytes: int) -> str:
    value = float(max(0, num_bytes))
    units = ["B", "KB", "MB", "GB", "TB", "PB"]
    for unit in units:
        if value < 1024.0 or unit == units[-1]:
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{int(num_bytes)} B"


def ensure_state_dirs(state_dir: str) -> Dict[str, Path]:
    base = Path(state_dir)
    jobs_dir = base / "jobs"
    logs_dir = base / "logs"
    base.mkdir(parents=True, exist_ok=True)
    jobs_dir.mkdir(parents=True, exist_ok=True)
    logs_dir.mkdir(parents=True, exist_ok=True)
    return {"base": base, "jobs": jobs_dir, "logs": logs_dir}


def atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def read_json(path: Path, default: Any = None) -> Any:
    if not path.exists():
        return default
    try:
        with path.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return default


def job_paths(state_dir: str, job_id: str) -> Dict[str, Path]:
    dirs = ensure_state_dirs(state_dir)
    safe_id = "".join(c for c in job_id if c.isalnum() or c in ("-", "_"))
    if not safe_id:
        raise ValueError("Invalid job_id")
    jdir = dirs["jobs"] / safe_id
    return {
        "dir": jdir,
        "status": jdir / "status.json",
        "results": jdir / "results.json",
        "live_results": jdir / "live_results.json",
        "config": jdir / "config.json",
        "cancel": jdir / "cancel.flag",
        "pause": jdir / "pause.flag",
        "log": dirs["logs"] / f"{safe_id}.log",
        "current": dirs["base"] / "current.json",
        "history": dirs["base"] / "history.json",
        "notifications": dirs["base"] / "notifications.json",
        "deletions": dirs["base"] / "deletions.json",
    }


def is_pid_alive(pid: Optional[int]) -> bool:
    if not pid or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except OSError:
        return False


def add_notification(
    state_dir: str,
    level: str,
    title: str,
    message: str,
    job_id: Optional[str] = None,
    meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    dirs = ensure_state_dirs(state_dir)
    npath = dirs["base"] / "notifications.json"
    items: List[Dict[str, Any]] = read_json(npath, []) or []
    entry = {
        "id": uuid.uuid4().hex[:12],
        "level": level,
        "title": title,
        "message": message,
        "job_id": job_id,
        "meta": meta or {},
        "created_at": now_iso(),
        "read": False,
    }
    items.insert(0, entry)
    items = items[:100]
    atomic_write_json(npath, items)
    return entry


def update_history(state_dir: str, summary: Dict[str, Any]) -> None:
    dirs = ensure_state_dirs(state_dir)
    hpath = dirs["base"] / "history.json"
    items: List[Dict[str, Any]] = read_json(hpath, []) or []
    items = [item for item in items if item.get("job_id") != summary.get("job_id")]
    items.insert(0, summary)
    items = items[:100]
    atomic_write_json(hpath, items)


def normalize_input_paths(raw_paths: Sequence[str]) -> List[str]:
    result: List[str] = []
    seen = set()
    for p in raw_paths:
        if not isinstance(p, str):
            continue
        cleaned = p.strip()
        if not cleaned:
            continue
        norm = os.path.normpath(os.path.abspath(cleaned))
        if not os.path.exists(norm):
            raise FileNotFoundError(f"Il percorso non esiste: {cleaned}")
        if not os.path.isdir(norm):
            raise NotADirectoryError(f"Il percorso non è una directory: {cleaned}")
        if norm not in seen:
            seen.add(norm)
            result.append(norm)
    if not result:
        raise ValueError("Seleziona almeno un percorso valido.")
    return result


def should_exclude(name: str, full_path: str, patterns: Sequence[str], include_hidden: bool) -> bool:
    if not include_hidden and name.startswith(".") and name not in (".", ".."):
        return True
    for pat in patterns:
        p = pat.strip()
        if not p:
            continue
        if fnmatch.fnmatch(name, p) or fnmatch.fnmatch(full_path, p):
            return True
    return False


def compute_partial_hash(
    path: str,
    file_size: int,
    check_cancel: Callable[[], None],
    on_bytes: Optional[Callable[[int], None]] = None,
) -> str:
    hasher = hashlib.blake2b(digest_size=32)
    hasher.update(file_size.to_bytes(8, "little", signed=False))

    with open(path, "rb") as fh:
        if file_size <= PARTIAL_SAMPLE_SIZE * 3:
            while True:
                check_cancel()
                chunk = fh.read(CHUNK_SIZE)
                if not chunk:
                    break
                hasher.update(chunk)
                if on_bytes:
                    on_bytes(len(chunk))
        else:
            offsets = (
                0,
                max(0, (file_size // 2) - (PARTIAL_SAMPLE_SIZE // 2)),
                max(0, file_size - PARTIAL_SAMPLE_SIZE),
            )
            for off in offsets:
                check_cancel()
                fh.seek(off)
                data = fh.read(PARTIAL_SAMPLE_SIZE)
                hasher.update(off.to_bytes(8, "little", signed=False))
                hasher.update(data)
                if on_bytes:
                    on_bytes(len(data))
    return f"partial:{hasher.hexdigest()}"


def compute_full_hash(
    path: str,
    algo: str,
    check_cancel: Callable[[], None],
    on_bytes: Optional[Callable[[int], None]] = None,
) -> str:
    if algo == "blake2b":
        hasher = hashlib.blake2b(digest_size=64)
    elif algo == "sha256":
        hasher = hashlib.sha256()
    elif algo == "sha512":
        hasher = hashlib.sha512()
    elif algo == "md5":
        hasher = hashlib.md5()
    elif algo == "sha1":
        hasher = hashlib.sha1()
    else:
        raise ValueError(f"Algoritmo hash non supportato: {algo}")

    with open(path, "rb") as fh:
        while True:
            check_cancel()
            chunk = fh.read(CHUNK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
            if on_bytes:
                on_bytes(len(chunk))
    return f"{algo}:{hasher.hexdigest()}"


def files_equal_byte_by_byte(
    path_a: str,
    path_b: str,
    check_cancel: Callable[[], None],
    on_bytes: Optional[Callable[[int], None]] = None,
) -> bool:
    with open(path_a, "rb") as fa, open(path_b, "rb") as fb:
        while True:
            check_cancel()
            ba = fa.read(BYTE_CMP_CHUNK)
            bb = fb.read(BYTE_CMP_CHUNK)
            if on_bytes:
                on_bytes(len(ba))
            if ba != bb:
                return False
            if not ba:
                return True


def partition_byte_by_byte(
    entries: List[FileEntry],
    check_cancel: Callable[[], None],
    on_bytes: Optional[Callable[[int], None]] = None,
    on_error: Optional[Callable[[str, str], None]] = None,
) -> List[List[FileEntry]]:
    """Group files with identical byte streams without hashing."""
    clusters: List[Tuple[FileEntry, List[FileEntry]]] = []
    for entry in entries:
        check_cancel()
        matched = False
        for rep, members in clusters:
            try:
                if files_equal_byte_by_byte(rep.path, entry.path, check_cancel, on_bytes):
                    members.append(entry)
                    matched = True
                    break
            except ScanCancelledError:
                raise
            except OSError as exc:
                if on_error:
                    on_error(entry.path, str(exc))
                matched = True  # Skip unreadable file
                break
        if not matched:
            clusters.append((entry, [entry]))
    return [members for _, members in clusters if len(members) >= 2]


def partial_sample_bytes(file_size: int) -> int:
    return min(file_size, PARTIAL_SAMPLE_SIZE * 3)


def compute_wasted_bytes_for_group(files: List[Dict[str, Any]]) -> int:
    """Compute reclaimable space accounting for hardlinks sharing (dev, ino)."""
    if len(files) < 2:
        return 0
    seen_inodes = set()
    unique_inode_size = 0
    file_size = int(files[0]["size"])
    for f in files:
        key = (f.get("dev", 0), f.get("ino", 0))
        if key != (0, 0):
            if key not in seen_inodes:
                seen_inodes.add(key)
                unique_inode_size += int(f["size"])
        else:
            unique_inode_size += int(f["size"])
    return max(0, unique_inode_size - file_size)


def annotate_hardlinks(files: List[Dict[str, Any]]) -> None:
    inode_counts: Dict[Tuple[int, int], int] = defaultdict(int)
    for f in files:
        key = (f.get("dev", 0), f.get("ino", 0))
        if key != (0, 0):
            inode_counts[key] += 1
    for f in files:
        key = (f.get("dev", 0), f.get("ino", 0))
        f["is_hardlink_in_group"] = key != (0, 0) and inode_counts[key] > 1
        f["inode_id"] = f"{key[0]}:{key[1]}" if key != (0, 0) else f["path"]


def build_directory_stats(groups: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    stats: Dict[str, Dict[str, Any]] = {}
    for g in groups:
        for f in g["files"]:
            d = f["directory"]
            if d not in stats:
                stats[d] = {
                    "directory": d,
                    "file_count": 0,
                    "total_bytes": 0,
                    "group_ids": set(),
                }
            stats[d]["file_count"] += 1
            stats[d]["total_bytes"] += int(f["size"])
            stats[d]["group_ids"].add(g["id"])

    out = []
    for item in stats.values():
        out.append(
            {
                "directory": item["directory"],
                "file_count": item["file_count"],
                "group_count": len(item["group_ids"]),
                "total_bytes": item["total_bytes"],
                "total_bytes_human": format_bytes(item["total_bytes"]),
            }
        )
    out.sort(key=lambda x: (-x["total_bytes"], -x["file_count"], x["directory"]))
    return out


def compute_scan_totals(groups: List[Dict[str, Any]]) -> Dict[str, Any]:
    total_dup_files = sum(len(g["files"]) for g in groups)
    wasted_bytes = sum(int(g["wasted_bytes"]) for g in groups)
    return {
        "groups_found": len(groups),
        "duplicate_files_found": total_dup_files,
        "wasted_bytes": wasted_bytes,
        "wasted_bytes_human": format_bytes(wasted_bytes),
    }


def run_scan_job(state_dir: str, job_id: str) -> int:
    jp = job_paths(state_dir, job_id)
    config = read_json(jp["config"])
    if not config:
        raise RuntimeError(f"Configurazione job mancante: {job_id}")

    paths: List[str] = config["paths"]
    algo: str = config["algorithm"]
    options: Dict[str, Any] = config.get("options", {})
    include_hidden = bool(options.get("include_hidden", False))
    follow_symlinks = bool(options.get("follow_symlinks", False))
    ignore_hardlinks = bool(options.get("ignore_hardlinks", True))
    same_device_only = bool(options.get("same_device_only", False))
    verify_byte_by_byte = bool(options.get("verify_byte_by_byte", False))
    min_size = int(options.get("min_size", 1))
    max_size = int(options.get("max_size", 0))
    exclude_patterns: List[str] = list(options.get("exclude_patterns", []))

    algo_info = ALGORITHM_MAP.get(algo)
    if not algo_info:
        raise ValueError(f"Algoritmo non valido: {algo}")

    start_wall = time.time()
    last_emit = 0.0
    last_live_emit = 0.0
    cancel_requested = False
    paused_offset_hooks: List[Callable[[float], None]] = []

    def handle_sigterm(_signum: int, _frame: Any) -> None:
        nonlocal cancel_requested
        cancel_requested = True

    signal.signal(signal.SIGTERM, handle_sigterm)
    signal.signal(signal.SIGINT, handle_sigterm)

    status: Dict[str, Any] = {
        "job_id": job_id,
        "status": "running",
        "phase": "indexing",
        "phase_label": "Indicizzazione directory...",
        "percent": 0.0,
        "algorithm": algo,
        "algorithm_name": algo_info["name"],
        "paths": paths,
        "options": options,
        "files_scanned": 0,
        "files_eligible": 0,
        "candidates": 0,
        "bytes_indexed": 0,
        "bytes_processed": 0,
        "bytes_total": 0,
        "speed_bps": 0,
        "eta_seconds": None,
        "current_file": "",
        "groups_found": 0,
        "duplicate_files_found": 0,
        "wasted_bytes": 0,
        "wasted_bytes_human": "0 B",
        "errors_count": 0,
        "errors": [],
        "started_at": now_iso(),
        "updated_at": now_iso(),
        "finished_at": None,
        "duration_seconds": 0.0,
        "pid": os.getpid(),
    }

    def check_cancel() -> None:
        nonlocal cancel_requested, start_wall
        if cancel_requested or jp["cancel"].exists():
            raise ScanCancelledError("Scansione annullata dall'utente.")
        if jp["pause"].exists():
            pause_began = time.time()
            prev_status = status["status"]
            prev_phase_label = status["phase_label"]
            prev_eta = status["eta_seconds"]
            status["status"] = "paused"
            status["phase_label"] = "Scansione in pausa"
            status["eta_seconds"] = None
            status["speed_bps"] = 0
            emit_status(force=True)
            while jp["pause"].exists():
                if cancel_requested or jp["cancel"].exists():
                    raise ScanCancelledError("Scansione annullata dall'utente.")
                time.sleep(0.3)
            paused_delta = max(0.0, time.time() - pause_began)
            start_wall += paused_delta
            for shift_fn in paused_offset_hooks:
                shift_fn(paused_delta)
            status["status"] = prev_status
            status["phase_label"] = prev_phase_label
            status["eta_seconds"] = prev_eta
            emit_status(force=True)

    def maybe_emit_live_results(raw_groups: Iterable[Tuple[str, List[FileEntry]]], force: bool = False) -> None:
        nonlocal last_live_emit
        now = time.monotonic()
        if not force and (now - last_live_emit) < LIVE_RESULTS_INTERVAL_SEC:
            return
        last_live_emit = now
        live_groups: List[Dict[str, Any]] = []
        for idx, (signature, members) in enumerate(raw_groups, start=1):
            if len(members) < 2:
                continue
            members_sorted = sorted(members, key=lambda m: (m.mtime, m.path))
            files_out: List[Dict[str, Any]] = [
                {
                    "path": m.path,
                    "name": m.name,
                    "directory": m.directory,
                    "size": m.size,
                    "size_human": format_bytes(m.size),
                    "mtime": m.mtime,
                    "mtime_iso": datetime.fromtimestamp(m.mtime, tz=timezone.utc).isoformat(),
                    "dev": m.dev,
                    "ino": m.ino,
                    "nlink": m.nlink,
                }
                for m in members_sorted
            ]
            annotate_hardlinks(files_out)
            wasted = compute_wasted_bytes_for_group(files_out)
            live_groups.append(
                {
                    "id": f"live-{idx:05d}",
                    "signature": signature,
                    "size": members_sorted[0].size,
                    "size_human": format_bytes(members_sorted[0].size),
                    "count": len(files_out),
                    "wasted_bytes": wasted,
                    "wasted_bytes_human": format_bytes(wasted),
                    "files": files_out,
                }
            )
        live_groups.sort(key=lambda g: (-g["wasted_bytes"], -g["size"], -g["count"], g["files"][0]["name"]))
        for idx, g in enumerate(live_groups, start=1):
            g["id"] = f"g-{idx:05d}"
        totals = compute_scan_totals(live_groups)
        dirs_stats = build_directory_stats(live_groups)
        atomic_write_json(
            jp["live_results"],
            {
                "job_id": job_id,
                "is_live": True,
                "algorithm": algo,
                "algorithm_name": algo_info["name"],
                "algorithm_risk": algo_info["risk"],
                "paths": paths,
                "options": options,
                "completed_at": now_iso(),
                "duration_seconds": round(max(0.001, time.time() - start_wall), 2),
                "files_scanned": status["files_scanned"],
                "files_eligible": status["files_eligible"],
                "errors_count": status["errors_count"],
                "errors": status["errors"],
                "summary": totals,
                "directories": dirs_stats,
                "groups": live_groups,
            },
        )

    def add_error(path: str, message: str) -> None:
        status["errors_count"] += 1
        if len(status["errors"]) < 50:
            status["errors"].append({"path": path, "error": message})

    def emit_status(force: bool = False) -> None:
        nonlocal last_emit
        now = time.monotonic()
        if not force and (now - last_emit) < PROGRESS_INTERVAL_SEC:
            return
        last_emit = now
        elapsed = max(0.001, time.time() - start_wall)
        status["duration_seconds"] = round(elapsed, 2)
        status["updated_at"] = now_iso()
        status["wasted_bytes_human"] = format_bytes(int(status["wasted_bytes"]))
        status["percent"] = round(max(0.0, min(100.0, float(status["percent"]))), 2)
        atomic_write_json(jp["current"], {
            "job_id": job_id,
            "status": status["status"],
            "percent": status["percent"],
            "phase": status["phase"],
            "phase_label": status["phase_label"],
            "updated_at": status["updated_at"],
            "pid": status["pid"],
        })
        atomic_write_json(jp["status"], status)

    def build_history_summary() -> Dict[str, Any]:
        return {
            "job_id": job_id,
            "status": status["status"],
            "algorithm": algo,
            "algorithm_name": algo_info["name"],
            "paths": paths,
            "percent": status["percent"],
            "files_scanned": status["files_scanned"],
            "groups_found": status["groups_found"],
            "duplicate_files_found": status["duplicate_files_found"],
            "wasted_bytes": status["wasted_bytes"],
            "wasted_bytes_human": format_bytes(int(status["wasted_bytes"])),
            "errors_count": status["errors_count"],
            "started_at": status["started_at"],
            "finished_at": status["finished_at"],
            "duration_seconds": status["duration_seconds"],
        }

    emit_status(force=True)

    try:
        # ------------------------------------------------------------------
        # PHASE 1: INDEXING (0% -> 20%)
        # ------------------------------------------------------------------
        entries: List[FileEntry] = []
        seen_real_files = set()
        seen_inodes = set()
        seen_dirs = set()
        root_devices = set()

        for root_path in paths:
            try:
                root_devices.add(os.stat(root_path).st_dev)
            except OSError:
                pass

        for root_path in paths:
            check_cancel()
            stack = [root_path]
            while stack:
                check_cancel()
                current_dir = stack.pop()
                try:
                    real_dir = os.path.realpath(current_dir)
                except OSError as exc:
                    add_error(current_dir, str(exc))
                    continue

                if real_dir in seen_dirs:
                    continue
                seen_dirs.add(real_dir)

                try:
                    with os.scandir(current_dir) as it:
                        for dirent in it:
                            check_cancel()
                            name = dirent.name
                            full_path = dirent.path
                            if should_exclude(name, full_path, exclude_patterns, include_hidden):
                                continue

                            try:
                                if dirent.is_symlink() and not follow_symlinks:
                                    continue
                                if dirent.is_dir(follow_symlinks=follow_symlinks):
                                    if same_device_only:
                                        dst = dirent.stat(follow_symlinks=follow_symlinks)
                                        if root_devices and dst.st_dev not in root_devices:
                                            continue
                                    stack.append(full_path)
                                    continue
                                if not dirent.is_file(follow_symlinks=follow_symlinks):
                                    continue

                                st = dirent.stat(follow_symlinks=follow_symlinks)
                                if not stat.S_ISREG(st.st_mode):
                                    continue
                                if same_device_only and root_devices and st.st_dev not in root_devices:
                                    continue
                            except OSError as exc:
                                add_error(full_path, str(exc))
                                continue

                            status["files_scanned"] += 1
                            status["bytes_indexed"] += st.st_size
                            status["current_file"] = full_path

                            if st.st_size < min_size:
                                emit_status()
                                continue
                            if max_size > 0 and st.st_size > max_size:
                                emit_status()
                                continue

                            # Deduplicate exact same path reached via overlapping root selections
                            real_file_key = (st.st_dev, st.st_ino, os.path.normpath(full_path))
                            if real_file_key in seen_real_files:
                                continue
                            seen_real_files.add(real_file_key)

                            # Optionally skip hardlinks pointing to an already-indexed inode
                            inode_key = (st.st_dev, st.st_ino)
                            if ignore_hardlinks and st.st_ino != 0:
                                if inode_key in seen_inodes:
                                    emit_status()
                                    continue
                                seen_inodes.add(inode_key)

                            entries.append(
                                FileEntry(
                                    path=os.path.normpath(full_path),
                                    name=name,
                                    directory=os.path.normpath(os.path.dirname(full_path)),
                                    size=st.st_size,
                                    mtime=st.st_mtime,
                                    dev=st.st_dev,
                                    ino=st.st_ino,
                                    nlink=st.st_nlink,
                                )
                            )
                            status["files_eligible"] = len(entries)
                            # Smooth asymptotic progress inside indexing phase (0 -> 19.5%)
                            status["percent"] = 19.5 * (1.0 - (1.0 / (1.0 + status["files_scanned"] / 1500.0)))
                            emit_status()
                except OSError as exc:
                    add_error(current_dir, str(exc))

        # ------------------------------------------------------------------
        # PHASE 2: GROUPING BY SIZE (OR NAME + SIZE) (20% -> 25%)
        # ------------------------------------------------------------------
        status["phase"] = "grouping"
        status["phase_label"] = "Raggruppamento iniziale dei file..."
        status["percent"] = 20.0
        emit_status(force=True)

        final_groups_raw: List[Tuple[str, List[FileEntry]]] = []

        if algo == "name_size":
            name_size_buckets: Dict[Tuple[str, int], List[FileEntry]] = defaultdict(list)
            for e in entries:
                check_cancel()
                name_size_buckets[(e.name, e.size)].append(e)
            candidate_buckets = [v for v in name_size_buckets.values() if len(v) >= 2]
            status["candidates"] = sum(len(v) for v in candidate_buckets)
            status["percent"] = 95.0
            for bucket in candidate_buckets:
                key = f"name_size:{bucket[0].name}:{bucket[0].size}"
                final_groups_raw.append((key, bucket))
        else:
            size_buckets: Dict[int, List[FileEntry]] = defaultdict(list)
            for e in entries:
                check_cancel()
                size_buckets[e.size].append(e)
            candidate_buckets = [v for v in size_buckets.values() if len(v) >= 2]
            candidates = [e for b in candidate_buckets for e in b]
            status["candidates"] = len(candidates)
            status["percent"] = 25.0
            emit_status(force=True)

            if not candidates:
                final_groups_raw = []
            else:
                phase_start_wall = time.time()

                # ----------------------------------------------------------
                # PHASE 3A: PARTIAL HASH (for size_partial_sha256 & partial_only)
                # ----------------------------------------------------------
                if algo in ("size_partial_sha256", "partial_only"):
                    status["phase"] = "partial_hashing"
                    status["phase_label"] = "Calcolo hash parziale (inizio/centro/fine)..."
                    est_partial_bytes = sum(partial_sample_bytes(e.size) for e in candidates)
                    status["bytes_total"] = est_partial_bytes
                    status["bytes_processed"] = 0
                    partial_end_pct = 95.0 if algo == "partial_only" else 48.0
                    partial_span = partial_end_pct - 25.0
                    bytes_done = 0

                    def on_partial_bytes(n: int) -> None:
                        nonlocal bytes_done
                        bytes_done += n
                        status["bytes_processed"] = bytes_done
                        elapsed_p = max(0.001, time.time() - phase_start_wall)
                        bps = bytes_done / elapsed_p
                        status["speed_bps"] = int(bps)
                        rem = max(0, est_partial_bytes - bytes_done)
                        status["eta_seconds"] = int(rem / bps) if bps > 0 else None
                        frac = min(1.0, bytes_done / max(1, est_partial_bytes))
                        status["percent"] = 25.0 + frac * partial_span
                        emit_status()

                    partial_buckets: Dict[Tuple[int, str], List[FileEntry]] = defaultdict(list)
                    for e in candidates:
                        check_cancel()
                        status["current_file"] = e.path
                        try:
                            ph = compute_partial_hash(e.path, e.size, check_cancel, on_partial_bytes)
                            partial_buckets[(e.size, ph)].append(e)
                        except ScanCancelledError:
                            raise
                        except OSError as exc:
                            add_error(e.path, str(exc))

                    candidate_buckets = [v for v in partial_buckets.values() if len(v) >= 2]
                    if algo == "partial_only":
                        for (sz, ph), bucket in partial_buckets.items():
                            if len(bucket) >= 2:
                                final_groups_raw.append((ph, bucket))

                # ----------------------------------------------------------
                # PHASE 3B: FULL HASH OR BYTE-BY-BYTE
                # ----------------------------------------------------------
                if algo != "partial_only" and candidate_buckets:
                    full_candidates = [e for b in candidate_buckets for e in b]
                    est_full_bytes = sum(e.size for e in full_candidates)
                    start_pct = 48.0 if algo == "size_partial_sha256" else 25.0
                    end_pct = 92.0 if verify_byte_by_byte and algo != "byte_by_byte" else 97.0
                    span = end_pct - start_pct
                    full_start_wall = time.time()
                    paused_offset_hooks.append(lambda d: _shift_full(d))

                    def _shift_full(delta: float) -> None:
                        nonlocal full_start_wall
                        full_start_wall += delta

                    bytes_done = 0

                    status["candidates"] = len(full_candidates)
                    status["bytes_total"] = max(1, est_full_bytes)
                    status["bytes_processed"] = 0

                    def on_full_bytes(n: int) -> None:
                        nonlocal bytes_done
                        bytes_done += n
                        status["bytes_processed"] = min(bytes_done, est_full_bytes)
                        elapsed_f = max(0.001, time.time() - full_start_wall)
                        bps = bytes_done / elapsed_f
                        status["speed_bps"] = int(bps)
                        rem = max(0, est_full_bytes - bytes_done)
                        status["eta_seconds"] = int(rem / bps) if bps > 0 else None
                        frac = min(1.0, bytes_done / max(1, est_full_bytes))
                        status["percent"] = start_pct + frac * span
                        emit_status()

                    if algo == "byte_by_byte":
                        status["phase"] = "comparing"
                        status["phase_label"] = "Confronto byte-per-byte dei candidati..."
                        emit_status(force=True)
                        for bucket in candidate_buckets:
                            check_cancel()
                            status["current_file"] = bucket[0].path
                            subgroups = partition_byte_by_byte(
                                bucket, check_cancel, on_full_bytes, add_error
                            )
                            for idx, sg in enumerate(subgroups):
                                digest = f"bytecmp:{sg[0].size}:{idx}:{uuid.uuid4().hex[:8]}"
                                final_groups_raw.append((digest, sg))
                                status["groups_found"] = len(final_groups_raw)
                                status["duplicate_files_found"] += len(sg)
                                status["wasted_bytes"] += sg[0].size * (len(sg) - 1)
                            maybe_emit_live_results(final_groups_raw)
                            # Account roughly for bucket bytes when early-exiting mismatch
                            emit_status()
                    else:
                        hash_algo = "sha256" if algo == "size_partial_sha256" else algo
                        status["phase"] = "hashing"
                        status["phase_label"] = f"Calcolo hash {hash_algo.upper()} completo..."
                        emit_status(force=True)

                        hash_buckets: Dict[Tuple[int, str], List[FileEntry]] = defaultdict(list)
                        for e in full_candidates:
                            check_cancel()
                            status["current_file"] = e.path
                            try:
                                digest = compute_full_hash(e.path, hash_algo, check_cancel, on_full_bytes)
                                hash_buckets[(e.size, digest)].append(e)
                                if len(hash_buckets[(e.size, digest)]) == 2:
                                    status["groups_found"] += 1
                                    status["duplicate_files_found"] += 2
                                    status["wasted_bytes"] += e.size
                                elif len(hash_buckets[(e.size, digest)]) > 2:
                                    status["duplicate_files_found"] += 1
                                    status["wasted_bytes"] += e.size
                                if status["groups_found"] > 0:
                                    maybe_emit_live_results(
                                        (d, m) for (_s, d), m in hash_buckets.items() if len(m) >= 2
                                    )
                            except ScanCancelledError:
                                raise
                            except OSError as exc:
                                add_error(e.path, str(exc))

                        prelim_groups = [
                            (digest, members)
                            for (_sz, digest), members in hash_buckets.items()
                            if len(members) >= 2
                        ]

                        if verify_byte_by_byte and prelim_groups:
                            status["phase"] = "verifying"
                            status["phase_label"] = "Verifica byte-per-byte di conferma..."
                            status["percent"] = 92.0
                            emit_status(force=True)
                            verify_total = len(prelim_groups)
                            for i, (digest, members) in enumerate(prelim_groups):
                                check_cancel()
                                confirmed = partition_byte_by_byte(
                                    members, check_cancel, None, add_error
                                )
                                for sg in confirmed:
                                    final_groups_raw.append((f"{digest}+bytecmp", sg))
                                status["percent"] = 92.0 + 5.0 * ((i + 1) / max(1, verify_total))
                                emit_status()
                        else:
                            final_groups_raw = prelim_groups

        # ------------------------------------------------------------------
        # PHASE 4: FINALIZING (97% -> 100%)
        # ------------------------------------------------------------------
        status["phase"] = "finalizing"
        status["phase_label"] = "Preparazione risultati..."
        status["percent"] = 98.0
        status["eta_seconds"] = 0
        emit_status(force=True)

        groups: List[Dict[str, Any]] = []
        for idx, (signature, members) in enumerate(final_groups_raw, start=1):
            members_sorted = sorted(members, key=lambda m: (m.mtime, m.path))
            files_out: List[Dict[str, Any]] = []
            for m in members_sorted:
                files_out.append(
                    {
                        "path": m.path,
                        "name": m.name,
                        "directory": m.directory,
                        "size": m.size,
                        "size_human": format_bytes(m.size),
                        "mtime": m.mtime,
                        "mtime_iso": datetime.fromtimestamp(m.mtime, tz=timezone.utc).isoformat(),
                        "dev": m.dev,
                        "ino": m.ino,
                        "nlink": m.nlink,
                    }
                )
            annotate_hardlinks(files_out)
            wasted = compute_wasted_bytes_for_group(files_out)
            groups.append(
                {
                    "id": f"g-{idx:05d}",
                    "signature": signature,
                    "size": members_sorted[0].size,
                    "size_human": format_bytes(members_sorted[0].size),
                    "count": len(files_out),
                    "wasted_bytes": wasted,
                    "wasted_bytes_human": format_bytes(wasted),
                    "files": files_out,
                }
            )

        groups.sort(key=lambda g: (-g["wasted_bytes"], -g["size"], -g["count"], g["files"][0]["name"]))
        # Re-number cleanly after sorting
        for idx, g in enumerate(groups, start=1):
            g["id"] = f"g-{idx:05d}"

        totals = compute_scan_totals(groups)
        directories = build_directory_stats(groups)

        results_payload = {
            "job_id": job_id,
            "algorithm": algo,
            "algorithm_name": algo_info["name"],
            "algorithm_risk": algo_info["risk"],
            "paths": paths,
            "options": options,
            "completed_at": now_iso(),
            "duration_seconds": round(time.time() - start_wall, 2),
            "files_scanned": status["files_scanned"],
            "files_eligible": status["files_eligible"],
            "errors_count": status["errors_count"],
            "errors": status["errors"],
            "summary": totals,
            "directories": directories,
            "groups": groups,
        }
        atomic_write_json(jp["results"], results_payload)

        status["status"] = "completed"
        status["phase"] = "completed"
        status["phase_label"] = "Scansione completata"
        status["percent"] = 100.0
        status["current_file"] = ""
        status["eta_seconds"] = 0
        status["finished_at"] = now_iso()
        status.update(totals)

        # Persist history & notification BEFORE marking status completed so
        # pollers observing status=="completed" immediately see both.
        update_history(state_dir, build_history_summary())
        if totals["groups_found"] > 0:
            add_notification(
                state_dir,
                "success",
                "Ricerca duplicati completata",
                (
                    f"Trovati {totals['groups_found']} gruppi duplicati "
                    f"({totals['duplicate_files_found']} file, "
                    f"{totals['wasted_bytes_human']} recuperabili)."
                ),
                job_id=job_id,
                meta=totals,
            )
        else:
            add_notification(
                state_dir,
                "info",
                "Ricerca duplicati completata",
                f"Nessun file duplicato trovato nei {len(paths)} percorsi analizzati.",
                job_id=job_id,
                meta=totals,
            )
        emit_status(force=True)
        return 0

    except ScanCancelledError:
        status["status"] = "cancelled"
        status["phase"] = "cancelled"
        status["phase_label"] = "Scansione annullata"
        status["current_file"] = ""
        status["eta_seconds"] = None
        status["finished_at"] = now_iso()
        update_history(state_dir, build_history_summary())
        add_notification(
            state_dir,
            "warning",
            "Scansione annullata",
            f"La scansione ({algo_info['short_name']}) è stata interrotta manualmente.",
            job_id=job_id,
        )
        emit_status(force=True)
        return 2

    except Exception as exc:
        status["status"] = "error"
        status["phase"] = "error"
        status["phase_label"] = f"Errore: {exc}"
        status["eta_seconds"] = None
        status["finished_at"] = now_iso()
        add_error("scanner", str(exc))
        update_history(state_dir, build_history_summary())
        add_notification(
            state_dir,
            "error",
            "Errore durante la scansione",
            str(exc),
            job_id=job_id,
        )
        emit_status(force=True)
        return 1


def start_scan(state_dir: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    dirs = ensure_state_dirs(state_dir)
    current = read_json(dirs["base"] / "current.json")
    if current and current.get("status") in ("running", "paused") and is_pid_alive(current.get("pid")):
        raise RuntimeError(
            "È già in corso una scansione in background. Attendine il completamento, riprendila o annullala."
        )

    paths = normalize_input_paths(payload.get("paths", []))
    algo = str(payload.get("algorithm", "size_partial_sha256")).strip()
    if algo not in ALGORITHM_MAP:
        raise ValueError(f"Algoritmo non riconosciuto: {algo}")

    raw_opts = payload.get("options") or {}
    excludes = raw_opts.get("exclude_patterns", [])
    if isinstance(excludes, str):
        excludes = [x.strip() for x in excludes.replace("\n", ",").split(",") if x.strip()]

    options = {
        "include_hidden": bool(raw_opts.get("include_hidden", False)),
        "follow_symlinks": bool(raw_opts.get("follow_symlinks", False)),
        "ignore_hardlinks": bool(raw_opts.get("ignore_hardlinks", True)),
        "same_device_only": bool(raw_opts.get("same_device_only", False)),
        "verify_byte_by_byte": bool(raw_opts.get("verify_byte_by_byte", False)),
        "min_size": max(0, int(raw_opts.get("min_size", 1))),
        "max_size": max(0, int(raw_opts.get("max_size", 0))),
        "exclude_patterns": list(excludes),
    }

    job_id = f"{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}"
    jp = job_paths(state_dir, job_id)
    jp["dir"].mkdir(parents=True, exist_ok=True)
    atomic_write_json(
        jp["config"],
        {
            "job_id": job_id,
            "paths": paths,
            "algorithm": algo,
            "options": options,
            "created_at": now_iso(),
        },
    )
    initial_status = {
        "job_id": job_id,
        "status": "running",
        "phase": "starting",
        "phase_label": "Avvio processo in background...",
        "percent": 0.0,
        "algorithm": algo,
        "algorithm_name": ALGORITHM_MAP[algo]["name"],
        "paths": paths,
        "options": options,
        "files_scanned": 0,
        "files_eligible": 0,
        "candidates": 0,
        "bytes_processed": 0,
        "bytes_total": 0,
        "speed_bps": 0,
        "eta_seconds": None,
        "current_file": "",
        "groups_found": 0,
        "duplicate_files_found": 0,
        "wasted_bytes": 0,
        "wasted_bytes_human": "0 B",
        "errors_count": 0,
        "errors": [],
        "started_at": now_iso(),
        "updated_at": now_iso(),
        "finished_at": None,
        "duration_seconds": 0.0,
        "pid": None,
    }
    atomic_write_json(jp["status"], initial_status)
    atomic_write_json(jp["current"], {
        "job_id": job_id,
        "status": "running",
        "percent": 0.0,
        "phase": "starting",
        "phase_label": "Avvio processo in background...",
        "updated_at": initial_status["updated_at"],
        "pid": None,
    })

    script_path = str(Path(__file__).resolve())
    cmd = [sys.executable, script_path, "--state-dir", state_dir, "worker", "--job-id", job_id]
    with jp["log"].open("ab") as log_fh:
        popen_kwargs: Dict[str, Any] = {
            "stdin": subprocess.DEVNULL,
            "stdout": log_fh,
            "stderr": log_fh,
            "close_fds": True,
        }
        if os.name == "nt":
            popen_kwargs["creationflags"] = (
                subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
            )
        else:
            popen_kwargs["start_new_session"] = True
        proc = subprocess.Popen(cmd, **popen_kwargs)

    initial_status["pid"] = proc.pid
    atomic_write_json(jp["status"], initial_status)
    atomic_write_json(jp["current"], {
        "job_id": job_id,
        "status": "running",
        "percent": 0.0,
        "phase": "starting",
        "phase_label": "Avvio processo in background...",
        "updated_at": now_iso(),
        "pid": proc.pid,
    })
    return initial_status


def get_status(state_dir: str, job_id: Optional[str] = None) -> Dict[str, Any]:
    dirs = ensure_state_dirs(state_dir)
    if not job_id:
        current = read_json(dirs["base"] / "current.json")
        if current and current.get("job_id"):
            job_id = current["job_id"]
        else:
            history = read_json(dirs["base"] / "history.json", []) or []
            if history:
                job_id = history[0]["job_id"]
            else:
                return {"status": "idle", "job_id": None, "percent": 0.0}

    jp = job_paths(state_dir, job_id)
    st = read_json(jp["status"])
    if not st:
        return {"status": "idle", "job_id": None, "percent": 0.0}

    # Detect unexpected worker death
    if st.get("status") == "running" and st.get("pid") and not is_pid_alive(st.get("pid")):
        # Give a tiny grace if file was just updated
        st["status"] = "error"
        st["phase"] = "error"
        st["phase_label"] = "Il processo in background si è interrotto in modo imprevisto."
        st["finished_at"] = now_iso()
        atomic_write_json(jp["status"], st)
        update_history(
            state_dir,
            {
                "job_id": st["job_id"],
                "status": "error",
                "algorithm": st.get("algorithm"),
                "algorithm_name": st.get("algorithm_name"),
                "paths": st.get("paths", []),
                "percent": st.get("percent", 0),
                "files_scanned": st.get("files_scanned", 0),
                "groups_found": st.get("groups_found", 0),
                "duplicate_files_found": st.get("duplicate_files_found", 0),
                "wasted_bytes": st.get("wasted_bytes", 0),
                "wasted_bytes_human": format_bytes(int(st.get("wasted_bytes", 0))),
                "errors_count": st.get("errors_count", 1),
                "started_at": st.get("started_at"),
                "finished_at": st["finished_at"],
                "duration_seconds": st.get("duration_seconds", 0),
            },
        )
    return st


def pause_scan(state_dir: str, job_id: Optional[str] = None) -> Dict[str, Any]:
    st = get_status(state_dir, job_id)
    if not st.get("job_id") or st.get("status") != "running":
        return {"paused": False, "message": "Nessuna scansione attiva da mettere in pausa."}

    jp = job_paths(state_dir, st["job_id"])
    jp["pause"].write_text(now_iso(), encoding="utf-8")
    return {"paused": True, "job_id": st["job_id"], "message": "Pausa richiesta."}


def resume_scan(state_dir: str, job_id: Optional[str] = None) -> Dict[str, Any]:
    st = get_status(state_dir, job_id)
    if not st.get("job_id") or st.get("status") not in ("paused", "running"):
        return {"resumed": False, "message": "Nessuna scansione in pausa da riprendere."}

    jp = job_paths(state_dir, st["job_id"])
    if jp["pause"].exists():
        try:
            jp["pause"].unlink()
        except OSError:
            pass
    return {"resumed": True, "job_id": st["job_id"], "message": "Ripresa richiesta."}


def cancel_scan(state_dir: str, job_id: Optional[str] = None) -> Dict[str, Any]:
    st = get_status(state_dir, job_id)
    if not st.get("job_id") or st.get("status") not in ("running", "paused"):
        return {"cancelled": False, "message": "Nessuna scansione attiva da annullare."}

    jp = job_paths(state_dir, st["job_id"])
    jp["cancel"].write_text(now_iso(), encoding="utf-8")
    if jp["pause"].exists():
        try:
            jp["pause"].unlink()
        except OSError:
            pass
    pid = st.get("pid")
    if pid and is_pid_alive(pid):
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    return {"cancelled": True, "job_id": st["job_id"], "message": "Annullamento richiesto."}


def get_results(
    state_dir: str,
    job_id: Optional[str] = None,
    search: str = "",
    directory: str = "",
    directory_recursive: bool = False,
    min_size: int = 0,
    sort_by: str = "wasted_desc",
    offset: int = 0,
    limit: int = 50,
    include_all: bool = False,
    allow_live: bool = False,
) -> Dict[str, Any]:
    dirs = ensure_state_dirs(state_dir)
    if not job_id:
        current = read_json(dirs["base"] / "current.json")
        if allow_live and current and current.get("status") in ("running", "paused") and current.get("job_id"):
            job_id = current["job_id"]
        else:
            history = read_json(dirs["base"] / "history.json", []) or []
            completed = [h for h in history if h.get("status") == "completed"]
            if completed:
                job_id = completed[0]["job_id"]
            else:
                return {"has_results": False, "job_id": None, "groups": [], "directories": []}

    jp = job_paths(state_dir, job_id)
    data = read_json(jp["results"])
    is_live = False
    if not data and allow_live:
        data = read_json(jp["live_results"])
        if data:
            is_live = True
    if not data:
        return {"has_results": False, "job_id": job_id, "groups": [], "directories": []}

    groups: List[Dict[str, Any]] = list(data.get("groups", []))

    search_l = search.strip().lower()
    dir_norm = os.path.normpath(directory) if directory.strip() else ""

    def dir_matches(file_dir: str) -> bool:
        if not dir_norm:
            return True
        fd = os.path.normpath(file_dir)
        if directory_recursive:
            return fd == dir_norm or fd.startswith(dir_norm + os.sep)
        return fd == dir_norm

    filtered: List[Dict[str, Any]] = []
    for g in groups:
        if min_size > 0 and int(g["size"]) < min_size:
            continue
        if dir_norm and not any(dir_matches(f["directory"]) for f in g["files"]):
            continue
        if search_l and not any(
            search_l in f["name"].lower() or search_l in f["path"].lower()
            for f in g["files"]
        ):
            continue
        filtered.append(g)

    if sort_by == "size_desc":
        filtered.sort(key=lambda g: (-g["size"], -g["wasted_bytes"]))
    elif sort_by == "size_asc":
        filtered.sort(key=lambda g: (g["size"], -g["count"]))
    elif sort_by == "count_desc":
        filtered.sort(key=lambda g: (-g["count"], -g["wasted_bytes"]))
    elif sort_by == "name_asc":
        filtered.sort(key=lambda g: g["files"][0]["name"].lower())
    else:
        filtered.sort(key=lambda g: (-g["wasted_bytes"], -g["size"], -g["count"]))

    total_filtered = len(filtered)
    if include_all:
        page_groups = filtered
    else:
        page_groups = filtered[max(0, offset) : max(0, offset) + max(1, limit)]

    return {
        "has_results": True,
        "is_live": is_live,
        "job_id": data["job_id"],
        "algorithm": data["algorithm"],
        "algorithm_name": data["algorithm_name"],
        "algorithm_risk": data.get("algorithm_risk", "none"),
        "paths": data["paths"],
        "options": data.get("options", {}),
        "completed_at": data["completed_at"],
        "duration_seconds": data.get("duration_seconds", 0),
        "files_scanned": data.get("files_scanned", 0),
        "errors_count": data.get("errors_count", 0),
        "summary": data["summary"],
        "directories": data["directories"],
        "total_filtered_groups": total_filtered,
        "offset": offset,
        "limit": limit,
        "groups": page_groups,
    }


def list_directories(path: str = "/", show_hidden: bool = False) -> Dict[str, Any]:
    if not path or not path.strip():
        target = "C:\\" if os.name == "nt" else "/"
    else:
        target = os.path.normpath(path.strip())

    if not os.path.exists(target) or not os.path.isdir(target):
        raise FileNotFoundError(f"Directory non trovata: {target}")

    entries: List[Dict[str, Any]] = []
    error = None
    try:
        with os.scandir(target) as it:
            for de in it:
                name = de.name
                if not show_hidden and name.startswith("."):
                    continue
                try:
                    if not de.is_dir(follow_symlinks=False):
                        continue
                    entries.append(
                        {
                            "name": name,
                            "path": os.path.normpath(de.path),
                            "is_symlink": de.is_symlink(),
                        }
                    )
                except OSError:
                    continue
    except OSError as exc:
        error = str(exc)

    entries.sort(key=lambda e: e["name"].lower())
    parent = os.path.dirname(target)
    if parent == target:
        parent = ""

    quick_paths: List[Dict[str, str]] = []
    if os.name == "nt":
        for drive in ("C:\\", "D:\\", "E:\\"):
            if os.path.isdir(drive):
                quick_paths.append({"label": drive, "path": drive})
    else:
        for label, p in (
            ("Root /", "/"),
            ("/srv (Dischi OMV)", "/srv"),
            ("/mnt", "/mnt"),
            ("/media", "/media"),
            ("/home", "/home"),
        ):
            if os.path.isdir(p):
                quick_paths.append({"label": label, "path": p})

    return {
        "current": target,
        "parent": parent,
        "directories": entries,
        "quick_paths": quick_paths,
        "error": error,
    }


def delete_files(state_dir: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    job_id = str(payload.get("job_id", "")).strip()
    raw_paths = payload.get("paths", [])
    allow_all_copies = bool(payload.get("allow_delete_all_copies", False))

    if not job_id:
        raise ValueError("Parametro job_id mancante.")
    if not isinstance(raw_paths, list) or not raw_paths:
        raise ValueError("Nessun file selezionato per l'eliminazione.")

    jp = job_paths(state_dir, job_id)
    data = read_json(jp["results"])
    if not data:
        raise FileNotFoundError(f"Risultati non trovati per il job {job_id}")

    selected_norm = {os.path.normpath(p) for p in raw_paths if isinstance(p, str) and p.strip()}
    if not selected_norm:
        raise ValueError("Nessun percorso valido selezionato.")

    # Map allowed paths from scan results (defense in depth: refuse arbitrary paths)
    allowed_paths = set()
    affected_all_copies_groups: List[Dict[str, Any]] = []
    for g in data.get("groups", []):
        group_paths = [os.path.normpath(f["path"]) for f in g["files"]]
        for gp in group_paths:
            allowed_paths.add(gp)
        if group_paths and all(gp in selected_norm for gp in group_paths):
            affected_all_copies_groups.append(
                {
                    "id": g["id"],
                    "name": g["files"][0]["name"],
                    "size": g["size"],
                    "size_human": g["size_human"],
                    "count": len(group_paths),
                    "paths": group_paths,
                }
            )

    unauthorized = sorted(p for p in selected_norm if p not in allowed_paths)
    if unauthorized:
        raise PermissionError(
            f"Alcuni percorsi non appartengono ai risultati della scansione: {unauthorized[:3]}"
        )

    # Server-side guard for deleting ALL copies of a file
    if affected_all_copies_groups and not allow_all_copies:
        return {
            "status": "confirmation_required",
            "code": "ALL_COPIES_SELECTED",
            "message": (
                f"Attenzione: in {len(affected_all_copies_groups)} gruppi sono state selezionate "
                "TUTTE le copie del file. Conferma esplicitamente se desideri eliminare tutte le copie."
            ),
            "all_copies_groups": affected_all_copies_groups,
        }

    deleted: List[str] = []
    failed: List[Dict[str, str]] = []
    freed_bytes = 0
    hardlink_notes: List[str] = []

    for target in sorted(selected_norm):
        try:
            st = os.lstat(target)
            if stat.S_ISLNK(st.st_mode):
                failed.append({"path": target, "error": "Rifiutato: è un collegamento simbolico."})
                continue
            if not stat.S_ISREG(st.st_mode):
                failed.append({"path": target, "error": "Rifiutato: non è un file regolare."})
                continue
            was_hardlink = st.st_nlink > 1
            file_size = st.st_size
            os.unlink(target)
            deleted.append(target)
            if was_hardlink:
                hardlink_notes.append(
                    f"{target} era un hardlink (st_nlink={st.st_nlink}): lo spazio viene liberato solo quando l'ultimo link è rimosso."
                )
            else:
                freed_bytes += file_size
        except FileNotFoundError:
            # Already deleted externally; remove from results too
            deleted.append(target)
        except OSError as exc:
            if exc.errno == errno.EACCES:
                failed.append({"path": target, "error": "Permesso negato."})
            else:
                failed.append({"path": target, "error": str(exc)})

    deleted_set = set(deleted)

    # Update stored results so UI reflects remaining duplicates accurately
    new_groups: List[Dict[str, Any]] = []
    for g in data.get("groups", []):
        remaining = [f for f in g["files"] if os.path.normpath(f["path"]) not in deleted_set]
        if len(remaining) >= 2:
            annotate_hardlinks(remaining)
            wasted = compute_wasted_bytes_for_group(remaining)
            g["files"] = remaining
            g["count"] = len(remaining)
            g["wasted_bytes"] = wasted
            g["wasted_bytes_human"] = format_bytes(wasted)
            new_groups.append(g)

    data["groups"] = new_groups
    data["summary"] = compute_scan_totals(new_groups)
    data["directories"] = build_directory_stats(new_groups)
    data["updated_at"] = now_iso()
    atomic_write_json(jp["results"], data)

    # Update history counts too
    dirs = ensure_state_dirs(state_dir)
    hpath = dirs["base"] / "history.json"
    history = read_json(hpath, []) or []
    for item in history:
        if item.get("job_id") == job_id:
            item.update(data["summary"])
            break
    atomic_write_json(hpath, history)

    # Audit log of deletion
    dpath = dirs["base"] / "deletions.json"
    deletions = read_json(dpath, []) or []
    audit = {
        "id": uuid.uuid4().hex[:12],
        "job_id": job_id,
        "deleted_at": now_iso(),
        "deleted_count": len(deleted),
        "failed_count": len(failed),
        "freed_bytes": freed_bytes,
        "freed_bytes_human": format_bytes(freed_bytes),
        "all_copies_allowed": allow_all_copies,
        "all_copies_groups_count": len(affected_all_copies_groups),
        "deleted_paths": deleted[:200],
    }
    deletions.insert(0, audit)
    atomic_write_json(dpath, deletions[:100])

    add_notification(
        state_dir,
        "success" if not failed else "warning",
        "Eliminazione completata",
        (
            f"Eliminati {len(deleted)} file ({format_bytes(freed_bytes)} liberati)"
            + (f", {len(failed)} errori." if failed else ".")
        ),
        job_id=job_id,
    )

    return {
        "status": "ok",
        "deleted": deleted,
        "deleted_count": len(deleted),
        "failed": failed,
        "failed_count": len(failed),
        "freed_bytes": freed_bytes,
        "freed_bytes_human": format_bytes(freed_bytes),
        "hardlink_notes": hardlink_notes,
        "all_copies_deleted_groups": len(affected_all_copies_groups) if allow_all_copies else 0,
        "updated_summary": data["summary"],
    }


def get_history(state_dir: str) -> Dict[str, Any]:
    dirs = ensure_state_dirs(state_dir)
    jobs = read_json(dirs["base"] / "history.json", []) or []
    deletions = read_json(dirs["base"] / "deletions.json", []) or []
    return {"jobs": jobs, "deletions": deletions}


def clear_all_history(state_dir: str) -> Dict[str, Any]:
    import shutil

    dirs = ensure_state_dirs(state_dir)
    hpath = dirs["base"] / "history.json"
    jobs = read_json(hpath, []) or []
    kept_jobs: List[Dict[str, Any]] = []
    removed_count = 0

    for item in jobs:
        jid = item.get("job_id")
        if not jid:
            continue
        st = get_status(state_dir, jid)
        if st.get("status") == "running":
            kept_jobs.append(item)
            continue
        jp = job_paths(state_dir, jid)
        if jp["dir"].exists():
            shutil.rmtree(jp["dir"], ignore_errors=True)
        if jp["log"].exists():
            try:
                jp["log"].unlink()
            except OSError:
                pass
        removed_count += 1

    atomic_write_json(hpath, kept_jobs)
    atomic_write_json(dirs["base"] / "deletions.json", [])
    current = read_json(dirs["base"] / "current.json")
    if current and current.get("status") != "running":
        atomic_write_json(
            dirs["base"] / "current.json",
            {"job_id": None, "status": "idle", "percent": 0.0},
        )
    return {"ok": True, "removed_jobs": removed_count, "kept_running": len(kept_jobs)}


def export_history_text(
    state_dir: str,
    include_duplicates: bool = False,
    job_id: Optional[str] = None,
) -> str:
    hist = get_history(state_dir)
    jobs = hist.get("jobs", [])
    if job_id:
        jobs = [j for j in jobs if j.get("job_id") == job_id]
    deletions = hist.get("deletions", [])
    if job_id:
        deletions = [d for d in deletions if d.get("job_id") == job_id]

    title_suffix = " (Con File Duplicati)" if include_duplicates else ""
    lines = [
        "====================================================================",
        f"  OpenMediaVault Duplicate Finder - Esportazione Cronologia{title_suffix}",
        f"  Generato il (UTC): {now_iso()}",
        "====================================================================",
        "",
        f"--- SCANSIONI REGISTRATE ({len(jobs)}) ---",
        "",
    ]
    if not jobs:
        lines.append("(Nessuna scansione registrata)")
    else:
        for idx, j in enumerate(jobs, start=1):
            jid = j.get("job_id", "-")
            lines.append(f"[{idx}] Job ID      : {jid}")
            lines.append(f"    Stato       : {j.get('status', '-')}")
            lines.append(f"    Avviata     : {j.get('started_at', '-')}")
            lines.append(f"    Completata  : {j.get('finished_at') or '-'}")
            lines.append(f"    Durata (s)  : {j.get('duration_seconds', 0)}")
            lines.append(f"    Algoritmo   : {j.get('algorithm_name') or j.get('algorithm', '-')}")
            lines.append(f"    Percorsi    : {', '.join(j.get('paths') or [])}")
            lines.append(f"    Progresso   : {j.get('percent', 0)}%")
            lines.append(f"    File letti  : {j.get('files_scanned', 0)}")
            lines.append(f"    Gruppi dup. : {j.get('groups_found', 0)}")
            lines.append(f"    File dup.   : {j.get('duplicate_files_found', 0)}")
            lines.append(f"    Spazio rec. : {j.get('wasted_bytes_human', '0 B')}")
            if include_duplicates and jid != "-":
                jp = job_paths(state_dir, jid)
                res_data = read_json(jp["results"]) or read_json(jp["live_results"])
                if res_data and res_data.get("groups"):
                    groups = res_data["groups"]
                    lines.append(f"    --- File Duplicati ({len(groups)} gruppi) ---")
                    for g_idx, g in enumerate(groups, start=1):
                        lines.append(
                            f"      Gruppo #{g_idx} | {g.get('size_human', '0 B')} x {g.get('count', 0)} copie "
                            f"| Recuperabili: {g.get('wasted_bytes_human', '0 B')}"
                        )
                        for f in g.get("files", []):
                            lines.append(f"        - {f.get('path', '')}")
                else:
                    lines.append("    --- File Duplicati: nessuno ---")
            lines.append("")

    lines.append(f"--- REGISTRO ELIMINAZIONI ({len(deletions)}) ---\n")
    if not deletions:
        lines.append("(Nessuna eliminazione effettuata)")
    else:
        for idx, d in enumerate(deletions, start=1):
            lines.append(f"[{idx}] Data        : {d.get('deleted_at', '-')}")
            lines.append(f"    Job ID      : {d.get('job_id', '-')}")
            lines.append(f"    Eliminati   : {d.get('deleted_count', 0)}")
            lines.append(f"    Errori      : {d.get('failed_count', 0)}")
            lines.append(f"    Spazio lib. : {d.get('freed_bytes_human', '0 B')}")
            lines.append(
                f"    Tutte copie : {'Sì' if d.get('all_copies_allowed') and d.get('all_copies_groups_count', 0) > 0 else 'No'}"
            )
            lines.append("")

    return "\n".join(lines)


def get_notifications(state_dir: str) -> Dict[str, Any]:
    dirs = ensure_state_dirs(state_dir)
    items = read_json(dirs["base"] / "notifications.json", []) or []
    unread = sum(1 for i in items if not i.get("read"))
    return {"items": items, "unread_count": unread}


def dismiss_notification(state_dir: str, notification_id: Optional[str] = None, dismiss_all: bool = False) -> Dict[str, Any]:
    dirs = ensure_state_dirs(state_dir)
    npath = dirs["base"] / "notifications.json"
    items: List[Dict[str, Any]] = read_json(npath, []) or []
    for item in items:
        if dismiss_all or item.get("id") == notification_id:
            item["read"] = True
    atomic_write_json(npath, items)
    unread = sum(1 for i in items if not i.get("read"))
    return {"ok": True, "unread_count": unread}


def clear_job(state_dir: str, job_id: str) -> Dict[str, Any]:
    dirs = ensure_state_dirs(state_dir)
    st = get_status(state_dir, job_id)
    if st.get("status") == "running":
        raise RuntimeError("Impossibile eliminare un job attualmente in esecuzione.")
    jp = job_paths(state_dir, job_id)
    if jp["dir"].exists():
        import shutil
        shutil.rmtree(jp["dir"], ignore_errors=True)
    if jp["log"].exists():
        try:
            jp["log"].unlink()
        except OSError:
            pass
    hpath = dirs["base"] / "history.json"
    history = [h for h in (read_json(hpath, []) or []) if h.get("job_id") != job_id]
    atomic_write_json(hpath, history)
    current = read_json(dirs["base"] / "current.json")
    if current and current.get("job_id") == job_id:
        atomic_write_json(dirs["base"] / "current.json", {"job_id": None, "status": "idle", "percent": 0.0})
    return {"ok": True, "job_id": job_id}


# ---------------------------------------------------------------------------
# Web UI Authentication (default: admin / openmediavault, forced first change)
# ---------------------------------------------------------------------------

AUTH_SESSION_TTL_SEC = 24 * 3600
PBKDF2_ITERS = 200_000


def _hash_password(password: str, salt: Optional[bytes] = None) -> str:
    if salt is None:
        salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERS)
    return "pbkdf2_sha256$%d$%s$%s" % (
        PBKDF2_ITERS,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(dk).decode("ascii"),
    )


def _verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iters_s, salt_b64, dk_b64 = stored.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iters = int(iters_s)
        salt = base64.b64decode(salt_b64.encode("ascii"))
        expected = base64.b64decode(dk_b64.encode("ascii"))
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def _load_auth(state_dir: str) -> Dict[str, Any]:
    dirs = ensure_state_dirs(state_dir)
    apath = dirs["base"] / "auth.json"
    data = read_json(apath)
    if not isinstance(data, dict) or not data.get("password_hash"):
        data = {
            "username": "admin",
            "password_hash": _hash_password("openmediavault"),
            "must_change_password": True,
            "sessions": {},
            "updated_at": now_iso(),
        }
        atomic_write_json(apath, data)
    return data


def _save_auth(state_dir: str, data: Dict[str, Any]) -> None:
    dirs = ensure_state_dirs(state_dir)
    apath = dirs["base"] / "auth.json"
    # Prune expired sessions
    now_ts = time.time()
    sessions = {
        tok: info
        for tok, info in (data.get("sessions") or {}).items()
        if isinstance(info, dict) and float(info.get("expires_at", 0)) > now_ts
    }
    data["sessions"] = sessions
    atomic_write_json(apath, data)


def _is_valid_token(data: Dict[str, Any], token: str) -> bool:
    if not token:
        return False
    sess = (data.get("sessions") or {}).get(token)
    if not isinstance(sess, dict):
        return False
    return float(sess.get("expires_at", 0)) > time.time()


def auth_status(state_dir: str, token: str = "") -> Dict[str, Any]:
    data = _load_auth(state_dir)
    valid = _is_valid_token(data, token)
    return {
        "authenticated": valid,
        "username": data.get("username", "admin") if valid else None,
        "must_change_password": bool(data.get("must_change_password", True)) if valid else False,
    }


def auth_login(state_dir: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    username = str(payload.get("username", "")).strip()
    password = str(payload.get("password", ""))
    data = _load_auth(state_dir)

    expected_user = str(data.get("username", "admin"))
    if not hmac.compare_digest(username, expected_user) or not _verify_password(
        password, str(data.get("password_hash", ""))
    ):
        raise PermissionError("Credenziali non valide.")

    token = secrets.token_urlsafe(32)
    sessions = dict(data.get("sessions") or {})
    sessions[token] = {
        "username": expected_user,
        "created_at": time.time(),
        "expires_at": time.time() + AUTH_SESSION_TTL_SEC,
    }
    data["sessions"] = sessions
    _save_auth(state_dir, data)
    return {
        "authenticated": True,
        "token": token,
        "username": expected_user,
        "must_change_password": bool(data.get("must_change_password", True)),
    }


def auth_change_password(state_dir: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    token = str(payload.get("token", "")).strip()
    current_pw = str(payload.get("current_password", ""))
    new_pw = str(payload.get("new_password", ""))
    new_user = str(payload.get("new_username", "")).strip()

    data = _load_auth(state_dir)
    if not _is_valid_token(data, token):
        raise PermissionError("Sessione non valida o scaduta.")
    if not _verify_password(current_pw, str(data.get("password_hash", ""))):
        raise ValueError("La password attuale non è corretta.")
    if len(new_pw) < 8:
        raise ValueError("La nuova password deve contenere almeno 8 caratteri.")
    if new_pw == "openmediavault":
        raise ValueError("Non puoi riutilizzare la password predefinita 'openmediavault'.")

    if new_user:
        if len(new_user) < 3 or any(c.isspace() for c in new_user):
            raise ValueError("Il nome utente deve avere almeno 3 caratteri senza spazi.")
        data["username"] = new_user

    data["password_hash"] = _hash_password(new_pw)
    data["must_change_password"] = False
    data["updated_at"] = now_iso()
    _save_auth(state_dir, data)
    return {
        "ok": True,
        "username": data["username"],
        "must_change_password": False,
    }


def auth_logout(state_dir: str, token: str = "") -> Dict[str, Any]:
    data = _load_auth(state_dir)
    if token and token in (data.get("sessions") or {}):
        del data["sessions"][token]
        _save_auth(state_dir, data)
    return {"ok": True}


def auth_reset_default(state_dir: str) -> Dict[str, Any]:
    dirs = ensure_state_dirs(state_dir)
    apath = dirs["base"] / "auth.json"
    data = {
        "username": "admin",
        "password_hash": _hash_password("openmediavault"),
        "must_change_password": True,
        "sessions": {},
        "updated_at": now_iso(),
    }
    atomic_write_json(apath, data)
    return {"ok": True, "username": "admin", "must_change_password": True}


def auth_set_password(state_dir: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    """Set Web UI password directly from OMV admin Settings."""
    new_pw = str(payload.get("new_password", ""))
    if len(new_pw) < 8:
        raise ValueError("La nuova password deve contenere almeno 8 caratteri.")
    data = _load_auth(state_dir)
    data["password_hash"] = _hash_password(new_pw)
    data["must_change_password"] = False
    data["sessions"] = {}
    data["updated_at"] = now_iso()
    _save_auth(state_dir, data)
    return {"ok": True, "username": data.get("username", "admin"), "must_change_password": False}


def validate_preview_path(state_dir: str, job_id: str, target_path: str) -> Dict[str, Any]:
    """Verify that target_path belongs to job_id's duplicate results (allowlist)."""
    if not job_id or not target_path:
        raise ValueError("Parametri job_id e path obbligatori.")
    jp = job_paths(state_dir, job_id)
    data = read_json(jp["results"]) or read_json(jp["live_results"])
    if not data:
        raise FileNotFoundError(f"Risultati non trovati per il job {job_id}")

    norm_target = os.path.normpath(target_path)
    matched_entry = None
    for g in data.get("groups", []):
        for f in g.get("files", []):
            if os.path.normpath(f.get("path", "")) == norm_target:
                matched_entry = f
                break
        if matched_entry:
            break

    if not matched_entry:
        raise PermissionError("Percorso non autorizzato: il file non appartiene ai risultati della scansione.")

    st = os.lstat(norm_target)
    if stat.S_ISLNK(st.st_mode):
        raise PermissionError("Anteprima rifiutata per collegamenti simbolici.")
    if not stat.S_ISREG(st.st_mode):
        raise PermissionError("Il percorso non è un file regolare.")

    return {
        "allowed": True,
        "path": norm_target,
        "name": matched_entry.get("name") or os.path.basename(norm_target),
        "size": st.st_size,
    }


def read_stdin_json() -> Dict[str, Any]:
    raw = sys.stdin.read().strip()
    if not raw:
        return {}
    return json.loads(raw)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="OMV Duplicate Finder Engine")
    parser.add_argument("--version", action="version", version=f"openmediavault-duplicatefinder {APP_VERSION}")
    parser.add_argument("--state-dir", default=DEFAULT_STATE_DIR)
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("algorithms")

    p_list = sub.add_parser("list-dirs")
    p_list.add_argument("--path", default="/")
    p_list.add_argument("--show-hidden", action="store_true")

    sub.add_parser("start")

    p_worker = sub.add_parser("worker")
    p_worker.add_argument("--job-id", required=True)

    p_status = sub.add_parser("status")
    p_status.add_argument("--job-id", default=None)

    p_pause = sub.add_parser("pause")
    p_pause.add_argument("--job-id", default=None)

    p_resume = sub.add_parser("resume")
    p_resume.add_argument("--job-id", default=None)

    p_cancel = sub.add_parser("cancel")
    p_cancel.add_argument("--job-id", default=None)

    p_results = sub.add_parser("results")
    p_results.add_argument("--stdin-json", action="store_true")
    p_results.add_argument("--job-id", default=None)

    sub.add_parser("history")
    sub.add_parser("clear-history")
    p_exph = sub.add_parser("export-history")
    p_exph.add_argument("--include-duplicates", action="store_true")
    p_exph.add_argument("--job-id", default=None)
    sub.add_parser("notifications")

    p_dismiss = sub.add_parser("dismiss-notification")
    p_dismiss.add_argument("--id", default=None)
    p_dismiss.add_argument("--all", action="store_true")

    sub.add_parser("delete")

    p_clear = sub.add_parser("clear-job")
    p_clear.add_argument("--job-id", required=True)

    sub.add_parser("auth-status")
    sub.add_parser("auth-login")
    sub.add_parser("auth-change-password")
    sub.add_parser("auth-logout")
    sub.add_parser("auth-reset")
    sub.add_parser("auth-set-password")
    sub.add_parser("validate-preview")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "algorithms":
            out = {"algorithms": ALGORITHMS}
        elif args.cmd == "list-dirs":
            out = list_directories(args.path, args.show_hidden)
        elif args.cmd == "start":
            out = start_scan(args.state_dir, read_stdin_json())
        elif args.cmd == "worker":
            return run_scan_job(args.state_dir, args.job_id)
        elif args.cmd == "status":
            out = get_status(args.state_dir, args.job_id)
        elif args.cmd == "pause":
            out = pause_scan(args.state_dir, args.job_id)
        elif args.cmd == "resume":
            out = resume_scan(args.state_dir, args.job_id)
        elif args.cmd == "cancel":
            out = cancel_scan(args.state_dir, args.job_id)
        elif args.cmd == "results":
            p = read_stdin_json() if args.stdin_json else {"job_id": args.job_id}
            out = get_results(
                args.state_dir,
                job_id=p.get("job_id") or None,
                search=str(p.get("search", "")),
                directory=str(p.get("directory", "")),
                directory_recursive=bool(p.get("directory_recursive", False)),
                min_size=int(p.get("min_size", 0)),
                sort_by=str(p.get("sort_by", "wasted_desc")),
                offset=int(p.get("offset", 0)),
                limit=int(p.get("limit", 50)),
                include_all=bool(p.get("include_all", False)),
                allow_live=bool(p.get("allow_live", False)),
            )
        elif args.cmd == "history":
            out = get_history(args.state_dir)
        elif args.cmd == "clear-history":
            out = clear_all_history(args.state_dir)
        elif args.cmd == "export-history":
            fname = (
                f"omv-duplicatefinder-duplicati-{args.job_id}.txt"
                if args.job_id
                else (
                    "omv-duplicatefinder-cronologia-duplicati.txt"
                    if args.include_duplicates
                    else "omv-duplicatefinder-cronologia.txt"
                )
            )
            out = {
                "filename": fname,
                "content": export_history_text(
                    args.state_dir,
                    include_duplicates=args.include_duplicates,
                    job_id=args.job_id or None,
                ),
            }
        elif args.cmd == "notifications":
            out = get_notifications(args.state_dir)
        elif args.cmd == "dismiss-notification":
            out = dismiss_notification(args.state_dir, args.id, args.all)
        elif args.cmd == "delete":
            out = delete_files(args.state_dir, read_stdin_json())
        elif args.cmd == "clear-job":
            out = clear_job(args.state_dir, args.job_id)
        elif args.cmd == "auth-status":
            p = read_stdin_json()
            out = auth_status(args.state_dir, str(p.get("token", "")))
        elif args.cmd == "auth-login":
            out = auth_login(args.state_dir, read_stdin_json())
        elif args.cmd == "auth-change-password":
            out = auth_change_password(args.state_dir, read_stdin_json())
        elif args.cmd == "auth-logout":
            p = read_stdin_json()
            out = auth_logout(args.state_dir, str(p.get("token", "")))
        elif args.cmd == "auth-reset":
            out = auth_reset_default(args.state_dir)
        elif args.cmd == "auth-set-password":
            out = auth_set_password(args.state_dir, read_stdin_json())
        elif args.cmd == "validate-preview":
            p = read_stdin_json()
            out = validate_preview_path(args.state_dir, str(p.get("job_id", "")), str(p.get("path", "")))
        else:
            raise ValueError(f"Comando sconosciuto: {args.cmd}")

        sys.stdout.write(json.dumps(out, ensure_ascii=False))
        return 0
    except Exception as exc:
        err = {"error": str(exc), "type": type(exc).__name__}
        sys.stderr.write(json.dumps(err, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
