#!/usr/bin/env python3
"""Lightweight local preview server for openmediavault-duplicatefinder UI.

Serves var/www/openmediavault-duplicatefinder/ under /duplicatefinder/
and emulates OpenMediaVault's /rpc.php endpoint backed directly by
omv_dedup_engine.py so you can test the full UI in any browser locally.
"""

from __future__ import annotations

import argparse
import json
import mimetypes
import sys
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict

ROOT = Path(__file__).resolve().parent.parent
WEB_DIR = ROOT / "var" / "www" / "openmediavault-duplicatefinder"
ENGINE_DIR = ROOT / "usr" / "lib" / "openmediavault-duplicatefinder"
sys.path.insert(0, str(ENGINE_DIR))

import omv_dedup_engine as engine  # noqa: E402


def make_handler(state_dir: str, demo_locations: list):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            pass

        def _send_json(self, code: int, payload: Any) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path in ("/", "/duplicatefinder"):
                self.send_response(302)
                self.send_header("Location", "/duplicatefinder/")
                self.end_headers()
                return
            if path.startswith("/duplicatefinder/"):
                rel = path[len("/duplicatefinder/") :] or "index.html"
                target = (WEB_DIR / rel).resolve()
                if not str(target).startswith(str(WEB_DIR.resolve())) or not target.is_file():
                    self.send_error(404)
                    return
                ctype = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
                data = target.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            self.send_error(404)

        def do_POST(self) -> None:
            req_path = self.path.split("?", 1)[0]
            if req_path not in ("/rpc.php", "/api.php", "/duplicatefinder/api.php"):
                self.send_error(404)
                return
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
            service = body.get("service")
            method = body.get("method")
            params: Dict[str, Any] = body.get("params") or {}
            token = (self.headers.get("X-DF-TOKEN") or "").strip()

            try:
                if service != "DuplicateFinder":
                    raise ValueError(f"Unsupported service: {service}")

                if method == "authStatus":
                    self._send_json(200, {"response": engine.auth_status(state_dir, token), "error": None})
                    return
                if method == "authLogin":
                    self._send_json(200, {"response": engine.auth_login(state_dir, params), "error": None})
                    return

                if req_path in ("/api.php", "/duplicatefinder/api.php"):
                    auth = engine.auth_status(state_dir, token)
                    if not auth.get("authenticated"):
                        self._send_json(401, {"response": None, "error": {"code": 401, "message": "Autenticazione richiesta."}})
                        return
                    if method == "authChangePassword":
                        p = dict(params)
                        p["token"] = token
                        self._send_json(200, {"response": engine.auth_change_password(state_dir, p), "error": None})
                        return
                    if method == "authLogout":
                        self._send_json(200, {"response": engine.auth_logout(state_dir, token), "error": None})
                        return
                    if auth.get("must_change_password"):
                        self._send_json(403, {"response": None, "error": {"code": 4031, "message": "PASSWORD_CHANGE_REQUIRED: Al primo accesso è obbligatorio cambiare la password predefinita."}})
                        return

                if method == "getSettings":
                    resp = {"enable": True, "port": 8089, "sslcertificateref": ""}
                elif method == "getAlgorithms":
                    resp = {"algorithms": engine.ALGORITHMS}
                elif method == "getSharedFolders":
                    resp = {"locations": demo_locations}
                elif method == "listDirectories":
                    resp = engine.list_directories(
                        params.get("path") or "/", bool(params.get("show_hidden", False))
                    )
                    resp["omv_locations"] = demo_locations
                elif method == "startScan":
                    resp = engine.start_scan(state_dir, params)
                elif method == "getStatus":
                    resp = engine.get_status(state_dir, params.get("job_id"))
                elif method == "pauseScan":
                    resp = engine.pause_scan(state_dir, params.get("job_id"))
                elif method == "resumeScan":
                    resp = engine.resume_scan(state_dir, params.get("job_id"))
                elif method == "cancelScan":
                    resp = engine.cancel_scan(state_dir, params.get("job_id"))
                elif method == "getResults":
                    resp = engine.get_results(
                        state_dir,
                        job_id=params.get("job_id"),
                        search=str(params.get("search", "")),
                        directory=str(params.get("directory", "")),
                        directory_recursive=bool(params.get("directory_recursive", False)),
                        min_size=int(params.get("min_size", 0)),
                        sort_by=str(params.get("sort_by", "wasted_desc")),
                        offset=int(params.get("offset", 0)),
                        limit=int(params.get("limit", 50)),
                        include_all=bool(params.get("include_all", False)),
                        allow_live=bool(params.get("allow_live", False)),
                    )
                elif method == "getHistory":
                    resp = engine.get_history(state_dir)
                elif method == "clearAllHistory":
                    resp = engine.clear_all_history(state_dir)
                elif method == "exportHistory":
                    inc = bool(params.get("include_duplicates", False))
                    jid = params.get("job_id") or None
                    fname = (
                        f"omv-duplicatefinder-duplicati-{jid}.txt"
                        if jid
                        else (
                            "omv-duplicatefinder-cronologia-duplicati.txt"
                            if inc
                            else "omv-duplicatefinder-cronologia.txt"
                        )
                    )
                    resp = {
                        "filename": fname,
                        "content": engine.export_history_text(state_dir, include_duplicates=inc, job_id=jid),
                    }
                elif method == "getNotifications":
                    resp = engine.get_notifications(state_dir)
                elif method == "dismissNotification":
                    resp = engine.dismiss_notification(
                        state_dir, params.get("id"), bool(params.get("all", False))
                    )
                elif method == "deleteFiles":
                    resp = engine.delete_files(state_dir, params)
                elif method == "clearJob":
                    resp = engine.clear_job(state_dir, params["job_id"])
                else:
                    raise ValueError(f"Unsupported method: {method}")

                self._send_json(200, {"response": resp, "error": None})
            except Exception as exc:
                self._send_json(200, {"response": None, "error": {"code": 0, "message": str(exc)}})

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8089)
    parser.add_argument("--state-dir", default=str(Path(tempfile.gettempdir()) / "omv_dedup_dev"))
    parser.add_argument("--demo-dir", default="")
    args = parser.parse_args()

    locs = []
    if args.demo_dir and Path(args.demo_dir).is_dir():
        locs.append({"type": "sharedfolder", "label": "Demo Folder", "path": args.demo_dir})

    server = ThreadingHTTPServer((args.host, args.port), make_handler(args.state_dir, locs))
    display_host = "127.0.0.1" if args.host == "0.0.0.0" else args.host
    print(f"OMV Duplicate Finder preview running at http://{display_host}:{args.port}/duplicatefinder/")
    server.serve_forever()


if __name__ == "__main__":
    main()
