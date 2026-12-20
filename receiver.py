#!/usr/bin/env python3
"""照片備份中繼接收站（只用 Python 標準函式庫）。

流程：iPhone App --PUT /upload--> 本程式（暫存） --Muse 同步--> Muse 雲端硬碟
同步完成後 Muse 呼叫 POST /api/ack，本程式驗證 SHA-256 相符才刪除暫存檔。

環境變數：
  BACKUP_TOKEN  必填，上傳與同步 API 的 Bearer token（不要寫死在程式裡）
  BACKUP_DIR    暫存目錄，預設 ./backup-data
  HOST          監聽位址，預設 0.0.0.0
  PORT          監聽連接埠，預設 8080

安全建議：正式使用請在前面加反向代理（Caddy/Nginx）啟用 HTTPS，
或只在 VPN/Tailscale 內網開放，不要把明文 HTTP + token 暴露在公網。
"""

import hashlib
import hmac
import json
import os
import re
import sys
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

TOKEN = os.environ.get("BACKUP_TOKEN", "")
BACKUP_DIR = Path(os.environ.get("BACKUP_DIR", "./backup-data")).resolve()
HOST = os.environ.get("HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", "8080"))
CHUNK = 1024 * 1024


def sanitize_filename(name: str) -> str:
    """只取檔名本體，擋路徑穿越與奇怪字元。"""
    name = unquote(name or "").replace("\\", "/").split("/")[-1].strip()
    name = re.sub(r"[\x00-\x1f]", "", name)
    if name in ("", ".", ".."):
        name = "unnamed"
    return name


def safe_join(relative: str) -> Path | None:
    """把相對路徑解析到 BACKUP_DIR 內，超出範圍回 None。"""
    candidate = (BACKUP_DIR / relative).resolve()
    try:
        candidate.relative_to(BACKUP_DIR)
    except ValueError:
        return None
    return candidate


def date_subdir(creation_header: str | None) -> Path:
    """依拍攝日期分 YYYY/MM，解析失敗放 incoming。"""
    if creation_header:
        try:
            dt = datetime.fromisoformat(creation_header.replace("Z", "+00:00"))
            return Path(f"{dt.year:04d}") / f"{dt.month:02d}"
        except ValueError:
            pass
    return Path("incoming")


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(CHUNK)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def meta_path(file_path: Path) -> Path:
    return file_path.with_name(file_path.name + ".meta.json")


def read_meta(file_path: Path) -> dict:
    try:
        return json.loads(meta_path(file_path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


class Handler(BaseHTTPRequestHandler):
    server_version = "PhotoBackupReceiver/1.0"
    protocol_version = "HTTP/1.1"

    # -- 共用 ------------------------------------------------------------
    def log_message(self, fmt, *args):  # noqa: A003 - 標準函式庫簽名
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def authorized(self) -> bool:
        header = self.headers.get("Authorization", "")
        expected = f"Bearer {TOKEN}"
        return bool(TOKEN) and hmac.compare_digest(header, expected)

    def send_json(self, code: int, payload: dict, close: bool = False) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if close:
            # 未讀 body 就回錯誤時關閉連線，避免 keep-alive 串流錯位
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        self.wfile.write(body)

    def require_auth(self) -> bool:
        if self.authorized():
            return True
        self.send_json(401, {"error": "unauthorized"}, close=True)
        return False

    # -- 路由 ------------------------------------------------------------
    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            self.send_json(200, {"status": "ok"})
        elif parsed.path == "/api/files":
            if self.require_auth():
                self.handle_list()
        elif parsed.path == "/api/download":
            if self.require_auth():
                self.handle_download(parse_qs(parsed.query))
        else:
            self.send_json(404, {"error": "not found"})

    def do_PUT(self):  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path != "/upload":
            self.send_json(404, {"error": "not found"})
            return
        if self.require_auth():
            self.handle_upload()

    def do_POST(self):  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path != "/api/ack":
            self.send_json(404, {"error": "not found"})
            return
        if self.require_auth():
            self.handle_ack()

    # -- iPhone 上傳 ------------------------------------------------------
    def handle_upload(self) -> None:
        length_header = self.headers.get("Content-Length")
        if length_header is None:
            self.send_json(411, {"error": "Content-Length required"})
            return
        try:
            remaining = int(length_header)
        except ValueError:
            self.send_json(400, {"error": "invalid Content-Length"})
            return

        file_name = sanitize_filename(self.headers.get("X-File-Name", "unnamed"))
        asset_id = self.headers.get("X-Asset-Id", "")
        creation = self.headers.get("X-Creation-Date")
        target_dir = BACKUP_DIR / date_subdir(creation)
        target_dir.mkdir(parents=True, exist_ok=True)
        target = target_dir / file_name

        # 已存在且大小相同：視為已備份，讀完 body 後回 200（避免重複存）
        if target.exists() and target.stat().st_size == remaining:
            self._drain(remaining)
            self.send_json(200, {"status": "already-exists", "path": str(target.relative_to(BACKUP_DIR))})
            return
        # 已存在但大小不同（同名不同檔）：加資產 id 短碼區分
        if target.exists():
            suffix = hashlib.sha256(asset_id.encode()).hexdigest()[:8] if asset_id else "dup"
            target = target_dir / f"{target.stem}-{suffix}{target.suffix}"
            if target.exists() and target.stat().st_size == remaining:
                self._drain(remaining)
                self.send_json(200, {"status": "already-exists", "path": str(target.relative_to(BACKUP_DIR))})
                return

        part = target.with_name(target.name + ".part")
        digest = hashlib.sha256()
        written = 0
        try:
            with part.open("wb") as fh:
                while remaining > 0:
                    chunk = self.rfile.read(min(CHUNK, remaining))
                    if not chunk:
                        break
                    fh.write(chunk)
                    digest.update(chunk)
                    written += len(chunk)
                    remaining -= len(chunk)
        except OSError as exc:
            part.unlink(missing_ok=True)
            self.send_json(500, {"error": f"write failed: {exc}"})
            return

        if remaining != 0:
            part.unlink(missing_ok=True)
            self.send_json(400, {"error": "incomplete body"})
            return

        part.replace(target)
        meta = {
            "asset_id": asset_id,
            "file_name": file_name,
            "creation_date": creation,
            "size": written,
            "sha256": digest.hexdigest(),
            "received_at": datetime.now(timezone.utc).isoformat(),
        }
        meta_path(target).write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")
        self.send_json(201, {
            "status": "stored",
            "path": str(target.relative_to(BACKUP_DIR)),
            "size": written,
            "sha256": meta["sha256"],
        })

    def _drain(self, remaining: int) -> None:
        while remaining > 0:
            chunk = self.rfile.read(min(CHUNK, remaining))
            if not chunk:
                break
            remaining -= len(chunk)

    # -- Muse 同步 API ---------------------------------------------------
    def handle_list(self) -> None:
        files = []
        for path in sorted(BACKUP_DIR.rglob("*")):
            if not path.is_file():
                continue
            if path.name.endswith((".meta.json", ".part")):
                continue
            meta = read_meta(path)
            files.append({
                "path": str(path.relative_to(BACKUP_DIR)),
                "name": path.name,
                "size": path.stat().st_size,
                "sha256": meta.get("sha256") or sha256_of(path),
                "asset_id": meta.get("asset_id", ""),
                "creation_date": meta.get("creation_date"),
            })
        self.send_json(200, {"files": files})

    def handle_download(self, query: dict) -> None:
        relative = (query.get("path") or [""])[0]
        target = safe_join(relative) if relative else None
        if target is None or not target.is_file():
            self.send_json(404, {"error": "not found"})
            return
        size = target.stat().st_size
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(size))
        self.send_header("X-SHA256", read_meta(target).get("sha256") or sha256_of(target))
        self.end_headers()
        with target.open("rb") as fh:
            while True:
                chunk = fh.read(CHUNK)
                if not chunk:
                    break
                self.wfile.write(chunk)

    def handle_ack(self) -> None:
        """Muse 同步完成後確認刪除：SHA-256 必須相符才刪，避免誤刪未同步檔案。"""
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            payload = json.loads(raw.decode("utf-8"))
        except ValueError:
            self.send_json(400, {"error": "invalid json"})
            return
        relative = payload.get("path", "")
        expected_sha = (payload.get("sha256") or "").lower()
        target = safe_join(relative) if relative else None
        if target is None or not target.is_file():
            self.send_json(404, {"error": "not found"})
            return
        actual_sha = read_meta(target).get("sha256") or sha256_of(target)
        if not expected_sha or not hmac.compare_digest(actual_sha.lower(), expected_sha):
            self.send_json(409, {"error": "sha256 mismatch, not deleted"})
            return
        target.unlink()
        meta_path(target).unlink(missing_ok=True)
        self.send_json(200, {"status": "deleted", "path": relative})


def main() -> None:
    if not TOKEN:
        sys.stderr.write("錯誤：請先設定環境變數 BACKUP_TOKEN（不要把 token 寫死在程式裡）\n")
        sys.exit(1)
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    sys.stderr.write(f"中繼接收站啟動：http://{HOST}:{PORT}，暫存目錄 {BACKUP_DIR}\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
