"""Flask 应用：备份库密钥轮换演练台（分块加密存储版）。"""
from __future__ import annotations

import logging
import os
from urllib.parse import quote

from flask import Flask, Response, jsonify, render_template, request

from . import db, worker
from .crypto import InvalidToken

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("web")


def _content_disposition(filename: str) -> str:
    """生成兼容旧客户端的 Content-Disposition（含 RFC 5987 UTF-8 文件名）。"""
    ascii_name = filename.encode("ascii", "ignore").decode("ascii").strip()
    forbidden = ('"', "\\", "\r", "\n")
    if not ascii_name or any(c in ascii_name for c in forbidden):
        ascii_name = "archive.bin"
    return f'attachment; filename="{ascii_name}"; filename*=UTF-8\'\'{quote(filename)}'


def create_app() -> Flask:
    app = Flask(__name__)
    os.makedirs(os.path.dirname(db.config.DB_PATH) or ".", exist_ok=True)
    db.init_db(seed=True)  # 内含旧卷一次性迁移与 64 MiB 样例种子
    worker.start_worker()

    # ---------------- 页面 ---------------- #
    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/api/state")
    def api_state():
        return jsonify(db.get_state())

    # ---------------- 轮换控制 ---------------- #
    @app.post("/api/rotation/start")
    def api_start():
        try:
            result = db.start_rotation()
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 409
        return jsonify(result), 201

    @app.post("/api/rotation/retry")
    def api_retry():
        try:
            result = db.retry_failed()
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 409
        return jsonify(result)

    # ---------------- 单包控制 ---------------- #
    @app.post("/api/archives/<archive_id>/pause")
    def api_pause(archive_id):
        paused = _flag(request, "paused", default=True)
        try:
            db.set_paused(archive_id, paused)
        except LookupError:
            return jsonify({"error": "归档不存在"}), 404
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 409
        return jsonify({"ok": True})

    @app.post("/api/archives/<archive_id>/fail")
    def api_fail(archive_id):
        enabled = _flag(request, "enabled", default=True)
        try:
            db.set_fail_simulation(archive_id, enabled)
        except LookupError:
            return jsonify({"error": "归档不存在"}), 404
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 409
        return jsonify({"ok": True})

    # ---------------- 下载（分块流式 + 整包哈希闸门） ---------------- #
    @app.get("/archives/<archive_id>/download")
    def api_download(archive_id):
        # open_download 内部先固定 WAL 快照，并流式解密全部块完成
        # 整包 SHA-256 核对；任何一块（含最后一块）损坏都会在此抛错，
        # 此时响应头/附件都尚未发出，只返回 JSON 错误。
        try:
            handle = db.open_download(archive_id)
        except LookupError:
            return jsonify({"error": "归档不存在"}), 404
        except InvalidToken as exc:
            log.error("download block auth failed for %s: %s",
                      archive_id, exc)
            return jsonify({
                "error": "分块密文认证失败（密钥不匹配或某个分块已损坏），"
                         "整包未通过核对，已拒绝发送附件",
                "code": "chunk_invalid_token",
            }), 500
        except ValueError as exc:
            log.error("download integrity gate failed for %s: %s",
                      archive_id, exc)
            return jsonify({
                "error": f"整包完整性核对失败，已拒绝发送附件: {exc}",
                "code": "integrity_check_failed",
            }), 500

        row = handle.row
        headers = {
            "Content-Disposition": _content_disposition(row["filename"]),
            "Content-Length": str(handle.total_size),
            "X-Archive-Chunk-Count": str(row["chunk_count"]),
            "X-Archive-SHA256": row["plaintext_sha256"],
            "Cache-Control": "no-store",
        }

        def stream_chunks():
            # 每轮只产出/驻留一个 ≤1 MiB 明文块；慢客户端的反压会让
            # 生成器在当前块上等待，不会预取/累积整包。
            try:
                yield from handle.iter_plaintext()
            except Exception:
                # 理论上闸门已过且快照不变，这里仅作防御：头已发出，
                # 只能中断连接，绝不发送被截断的“成功”附件。
                log.exception("streaming download aborted for %s", archive_id)
                raise
            finally:
                handle.close()

        return Response(
            stream_chunks(),
            mimetype=row["content_type"] or "application/octet-stream",
            headers=headers,
        )

    # ---------------- 停用密钥 ---------------- #
    @app.post("/api/keys/<key_id>/retire")
    def api_retire(key_id):
        try:
            result = db.retire_key(key_id)
        except LookupError:
            return jsonify({"error": "密钥不存在"}), 404
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 409
        return jsonify(result)

    @app.errorhandler(500)
    def internal_error(exc):
        log.exception("internal error")
        return jsonify({"error": "服务器内部错误"}), 500

    return app


def _flag(req, name: str, *, default: bool) -> bool:
    """同时兼容 JSON body 与表单参数。"""
    if req.is_json:
        payload = req.get_json(silent=True) or {}
        if name in payload:
            return bool(payload[name])
    value = req.form.get(name)
    if value is None:
        value = req.args.get(name)
    if value is None:
        return default
    return value.lower() in ("1", "true", "yes", "on")


app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000, threaded=True)
