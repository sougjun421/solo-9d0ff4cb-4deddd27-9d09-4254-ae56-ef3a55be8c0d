"""SQLite 数据层：密钥、轮换轮次、归档三张表及全部状态机操作。"""
from __future__ import annotations

import sqlite3
import threading
import uuid
from datetime import datetime, timezone

from . import config
from .crypto import (
    InvalidToken,
    encrypt_blob,
    generate_key,
    sha256_hex,
    try_decrypt_and_verify,
)

# 归档状态
PENDING = "pending"      # 本轮待切换
SWITCHED = "switched"    # 本轮已切换
FAILED = "failed"        # 模拟切换失败，仍用旧密钥
IDLE = "idle"            # 上一轮结束后已切换、当前轮次不涉及

# 轮次状态
ROUND_ACTIVE = "active"
ROUND_DONE = "done"

_lock = threading.RLock()  # 串行化后台线程与请求线程的写事务


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(config.DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


SCHEMA = """
CREATE TABLE IF NOT EXISTS keys (
    key_id        TEXT PRIMARY KEY,
    label         TEXT NOT NULL,
    material      TEXT NOT NULL,            -- Fernet key (base64)，演示用途
    active        INTEGER NOT NULL DEFAULT 1,
    retired_at    TEXT
);

CREATE TABLE IF NOT EXISTS rotation_rounds (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    old_key_id          TEXT NOT NULL REFERENCES keys(key_id),
    new_key_id          TEXT NOT NULL REFERENCES keys(key_id),
    state               TEXT NOT NULL DEFAULT 'active',
    switched_count      INTEGER NOT NULL DEFAULT 0,
    failed_count        INTEGER NOT NULL DEFAULT 0,
    bytes_rewritten     INTEGER NOT NULL DEFAULT 0,
    started_at          TEXT NOT NULL,
    finished_at         TEXT
);

CREATE TABLE IF NOT EXISTS archives (
    id                  TEXT PRIMARY KEY,
    filename            TEXT NOT NULL,
    content_type        TEXT NOT NULL,
    plaintext_sha256    TEXT NOT NULL,
    ciphertext          BLOB NOT NULL,
    key_id              TEXT NOT NULL REFERENCES keys(key_id),
    status              TEXT NOT NULL DEFAULT 'idle',
    paused              INTEGER NOT NULL DEFAULT 0,
    fail_simulation     INTEGER NOT NULL DEFAULT 0,
    last_error          TEXT,
    bytes_rewritten     INTEGER NOT NULL DEFAULT 0,
    updated_at          TEXT NOT NULL
);
"""


# --------------------------------------------------------------------------- #
# 初始化与样例数据
# --------------------------------------------------------------------------- #
SAMPLE_FILES = [
    ("quarterly-report.txt", "text/plain",
     b"Quarterly report\n=================\nRevenue: 1,203,442.10 CNY\n"
     b"Notes: backup vault rotation drill.\n" + b"x" * 2048),
    ("customers.csv", "text/csv",
     b"id,name,segment\n1,Alpha,enterprise\n2,Beta,smb\n3,Gamma,enterprise\n"
     + b"4,Delta,smb\n" * 400),
    ("manifest.json", "application/json",
     b'{"schema": 3, "shards": 7, "encrypted": true, "items": ['
     + b",".join(b'{"id": %d}' % i for i in range(300)) + b"]}"),
    ("engineering-notes.md", "text/markdown",
     b"# Engineering notes\n\n- rotate KEK quarterly\n- verify byte-identical "
     b"plaintext after rewrap\n" + b"detail line %d\n" * 500 % tuple(range(500))),
    ("logo.bin", "application/octet-stream",
     bytes(range(256)) * 16 + b"\x00\xff" * 512),
]


def init_db(seed: bool = True) -> None:
    """建表；空库时写入若干用首把密钥加密的样例归档。"""
    with _lock, get_conn() as conn:
        conn.executescript(SCHEMA)
        if not seed or conn.execute(
                "SELECT 1 FROM archives LIMIT 1").fetchone():
            return

        key_material = generate_key()
        old_key_id = "key-v1"
        conn.execute(
            "INSERT INTO keys(key_id, label, material, active) VALUES (?,?,?,1)",
            (old_key_id, "初始主密钥 v1", key_material.decode()),
        )
        for filename, ctype, plaintext in SAMPLE_FILES[: config.SEED_SAMPLES]:
            archive_id = "arch-" + uuid.uuid4().hex[:10]
            ciphertext = encrypt_blob(key_material, plaintext)
            conn.execute(
                "INSERT INTO archives(id, filename, content_type, "
                "plaintext_sha256, ciphertext, key_id, status, updated_at) "
                "VALUES (?,?,?,?,?,?, 'idle', ?)",
                (archive_id, filename, ctype, sha256_hex(plaintext),
                 ciphertext, old_key_id, _now()),
            )
        conn.commit()


# --------------------------------------------------------------------------- #
# 状态读取
# --------------------------------------------------------------------------- #
def get_state() -> dict:
    with get_conn() as conn:
        keys = [dict(r) for r in conn.execute(
            "SELECT key_id, label, active, retired_at FROM keys "
            "ORDER BY key_id")]
        round_row = conn.execute(
            "SELECT * FROM rotation_rounds WHERE state='active' "
            "ORDER BY id DESC LIMIT 1").fetchone()
        active_round = dict(round_row) if round_row else None
        archives = [dict(r) for r in conn.execute(
            "SELECT id, filename, content_type, plaintext_sha256, key_id, "
            "status, paused, fail_simulation, last_error, bytes_rewritten, "
            "updated_at, length(ciphertext) AS ciphertext_len "
            "FROM archives ORDER BY id")]
        dependents = {
            r["key_id"]: r["n"]
            for r in conn.execute(
                "SELECT key_id, COUNT(*) AS n FROM archives GROUP BY key_id")
        }
    for key in keys:
        key["dependent_archives"] = dependents.get(key["key_id"], 0)
    return {"keys": keys, "active_round": active_round, "archives": archives}


def get_archive(archive_id: str) -> sqlite3.Row | None:
    with get_conn() as conn:
        return conn.execute(
            "SELECT * FROM archives WHERE id=?", (archive_id,)).fetchone()


def get_key_material(conn: sqlite3.Connection, key_id: str) -> bytes:
    row = conn.execute(
        "SELECT material FROM keys WHERE key_id=?", (key_id,)).fetchone()
    if row is None:
        raise LookupError(f"unknown key: {key_id}")
    return row["material"].encode()


# --------------------------------------------------------------------------- #
# 下载：按归档当前依赖的密钥解密，逐字节还原
# --------------------------------------------------------------------------- #
def open_archive(archive_id: str) -> tuple[bytes, sqlite3.Row]:
    """返回 (明文, 归档行)。密钥不匹配/哈希不符时抛 InvalidToken/ValueError。"""
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM archives WHERE id=?", (archive_id,)).fetchone()
        if row is None:
            raise LookupError(archive_id)
        material = get_key_material(conn, row["key_id"])
        plaintext = try_decrypt_and_verify(
            material, row["ciphertext"], row["plaintext_sha256"])
    return plaintext, row


# --------------------------------------------------------------------------- #
# 轮换生命周期
# --------------------------------------------------------------------------- #
def start_rotation() -> dict:
    """创建新密钥并开启一轮轮换；已存在活动轮次时拒绝。"""
    with _lock, get_conn() as conn:
        existing = conn.execute(
            "SELECT id FROM rotation_rounds WHERE state='active'").fetchone()
        if existing:
            raise RuntimeError("已有正在进行的轮换轮次，请先等它结束或处理失败包")

        old = conn.execute(
            "SELECT key_id FROM keys WHERE active=1 ORDER BY key_id LIMIT 1"
        ).fetchone()
        if old is None:
            raise RuntimeError("没有可用的旧密钥")
        old_key_id = old["key_id"]

        n = conn.execute("SELECT COUNT(*) AS c FROM rotation_rounds").fetchone()["c"]
        new_key_id = f"key-v{n + 2}"
        conn.execute(
            "INSERT INTO keys(key_id, label, material, active) VALUES (?,?,?,1)",
            (new_key_id, f"轮换主密钥 v{n + 2}",
             generate_key().decode()),
        )
        cur = conn.execute(
            "INSERT INTO rotation_rounds(old_key_id, new_key_id, state, "
            "started_at) VALUES (?,?, 'active', ?)",
            (old_key_id, new_key_id, _now()),
        )
        round_id = cur.lastrowid
        # 所有仍依赖旧密钥、且未暂停的包进入待切换；暂停的包保留状态等解除暂停
        conn.execute(
            "UPDATE archives SET status=?, last_error=NULL, bytes_rewritten=0 "
            "WHERE key_id=? AND paused=0",
            (PENDING, old_key_id),
        )
        conn.commit()
        return {"round_id": round_id, "old_key_id": old_key_id,
                "new_key_id": new_key_id}


def process_one_pending() -> dict | None:
    """后台线程调用：处理一个待切换包。没有可处理的包时返回 None。"""
    with _lock, get_conn() as conn:
        round_row = conn.execute(
            "SELECT * FROM rotation_rounds WHERE state='active' "
            "ORDER BY id DESC LIMIT 1").fetchone()
        if round_row is None:
            return None
        row = conn.execute(
            "SELECT * FROM archives WHERE status=? AND paused=0 "
            "ORDER BY id LIMIT 1", (PENDING,)).fetchone()
        if row is None:
            _maybe_finish_round(conn, round_row)
            conn.commit()
            return None

        old_material = get_key_material(conn, round_row["old_key_id"])
        new_material = get_key_material(conn, round_row["new_key_id"])

        # 模拟切换失败：原密文、原 key_id 完全不动
        if row["fail_simulation"]:
            conn.execute(
                "UPDATE archives SET status=?, last_error=?, updated_at=? "
                "WHERE id=?",
                (FAILED, "模拟故障：重封装中途切换失败（旧密文原样保留）",
                 _now(), row["id"]),
            )
            conn.execute(
                "UPDATE rotation_rounds SET failed_count=failed_count+1 "
                "WHERE id=?", (round_row["id"],))
            conn.commit()
            return {"archive_id": row["id"], "result": "failed",
                    "reason": "simulated failure"}

        from .crypto import rewrap  # 局部导入避免循环依赖
        new_ciphertext, _plaintext = rewrap(
            row["ciphertext"], old_material, new_material,
            row["plaintext_sha256"])
        conn.execute(
            "UPDATE archives SET ciphertext=?, key_id=?, status=?, "
            "last_error=NULL, bytes_rewritten=?, updated_at=? WHERE id=?",
            (new_ciphertext, round_row["new_key_id"], SWITCHED,
             len(new_ciphertext), _now(), row["id"]),
        )
        conn.execute(
            "UPDATE rotation_rounds SET switched_count=switched_count+1, "
            "bytes_rewritten=bytes_rewritten+? WHERE id=?",
            (len(new_ciphertext), round_row["id"]),
        )
        _maybe_finish_round(conn, round_row)
        conn.commit()
        return {"archive_id": row["id"], "result": "switched",
                "new_ciphertext_bytes": len(new_ciphertext)}


def _maybe_finish_round(conn: sqlite3.Connection, round_row: sqlite3.Row) -> None:
    """没有待处理/失败包、且不再有归档依赖本轮旧密钥时才收尾。

    暂停的包保持 idle 但仍挂在旧密钥上，因此轮次必须等它解除暂停并
    切换完成后才能结束。
    """
    pending = conn.execute(
        "SELECT COUNT(*) AS c FROM archives WHERE status=?", (PENDING,)
    ).fetchone()["c"]
    if pending:
        return
    failed = conn.execute(
        "SELECT COUNT(*) AS c FROM archives WHERE status=?", (FAILED,)
    ).fetchone()["c"]
    if failed:
        return
    on_old_key = conn.execute(
        "SELECT COUNT(*) AS c FROM archives WHERE key_id=?",
        (round_row["old_key_id"],),
    ).fetchone()["c"]
    if on_old_key:
        return
    conn.execute(
        "UPDATE rotation_rounds SET state=?, finished_at=? WHERE id=?",
        (ROUND_DONE, _now(), round_row["id"]),
    )
    conn.execute(
        "UPDATE archives SET status=? WHERE status=?", (IDLE, SWITCHED))


def retry_failed() -> dict:
    """把失败包重新置为 pending，让后台线程重试；只处理未换的包。"""
    with _lock, get_conn() as conn:
        round_row = conn.execute(
            "SELECT * FROM rotation_rounds WHERE state='active' "
            "ORDER BY id DESC LIMIT 1").fetchone()
        if round_row is None:
            raise RuntimeError("没有进行中的轮换轮次，无需重试")
        cur = conn.execute(
            "UPDATE archives SET status=?, last_error=NULL "
            "WHERE status=? AND paused=0", (PENDING, FAILED))
        if cur.rowcount == 0:
            raise RuntimeError("没有可重试的失败包（暂停的包请先解除暂停）")
        # 注意：轮次的 failed_count 是历史事实，重试不回零；
        # 页面实时失败数由 archives.status='failed' 动态统计。
        conn.commit()
        return {"requeued": cur.rowcount}


def set_paused(archive_id: str, paused: bool) -> None:
    with _lock, get_conn() as conn:
        row = conn.execute(
            "SELECT status FROM archives WHERE id=?", (archive_id,)
        ).fetchone()
        if row is None:
            raise LookupError(archive_id)
        if row["status"] == SWITCHED:
            raise RuntimeError("已切换完成的包不能再暂停本轮轮换")
        conn.execute("UPDATE archives SET paused=? WHERE id=?",
                     (1 if paused else 0, archive_id))
        # 解除暂停且当前是轮次中的 pending 候选：若它仍是 idle/旧密钥，
        # start_rotation 时被跳过的包在这里补挂 pending
        if not paused:
            conn.execute(
                "UPDATE archives SET status=? WHERE id=? AND status=?",
                (PENDING, archive_id, IDLE))
        conn.commit()


def set_fail_simulation(archive_id: str, enabled: bool) -> None:
    with _lock, get_conn() as conn:
        row = conn.execute(
            "SELECT status FROM archives WHERE id=?", (archive_id,)
        ).fetchone()
        if row is None:
            raise LookupError(archive_id)
        if row["status"] == SWITCHED:
            raise RuntimeError("已切换完成的包不能再设置故障模拟")
        conn.execute("UPDATE archives SET fail_simulation=? WHERE id=?",
                     (1 if enabled else 0, archive_id))
        conn.commit()


def retire_key(key_id: str) -> dict:
    """停用旧密钥。硬性前提：全库没有任何归档再依赖它，且所有归档都能
    不依赖它解密（逐包用各自当前密钥验证一遍）。"""
    with _lock, get_conn() as conn:
        key_row = conn.execute(
            "SELECT * FROM keys WHERE key_id=?", (key_id,)).fetchone()
        if key_row is None:
            raise LookupError(key_id)
        if not key_row["active"]:
            raise RuntimeError("该密钥已经停用")

        dependents = conn.execute(
            "SELECT COUNT(*) AS c FROM archives WHERE key_id=?", (key_id,)
        ).fetchone()["c"]
        if dependents:
            raise RuntimeError(
                f"仍有 {dependents} 个归档依赖该密钥，不能停用")

        active_round = conn.execute(
            "SELECT 1 FROM rotation_rounds WHERE state='active'").fetchone()
        if active_round:
            raise RuntimeError("轮换轮次尚未结束（还有失败/待处理包），不能停用")

        # 全库可脱旧密钥解密验证：逐包用其当前依赖密钥解密并核对哈希
        checked = 0
        for row in conn.execute("SELECT * FROM archives").fetchall():
            material = get_key_material(conn, row["key_id"])
            if row["key_id"] == key_id:  # 理论上不会发生，双保险
                raise RuntimeError("存在仍由该密钥加密的归档")
            try:
                try_decrypt_and_verify(
                    material, row["ciphertext"], row["plaintext_sha256"])
            except (InvalidToken, ValueError) as exc:
                raise RuntimeError(f"归档 {row['id']} 无法用当前密钥解密: {exc}")
            checked += 1

        conn.execute(
            "UPDATE keys SET active=0, retired_at=? WHERE key_id=?",
            (_now(), key_id))
        conn.commit()
        return {"retired_key_id": key_id, "verified_archives": checked}
