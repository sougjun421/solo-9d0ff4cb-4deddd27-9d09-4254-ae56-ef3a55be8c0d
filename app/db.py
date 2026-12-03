"""SQLite 数据层：密钥、轮换轮次、归档、分块表及全部状态机操作。

存储模型（v2，分块加密）
------------------------
- ``archives`` 只保存元数据与整包 SHA-256；正文密文不再整包存放。
- ``archive_chunks`` 按 ``(archive_id, seq)`` 保存每个明文块（≤ 1 MiB）
  各自的 Fernet 密文 token 与明文长度。
- 旧版（v1）库的 ``archives.ciphertext`` 整包 token 在 ``init_db`` 时
  一次性迁移为分块：首次转换允许整包读入处理；迁移在单个事务内完成，
  失败回滚、旧表原样保留，下次启动重试。原包编号、内容哈希与
  ``rotation_rounds`` 轮换记录全部保留。

下载一致性
----------
下载请求开启一个显式只读事务并固定 WAL 快照：即使慢下载期间后台轮换
提交了同一归档的新分块/新密钥引用，该请求仍从启动时的快照逐块读取
旧密钥下的原密文，因此下载所得与轮换前逐字节一致。下载路径不持有
进程级 ``_lock``，不会阻塞后台轮换写事务。
"""
from __future__ import annotations

import hashlib
import sqlite3
import threading
import uuid
from datetime import datetime, timezone

from . import config
from .crypto import (
    InvalidToken,
    decrypt_blob,
    encrypt_blob,
    generate_key,
    iter_plaintext_blocks,
    sha256_hex,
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


# 新库的目标 schema：archives 不再有整包 ciphertext 列。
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
    storage_format      TEXT NOT NULL DEFAULT 'chunked',  -- chunked
    chunk_count         INTEGER NOT NULL DEFAULT 0,
    chunk_plain_max     INTEGER NOT NULL DEFAULT 0,        -- 该包分块明文上界
    key_id              TEXT NOT NULL REFERENCES keys(key_id),
    status              TEXT NOT NULL DEFAULT 'idle',
    paused              INTEGER NOT NULL DEFAULT 0,
    fail_simulation     INTEGER NOT NULL DEFAULT 0,
    last_error          TEXT,
    bytes_rewritten     INTEGER NOT NULL DEFAULT 0,
    updated_at          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS archive_chunks (
    archive_id    TEXT NOT NULL REFERENCES archives(id) ON DELETE CASCADE,
    seq           INTEGER NOT NULL,        -- 从 0 开始，连续
    ciphertext    BLOB NOT NULL,          -- 该块明文经当前密钥 Fernet 加密的 token
    plaintext_len INTEGER NOT NULL,       -- 该块解密后明文字节数（≤ 1 MiB）
    PRIMARY KEY (archive_id, seq)
);
"""

# --------------------------------------------------------------------------- #
# 初始化、旧卷迁移与样例数据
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

LARGE_SAMPLE_FILENAME = "sample-64mb.bin"
LARGE_SAMPLE_CONTENT_TYPE = "application/octet-stream"


def init_db(seed: bool = True) -> None:
    """建表；升级旧版数据卷；空库时写入样例归档（含 64 MiB 分块样例）。"""
    with _lock:
        conn = get_conn()
        try:
            # executescript 会先提交当前事务；建表本身幂等。
            conn.executescript(SCHEMA)
            legacy_shape = any(
                r["name"] == "ciphertext"
                for r in conn.execute("PRAGMA table_info(archives)"))
            if legacy_shape:
                # 整包旧卷 -> 分块新卷：整个重建/转换在一个显式事务内，
                # 任一归档转换失败都整体回滚，旧卷原样保留、下次启动重试。
                _migrate_legacy_archives(conn)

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
                insert_chunked_archive(
                    conn, archive_id=archive_id, filename=filename,
                    content_type=ctype, plaintext=plaintext, key_id=old_key_id,
                    key_material=key_material, now=_now())
            if config.SEED_LARGE_SAMPLE:
                _seed_large_sample(conn, key_material, old_key_id)
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def _migrate_legacy_archives(conn: sqlite3.Connection) -> None:
    """把 v1 整包密文卷升级为 v2 分块存储（调用时无打开事务）。

    检测到旧 ``archives.ciphertext`` 列时：重建 archives 表保留全部元数据
    与状态机字段，再逐包整包解密（仅此一次性路径允许整包处理）、校验哈希、
    按 ≤1 MiB 切块并用同一把当前密钥逐块加密入库，最后删除旧表。
    全程在一个显式事务中：任何异常回滚后旧卷保持可用。
    """
    conn.execute("BEGIN")
    try:
        # 旧卷上的 archive_chunks 只可能是 SCHEMA 刚建的空表（或上次迁移
        # 失败回滚后留下的空表）。先删掉它：否则下面 RENAME archives 会让
        # SQLite 把 archive_chunks 的外键父表改写为 archives_legacy_v1，
        # 结尾 DROP 旧表时 ON DELETE CASCADE 会把刚迁入的块全部级联删除。
        conn.execute("DROP TABLE IF EXISTS archive_chunks")

        conn.execute("ALTER TABLE archives RENAME TO archives_legacy_v1")
        conn.execute("""
            CREATE TABLE archives (
                id                  TEXT PRIMARY KEY,
                filename            TEXT NOT NULL,
                content_type        TEXT NOT NULL,
                plaintext_sha256    TEXT NOT NULL,
                storage_format      TEXT NOT NULL DEFAULT 'chunked',
                chunk_count         INTEGER NOT NULL DEFAULT 0,
                chunk_plain_max     INTEGER NOT NULL DEFAULT 0,
                key_id              TEXT NOT NULL REFERENCES keys(key_id),
                status              TEXT NOT NULL DEFAULT 'idle',
                paused              INTEGER NOT NULL DEFAULT 0,
                fail_simulation     INTEGER NOT NULL DEFAULT 0,
                last_error          TEXT,
                bytes_rewritten     INTEGER NOT NULL DEFAULT 0,
                updated_at          TEXT NOT NULL
            )""")
        conn.execute("""
            INSERT INTO archives(id, filename, content_type, plaintext_sha256,
                storage_format, chunk_count, chunk_plain_max, key_id, status, paused,
                fail_simulation, last_error, bytes_rewritten, updated_at)
            SELECT id, filename, content_type, plaintext_sha256,
                   'chunked', 0, ?, key_id, status, paused,
                   fail_simulation, last_error, bytes_rewritten, updated_at
            FROM archives_legacy_v1
        """, (config.CHUNK_PLAIN_MAX_BYTES,))

        # 新分块表外键指向重建后的 archives，再逐块写入。
        conn.execute("""
            CREATE TABLE archive_chunks (
                archive_id    TEXT NOT NULL REFERENCES archives(id) ON DELETE CASCADE,
                seq           INTEGER NOT NULL,
                ciphertext    BLOB NOT NULL,
                plaintext_len INTEGER NOT NULL,
                PRIMARY KEY (archive_id, seq)
            )""")

        legacy_rows = conn.execute("SELECT * FROM archives_legacy_v1").fetchall()
        for old in legacy_rows:
            material = get_key_material(conn, old["key_id"])
            # 一次性转换允许整包读入；先核对原整包哈希再切块。
            plaintext = decrypt_blob(material, old["ciphertext"])
            if sha256_hex(plaintext) != old["plaintext_sha256"]:
                raise ValueError(
                    f"旧卷迁移失败：归档 {old['id']} 整包 SHA-256 不符，已回滚")
            chunk_count = 0
            for seq, piece in enumerate(
                    _slices(plaintext, config.CHUNK_PLAIN_MAX_BYTES)):
                token = encrypt_blob(material, piece)
                conn.execute(
                    "INSERT INTO archive_chunks(archive_id, seq, ciphertext, "
                    "plaintext_len) VALUES (?,?,?,?)",
                    (old["id"], seq, token, len(piece)))
                chunk_count += 1
            conn.execute(
                "UPDATE archives SET chunk_count=?, chunk_plain_max=? WHERE id=?",
                (chunk_count, config.CHUNK_PLAIN_MAX_BYTES, old["id"]))
            del plaintext

        conn.execute("DROP TABLE archives_legacy_v1")
        conn.commit()
    except Exception:
        conn.rollback()
        raise


def _slices(data: bytes, size: int):
    for i in range(0, len(data), size):
        yield data[i:i + size]


def insert_chunked_archive(conn: sqlite3.Connection, *, archive_id: str,
                           filename: str, content_type: str, plaintext: bytes,
                           key_id: str, key_material: bytes, now: str | None = None,
                           chunk_size: int | None = None) -> int:
    """在调用方事务连接上写入一份分块加密归档，返回块数。

    供种子与测试复用；调用方负责提交。整包哈希在此一次性计算（输入本身
    已是完整明文的调用路径），块密文逐块写入、不累积全部 token。
    """
    size = chunk_size or config.CHUNK_PLAIN_MAX_BYTES
    now = now or _now()
    digest = hashlib.sha256(plaintext).hexdigest()
    conn.execute(
        "INSERT INTO archives(id, filename, content_type, plaintext_sha256, "
        "storage_format, chunk_count, chunk_plain_max, key_id, status, "
        "updated_at) VALUES (?,?,?,?, 'chunked', 0, ?, ?, 'idle', ?)",
        (archive_id, filename, content_type, digest, size, key_id, now))
    count = 0
    for seq, piece in enumerate(_slices(plaintext, size)):
        token = encrypt_blob(key_material, piece)
        conn.execute(
            "INSERT INTO archive_chunks(archive_id, seq, ciphertext, "
            "plaintext_len) VALUES (?,?,?,?)",
            (archive_id, seq, token, len(piece)))
        count += 1
    conn.execute("UPDATE archives SET chunk_count=? WHERE id=?",
                 (count, archive_id))
    return count


def _seed_large_sample(conn: sqlite3.Connection, key_material: bytes,
                       key_id: str) -> None:
    """写入网页用 64 MiB 确定性样例：逐块生成、逐块加密入库。"""
    archive_id = "arch-" + uuid.uuid4().hex[:10]
    total = config.LARGE_SAMPLE_BYTES
    size = config.CHUNK_PLAIN_MAX_BYTES
    hasher = hashlib.sha256()
    conn.execute(
        "INSERT INTO archives(id, filename, content_type, plaintext_sha256, "
        "storage_format, chunk_count, chunk_plain_max, key_id, status, "
        "updated_at) VALUES (?,?,?,?, 'chunked', 0, ?, ?, 'idle', ?)",
        (archive_id, LARGE_SAMPLE_FILENAME, LARGE_SAMPLE_CONTENT_TYPE,
         "", size, key_id, _now()))
    count = 0
    for seq, block in enumerate(iter_plaintext_blocks(total, size)):
        hasher.update(block)
        token = encrypt_blob(key_material, block)
        conn.execute(
            "INSERT INTO archive_chunks(archive_id, seq, ciphertext, "
            "plaintext_len) VALUES (?,?,?,?)",
            (archive_id, seq, token, len(block)))
        count += 1
    conn.execute(
        "UPDATE archives SET chunk_count=?, plaintext_sha256=? WHERE id=?",
        (count, hasher.hexdigest(), archive_id))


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
            "SELECT a.id, a.filename, a.content_type, a.plaintext_sha256, "
            "a.key_id, a.status, a.paused, a.fail_simulation, a.last_error, "
            "a.bytes_rewritten, a.updated_at, a.chunk_count, a.chunk_plain_max, "
            "(SELECT COALESCE(SUM(c.plaintext_len),0) FROM archive_chunks c "
            "  WHERE c.archive_id=a.id) AS plaintext_len, "
            "(SELECT COALESCE(SUM(length(c.ciphertext)),0) FROM archive_chunks c "
            "  WHERE c.archive_id=a.id) AS ciphertext_len "
            "FROM archives a ORDER BY a.id")]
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
# 下载：快照固定 + 整包 SHA-256 闸门 + 定长分块流式发送
# --------------------------------------------------------------------------- #
class DownloadHandle:
    """一次下载请求的分块读取句柄。

    - 持有一个显式只读事务连接，其 WAL 快照固定在请求开始时刻；
    - ``verify()`` 在返回任何响应字节之前流式核对整包 SHA-256；
    - ``iter_plaintext()`` 逐块解密产出明文，调用方每轮只持有一块；
    - 结束（或客户端断开导致生成器关闭）时 ``close()`` 释放连接。
    """

    def __init__(self, conn: sqlite3.Connection, row: sqlite3.Row,
                 key_material: bytes):
        self._conn = conn
        self.row = row
        self._key_material = key_material
        self.total_size = 0
        self.verified = False

    def verify(self) -> int:
        """流式解密全部块并核对整包哈希；返回明文总字节数。

        最后一块损坏（Fernet HMAC/填充失败 → InvalidToken）、块序号/长度
        异常或整包 SHA-256 不符都会抛异常，此时响应尚未发出。
        """
        row = self.row
        expected_count = row["chunk_count"]
        chunk_max = row["chunk_plain_max"] or config.CHUNK_PLAIN_MAX_BYTES
        hasher = hashlib.sha256()
        total = 0
        seq_seen = 0
        cursor = self._conn.execute(
            "SELECT seq, ciphertext, plaintext_len FROM archive_chunks "
            "WHERE archive_id=? ORDER BY seq", (row["id"],))
        for rec in cursor:
            if rec["seq"] != seq_seen:
                raise ValueError(
                    f"分块序号不连续：期望 seq={seq_seen}，实际 seq={rec['seq']}")
            plain = decrypt_blob(self._key_material, rec["ciphertext"])
            if len(plain) != rec["plaintext_len"]:
                raise ValueError(
                    f"块 {seq_seen} 明文长度 {len(plain)} 与记录 "
                    f"{rec['plaintext_len']} 不符")
            if len(plain) > config.CHUNK_PLAIN_MAX_BYTES:
                raise ValueError(f"块 {seq_seen} 明文超过 1 MiB 上限")
            if seq_seen < expected_count - 1 and len(plain) != chunk_max:
                raise ValueError(
                    f"满块 {seq_seen} 长度 {len(plain)} 不等于块上界 {chunk_max}")
            hasher.update(plain)
            total += len(plain)
            seq_seen += 1
        if seq_seen != expected_count:
            raise ValueError(
                f"分块数量不符：archives.chunk_count={expected_count}，"
                f"实际读到 {seq_seen}")
        if hasher.hexdigest() != row["plaintext_sha256"]:
            raise ValueError("整包 SHA-256 核对失败：归档内容已损坏")
        self.total_size = total
        self.verified = True
        return total

    def iter_plaintext(self):
        """逐块解密并 yield 明文块（每块 ≤ 1 MiB）；同一时刻仅一块驻留。"""
        if not self.verified:
            raise RuntimeError("必须先通过整包 SHA-256 核对才能发送")
        try:
            cursor = self._conn.execute(
                "SELECT ciphertext FROM archive_chunks "
                "WHERE archive_id=? ORDER BY seq", (self.row["id"],))
            for (token,) in cursor:
                yield decrypt_blob(self._key_material, token)
        finally:
            self.close()

    def close(self) -> None:
        conn = getattr(self, "_conn", None)
        if conn is not None:
            self._conn = None
            try:
                conn.rollback()
            finally:
                conn.close()


def open_download(archive_id: str) -> DownloadHandle:
    """开启下载快照并完成整包核对；失败时关闭连接并抛出原异常。

    不获取 ``_lock``：下载是只读流式路径，快照由 SQLite WAL MVCC 保证，
    因而慢下载不会阻塞后台轮换。
    """
    conn = sqlite3.connect(config.DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        # 显式事务固定快照：此后即便轮换提交，本连接仍读到启动时的版本。
        conn.execute("BEGIN")
        row = conn.execute(
            "SELECT * FROM archives WHERE id=?", (archive_id,)).fetchone()
        if row is None:
            raise LookupError(archive_id)
        key_row = conn.execute(
            "SELECT material FROM keys WHERE key_id=?",
            (row["key_id"],)).fetchone()
        if key_row is None:
            raise LookupError(f"unknown key: {row['key_id']}")
        handle = DownloadHandle(conn, row, key_row["material"].encode())
        handle.verify()  # 闸门：全部块（含最后一块）核对通过才返回句柄
        return handle
    except BaseException:
        conn.close()
        raise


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

        # 模拟切换失败：原分块密文、原 key_id 完全不动
        if row["fail_simulation"]:
            conn.execute(
                "UPDATE archives SET status=?, last_error=?, updated_at=? "
                "WHERE id=?",
                (FAILED, "模拟故障：重封装中途切换失败（旧分块密文原样保留）",
                 _now(), row["id"]),
            )
            conn.execute(
                "UPDATE rotation_rounds SET failed_count=failed_count+1 "
                "WHERE id=?", (round_row["id"],))
            conn.commit()
            return {"archive_id": row["id"], "result": "failed",
                    "reason": "simulated failure"}

        # 分块重封装：逐块旧解密 -> 整包哈希核对 -> 新加密 -> 新块回读自验
        # -> 事务内逐块原地更新。任一步失败抛出，with conn 回滚，原密文与
        # key_id 原样保留。
        new_ciphertext_bytes = rewrap_archive_chunks(
            conn, row, old_material, new_material)
        conn.execute(
            "UPDATE archives SET key_id=?, status=?, last_error=NULL, "
            "bytes_rewritten=?, updated_at=? WHERE id=?",
            (round_row["new_key_id"], SWITCHED, new_ciphertext_bytes,
             _now(), row["id"]),
        )
        conn.execute(
            "UPDATE rotation_rounds SET switched_count=switched_count+1, "
            "bytes_rewritten=bytes_rewritten+? WHERE id=?",
            (new_ciphertext_bytes, round_row["id"]),
        )
        _maybe_finish_round(conn, round_row)
        conn.commit()
        return {"archive_id": row["id"], "result": "switched",
                "new_ciphertext_bytes": new_ciphertext_bytes,
                "chunks": row["chunk_count"]}


def rewrap_archive_chunks(conn: sqlite3.Connection, row: sqlite3.Row,
                         old_key: bytes, new_key: bytes) -> int:
    """把一个分块归档从旧密钥重封装到新密钥。

    按 seq 逐块点查、逐块重写，任一时刻只驻留当前块（不 fetchall 整包）。
    返回实际改写的正文密文字节数 = 全部新块 Fernet token 存储长度之和
    （沿用旧规则：按“新密文实际字节数”计数，整包时代是单个 token 长度）。
    所有块 UPDATE 与调用方的 archives/round 更新处于同一事务，失败整体回滚。
    """
    expected_count = row["chunk_count"]
    hasher = hashlib.sha256()
    rewritten_bytes = 0
    for seq in range(expected_count):
        rec = conn.execute(
            "SELECT ciphertext, plaintext_len FROM archive_chunks "
            "WHERE archive_id=? AND seq=?", (row["id"], seq)).fetchone()
        if rec is None:
            raise ValueError(
                f"归档 {row['id']} 缺少 seq={seq} 的分块，拒绝轮换")
        plain = decrypt_blob(old_key, rec["ciphertext"])  # 旧块认证失败即抛
        if len(plain) != rec["plaintext_len"]:
            raise ValueError(
                f"归档 {row['id']} 块 {seq} 长度与记录不符")
        hasher.update(plain)
        new_token = encrypt_blob(new_key, plain)
        # 写库前自验：新 token 必须能用新密钥解开且逐字节还原该块
        if decrypt_blob(new_key, new_token) != plain:
            raise ValueError(
                f"归档 {row['id']} 块 {seq} 新密文回读校验失败")
        conn.execute(
            "UPDATE archive_chunks SET ciphertext=? "
            "WHERE archive_id=? AND seq=?",
            (new_token, row["id"], seq))
        rewritten_bytes += len(new_token)

    extra = conn.execute(
        "SELECT COUNT(*) AS c FROM archive_chunks WHERE archive_id=?",
        (row["id"],)).fetchone()["c"]
    if extra != expected_count:
        raise ValueError(
            f"归档 {row['id']} 分块数异常：元数据 {expected_count}，"
            f"表中 {extra}，拒绝轮换")
    if hasher.hexdigest() != row["plaintext_sha256"]:
        raise ValueError(
            f"归档 {row['id']} 轮换前整包 SHA-256 核对失败，保留原密文")
    return rewritten_bytes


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
    不依赖它解密（逐包用各自当前密钥流式解密全部块并核对整包哈希）。"""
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

        # 全库可脱旧密钥解密验证：逐包流式解密、逐块认证、整包哈希核对
        checked = 0
        for row in conn.execute("SELECT * FROM archives").fetchall():
            material = get_key_material(conn, row["key_id"])
            if row["key_id"] == key_id:  # 理论上不会发生，双保险
                raise RuntimeError("存在仍由该密钥加密的归档")
            handle = DownloadHandle(conn, row, material)
            try:
                handle.verify()
            except (InvalidToken, ValueError) as exc:
                raise RuntimeError(
                    f"归档 {row['id']} 无法用当前密钥完成分块解密与哈希核对: {exc}")
            checked += 1

        conn.execute(
            "UPDATE keys SET active=0, retired_at=? WHERE key_id=?",
            (_now(), key_id))
        conn.commit()
        return {"retired_key_id": key_id, "verified_archives": checked}
