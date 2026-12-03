"""分块加密改造的专项实测脚本。

以子进程方式运行 4 个相互隔离的场景（各自独立临时 SQLite 卷 + 真实 HTTP）：

  migration    构造旧版（整包 ciphertext）数据卷 → 新代码启动自动迁移 →
               核对原包编号/内容/轮换记录保留 → HTTP 下载逐字节一致 → 迁移后再轮换
  corruption   64 MiB 样例最后一块翻转 1 字节；另造 3 MiB/12 块归档并交换
               最后两块 → 两种末块损坏都必须在发送附件前返回 500 JSON 错误
  buffer       tracemalloc 实测同一份 64 MiB 明文：分块流式路径峰值 vs
               旧整包路径峰值（对照）
  slow-rotate  线程化真实 HTTP 服务器；客户端以 ~6 MB/s 慢下载 64 MiB，
               下载途中启动轮换并等其完成同一归档；全程采样进程 RSS；
               下载所得 SHA-256 与轮换前记录逐字节一致，轮换后快下载仍一致

直接运行（驱动模式）：
    HOME=/tmp/pyhome python3 tests/verify_chunked.py
也可单独跑某个场景：
    python3 tests/verify_chunked.py --scenario slow-rotate
"""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

MIB = 1024 * 1024
LARGE = 64 * MIB

# 与改造前 app/db.py 完全一致的 v1 schema（整包 ciphertext NOT NULL）。
LEGACY_SCHEMA = """
CREATE TABLE keys (
    key_id        TEXT PRIMARY KEY,
    label         TEXT NOT NULL,
    material      TEXT NOT NULL,
    active        INTEGER NOT NULL DEFAULT 1,
    retired_at    TEXT
);
CREATE TABLE rotation_rounds (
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
CREATE TABLE archives (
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


class Reporter:
    def __init__(self, name: str):
        self.name = name
        self.failures = 0
        self.checks = 0

    def check(self, label: str, cond: bool, detail: str = "") -> bool:
        self.checks += 1
        if cond:
            print(f"  [PASS] {label}")
        else:
            self.failures += 1
            print(f"  [FAIL] {label} {detail}")
        return bool(cond)

    def metric(self, key: str, value) -> None:
        print(f"  METRIC {key}={value}")

    def finish(self) -> int:
        print(f"SCENARIO {self.name} RESULT: "
              f"{'PASS' if self.failures == 0 else 'FAIL'} "
              f"({self.checks - self.failures}/{self.checks} checks)")
        return self.failures


# --------------------------------------------------------------------------- #
# HTTP helpers
# --------------------------------------------------------------------------- #
def http_json(method: str, url: str, body: dict | None = None, timeout: float = 60):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        url, data=data, method=method,
        headers={"Content-Type": "application/json"} if data else {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:  # noqa: F821
        return exc.code, json.loads(exc.read().decode())


def http_bytes(url: str, timeout: float = 120) -> bytes:
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return resp.read()


def raw_get(url: str, timeout: float = 60):
    """返回 (status, headers_dict, body)；5xx 不抛异常。"""
    assert url.startswith("http://")
    host_port, path = url[7:].split("/", 1)
    conn = http.client.HTTPConnection(host_port, timeout=timeout)
    conn.request("GET", "/" + path)
    resp = conn.getresponse()
    body = resp.read()
    headers = {k: v for k, v in resp.getheaders()}
    status = resp.status
    conn.close()
    return status, headers, body


def start_threaded_server(app):
    from werkzeug.serving import make_server
    server = make_server("127.0.0.1", 0, app, threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_port}"


def wait_round_done(base: str, timeout: float = 120.0) -> dict:
    deadline = time.time() + timeout
    last = {}
    while time.time() < deadline:
        _, last = http_json("GET", base + "/api/state")
        if last.get("active_round") is None:
            return last
        time.sleep(0.3)
    raise AssertionError(f"轮换未在 {timeout}s 内收尾: {last}")


def deterministic_bytes(n: int, seed: int = 7) -> bytes:
    pattern = bytes((i * seed + 3) & 0xFF for i in range(4096))
    return (pattern * (n // len(pattern) + 1))[:n]


def read_rss_kib() -> int:
    with open(f"/proc/{os.getpid()}/status", "r", encoding="ascii") as fh:
        for line in fh:
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    return -1


# --------------------------------------------------------------------------- #
# 场景 1：旧卷升级
# --------------------------------------------------------------------------- #
def scenario_migration() -> int:
    r = Reporter("migration")
    tmp = tempfile.mkdtemp(prefix="chunked-mig-")
    db_path = os.path.join(tmp, "legacy-volume.db")
    os.environ["ARCHIVE_DB_PATH"] = db_path
    os.environ["ROTATION_TICK_SECONDS"] = "0.2"
    os.environ["CHUNK_PLAIN_MAX_BYTES"] = "262144"  # 256 KiB，制造多块
    os.environ["SEED_LARGE_SAMPLE"] = "0"
    print(f"[migration] 旧卷路径: {db_path}")

    from app.crypto import decrypt_blob, encrypt_blob, generate_key, sha256_hex

    key_v1 = generate_key()
    key_v2 = generate_key()
    conn = sqlite3.connect(db_path)
    conn.executescript(LEGACY_SCHEMA)
    conn.execute("INSERT INTO keys(key_id,label,material,active) VALUES (?,?,?,1)",
                 ("key-v1", "初始主密钥 v1", key_v1.decode()))
    conn.execute("INSERT INTO keys(key_id,label,material,active) VALUES (?,?,?,1)",
                 ("key-v2", "轮换主密钥 v2", key_v2.decode()))
    # 旧代码留下的一轮已完成轮换记录（含失败计数与字节统计）
    conn.execute(
        "INSERT INTO rotation_rounds(id,old_key_id,new_key_id,state,"
        "switched_count,failed_count,bytes_rewritten,started_at,finished_at) "
        "VALUES (1,'key-v1','key-v2','done',2,1,999001,"
        "'2026-01-01T00:00:00+00:00','2026-01-01T00:01:00+00:00')")
    files = [
        ("arch-keep-0001", "quarterly-report.txt", "text/plain",
         b"preserved quarterly report content\n" * 200),
        ("arch-keep-0002", "customers.csv", "text/csv",
         b"id,name,segment\n" + b"1,Alpha,enterprise\n" * 5000),
        ("arch-keep-0003", "big-legacy-2mb.bin", "application/octet-stream",
         deterministic_bytes(2 * MIB, seed=37)),
    ]
    originals = {}
    for aid, fn, ctype, pt in files:
        originals[aid] = pt
        conn.execute(
            "INSERT INTO archives(id,filename,content_type,plaintext_sha256,"
            "ciphertext,key_id,status,paused,fail_simulation,last_error,"
            "bytes_rewritten,updated_at) VALUES (?,?,?,?,?,'key-v1','idle',"
            "0,0,NULL,0,'2026-01-01T00:00:00+00:00')",
            (aid, fn, ctype, sha256_hex(pt), encrypt_blob(key_v1, pt)))
    conn.commit()
    conn.close()

    # 导入新应用 -> create_app -> init_db 触发迁移
    from app.web import app
    server, base = start_threaded_server(app)
    try:
        c = sqlite3.connect(db_path)
        c.row_factory = sqlite3.Row
        cols = {row[1] for row in c.execute("PRAGMA table_info(archives)")}
        r.check("archives 已升级为分块 schema（无 ciphertext，有块元数据）",
                {"chunk_count", "chunk_plain_max", "storage_format"} <= cols
                and "ciphertext" not in cols, str(sorted(cols)))
        tables = {row[0] for row in c.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        r.check("旧整包表 archives_legacy_v1 已在转换后删除",
                "archives_legacy_v1" not in tables)

        rec = c.execute("SELECT * FROM rotation_rounds WHERE id=1").fetchone()
        r.check("原轮换记录 #1 完整保留（状态/计数/字节/时间/密钥引用）",
                rec["state"] == "done" and rec["switched_count"] == 2
                and rec["failed_count"] == 1 and rec["bytes_rewritten"] == 999001
                and rec["old_key_id"] == "key-v1" and rec["new_key_id"] == "key-v2"
                and bool(rec["finished_at"]), dict(rec))

        for aid, fn, _ctype, pt in files:
            row = c.execute(
                "SELECT filename,plaintext_sha256,key_id,chunk_count,"
                "chunk_plain_max FROM archives WHERE id=?", (aid,)).fetchone()
            r.check(f"原包编号保留且行存在: {aid}", row is not None)
            r.check(f"{aid} 文件名与 SHA-256 不变、仍挂原密钥",
                    row is not None and row["filename"] == fn
                    and row["plaintext_sha256"] == sha256_hex(pt)
                    and row["key_id"] == "key-v1", dict(row) if row else None)
            chunks = c.execute(
                "SELECT seq,ciphertext,plaintext_len FROM archive_chunks "
                "WHERE archive_id=? ORDER BY seq", (aid,)).fetchall()
            expect_n = (len(pt) + 262143) // 262144
            r.check(f"{aid} 切成 {expect_n} 块且长度合计=原长",
                    len(chunks) == expect_n
                    and sum(x["plaintext_len"] for x in chunks) == len(pt),
                    f"n={len(chunks)}")
            rebuilt = b"".join(decrypt_blob(key_v1, x["ciphertext"])
                                for x in chunks)
            r.check(f"{aid} 迁移后分块用原密钥可还原且逐字节一致",
                    rebuilt == pt)
        c.close()

        for aid, _fn, _ct, pt in files:
            body = http_bytes(f"{base}/archives/{aid}/download")
            r.check(f"HTTP 下载迁移包逐字节一致: {aid}", body == pt,
                    f"got {len(body)} bytes")

        status, rnd = http_json("POST", f"{base}/api/rotation/start", {})
        r.check("迁移后的卷可正常启动新一轮轮换", status == 201, str(rnd))
        st = wait_round_done(base, timeout=90)
        r.check("迁移后全部 3 包切到新轮密钥 key-v3",
                all(a["key_id"] == rnd["new_key_id"] for a in st["archives"])
                and len(st["archives"]) == 3,
                str([(a["id"], a["key_id"]) for a in st["archives"]]))
        c = sqlite3.connect(db_path)
        rounds = c.execute(
            "SELECT id,state,bytes_rewritten FROM rotation_rounds ORDER BY id"
        ).fetchall()
        c.close()
        r.check("轮换历史为 #1(done,999001 原样保留) + #2(done,新计数>0)",
                len(rounds) == 2
                and rounds[0] == (1, "done", 999001)
                and rounds[1][0] == 2 and rounds[1][1] == "done"
                and rounds[1][2] > 0, str(rounds))
        for aid, _fn, _ct, pt in files:
            body = http_bytes(f"{base}/archives/{aid}/download")
            r.check(f"迁移并轮换后下载仍逐字节一致: {aid}", body == pt)
    finally:
        server.shutdown()
    return r.finish()


# --------------------------------------------------------------------------- #
# 场景 2：末块损坏
# --------------------------------------------------------------------------- #
def scenario_corruption() -> int:
    r = Reporter("corruption")
    tmp = tempfile.mkdtemp(prefix="chunked-corrupt-")
    db_path = os.path.join(tmp, "corrupt.db")
    os.environ["ARCHIVE_DB_PATH"] = db_path
    os.environ["ROTATION_TICK_SECONDS"] = "0.2"
    os.environ["SEED_LARGE_SAMPLE"] = "1"
    # 其余走默认：64 MiB、1 MiB 块
    print(f"[corruption] 数据库: {db_path}")

    from app import db
    from app.web import app
    server, base = start_threaded_server(app)
    try:
        state = http_json("GET", base + "/api/state")[1]
        large = next(a for a in state["archives"]
                     if a["filename"] == db.LARGE_SAMPLE_FILENAME)
        aid64 = large["id"]

        # 额外造一份 3 MiB、256 KiB 块（12 块）的归档用于交换末两块；
        # 每块用不同种子生成，保证块间内容可区分（否则交换相同块无意义）。
        extra_pt = b"".join(
            deterministic_bytes(262144, seed=100 + i) for i in range(12))
        extra_id = "arch-corrupt-swap-001"
        conn = db.get_conn()
        mat = db.get_key_material(conn, "key-v1")
        nchunks = db.insert_chunked_archive(
            conn, archive_id=extra_id, filename="swap-test-3mb.bin",
            content_type="application/octet-stream", plaintext=extra_pt,
            key_id="key-v1", key_material=mat, chunk_size=262144)
        conn.commit()
        conn.close()
        r.check("额外测试归档写入 12 个 256KiB 块", nchunks == 12, str(nchunks))

        c = sqlite3.connect(db_path)
        # (a) 翻转 64 MiB 样例最后一块 token 中部一字节
        last_seq, last_token = c.execute(
            "SELECT seq,ciphertext FROM archive_chunks WHERE archive_id=? "
            "ORDER BY seq DESC LIMIT 1", (aid64,)).fetchone()
        bad = bytearray(last_token)
        bad[len(bad) // 2] ^= 0x01
        c.execute("UPDATE archive_chunks SET ciphertext=? "
                  "WHERE archive_id=? AND seq=?",
                  (bytes(bad), aid64, last_seq))
        # (b) 交换额外归档的最后两块密文（HMAC 仍合法、长度仍合法，
        #     但整包 SHA-256 必然不符）
        rows = c.execute(
            "SELECT seq,ciphertext FROM archive_chunks WHERE archive_id=? "
            "ORDER BY seq", (extra_id,)).fetchall()
        (s_prev, t_prev), (s_last, t_last) = rows[-2], rows[-1]
        c.execute("UPDATE archive_chunks SET ciphertext=? WHERE archive_id=? "
                  "AND seq=?", (t_last, extra_id, s_prev))
        c.execute("UPDATE archive_chunks SET ciphertext=? WHERE archive_id=? "
                  "AND seq=?", (t_prev, extra_id, s_last))
        c.commit()
        c.close()
        r.metric("corrupted_last_seq_64mb", last_seq)

        status, headers, body = raw_get(
            f"{base}/archives/{aid64}/download")
        try:
            err = json.loads(body.decode("utf-8"))
            err_text = str(err.get("error", ""))
        except (json.JSONDecodeError, UnicodeDecodeError):
            err_text = body.decode("utf-8", "replace")
        r.check("64MiB 末块翻转：HTTP 500", status == 500,
                f"status={status} body={body[:200]!r}")
        r.check("只返回小体积 JSON 错误（未发送附件字节）",
                headers.get("Content-Type", "").startswith("application/json")
                and len(body) < 4096 and bool(err_text),
                f"len={len(body)} ctype={headers.get('Content-Type')}")
        r.check("错误响应没有 Content-Disposition 附件头",
                headers.get("Content-Disposition") is None,
                str(headers.get("Content-Disposition")))
        r.check("错误信息指明分块认证/完整性",
                any(k in err_text for k in ("分块", "完整性", "SHA-256")),
                err_text)
        r.metric("corrupt64_error_body", err_text[:160])

        status, headers, body = raw_get(
            f"{base}/archives/{extra_id}/download")
        try:
            err2 = json.loads(body.decode("utf-8"))
            text2 = str(err2.get("error", ""))
        except (json.JSONDecodeError, UnicodeDecodeError):
            text2 = body.decode("utf-8", "replace")
        r.check("交换末两块：HTTP 500（整包 SHA-256 闸门拦截）",
                status == 500 and "SHA-256" in text2,
                f"status={status} body={body[:200]!r}")
        r.check("交换损坏同样无附件头、无大体积响应",
                headers.get("Content-Disposition") is None and len(body) < 4096)

        # 健康归档不受影响
        small = next(a for a in state["archives"]
                     if a["filename"] == "customers.csv")
        body = http_bytes(f"{base}/archives/{small['id']}/download")
        r.check("损坏隔离：健康归档下载哈希仍一致",
                hashlib.sha256(body).hexdigest() == small["plaintext_sha256"])
    finally:
        server.shutdown()
    return r.finish()


# --------------------------------------------------------------------------- #
# 场景 3：缓冲占用实测（tracemalloc 对照）
# --------------------------------------------------------------------------- #
def scenario_buffer() -> int:
    r = Reporter("buffer")
    tmp = tempfile.mkdtemp(prefix="chunked-buffer-")
    db_path = os.path.join(tmp, "buffer.db")
    os.environ["ARCHIVE_DB_PATH"] = db_path
    os.environ["ROTATION_TICK_SECONDS"] = "0.2"
    os.environ["SEED_LARGE_SAMPLE"] = "1"
    print(f"[buffer] 数据库: {db_path}")

    import tracemalloc
    from app import db
    from app.crypto import decrypt_blob, encrypt_blob, iter_plaintext_blocks
    from app.web import app  # noqa: F401  (触发建库种子)

    state = db.get_state()
    large = next(a for a in state["archives"]
                 if a["filename"] == db.LARGE_SAMPLE_FILENAME)

    # --- 新路径：真实 DownloadHandle（verify 闸门 + 流式发送） ---
    tracemalloc.start(25)
    handle = db.open_download(large["id"])
    digest = hashlib.sha256()
    total = 0
    for piece in handle.iter_plaintext():
        digest.update(piece)
        total += len(piece)
    handle.close()
    _cur, peak_chunk = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    r.check("分块流式路径还原 64MiB 且 SHA-256 正确",
            total == LARGE and digest.hexdigest() == large["plaintext_sha256"],
            f"total={total}")
    r.metric("chunked_tracemalloc_peak_mib", round(peak_chunk / MIB, 2))
    r.check("分块路径 Python 跟踪峰值 < 24 MiB（与 64MiB 总量解耦）",
            peak_chunk < 24 * MIB, f"peak={peak_chunk / MIB:.1f} MiB")

    # --- 旧路径对照：整包密文 + 整包明文同时驻留 ---
    conn = db.get_conn()
    key_mat = db.get_key_material(conn, large["key_id"])
    conn.close()
    tracemalloc.start(25)
    whole_pt = b"".join(iter_plaintext_blocks(LARGE, 1 * MIB))
    whole_ct = encrypt_blob(key_mat, whole_pt)
    whole_plain = decrypt_blob(key_mat, whole_ct)
    legacy_hash = hashlib.sha256(whole_plain).hexdigest()
    _cur2, peak_legacy = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    r.check("旧整包路径结果正确（对照基线有效）",
            legacy_hash == large["plaintext_sha256"])
    r.metric("legacy_whole_tracemalloc_peak_mib",
             round(peak_legacy / MIB, 2))
    r.check("旧整包路径峰值 > 100 MiB（确实整包驻留）",
            peak_legacy > 100 * MIB, f"peak={peak_legacy / MIB:.1f} MiB")
    r.metric("peak_ratio_legacy_over_chunked",
             round(peak_legacy / max(peak_chunk, 1), 1))
    return r.finish()


# --------------------------------------------------------------------------- #
# 场景 4：慢下载途中完成同一归档轮换 + RSS 实测
# --------------------------------------------------------------------------- #
def scenario_slow_rotate() -> int:
    r = Reporter("slow-rotate")
    tmp = tempfile.mkdtemp(prefix="chunked-slowrot-")
    db_path = os.path.join(tmp, "slowrot.db")
    os.environ["ARCHIVE_DB_PATH"] = db_path
    os.environ["ROTATION_TICK_SECONDS"] = "0.2"
    os.environ["SEED_LARGE_SAMPLE"] = "1"
    print(f"[slow-rotate] 数据库: {db_path}")

    from app import db
    from app.web import app
    server, base = start_threaded_server(app)
    host = base.split("://")[1]

    rss_samples: list[int] = []
    stop_rss = threading.Event()

    def rss_sampler():
        while not stop_rss.wait(0.2):
            v = read_rss_kib()
            if v > 0:
                rss_samples.append(v)

    rss_thread = threading.Thread(target=rss_sampler, daemon=True)
    rss_thread.start()

    state = http_json("GET", base + "/api/state")[1]
    large = next(a for a in state["archives"]
                 if a["filename"] == db.LARGE_SAMPLE_FILENAME)
    aid = large["id"]
    expected_hash = large["plaintext_sha256"]
    old_key = large["key_id"]

    # 轮换前首块密文指纹（轮换后必须变化）
    c = sqlite3.connect(db_path)
    before_token = c.execute(
        "SELECT ciphertext FROM archive_chunks WHERE archive_id=? "
        "ORDER BY seq LIMIT 1", (aid,)).fetchone()[0]
    before_sig = hashlib.sha256(before_token).hexdigest()
    c.close()

    received = {"n": 0, "hash": hashlib.sha256(), "status": None,
                "headers": {}, "error": None, "thread_done": False}
    progress_4m = threading.Event()

    def slow_download():
        try:
            conn = http.client.HTTPConnection(host, timeout=120)
            conn.request("GET", f"/archives/{aid}/download")
            resp = conn.getresponse()
            received["status"] = resp.status
            received["headers"] = {k: v for k, v in resp.getheaders()}
            if resp.status != 200:
                received["error"] = resp.read()
                return
            while True:
                chunk = resp.read(128 * 1024)  # 每次 128 KiB
                if not chunk:
                    break
                received["hash"].update(chunk)
                received["n"] += len(chunk)
                if received["n"] >= 4 * MIB:
                    progress_4m.set()
                time.sleep(0.02)  # ~6.4 MiB/s，64MiB 约 10s 以上
            conn.close()
        except Exception as exc:  # noqa: BLE001
            received["error"] = repr(exc).encode()
        finally:
            received["thread_done"] = True

    dl_thread = threading.Thread(target=slow_download, daemon=True)
    dl_thread.start()

    try:
        r.check("慢下载在 40s 内收到响应头并推进到 4 MiB（闸门+首块）",
                progress_4m.wait(40), "slow download made no progress")
        rss_at_trigger = max(rss_samples[-5:]) if rss_samples else read_rss_kib()
        r.metric("rss_at_rotation_trigger_mib", round(rss_at_trigger / 1024, 1))
        r.metric("downloaded_bytes_at_rotation_trigger", received["n"])

        status, rnd = http_json("POST", base + "/api/rotation/start", {})
        r.check("慢下载进行中启动轮换 201", status == 201, str(rnd))
        new_key = rnd["new_key_id"]

        round_done_at_bytes = None
        deadline = time.time() + 120
        final_state = None
        while time.time() < deadline:
            _, st = http_json("GET", base + "/api/state")
            if st.get("active_round") is None:
                final_state = st
                round_done_at_bytes = received["n"]
                break
            time.sleep(0.3)
        r.check("慢下载未结束时后台完成同一归档所在轮次",
                final_state is not None, "轮换超时未收尾")
        r.metric("downloaded_bytes_when_round_done", round_done_at_bytes)
        r.check("轮次完成时刻下载仍未结束（< 64 MiB 且读线程存活）",
                round_done_at_bytes is not None
                and round_done_at_bytes < LARGE
                and not received["thread_done"],
                f"at_done={round_done_at_bytes} done={received['thread_done']}")

        # 等待慢下载自然读完
        dl_thread.join(timeout=120)
        r.check("慢下载线程在超时内结束且无异常",
                received["thread_done"] and received["error"] is None,
                str(received["error"]))
        r.check("慢下载 HTTP 200 且 Content-Length=64MiB、带附件名",
                received["status"] == 200
                and received["headers"].get("Content-Length") == str(LARGE)
                and "sample-64mb.bin" in (received["headers"].get(
                    "Content-Disposition") or ""),
                f"status={received['status']} "
                f"cl={received['headers'].get('Content-Length')}")
        r.check("慢下载所得 64MiB 与轮换前记录逐字节一致（SHA-256）",
                received["n"] == LARGE
                and received["hash"].hexdigest() == expected_hash,
                f"n={received['n']} sha={received['hash'].hexdigest()} "
                f"expected={expected_hash}")

        stop_rss.set()
        rss_thread.join(timeout=2)
        rss_max = max(rss_samples) if rss_samples else read_rss_kib()
        r.metric("server_process_rss_max_mib", round(rss_max / 1024, 1))
        r.metric("server_process_rss_growth_during_slow_download_mib",
                 round((rss_max - rss_at_trigger) / 1024, 1))
        r.check("慢下载期间服务进程 RSS 增长 < 96 MiB（无整包驻留）",
                (rss_max - rss_at_trigger) < 96 * 1024,
                f"growth={(rss_max - rss_at_trigger)/1024:.1f} MiB")

        # 轮换结果核对：同一归档确实被分块重写
        la = next(a for a in final_state["archives"] if a["id"] == aid)
        r.check("同一 64MiB 归档已切换到新密钥且状态复位 idle",
                la["key_id"] == new_key and la["status"] == "idle",
                str({k: la[k] for k in ("key_id", "status")}))
        c = sqlite3.connect(db_path)
        new_token = c.execute(
            "SELECT ciphertext FROM archive_chunks WHERE archive_id=? "
            "ORDER BY seq LIMIT 1", (aid,)).fetchone()[0]
        sum_len = c.execute(
            "SELECT COALESCE(SUM(length(ciphertext)),0) FROM archive_chunks "
            "WHERE archive_id=?", (aid,)).fetchone()[0]
        arch_bytes = c.execute(
            "SELECT bytes_rewritten FROM archives WHERE id=?",
            (aid,)).fetchone()[0]
        round_bytes = c.execute(
            "SELECT bytes_rewritten FROM rotation_rounds WHERE id=?",
            (rnd["round_id"],)).fetchone()[0]
        c.close()
        r.check("首块密文已随轮换改变（Fernet 随机 IV）",
                hashlib.sha256(new_token).hexdigest() != before_sig)
        r.check("该包 bytes_rewritten = 新各块密文字节之和（沿用计数规则）",
                arch_bytes == sum_len and arch_bytes > 0,
                f"arch={arch_bytes} sum={sum_len}")
        per_arch = sum(a["bytes_rewritten"] for a in final_state["archives"])
        r.check("轮次累计改写字节 = 各包之和", round_bytes == per_arch > 0,
                f"round={round_bytes} per={per_arch}")
        r.metric("large_archive_bytes_rewritten", arch_bytes)

        # 轮换后全新快下载仍一致
        body = http_bytes(f"{base}/archives/{aid}/download", timeout=120)
        r.check("轮换完成后快下载 64MiB 仍逐字节一致",
                len(body) == LARGE
                and hashlib.sha256(body).hexdigest() == expected_hash)
    finally:
        stop_rss.set()
        server.shutdown()
    return r.finish()


SCENARIOS = {
    "migration": scenario_migration,
    "corruption": scenario_corruption,
    "buffer": scenario_buffer,
    "slow-rotate": scenario_slow_rotate,
}


def main() -> int:
    if len(sys.argv) >= 3 and sys.argv[1] == "--scenario":
        return SCENARIOS[sys.argv[2]]()
    if len(sys.argv) == 2 and sys.argv[1] in SCENARIOS:
        return SCENARIOS[sys.argv[1]]()

    overall = 0
    for name, fn in SCENARIOS.items():
        print(f"\n########## 场景 {name}（子进程隔离） ##########", flush=True)
        proc = subprocess.run(
            [sys.executable, str(Path(__file__).resolve()), "--scenario", name],
            env=os.environ.copy(), capture_output=True, text=True, timeout=600)
        print(proc.stdout, flush=True)
        if proc.returncode != 0 or "RESULT: FAIL" in proc.stdout:
            overall = 1
            print(f"[driver] 场景 {name} 失败 (rc={proc.returncode})")
            if proc.stderr.strip():
                print("----- stderr (tail) -----")
                print(proc.stderr[-3000:])
        else:
            print(f"[driver] 场景 {name} 全部通过")
    print("\n########## 专项实测总结果:",
          "全部通过" if overall == 0 else "存在失败", "##########")
    return overall


if __name__ == "__main__":
    sys.exit(main())
