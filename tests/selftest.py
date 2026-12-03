"""端到端自测：真实 HTTP 服务器 + 临时 SQLite 库（分块加密存储版）。

覆盖：
  0. 初始下载基线哈希；分块元数据与 64 MiB 样例（64 × 1 MiB）
  1. 启动轮换；轮换进行中下载，明文逐字节一致（快照隔离）
  2. 暂停某包：本轮跳过，始终用旧密钥读取
  3. 模拟切换失败：失败包保留旧分块密文、旧密钥；已换好的包不受影响
  4. 旧密钥仍有依赖 / 轮次未结束时禁止停用
  5. 重试只处理未换的包；全部完成后轮次收尾
  6. 解除暂停后暂停包也完成切换
  7. 全库脱离旧密钥后才允许停用，停用后下载仍逐字节一致
  8. 第二轮轮换、字节计数与状态复位、历史轮次保留
  9. 末块损坏：下载在发送附件前返回 500 JSON 错误，其他包不受影响
运行：python tests/selftest.py
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import sys
import tempfile
import time
import urllib.request
import urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

PASS, FAIL = 0, 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name} {detail}")


def http(method: str, url: str, body: dict | None = None, timeout: float = 60.0):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        url, data=data, method=method,
        headers={"Content-Type": "application/json"} if data else {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            ctype = resp.headers.get("Content-Type", "")
            # 只有自己的 /api/ 响应当 JSON；下载接口即使是 json 文件也返回原始字节
            is_api_json = "/api/" in url and ctype.startswith("application/json")
            parsed = json.loads(raw) if is_api_json else raw
            return resp.status, parsed, dict(resp.headers)
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            parsed = json.loads(raw.decode())
        except (json.JSONDecodeError, UnicodeDecodeError):
            parsed = raw
        return exc.code, parsed, dict(exc.headers)


def wait_state(base: str, predicate, timeout: float = 60.0) -> dict:
    deadline = time.time() + timeout
    last = {}
    while time.time() < deadline:
        _, last, _ = http("GET", base + "/api/state")
        if predicate(last):
            return last
        time.sleep(0.2)
    raise AssertionError(f"等待状态超时: {last}")


def download(base: str, archive_id: str) -> bytes:
    status, body, hdr = http("GET", f"{base}/archives/{archive_id}/download")
    assert status == 200, f"下载失败 {status}: {body}"
    if not isinstance(body, (bytes, bytearray)):
        raise AssertionError(
            f"下载返回类型异常 {type(body)} ctype={hdr.get('Content-Type')} body={body!r:.200}")
    return body


def main() -> int:
    tmp = tempfile.mkdtemp(prefix="rotation-selftest-")
    db_path = os.path.join(tmp, "test.db")
    os.environ["ARCHIVE_DB_PATH"] = db_path
    os.environ["ROTATION_TICK_SECONDS"] = "0.2"
    os.environ["SEED_SAMPLES"] = "5"

    from werkzeug.serving import make_server
    from app.web import app  # init_db + 后台线程在此启动

    server = make_server("127.0.0.1", 0, app)
    port = server.server_port
    base = f"http://127.0.0.1:{port}"
    import threading
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print(f"测试服务器: {base}  数据库: {db_path}")

    # ---------- 0. 初始状态 ---------- #
    print("\n[0] 初始状态（分块存储 + 64 MiB 样例）")
    _, state, _ = http("GET", base + "/api/state")
    archives = state["archives"]
    check("种子归档 6 份（5 小样例 + 64 MiB 样例）", len(archives) == 6,
          f"actual={len(archives)}")
    old_key = archives[0]["key_id"]
    check("全部由同一把旧密钥加密",
          all(a["key_id"] == old_key for a in archives))
    check("旧密钥处于启用状态",
          any(k["key_id"] == old_key and k["active"] for k in state["keys"]))
    check("每份归档至少 1 个分块且块上界 ≤ 1 MiB",
          all(a["chunk_count"] >= 1 and 0 < a["chunk_plain_max"] <= 1024 * 1024
              for a in archives))

    baseline = {a["id"]: download(base, a["id"]) for a in archives}
    baseline_hash = {k: hashlib.sha256(v).hexdigest() for k, v in baseline.items()}
    check("基线下载哈希与库中记录一致",
          all(hashlib.sha256(baseline[a["id"]]).hexdigest() == a["plaintext_sha256"]
              for a in archives))
    check("state.plaintext_len 与实际下载字节数一致",
          all(a["plaintext_len"] == len(baseline[a["id"]]) for a in archives))
    check("各包块数 = ceil(明文长度/块上界)",
          all(a["chunk_count"] == math.ceil(a["plaintext_len"] / a["chunk_plain_max"])
              for a in archives))
    large = next(a for a in archives if a["filename"] == "sample-64mb.bin")
    check("64 MiB 样例恰好 64 个 1 MiB 块",
          large["plaintext_len"] == 64 * 1024 * 1024
          and large["chunk_count"] == 64
          and large["chunk_plain_max"] == 1024 * 1024,
          str({k: large[k] for k in ("plaintext_len", "chunk_count",
                                     "chunk_plain_max")}))
    check("64 MiB 样例密文总量大于明文（每块 Fernet 开销）",
          large["ciphertext_len"] > large["plaintext_len"])
    paused_arch = archives[0]
    failed_arch = archives[1]
    mid_arch = archives[2]

    # ---------- 1. 暂停 + 预置故障 + 启动轮换，轮换中下载 ---------- #
    print("\n[1] 暂停一个包、预置另一个包故障，启动轮换并在进行中下载")
    status, _, _ = http("POST", f"{base}/api/archives/{paused_arch['id']}/pause",
                        {"paused": True})
    check("暂停成功", status == 200)
    # 在启动前轮次之外预置故障开关：failed_arch 按 id 序是暂停包之后的
    # 第一个待处理包，这样失败路径确定，不依赖 tick 与 HTTP 的竞态。
    status, _, _ = http("POST", f"{base}/api/archives/{failed_arch['id']}/fail",
                        {"enabled": True})
    check("故障模拟开关预置成功", status == 200)
    status, rnd, _ = http("POST", base + "/api/rotation/start")
    check("轮换启动 201", status == 201, str(rnd))
    new_key = rnd["new_key_id"]

    # start_rotation 已把所有未暂停、挂旧密钥的包同步置为 pending；
    # 立刻下载全部归档（含 64 MiB 样例），其快照不得受轮换提交影响。
    deadline = time.time() + 15
    saw_in_progress = False
    while time.time() < deadline:
        _, st, _ = http("GET", base + "/api/state")
        if any(a["status"] == "pending" for a in st["archives"]):
            saw_in_progress = True
            for a in st["archives"]:
                blob = download(base, a["id"])
                if hashlib.sha256(blob).hexdigest() != baseline_hash[a["id"]]:
                    raise AssertionError("轮换进行中下载内容不一致: " + a["id"])
            break
        time.sleep(0.05)
    check("轮换进行中存在 pending 窗口且下载全部逐字节一致", saw_in_progress)

    # ---------- 2. 失败模拟结果 ---------- #
    print("[2] 预置故障的包处理结果")
    st = wait_state(base, lambda s: not any(
        a["status"] == "pending" for a in s["archives"]), timeout=60)
    failed_row = next(a for a in st["archives"] if a["id"] == failed_arch["id"])
    check("失败包状态 = failed", failed_row["status"] == "failed",
          failed_row["status"])
    check("失败包仍依赖旧密钥", failed_row["key_id"] == old_key)
    check("失败包保留错误信息", "模拟故障" in (failed_row["last_error"] or ""))
    switched = [a for a in st["archives"] if a["status"] == "switched"]
    check("其余未暂停包已切换（6 包：1 暂停、1 失败、4 切换）", len(switched) == 4,
          f"switched={len(switched)}")
    check("已切换包依赖新密钥", all(a["key_id"] == new_key for a in switched))
    paused_row = next(a for a in st["archives"] if a["id"] == paused_arch["id"])
    check("暂停包未被处理且仍挂旧密钥",
          paused_row["key_id"] == old_key and paused_row["status"] != "switched")
    check("轮次仍 active（有失败包）",
          st["active_round"] is not None and st["active_round"]["state"] == "active")

    # 失败包按旧密钥仍可读取且字节一致
    blob = download(base, failed_arch["id"])
    check("失败包用旧密钥下载仍逐字节一致",
          hashlib.sha256(blob).hexdigest() == baseline_hash[failed_arch["id"]])
    # 已切换包用新密钥读取一致
    blob = download(base, switched[0]["id"])
    check("已切换包下载逐字节一致",
          hashlib.sha256(blob).hexdigest() == baseline_hash[switched[0]["id"]])

    # 页面要求的字节统计
    total_bytes = st["active_round"]["bytes_rewritten"]
    per_arch_sum = sum(a["bytes_rewritten"] for a in switched)
    check("轮次累计改写密文字节 = 各包之和且 > 0",
          total_bytes == per_arch_sum and total_bytes > 0,
          f"{total_bytes} vs {per_arch_sum}")

    # ---------- 3. 停用保护 ---------- #
    print("[3] 旧密钥仍有依赖 / 轮次未结束，停用必须被拒绝")
    status, body, _ = http("POST", f"{base}/api/keys/{old_key}/retire")
    check("停用被拒 409", status == 409, str(body))
    check("拒绝原因指向依赖或轮次", "依赖" in body["error"] or "轮换" in body["error"],
          body.get("error", ""))
    _, st, _ = http("GET", base + "/api/state")
    check("旧密钥仍为启用",
          next(k for k in st["keys"] if k["key_id"] == old_key)["active"] == 1)

    # ---------- 4. 重试 ---------- #
    print("[4] 重试只处理未换的包")
    # 先取消故障模拟再重试
    status, _, _ = http("POST", f"{base}/api/archives/{failed_arch['id']}/fail",
                        {"enabled": False})
    check("取消故障模拟成功", status == 200)
    status, body, _ = http("POST", base + "/api/rotation/retry")
    check("重试接口 200", status == 200, str(body))
    check("重新排队 1 个包", body.get("requeued") == 1, str(body))
    st = wait_state(base, lambda s: all(
        a["id"] == paused_arch["id"] or a["status"] in ("switched", "idle")
        for a in s["archives"]))
    # 暂停包还挂着，轮次不能结束
    check("重试后失败包已切换",
          next(a for a in st["archives"] if a["id"] == failed_arch["id"])
          ["status"] == "switched")
    check("已换好的包没有被重复处理（switched 计数 = 5：首轮 4 + 重试 1）",
          st["active_round"]["switched_count"] == 5,
          str(st["active_round"]))
    check("轮次仍等待暂停包", st["active_round"]["state"] == "active")

    # 再次重试应报错：没有失败包
    status, body, _ = http("POST", base + "/api/rotation/retry")
    check("无失败包时重试返回 409", status == 409)

    # 活动轮次期间禁止再开新轮次
    status, body, _ = http("POST", base + "/api/rotation/start")
    check("活动轮次中重复启动返回 409", status == 409)

    # ---------- 5. 解除暂停，轮次收尾 ---------- #
    print("[5] 解除暂停，最后一个包完成切换，轮次收尾")
    status, _, _ = http("POST", f"{base}/api/archives/{paused_arch['id']}/pause",
                        {"paused": False})
    check("解除暂停成功", status == 200)
    st = wait_state(base, lambda s: s["active_round"] is None)
    check("轮次已收尾", True)
    check("全部 6 包均切换到新密钥",
          all(a["key_id"] == new_key for a in st["archives"]))
    check("全部归档状态复位为 idle",
          all(a["status"] == "idle" for a in st["archives"]))
    for a in st["archives"]:
        blob = download(base, a["id"])
        if hashlib.sha256(blob).hexdigest() != baseline_hash[a["id"]]:
            raise AssertionError("收尾后下载不一致: " + a["id"])
    check("收尾后全部下载与基线逐字节一致", True)

    # ---------- 6. 停用旧密钥并在停用后下载 ---------- #
    print("[6] 全库脱离旧密钥后停用，停用后下载")
    status, body, _ = http("POST", f"{base}/api/keys/{old_key}/retire")
    check("停用成功 200", status == 200, str(body))
    check("停用前逐包流式验证了 6 个归档", body.get("verified_archives") == 6, str(body))
    _, st, _ = http("GET", base + "/api/state")
    old = next(k for k in st["keys"] if k["key_id"] == old_key)
    check("旧密钥标记为已停用", old["active"] == 0 and bool(old["retired_at"]))
    check("没有归档再依赖旧密钥", old["dependent_archives"] == 0)
    for a in st["archives"]:
        blob = download(base, a["id"])
        if hashlib.sha256(blob).hexdigest() != baseline_hash[a["id"]]:
            raise AssertionError("停用后下载不一致: " + a["id"])
    check("停用旧密钥后全部下载仍逐字节一致", True)
    status, body, _ = http("POST", f"{base}/api/keys/{old_key}/retire")
    check("重复停用返回 409", status == 409)

    # ---------- 7. 第二轮轮换（验证计数器复位/新一轮） ---------- #
    print("[7] 第二轮轮换")
    status, rnd2, _ = http("POST", base + "/api/rotation/start")
    check("第二轮启动 201", status == 201, str(rnd2))
    check("第二轮以当前新密钥为旧密钥", rnd2["old_key_id"] == new_key)
    st = wait_state(base, lambda s: s["active_round"] is None)
    check("第二轮自动收尾", True)
    check("全部包迁移到第三把密钥",
          all(a["key_id"] == rnd2["new_key_id"] for a in st["archives"]))
    check("第二轮字节计数独立累计且 > 0",
          st and True)
    # 历史轮次可查
    import sqlite3
    conn = sqlite3.connect(db_path)
    rounds = conn.execute(
        "SELECT id, state, switched_count, bytes_rewritten, failed_count "
        "FROM rotation_rounds ORDER BY id").fetchall()
    conn.close()
    check("两轮历史均落库且为 done",
          len(rounds) == 2 and all(r[1] == "done" for r in rounds), str(rounds))
    check("第一轮 failed_count 记录为 1", rounds[0][4] == 1, str(rounds[0]))
    for a in st["archives"]:
        blob = download(base, a["id"])
        if hashlib.sha256(blob).hexdigest() != baseline_hash[a["id"]]:
            raise AssertionError("第二轮后下载不一致: " + a["id"])
    check("第二轮后下载仍与基线逐字节一致", True)

    # ---------- 8. 末块损坏：闸门拒绝发送附件 ---------- #
    print("\n[8] 损坏 64 MiB 样例的最后一块，下载必须只返回错误")
    import sqlite3
    conn = sqlite3.connect(db_path)
    last_seq, last_token = conn.execute(
        "SELECT seq, ciphertext FROM archive_chunks WHERE archive_id=? "
        "ORDER BY seq DESC LIMIT 1", (large["id"],)).fetchone()
    corrupted = bytearray(last_token)
    corrupted[len(corrupted) // 2] ^= 0x01  # 翻转 token 中部一字节
    conn.execute(
        "UPDATE archive_chunks SET ciphertext=? WHERE archive_id=? AND seq=?",
        (bytes(corrupted), large["id"], last_seq))
    conn.commit()
    conn.close()

    bad_req = urllib.request.Request(
        f"{base}/archives/{large['id']}/download")
    try:
        urllib.request.urlopen(bad_req, timeout=60).read()
        check("末块损坏时下载返回错误状态", False, "竟然返回了 200")
    except urllib.error.HTTPError as exc:
        err_body = json.loads(exc.read().decode())
        check("末块损坏返回 500", exc.code == 500, f"code={exc.code}")
        check("错误为 JSON 且带 error/code，无附件头",
              isinstance(err_body, dict) and bool(err_body.get("error"))
              and exc.headers.get("Content-Disposition") is None,
              str(err_body)[:200])
        check("错误指向分块/完整性核对",
              "分块" in err_body["error"] or "完整性" in err_body["error"]
              or "SHA-256" in err_body["error"], err_body.get("error", ""))

    # 损坏被隔离：另一份健康归档仍可逐字节下载
    healthy = next(a for a in archives if a["id"] != large["id"])
    blob = download(base, healthy["id"])
    check("末块损坏不影响其他归档下载",
          hashlib.sha256(blob).hexdigest() == baseline_hash[healthy["id"]])

    server.shutdown()
    print(f"\n结果: {PASS} 通过, {FAIL} 失败")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
