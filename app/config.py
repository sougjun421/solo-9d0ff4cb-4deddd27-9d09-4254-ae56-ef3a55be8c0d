"""运行期配置（均可被环境变量覆盖）。"""
from __future__ import annotations

import os

DB_PATH = os.environ.get("ARCHIVE_DB_PATH", os.path.join("data", "archive.db"))
# 后台轮换线程每个 tick 的间隔，便于观察“轮换进行中”的状态
TICK_SECONDS = float(os.environ.get("ROTATION_TICK_SECONDS", "0.8"))
SEED_SAMPLES = int(os.environ.get("SEED_SAMPLES", "5"))

# --------------------------------------------------------------------------- #
# 分块加密存储 / 流式下载
# --------------------------------------------------------------------------- #
# 每块明文的最大字节数：硬上限 1 MiB。生产默认 1 MiB（64 MiB 样例恰好 64 块）；
# 测试可调小以快速制造多块归档，但任何配置都不允许超过 1 MiB。
CHUNK_PLAIN_MAX_BYTES = int(
    os.environ.get("CHUNK_PLAIN_MAX_BYTES", str(1024 * 1024)))
if not (0 < CHUNK_PLAIN_MAX_BYTES <= 1024 * 1024):
    raise ValueError("CHUNK_PLAIN_MAX_BYTES 必须落在 1..1048576 字节之间")

# 网页内置 64 MiB 样例（默认恰好 64 个 1 MiB 明文块）。
LARGE_SAMPLE_BYTES = int(os.environ.get(
    "LARGE_SAMPLE_BYTES", str(64 * 1024 * 1024)))
SEED_LARGE_SAMPLE = os.environ.get(
    "SEED_LARGE_SAMPLE", "1").lower() not in ("0", "false", "no", "off")

# 每个下载请求在流式管线中同时驻留的“分块缓冲”数量上界：
# 任一时刻最多 1 个密文块 BLOB + 1 个解密明文块（另加 Fernet/哈希器的常数开销），
# 与归档总大小无关。慢客户端只会让发送循环在当前块上背压等待，不会累积后续块。
DOWNLOAD_CHUNK_BUFFERS = 2
