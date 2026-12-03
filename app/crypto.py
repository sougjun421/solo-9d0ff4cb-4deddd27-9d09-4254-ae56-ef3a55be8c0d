"""密码学原语封装。

使用 cryptography 的 Fernet（AES-128-CBC + HMAC-SHA256，带随机 IV），
每次加密产生不同密文，但解密结果逐字节一致。归档完整性用 SHA-256 校验。

分块存储（v2）：
- 归档明文按固定边界切成若干块，每块明文至多 ``config.CHUNK_PLAIN_MAX_BYTES``
  （默认 1 MiB）；每块独立用当前归档密钥做一次 Fernet 加密，密文逐块存入
  SQLite 的 ``archive_chunks`` 表。
- 下载时逐块解密、增量计算整包 SHA-256；只有全部块（含最后一块）核对通过后，
  Web 层才会发出附件响应。流式过程中每个请求只持有常数个分块缓冲。

注意：演示程序把密钥材料直接存进 SQLite，生产环境应换成 KMS/HSM 或
环境变量注入的主密钥封装（KEK）方案。
"""
from __future__ import annotations

import hashlib
from collections.abc import Iterator

from cryptography.fernet import Fernet, InvalidToken

from . import config


def generate_key() -> bytes:
    """生成一把新的 Fernet 密钥。"""
    return Fernet.generate_key()


def encrypt_blob(key_material: bytes, plaintext: bytes) -> bytes:
    """用指定密钥加密明文，返回不透明密文 token。"""
    return Fernet(key_material).encrypt(plaintext)


def decrypt_blob(key_material: bytes, ciphertext: bytes) -> bytes:
    """用指定密钥解密密文；密钥不对或密文损坏时抛 InvalidToken。"""
    return Fernet(key_material).decrypt(ciphertext)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_stream(chunks: Iterator[bytes]) -> str:
    """对分块明文流增量计算 SHA-256（不一次性持有整包）。"""
    hasher = hashlib.sha256()
    for piece in chunks:
        hasher.update(piece)
    return hasher.hexdigest()


def split_plaintext(plaintext: bytes,
                    chunk_size: int | None = None) -> list[bytes]:
    """把整包明文切成定长块（最后一块可能更短）。

    仅用于一次性种子/旧库迁移这类“允许整包处理”的路径；下载与轮换的
    热路径都逐块流式处理，不调用本函数。
    """
    size = chunk_size or config.CHUNK_PLAIN_MAX_BYTES
    if size <= 0 or size > 1024 * 1024:
        raise ValueError("chunk_size 必须在 1..1048576 之间")
    return [plaintext[i:i + size] for i in range(0, len(plaintext), size)]


def iter_plaintext_blocks(total_bytes: int,
                          chunk_size: int | None = None,
                          pattern: bytes | None = None) -> Iterator[bytes]:
    """生成确定性的分块样例明文（供 64 MiB 网页样例种子使用）。

    每块长度为 ``min(chunk_size, 剩余字节)``；块首写入带序号的标记，
    其余用 4 KiB 周期模式填充，因此各块可区分、整体哈希确定且可复现。
    调用方逐块加密入库，内存中同一时刻只有一块。
    """
    size = chunk_size or config.CHUNK_PLAIN_MAX_BYTES
    if pattern is None:
        pattern = bytes((i * 131 + 17) & 0xFF for i in range(4096))
    seq = 0
    remaining = total_bytes
    while remaining > 0:
        length = min(size, remaining)
        body = bytearray((pattern * (length // len(pattern) + 1))[:length])
        header = f"GSB-CHUNK-SAMPLE seq={seq:06d} len={length}\n".encode("ascii")
        if len(header) <= length:
            body[:len(header)] = header
        else:  # 极小块的兜底（正常配置不会走到）
            body[:] = header[:length]
        yield bytes(body)
        remaining -= length
        seq += 1


def try_decrypt_and_verify(key_material: bytes, ciphertext: bytes,
                           expected_sha256: str) -> bytes:
    """解密并校验明文哈希，失败时抛 InvalidToken 或 ValueError。"""
    plaintext = decrypt_blob(key_material, ciphertext)
    if sha256_hex(plaintext) != expected_sha256:
        raise ValueError("plaintext sha256 mismatch: archive may be corrupted")
    return plaintext


def rewrap(ciphertext: bytes, old_key: bytes, new_key: bytes,
           expected_sha256: str) -> tuple[bytes, bytes]:
    """把密文从旧密钥重新封装到新密钥（旧格式整包路径，仅迁移/兼容用）。

    流程：旧密钥解密 -> 哈希校验 -> 新密钥加密 -> 新密文回读再校验。
    任一步失败都抛异常，调用方必须保留原密文不动。
    返回 (新密文, 解密得到的明文)。
    """
    plaintext = try_decrypt_and_verify(old_key, ciphertext, expected_sha256)
    new_ciphertext = encrypt_blob(new_key, plaintext)
    # 写库前先自验：新密文必须能用新密钥解开且哈希一致
    try_decrypt_and_verify(new_key, new_ciphertext, expected_sha256)
    return new_ciphertext, plaintext


__all__ = [
    "generate_key",
    "encrypt_blob",
    "decrypt_blob",
    "sha256_hex",
    "sha256_stream",
    "split_plaintext",
    "iter_plaintext_blocks",
    "try_decrypt_and_verify",
    "rewrap",
    "InvalidToken",
]
