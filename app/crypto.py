"""密码学原语封装。

使用 cryptography 的 Fernet（AES-128-CBC + HMAC-SHA256，带随机 IV），
每次加密产生不同密文，但解密结果逐字节一致。归档完整性用 SHA-256 校验。

注意：演示程序把密钥材料直接存进 SQLite，生产环境应换成 KMS/HSM 或
环境变量注入的主密钥封装（KEK）方案。
"""
from __future__ import annotations

import hashlib

from cryptography.fernet import Fernet, InvalidToken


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


def try_decrypt_and_verify(key_material: bytes, ciphertext: bytes,
                           expected_sha256: str) -> bytes:
    """解密并校验明文哈希，失败时抛 InvalidToken 或 ValueError。"""
    plaintext = decrypt_blob(key_material, ciphertext)
    if sha256_hex(plaintext) != expected_sha256:
        raise ValueError("plaintext sha256 mismatch: archive may be corrupted")
    return plaintext


def rewrap(ciphertext: bytes, old_key: bytes, new_key: bytes,
           expected_sha256: str) -> tuple[bytes, bytes]:
    """把密文从旧密钥重新封装到新密钥。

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
    "try_decrypt_and_verify",
    "rewrap",
    "InvalidToken",
]
