# 备份库密钥轮换演练台

一个 Flask + SQLite 的演示项目：若干备份归档用 `cryptography`（Fernet：
AES-128-CBC + HMAC-SHA256）加密后入库，网页上可以启动密钥轮换、随时下载
原包、暂停单个包的轮换、模拟切换失败、重试，并在全库脱离旧密钥后停用它。

## 功能与规则

- **加密存储**：5 份样例归档（文本/CSV/JSON/Markdown/二进制），明文只存在于
  下载瞬间；库中保存密文与明文 SHA-256，下载时解密并校验哈希。
- **轮换（rewrap）**：旧密钥解密 → 哈希校验 → 新密钥加密 → 新密文回读再校验，
  整个更新在一个 SQLite 事务里，任一步失败都保留原密文、原密钥引用。
  Fernet 每次加密带随机 IV，密文必然变化，但明文与轮换前**逐字节一致**。
- **暂停任一包**：暂停的包不进入待切换队列，始终由旧密钥读取；解除暂停后
  自动补入当前轮次。
- **模拟切换失败**：标记后该包处理时直接判失败，密文与 `key_id` 原样不动，
  状态为 `failed` 并记录错误；已换好的包不受影响，轮次保持 active。
- **重试**：只把 `failed` 的包重新排队（`switched` 的包不会被重复处理）；
  取消故障模拟后重试即可继续。
- **停用旧密钥的硬门槛**（`POST /api/keys/<id>/retire`，任一不满足返回 409）：
  1. 没有任何归档再依赖该密钥；
  2. 没有进行中的轮换轮次（无 pending/failed/仍挂旧密钥的暂停包）；
  3. 停用前逐包用各自当前密钥解密并核对哈希，确认全库可脱离旧密钥解密。
- **页面信息**：每个包当前依赖的密钥、本轮状态、暂停/故障开关、该包本轮
  改写的正文密文字节数；轮次卡片显示全轮累计改写字节数与切换/失败计数。

## 目录结构

```
app/crypto.py     加密/解密/重封装/哈希校验原语
app/db.py         SQLite 表结构、种子数据、轮换状态机、停用校验
app/worker.py     后台轮换线程（每个 tick 处理一个包，便于观察）
app/web.py        Flask 路由（页面 + JSON API + 下载）
app/templates/    单页界面（原生 JS，每秒轮询 /api/state）
tests/selftest.py 端到端自测（真实 HTTP 服务器，48 项断言）
Dockerfile, docker-compose.yml, requirements.txt, run.py
```

## 用 Docker Compose 启动

```bash
docker compose up --build
# 打开 http://localhost:8000
```

SQLite 库（含密文与演示用密钥材料）持久化在宿主机 `./data/archive.db`。
容器用单 worker + 多线程的 gunicorn 启动——后台轮换线程与写事务的进程内
锁依赖单进程模型，请勿把 worker 数调大。

## 本地直接运行（无 Docker 时）

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python run.py            # http://localhost:8000
```

## 自测

```bash
python tests/selftest.py
```

脚本在临时目录建独立库、起真实 HTTP 服务器，覆盖：轮换进行中下载逐字节
一致、暂停跳过、模拟失败后旧密钥可读、停用保护（409）、重试只处理未换的
包、全库迁移后停用、停用后下载一致、第二轮轮换与历史计数。

## API 一览

| 方法 | 路径 | 说明 |
|---|---|---|
| GET  | `/api/state` | 密钥、活动轮次、全部归档状态 |
| POST | `/api/rotation/start` | 生成新密钥并开始一轮轮换 |
| POST | `/api/rotation/retry` | 失败包重新排队 |
| POST | `/api/archives/<id>/pause` | body `{"paused": true/false}` |
| POST | `/api/archives/<id>/fail` | body `{"enabled": true/false}` |
| GET  | `/archives/<id>/download` | 解密下载，内容与原始文件逐字节一致 |
| POST | `/api/keys/<id>/retire` | 满足硬门槛后停用密钥 |

## 已知的演示性质限制（生产前需要替换）

- 密钥材料直接存放在 SQLite 中，生产应换成 KMS/HSM 或用 KEK 封装后存储。
- 单进程 + 线程锁串行化写事务；没有做多副本/水平扩展设计。
- 没有登录鉴权与审计日志，仅适用于演练环境。
