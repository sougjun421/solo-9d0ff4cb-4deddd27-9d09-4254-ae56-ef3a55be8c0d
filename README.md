# 备份库密钥轮换演练台（分块加密版）

一个 Flask + SQLite 的演示项目：备份归档按 **≤ 1 MiB 明文分块**，每块用
`cryptography`（Fernet：AES-128-CBC + HMAC-SHA256，随机 IV）独立加密后
逐块存入 SQLite；网页可启动密钥轮换、随时流式下载原包、暂停单个包的轮换、
模拟切换失败、重试，并在全库脱离旧密钥后停用它。网页内置一份
**恰好 64 MiB 的样例 `sample-64mb.bin`（64 个 1 MiB 块）** 供下载实测。

## 分块存储与流式下载（本次改造核心）

- **按块加密存储**：`archives` 只存元数据与整包 SHA-256；正文密文在
  `archive_chunks(archive_id, seq, ciphertext, plaintext_len)` 中按序存放，
  每块明文不超过 `CHUNK_PLAIN_MAX_BYTES`（默认 1 048 576 = 1 MiB，硬上限）。
  磁盘上只有 SQLite 里的块密文，**没有任何明文副本/临时文件**。
- **下载缓冲有界**：每个下载请求先以一个显式只读事务固定 WAL 快照，
  然后逐块解密、增量计算整包 SHA-256（核对全部 64 块，含最后一块）；
  **整包 SHA-256 通过后才返回附件响应**。发送阶段逐块 yield，同一时刻
  每个请求只驻留 1 个密文块 + 1 个明文块（常数缓冲，与归档总大小无关），
  慢客户端的 TCP 反压会让发送循环停在当前块上。
- **末块损坏只报错**：最后一块翻转/交换/截断会在闸门阶段触发
  `InvalidToken` 或 SHA-256 不符，接口返回 500 JSON（`code` 为
  `chunk_invalid_token` / `integrity_check_failed`），响应头中没有
  `Content-Disposition`、不发送任何附件字节。
- **下载中轮换的一致性**：下载连接持有请求开始时的 WAL 快照；后台轮换
  提交同一归档的新块/新密钥引用后，该下载仍读旧快照中的旧密钥密文，
  因此慢下载未结束时轮换照常完成，而下载所得原包与轮换前**逐字节一致**。
  下载路径不获取进程级写锁，不会阻塞后台轮换。
- **旧数据卷自动升级**：启动时检测到旧版 `archives.ciphertext` 整包列，
  在**单个事务**内重建表结构、保留全部原包编号/文件名/哈希/状态与
  `rotation_rounds` 轮换记录，逐包整包解密（仅此一次性转换允许整包处理）、
  校验哈希、切块、用原密钥逐块加密入库，最后删除旧表。任一步失败整体
  回滚，旧卷原样保留、下次启动重试。升级后可直接继续未完成的轮换
  （含暂停包规则）。

## 沿用的既有规则

- **轮换（rewrap）**：逐块旧密钥解密 → 增量整包哈希校验 → 新密钥逐块
  加密 → 新块回读自验 → 事务内逐块更新；任一步失败回滚，原分块密文与
  `key_id` 不动。Fernet 每次加密带随机 IV，密文必然变化，明文逐字节一致。
- **字节数统计口径不变**：每个包本轮 `bytes_rewritten` = 该包全部**新块
  Fernet token 存储长度之和**（等价于旧整包时代“新密文 token 字节数”）；
  轮次卡片累计各包之和。64 MiB 样例一轮改写 89,484,800 字节
  （64 × 1,398,200）。
- **暂停任一包**：暂停的包不进入待切换队列，始终由旧密钥读取；解除暂停后
  自动补入当前轮次。
- **模拟切换失败**：标记后该包处理时直接判失败，密文与 `key_id` 原样不动，
  状态 `failed` 并记录错误；已换好的包不受影响，轮次保持 active。
- **重试**：只把 `failed` 的包重新排队（`switched` 不重复处理）；取消故障
  模拟后重试即可继续；轮次 `failed_count` 作为历史事实不回零。
- **停用旧密钥的硬门槛**（`POST /api/keys/<id>/retire`，任一不满足 409）：
  1. 没有任何归档再依赖该密钥；
  2. 没有进行中的轮换轮次（无 pending/failed/仍挂旧密钥的暂停包）；
  3. 停用前逐包用各自当前密钥流式解密全部块并核对整包哈希。
- **页面信息**：每包当前密钥、本轮状态、暂停/故障开关、本轮改写正文密文
  字节、密文总量与块数；轮次卡片显示全轮累计字节与切换/失败计数；
  顶部有 64 MiB 样例专用下载卡片。

## 目录结构

```
app/crypto.py     Fernet 原语 + 分块切片/确定性样例块/流式哈希
app/db.py         SQLite schema、旧卷迁移、种子、状态机、快照下载句柄、分块重封装、停用校验
app/worker.py     后台轮换线程（每个 tick 处理一个包，便于观察）
app/web.py        Flask 路由（页面 + JSON API + 闸门式流式下载）
app/templates/    单页界面（原生 JS，每秒轮询 /api/state）
tests/selftest.py 端到端自测（真实 HTTP，57 项断言，含 64MiB 两轮轮换与末块损坏）
tests/verify_chunked.py 专项实测（迁移/末块损坏/缓冲占用/慢下载中轮换，4 场景 49 项检查）
VERIFICATION.md   本次改造的完成内容、实测数据与未完成项
Dockerfile, docker-compose.yml, requirements.txt, run.py
```

## 用 Docker Compose 启动

```bash
docker compose up --build
# 打开 http://localhost:8000
```

SQLite 库（含分块密文与演示密钥材料）持久化在宿主机 `./data/archive.db`。
首次启动空卷会播种 5 份小样例 + 64 MiB 样例（库文件约 90 MB）。
容器用单 worker + 多线程的 gunicorn 启动——后台轮换线程与写事务的进程内
锁依赖单进程模型，请勿把 worker 数调大。旧的整包格式 `./data/archive.db`
会在首次启动时自动迁移。

## 本地直接运行（无 Docker 时）

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python run.py            # http://localhost:8000（多线程）
```

## 自测与专项实测

```bash
python tests/selftest.py        # 57 项端到端断言（临时库 + 真实 HTTP）
python tests/verify_chunked.py  # 4 个隔离场景的专项实测（子进程 + 临时卷）
```

`verify_chunked.py` 也可单跑某个场景：
`python tests/verify_chunked.py --scenario {migration,corruption,buffer,slow-rotate}`。
实测数值（缓冲峰值、RSS、轮换时刻已下载字节、哈希一致性等）见
[`VERIFICATION.md`](VERIFICATION.md)。

手动慢速验证（对运行中的服务）：

```bash
AID=$(curl -s http://localhost:8000/api/state | python -c \
  "import json,sys; s=json.load(sys.stdin); print(next(a['id'] for a in s['archives'] if a['filename']=='sample-64mb.bin'))")
curl --limit-rate 4M -o sample-64mb.bin "http://localhost:8000/archives/$AID/download" &
sleep 4
curl -X POST http://localhost:8000/api/rotation/start -H 'Content-Type: application/json' -d '{}'
# 等轮次结束后比对 sha256 与 /api/state 中记录的 plaintext_sha256
```

## API 一览

| 方法 | 路径 | 说明 |
|---|---|---|
| GET  | `/api/state` | 密钥、活动轮次、全部归档状态（含 `chunk_count`/`plaintext_len`/`ciphertext_len`） |
| POST | `/api/rotation/start` | 生成新密钥并开始一轮轮换 |
| POST | `/api/rotation/retry` | 失败包重新排队 |
| POST | `/api/archives/<id>/pause` | body `{"paused": true/false}` |
| POST | `/api/archives/<id>/fail` | body `{"enabled": true/false}` |
| GET  | `/archives/<id>/download` | 整包 SHA-256 闸门通过后分块流式下载，内容与原始文件逐字节一致 |
| POST | `/api/keys/<id>/retire` | 满足硬门槛后停用密钥 |

## 已知的演示性质限制（生产前需要替换）

- 密钥材料直接存放在 SQLite 中，生产应换成 KMS/HSM 或用 KEK 封装后存储。
- 单进程 + 线程锁串行化写事务；没有做多副本/水平扩展设计。下载快照依赖
  SQLite WAL 的单库 MVCC。
- 没有登录鉴权与审计日志，仅适用于演练环境。
- 分块边界固定为配置的 1 MiB；未做分块级独立完整性清单（每块由 Fernet
  HMAC 认证，整包由 SHA-256 兜底）。
