# 分块加密改造 — 核对与实测报告

日期：2026-12-03。工作区：`/workspace`。

## 1. 需求与实现对照

| 需求 | 实现 |
|---|---|
| 归档按块加密存储 | 新表 `archive_chunks(archive_id, seq, ciphertext, plaintext_len)`；每块明文按 `CHUNK_PLAIN_MAX_BYTES`（默认 1 MiB，启动时校验 ≤ 1 MiB）切分，每块独立 Fernet 加密；`app/crypto.py` 增加分块/流式哈希原语 |
| 每个下载请求只保留固定数量分块缓冲 | `db.DownloadHandle` 逐块解密、逐块 yield；任一时刻仅当前密文块 + 当前明文块驻留（`config.DOWNLOAD_CHUNK_BUFFERS=2` 为文档化上界），与包大小无关；无读-ahead 累积 |
| 每块明文至多 1 MiB | 配置硬上限校验；`DownloadHandle.verify` 与迁移/种子路径均按 1 MiB 边界切块，下载时再次校验块长 |
| 磁盘上不留明文副本 | 明文只存在于请求线程的块缓冲与哈希器中；不写任何临时文件；SQLite 中只有块密文 |
| 已有 SQLite 数据卷可升级，保留原编号/内容/轮换记录，首次转换允许整包 | `init_db` 检测旧 `archives.ciphertext` 列 → 单事务内重建表、复制全部元数据与状态机字段、逐包整包解密校验后切块（仅此路径整包）、同密钥逐块加密、删旧表；`rotation_rounds` 原样保留；失败整体回滚可重试 |
| 整包 SHA-256 核对通过后才发送附件；末块损坏也只返回错误 | `open_download()` 在视图内先跑完整流式闸门（全部块含最后一块），通过后才返回带 `Content-Length`/`Content-Disposition` 的流式 Response；损坏抛 `InvalidToken`/`ValueError` → 500 JSON，无附件头、无 body |
| 慢下载未结束时后台可完成同一归档轮换，下载所得逐字节一致 | 下载连接显式 `BEGIN` 固定 WAL 快照，且下载路径不持有进程写锁 `_lock`；轮换在另一连接提交新块/新密钥，下载仍读旧快照旧密钥。已用真实慢客户端实测 |
| 沿用暂停、失败重试、密钥停用、正文密文改写字节数统计 | 状态机逻辑保留；轮换改为逐块重写，`bytes_rewritten = Σ 新块 Fernet token 长度`（同口径）；停用校验改为逐包流式全块哈希；`tests/selftest.py` 57 项断言全绿 |
| 网页提供 64 MiB 样例，沿用 Docker Compose | 空卷播种 `sample-64mb.bin`（确定性 64 MiB = 64×1 MiB 块）；页面新增专用卡片与块/密文指标；`docker-compose.yml` 显式传入相关环境变量，启动方式不变 |

## 2. 改动文件

- `app/config.py`：新增 `CHUNK_PLAIN_MAX_BYTES`（≤1 MiB 校验）、`LARGE_SAMPLE_BYTES`、`SEED_LARGE_SAMPLE`、`DOWNLOAD_CHUNK_BUFFERS`。
- `app/crypto.py`：保留全部旧原语；新增 `sha256_stream`、`split_plaintext`、`iter_plaintext_blocks`（确定性样例块）。
- `app/db.py`：新 schema（`archives` 去整包列、增 `storage_format/chunk_count/chunk_plain_max`；新 `archive_chunks` 表）；旧卷事务化迁移（含外键重命名级联坑的修复）；分块种子与 64 MiB 样例；`get_state` 增块数/明文总长/密文总量；`DownloadHandle` + `open_download`（快照 + 闸门 + 流式迭代）；`rewrap_archive_chunks` 按 seq 逐块重封装；`retire_key` 流式校验。
- `app/web.py`：下载路由改为“先闸门、后流式”，输出 `Content-Length`、RFC 5987 文件名、`X-Archive-Chunk-Count`、`X-Archive-SHA256`；完整性错误返回结构化 500。
- `app/templates/index.html`：64 MiB 样例卡片、表内“密文总量 / 分块”列、块上界展示、`fmtBytes`。
- `docker-compose.yml`：显式新增分块/样例环境变量；`Dockerfile` 启动命令不变。
- `run.py`：本地入口显式 `threaded=True`。
- `tests/selftest.py`：扩展到 6 个归档（含 64 MiB）、确定性预置故障、块元数据断言、第 8 节末块损坏；**57 项断言**。
- `tests/verify_chunked.py`（新增）：4 个隔离场景、49 项检查的专项实测驱动。
- `README.md`：重写架构/升级/实测说明。

## 3. 实测环境

- 沙箱：Debian 12，Python 3.11.2，SQLite 3.40.1，16 核 / 32 GB；依赖按 `requirements.txt` 精确版本安装（Flask 3.0.3、cryptography 43.0.1、gunicorn 23.0.0）到用户站点。
- 本沙箱**没有 Docker 引擎/CLI/socket，也无 root/sudo**，因此无法字面执行
  `docker compose up --build`。作为等价验证，使用与 `Dockerfile` 完全相同的
  CMD（`gunicorn -w 1 --threads 8 -b 0.0.0.0:8000 --timeout 120 app.web:app`）
  在 Python 3.11/Debian 12（与 `python:3.11-slim` 同基座）上实跑，并解析校验了
  `docker-compose.yml` YAML。容器内首启播种约 90 MB SQLite 卷的路径与本地一致。

## 4. 实测结果（均为本机真实执行）

### 4.1 既有端到端套件：`python tests/selftest.py`

```
结果: 57 通过, 0 失败   （退出码 0）
```

覆盖：6 包基线哈希；64 MiB 样例 = 64 块 × 1 MiB、密文 89,484,800 字节；
暂停/预置故障/轮换中下载全一致；失败包旧密钥可读；停用 409 保护；重试只处理
未换包（switched 计数 5）；解除暂停后收尾（6 包全迁移、状态 idle）；停用旧
密钥并验证 6 包；第二轮轮换与两轮历史；**第 8 节翻转 64 MiB 末块 → 500 JSON
且无附件头，其他包下载不受影响**。

### 4.2 专项实测驱动：`python tests/verify_chunked.py`（4 子进程隔离场景）

```
migration    RESULT: PASS (24/24 checks)
corruption   RESULT: PASS ( 8/8 checks)
buffer       RESULT: PASS ( 4/4 checks)
slow-rotate  RESULT: PASS (13/13 checks)
专项实测总结果: 全部通过（退出码 0）
```

关键度量（驱动运行的原始 `METRIC` 输出）：

- **下载缓冲占用（tracemalloc，同一份 64 MiB）**：
  - 分块流式路径（真实 `DownloadHandle.verify` + 逐块发送）Python 跟踪峰值
    **6.36 MiB**；
  - 旧整包路径（整包 token + 整包明文同时驻留）峰值 **490.67 MiB**；
  - 对比 **77.1×**。
- **慢下载 + 并发轮换（线程化真实 HTTP 服务 + `/proc` RSS 采样）**：
  - 客户端每 128 KiB 停顿 20 ms（约 6.4 MiB/s）；触发轮换时已收 4 MiB，
    轮换轮次收尾时刻下载仅收到 **31,719,424 / 67,108,864 字节（约 47%）**，
    读线程仍在运行；
  - 慢下载最终 200、`Content-Length: 67108864`、带附件名，
    SHA-256 = `84be6e04…83dc73d`，与轮换前库中记录**逐字节一致**；
  - 服务进程 RSS：轮换触发时 69.1 MiB，窗口内最大 104.9 MiB，
    **增长 35.8 MiB**（含解释器/SQLite/轮换流式块；无整包驻留）；
  - 同一 64 MiB 归档确由 key-v1 切到 key-v2，首块密文指纹变化（随机 IV），
    `bytes_rewritten=89,484,800 = Σ 64 个新块 token 长度`，轮次累计 = 各包之和；
    轮换后快下载哈希仍一致。
  - 单独重跑该场景（`--scenario slow-rotate`）数字略有波动但结论一致：
    RSS 增长 41.2 MiB，轮次完成时已下载 31,195,136 字节。
- **末块损坏**：
  - 翻转 64 MiB 样例 seq=63 token 中部 1 字节 → `GET download` 返回
    `500`、276 字节左右 JSON `{"code":"chunk_invalid_token",…}`、
    无 `Content-Disposition`、`Content-Type: application/json`；
  - 另造 3 MiB / 12 × 256 KiB 且块内容互异的归档，交换最后两块（Fernet HMAC
    与块长均合法）→ 整包 SHA-256 闸门返回 500（`integrity_check_failed`）；
  - 同一库内健康的 `customers.csv` 仍 200 且哈希一致（损坏隔离）。
- **旧卷升级（合成 v1 卷）**：旧 schema + 整包 Fernet + 一条 done 轮换记录
  （含 `failed_count=1`、`bytes_rewritten=999001`）的 3 个包（含 2 MiB 文件、
  256 KiB 切块）→ 新代码启动自动迁移：schema 升级、旧表删除、轮换记录逐字段
  保留、3 包编号/文件名/哈希/密钥不变、块数与还原内容正确；HTTP 下载一致；
  迁移后新开轮换正常收尾，历史为 #1 原样 + #2 done。

### 4.3 真实旧代码卷升级（用 git HEAD 原始代码造卷，再用新 gunicorn 启动）

1. `git archive HEAD` 解出原始整包版代码到 `/tmp/legacy-app`，用原始
   `app.db` 播种 5 包、暂停 `quarterly-report.txt`、启动轮换并处理其余 4 包
   （旧代码整包 rewrap），得到真实 v1 卷 `/tmp/legacy-volume/archive.db`：
   轮次 #1 `active`（key-v1→key-v2，switched=4，bytes_rewritten=29044），
   4 包 `switched` 挂 key-v2，暂停包仍 `paused=1` 挂 key-v1。
2. 用改造后的 gunicorn（同款 CMD）指向该卷启动：自动迁移成功——
   `ciphertext` 列消失、`archive_chunks` 5 行、5 包各 1 块；轮次 #1 状态/计数/
   字节全部保留；worker 正确地不处理暂停包。
3. 运行 `/tmp/gunwork/check_legacy_upgrade.py`（19 项断言）**全部通过**：
   升级后 5 包下载均与旧卷基线 SHA 一致；解除暂停后新分块 worker 在同一轮
   #1 内完成该包（`switched_count=5`），轮次 done，累计字节
   `29044 + 2956 = 32000`（与 `SUM(length(ciphertext))` 一致），未新增轮次；
   最终 5 包均 key-v2/idle，下载仍逐字节一致。

### 4.4 生产同款 gunicorn + 真实 curl 抽查（`/tmp/gun-smoke` 全新卷）

- 启动即播种 6 包；`GET /` 页面含 64 MiB 样例卡片与新列。
- `curl` 快下 64 MiB：HTTP 200，`Content-Length: 67108864`，
  `X-Archive-Chunk-Count: 64`，1.56 s 完成，
  `sha256=84be6e04…83dc73d` 与库记录一致。
- `curl --limit-rate 4M` 慢下载 + 途中 `POST /api/rotation/start`：
  轮换触发时已落盘 9,433,088 字节；轮次收尾观测点文件 30,117,888 字节；
  curl 退出码 0，最终 67,108,864 字节且 SHA 与轮换前一致；样例切到 key-v2、
  `bytes_rewritten=89,484,800`。
- 直接改库翻转末块后经 gunicorn/curl 下载：`HTTP 500`、276 字节 JSON 错误、
  无附件头；健康小包 `customers.csv` 仍 200（4,865 字节，内容正确）。

### 4.5 过程中发现并修复的真实缺陷

- **迁移外键级联删块**：首版迁移在 `SCHEMA` 建好的 `archive_chunks`
  （FK 指向旧 `archives … ON DELETE CASCADE`）存在时 RENAME 旧表，SQLite
  会把该外键父表改写为 `archives_legacy_v1`，结尾 `DROP` 旧表时级联删除全部
  刚迁入的块（专项 migration 场景首次跑出 `n=0` 抓到）。修复为迁移事务内先
  `DROP TABLE archive_chunks`、重建 `archives` 后再重建分块表；并把整个
  迁移包进单个显式事务保证原子回滚。修复后 migration 24/24。
- 专项脚本自身两处测试夹具问题（JSON 中文转义后的子串匹配；周期模式导致
  末两块内容相同、交换无效果）已修正，非产品缺陷。

## 5. 复现命令

```bash
# 依赖（本机沙箱装在用户站点；常规环境 pip install -r requirements.txt）
python tests/selftest.py
python tests/verify_chunked.py

# 生产等价命令（无 Docker 时）
ARCHIVE_DB_PATH=/tmp/demo.db ROTATION_TICK_SECONDS=0.2 \
  python3 -m gunicorn -w 1 --threads 8 -b 127.0.0.1:8000 --timeout 120 app.web:app

# 容器（在有 Docker 的主机上，本次沙箱无法执行）
docker compose up --build
```

测试产物（临时卷/日志）位于 `/tmp/chunked-*`、`/tmp/rotation-selftest-*`、
`/tmp/gun-smoke`、`/tmp/legacy-volume`、日志 `/tmp/selftest_final.log`、
`/tmp/verify_all.log`、`/tmp/slowrot3.log`、`/tmp/gunicorn*.log`。

## 6. 未完成项 / 限制

1. **未在本沙箱实际运行 Docker Compose / 构建镜像**：环境无 docker CLI、
   无 daemon/socket、无 root。已用同版本依赖 + 同基座 Python 直接运行
   Dockerfile 中的 gunicorn 命令完成等价实测，并通过 YAML 解析校验；
   在真实 Docker 主机上的 `docker compose up --build` 留待目标环境执行
   （首次启动会播种约 90 MB 的 64 MiB 样例卷）。
2. **未做真实浏览器点击级验证**：页面 HTML/JS 已随 gunicorn 200 下发且新
   数据契约由 API 与全部 HTTP 测试覆盖；未用无头浏览器实操按钮。
3. 未提交 git commit（用户未要求）；工作区改动均在 `/workspace` 工作树。
   注：仓库索引处于平台归档留下的“文件暂存删除 + 工作树未跟踪”状态，
   本次未改动 git 索引。
4. 沿用原演示项目的已知限制：密钥材料存 SQLite、单进程写锁、无鉴权/审计；
   分块无独立清单（每块靠 Fernet HMAC 认证、整包靠 SHA-256 兜底）。
