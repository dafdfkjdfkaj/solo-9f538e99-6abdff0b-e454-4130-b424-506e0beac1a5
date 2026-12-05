# 虚拟网关换机断时长 · 单 VLAN 演练台（含交换机镜像口）

旧路由器退役前，用一个 **FastAPI + 本机 UDP 以太网帧隧道**的单 VLAN 演练，
测量虚拟网关从旧机切换到新机时业务中断多久。两台路由器共用同一个虚拟 MAC/IP；
交换机按**实收帧的源 MAC** 学习端口，未知单播泛洪；可在 `/docs` 设置探测/切换时刻、
MAC 表项老化时间与无偿 ARP（GARP）发包上限，并可模拟首份通告丢失（丢帧仍占额度）。
恢复时长只以**切换后发出的探测**为准，按主机收到的**首个匹配应答**计算；
全程无应答则明确报“尚未恢复”。

此外提供**交换机端口镜像口（SPAN）**：在 `/docs` 选观察端口、收发方向和待发副本上限，
把被观察端口实收/实际发出的帧复制一份，经**独立的本机 UDP 隧道**送到镜像接收端；
可据此查“探测帧走了哪个端口、镜像口漏了哪些副本”。镜像可从暂停开始，运行中可暂停/恢复，
暂停或队列满时 MAC 学习与业务转发照常；容量用尽时可保留早期帧或替换最早排队的副本来保留
最新现场；演练结束后留一段有限收包时间，到期未实收的副本列为缺失并沿用该结算结果。

---

## 1. 实现概览

### 1.1 拓扑与身份

一次演练在 `127.0.0.1` 上建立 6 个临时 UDP 端点（端口由操作系统分配，演练结束即关闭），
UDP 数据报的载荷就是**完整的 Ethernet II 帧字节**（不是 JSON 包装的“帧描述”）：

```
探测主机 H   MAC 02:10:00:00:00:0a   IP 192.168.10.10
   │  UDP（原始 Ethernet 帧）
   ▼
交换机 S    三个端口各一个 UDP 端点
   ├─ P0 (p0_host)  ↔ 主机 H
   ├─ P1 (p1_old)   ↔ 旧路由器 R_old   （初始 active）
   └─ P2 (p2_new)   ↔ 新路由器 R_new   （切换后 active）
   │
   └─ 镜像口 Mirror  ↔ 镜像接收端 M   （独立 UDP 端点；每个被镜像帧一份副本：
                        标记头 = 端口 + 方向 + 副本编号，载荷 = 完整原始帧）

R_old / R_new 共用：虚拟 MAC 02:00:00:00:00:01，虚拟 IP 192.168.10.1
```

代码模块：

| 文件 | 职责 |
| --- | --- |
| `app/frames.py` | 标准库手工编解码 Ethernet II / IPv4 / ICMP Echo / ARP（含 RFC1071 校验和）、构造探测帧与无偿 ARP；镜像封装（16 字节标记头 + 完整帧）编解码 |
| `app/models.py` | `DrillConfig` 参数模型（含镜像观察端口/方向/副本上限/满队列规则，带中文说明与校验）与结果模型（`MirrorResult` 等） |
| `app/engine.py` | UDP 端点、交换机 MAC 学习/老化/泛洪/精确转发、主机应答匹配、路由器应答、探测与 GARP 时间线、恢复度量；镜像副本入队/暂停/恢复/排空/收包/结算 |
| `app/main.py` | FastAPI 路由：`/docs`（本地托管 Swagger UI）、`/` 控制台、`/health`、`/api/drills*`、`/api/drills/{id}/mirror*` |
| `app/dashboard.py` | 无外部依赖的内置控制台页面（参数表单 + 四个场景预设 + 实时事件/探测/MAC 表 + 镜像副本/探测端口画像 + 暂停/恢复按钮） |
| `app/static/swagger/` | 本地化的 Swagger UI 资源（离线 `/docs` 可用） |
| `scripts/selftest.py` | 验收自测：8 个场景、110 条断言，支持 HTTP 与 `--inprocess` 两种模式 |
| `scripts/run_selftest.sh` | Docker Compose 一键起服务并在容器内跑自测；无 Docker 时回退到 HTTP 自测 |
| `Dockerfile` / `docker-compose.yml` | 容器化启动（`python:3.12-slim` + 固定依赖版本） |

### 1.2 交换机行为（严格按题意）

1. **初始学习真实发生**：演练 t≈0 时旧机先发一份基线无偿 ARP，帧经 UDP 到达交换机 P1，
   交换机按其源 MAC 学到 `02:00:00:00:00:01 → P1`（事件 `mac_learned`），不是直接写死表项。
   该基线 GARP 同时被泛洪到主机，主机据此建立虚拟网关 ARP 缓存。
2. **源 MAC 学习**：交换机对每个实收帧都用 Ethernet 源 MAC 更新学习表；
   同端口重复帧刷新老化计时；MAC 出现在新端口时记录 `mac_moved`（含旧/新端口与迁移前年龄）。
3. **转发**：
   - 广播/组播（含 GARP、ARP 请求）→ 除入端口外所有端口泛洪（`switch_flood_broadcast`）；
   - 已知单播且未老化 → 只从学习端口精确转发（`switch_forward`，路径记为 `forward:p1_old` 等）；
   - 表项缺失或超过 `aging_s` → 删除表项并按**未知单播泛洪**（`switch_flood_unknown`，
     路径记为 `flood_unknown_unicast`），同时发送到 P1 与 P2。
4. **老化**：后台 reaper 每 `clamp(aging_s/20, 0.02, 0.2)s` 扫描一次；查表时也做懒老化；
   老化事件为 `mac_aged` / `mac_aged_on_lookup`。
5. **切换语义（关键建模选择）**：到达 `switch_at_s` 时旧机停止应答（UDP 端点仍在但处理函数直接返回），
   新机以同一 VMAC/VIP 接管。演练**不**模拟“端口 down 后交换机立即清 MAC 表/拓扑变更通知”，
   因此 `VMAC→P1` 这个陈旧表项会保留到被新机 GARP 迁移或自然老化——这正是题目第三个自测
   “额度用尽后的老化”成立的前提，也与“交换机按实收帧源 MAC 学习”的描述一致。

### 1.3 探测、GARP 时间线与度量口径

- 探测网格：`t_k = probe_start_s + k·probe_interval_s`，`t_k ≤ probe_stop_s`；
  每帧是标准 Ethernet/IPv4/ICMP Echo Request（ICMP 序号=演练探测序号，载荷 `GVPN+seq+mono`），
  目的为 VMAC/VIP；路由器收到后回 Echo Reply（源 MAC 恒为 VMAC）。
- GARP 调度：切换实际时刻后，按 `garp_start_offset_s` 与 `garp_interval_s` 发送最多 `garp_max` 份。
  `garp_sent` 在“新机调用发送”时立即 +1；若 `lose_first_garp=true` 且是第 1 份，
  则在链路层直接丢弃（不发往交换机），`garp_lost += 1` 并记录 `garp_lost_before_switch`，
  **丢帧照样占用额度**；到达交换机 P2 的 GARP 才计 `garp_delivered` 并触发学习/迁移。
- **恢复判定**：只有 `sent_mono ≥ 实际切换时刻` 的探测标记为 `post_switch`；
  主机收到与某条切换后探测序号匹配的首个 Echo Reply 时触发 `recovery_detected`：
  - `recovery_seconds_from_switch = 首个应答到达时刻 − 切换实际执行时刻`（主指标）；
  - 另给 `recovery_seconds_from_first_probe` 作参考；
  - `lost_probes_before_recovery` 在恢复瞬间快照：此前已发但仍无应答的切换后探测数；
  - 演练结束（`probe_stop_s + 1s` 收包宽限）时再统计 `probes_unanswered_after_switch`；
  - 始终无匹配应答：`recovered=false`、三个时间/序号字段为 `null`，`message="尚未恢复……"`。
- 所有时间戳都是相对演练启动 `t0` 的真实 monotonic 秒；调度用绝对目标时刻唤醒，避免漂移累积。
  本机 UDP 往返为亚毫秒级（事件中 RTT 约 0.3–0.7 ms），因此实测恢复时长主要由
  “GARP 间隔 / 探测网格 / 老化时间”这些配置节奏决定。

### 1.4 从 `/docs` 设置参数

启动后打开 <http://localhost:8000/docs>（Swagger UI 资源已本地化，离线可用），
对 `POST /api/drills` 点 **Try it out**，请求体即 `DrillConfig`：

| 参数 | 默认 | 含义 |
| --- | --- | --- |
| `probe_start_s` | `0.3` | 探测开始时刻（相对演练启动，秒） |
| `probe_interval_s` | `0.4` | 探测帧间隔（秒） |
| `probe_stop_s` | `12.0` | 停止发送探测的时刻（含该网格点） |
| `switch_at_s` | `4.0` | **换机切换时刻（秒）** |
| `aging_s` | `5.0` | **交换机 MAC 表项老化时间（秒）** |
| `garp_max` | `3` | **新机无偿 ARP 发包上限（份，含丢失）**，0=不发 |
| `garp_interval_s` | `0.5` | 相邻 GARP 间隔（秒） |
| `garp_start_offset_s` | `0.0` | 切换后首份 GARP 的额外延迟（秒） |
| `lose_first_garp` | `false` | **模拟首份 GARP 在到达交换机前丢失（仍占额度）** |
| `mirror_enabled` | `false` | 启用交换机镜像口（只观察，不影响学习/转发） |
| `mirror_ports` | `["p1_old","p2_new"]` | **观察端口**，可选 `p0_host` / `p1_old` / `p2_new`，1~3 个 |
| `mirror_directions` | `["ingress","egress"]` | **镜像收发方向**：`ingress`=端口实收；`egress`=端口实际发出 |
| `mirror_copy_cap` | `8` | **待发镜像副本数上限**（1~500） |
| `mirror_full_policy` | `drop_oldest` | **队列满规则**：`drop_oldest` 替换最早排队（保留最新现场）；`drop_newest` 留住早期帧 |
| `mirror_start_paused` | `false` | 镜像**从暂停状态开始**（随后用 resume 接口恢复） |
| `mirror_tx_interval_s` | `0.0` | 模拟镜像出口带宽：每份副本最小发送间隔，用来把队列压到上限；0=不限 |
| `mirror_loss_every_n` | `0` | 模拟镜像隧道每 N 份丢 1 份（仅用于验证到期未收齐的结算）；0=不丢 |

校验：时间/间隔范围、`probe_stop_s ≥ probe_start_s`，且切换时刻之后必须至少有一个探测网格点；
启用镜像时 `mirror_ports` / `mirror_directions` 不能为空且不能重复；否则返回 `422` 与中文原因。
也可用根页面 <http://localhost:8000/> 的表单和四个场景预设操作（预设已带镜像参数）。

### 1.5 交换机镜像口（SPAN）的实现口径

1. **观察端口与方向**：只有配置的 `mirror_ports` 上、配置的 `mirror_directions` 才会复制副本。
   - **入方向以“交换机实收”为准**：帧到达交换机端口（UDP 端点回调）后、在学习/转发之前，
     按收到的原始字节复制一份；被交换机判为“同端口跳过”或丢弃的帧也照实复制入方向副本。
   - **出方向以“端口实际发出”为准**：转发动作真正调用该端口发送时才复制出方向副本；
     已知单播只发往学习端口 → 只有那一个端口的出方向副本；广播/未知单播泛洪 → 每个实际
     发出端口各一份（发往两个选中端口时，就是两份完整帧、两个独立副本编号）。
2. **每份副本的标记**：每个副本分配自增 `copy_id`（从 1 开始），封装为
   `16 字节标记头（magic VGMIRR01 | copy_id | 端口码 | 方向码 | 帧长）+ 完整原始 Ethernet II 帧字节`，
   经**独立的本机 UDP 端点**（与业务端点分离、临时端口）送往镜像接收端；
   标记头只用于隧道传输，载荷帧**不经任何改写**。
3. **查询返回实收原文**：`GET /api/drills/{id}/mirror` 的每份副本给出
   `received_at_s`、`received_datagram_len`、`received_frame_len`、`received_frame_sha256`、
   `raw_frame_hex`（实收帧原文），以及 `matched_probe_ports`（探测序号 → 副本编号/端口/方向/
   实收时刻）与 `missing_probe_copies`（应出现但缺失的探测副本及原因）。
4. **暂停/恢复**：`mirror_start_paused=true` 从暂停开始；
   `POST .../mirror/pause`、`POST .../mirror/resume` 运行中切换。暂停期间新副本直接丢弃
   （计 `dropped_paused`、不占编号），已排队副本留在队列；恢复时立即排空积压。
   **暂停只影响镜像**：交换机仍按实收帧学习 MAC、仍按表泛洪/精确转发。
5. **容量与满队列**：待发队列容量 = `mirror_copy_cap`。暂停时不入队；运行中若出口节奏
   （`mirror_tx_interval_s`）跟进不上导致队满：
   - `drop_oldest`：弹出最早排队的副本（`replaced_older`）再放入新副本——**保留最新现场**；
   - `drop_newest`：丢弃新到副本（`dropped_queue_full`）——**留住早期帧**。
   两种规则下被处置的副本都进入 `missing_copy_ids` 并标注原因；**业务帧仍照常转发**。
6. **演练结束后的有限收包时间**：演练窗口结束（`probe_stop_s+1s`）后，镜像先停止业务侧复制，
   记录 `drain_started_at_s`，把队列剩余副本尽快发出，并给出
   `grace_s = clamp(0.4 + 0.1×队列深度, 0.8, 3.0)` 秒的收包宽限；到期时尚未实收的
   （含按 `mirror_loss_every_n` 模拟隧道丢失的）副本一律 `missing_after_deadline`，
   写入 `missing_copy_ids/missing_reasons`，`finalized=true`。此后 `GET /mirror`
   与 `GET /api/drills/{id}` 的镜像部分**沿用这份结算结果**（不会再因后续到达而改变）；
   轮询中的实时查询（`finalized=false`）则如实显示 `queued/sent/received`。

curl 示例（场景③：额度 1 + 首份丢失 + 老化 2s）：

```bash
curl -s -X POST http://localhost:8000/api/drills \
  -H 'Content-Type: application/json' \
  -d '{"probe_start_s":0.2,"probe_interval_s":0.3,"probe_stop_s":7.4,
       "switch_at_s":1.5,"aging_s":2.0,"garp_max":1,
       "garp_interval_s":0.5,"lose_first_garp":true}'
# -> {"drill_id":"11413d143cf3","status":"running","result_url":"/api/drills/11413d143cf3",...}

curl -s http://localhost:8000/api/drills/11413d143cf3 | python3 -m json.tool
```

镜像示例（观察 P1/P2、双向、上限 8、从暂停开始）：

```bash
curl -s -X POST http://localhost:8000/api/drills \
  -H 'Content-Type: application/json' \
  -d '{"probe_start_s":0.2,"probe_interval_s":0.3,"probe_stop_s":3.2,
       "switch_at_s":1.2,"aging_s":0.8,"garp_max":0,
       "mirror_enabled":true,
       "mirror_ports":["p1_old","p2_new"],
       "mirror_directions":["ingress","egress"],
       "mirror_copy_cap":8,
       "mirror_full_policy":"drop_oldest",
       "mirror_start_paused":true}'
# -> {"drill_id":"...","mirror_ports":["p1_old","p2_new"],"mirror_copy_cap":8,...}

curl -s -X POST http://localhost:8000/api/drills/<id>/mirror/resume   # 运行中恢复
curl -s -X POST http://localhost:8000/api/drills/<id>/mirror/pause    # 运行中暂停
curl -s http://localhost:8000/api/drills/<id>/mirror | python3 -m json.tool
# 每份副本：copy_id/port_id/direction/status/received_at_s/raw_frame_hex
# 汇总：copies_created/received/pending/missing_copy_ids/missing_reasons/
#       matched_probe_ports/missing_probe_copies/finalized/grace_s
```

---

## 2. 启动方式

### 2.1 Docker Compose（题目要求的首选方式）

```bash
cd /workspace
docker compose up --build        # 构建并后台启动；端口 8000，带 healthcheck
# 浏览器打开
#   http://localhost:8000/docs   （设参、发起演练）
#   http://localhost:8000/       （控制台）
docker compose logs -f app
docker compose down              # 停止
```

一键自测（构建/启动 → 等 `/health` → 容器内跑 110 条断言）：

```bash
./scripts/run_selftest.sh
# 或手动：
docker compose exec -T app python scripts/selftest.py
```

### 2.2 无 Docker 时本地运行（本仓库实测采用的方式）

```bash
python3 -m venv .venv && . .venv/bin/activate   # 或 pip install --user 配合 --break-system-packages
pip install -r requirements.txt
python3 -m uvicorn app.main:app --host 0.0.0.0 --port 8000
# 另一个终端：
python3 scripts/selftest.py                      # HTTP 全链路自测
python3 scripts/selftest.py --inprocess          # 不启服务，直接跑引擎（开发期快速核对）
python3 scripts/selftest.py --scenario aging     # 只跑场景③
```

> 说明：本交付环境的沙箱内**没有 Docker 守护进程/CLI、没有 root/sudo，且禁止 user namespace**
> （`unshare -Urn` → Operation not permitted，无 `newuidmap`），因此无法在该沙箱内真正执行
> `docker compose up`。第 3 节的实测是用与 `Dockerfile` 的 `CMD` **完全相同**的 uvicorn 命令、
> 以 `requirements.txt` 中固定的同一组依赖版本（宿主 Python 3.11.2）实跑取得的；
> Compose/YAML/Dockerfile 已做语法与配置核对。在任一装有 Docker Compose 的机器上按 2.1 即可复现。

---

## 3. 实测结果

验收脚本 `scripts/selftest.py` 对运行中的 FastAPI 服务做 HTTP 自测：先核对 `/health`、
`/docs`（200 且含 Swagger UI）、`/openapi.json` 路径与镜像接口/参数，再顺序执行 8 个场景
（4 个原有换机场景 + 4 个镜像场景）并逐条断言。
完整原始输出见 [`docs/selftest-http-output.txt`](docs/selftest-http-output.txt)；
场景③的完整结构化样本见 [`docs/sample-aging-result.json`](docs/sample-aging-result.json)；
场景⑧（到期未收齐）的完整结果 + `/mirror` 查询样本见
[`docs/sample-mirror-deadline-result.json`](docs/sample-mirror-deadline-result.json)。

**最终一次结果（HTTP，服务由 `uvicorn app.main:app` 实跑）：8 场景 / 110 条断言，通过 110，失败 0，退出码 0。**
（进程内 `--inprocess` 同样 8 场景 / 110 条全部通过。）

| 场景 | 关键配置 | 实测结果 | 结论 |
| --- | --- | --- | --- |
| ① 正常换机 | switch=2.0s，aging=6s，cap=3，间隔0.5s，不丢首份 | 恢复 **0.301 s**，`#6`（2.30s），GARP 3/3/0，恢复前丢失 0 | ✅ 首份 GARP@2.0s 即把 VMAC 迁到 P2，`#6` 经 `forward:p2_new` 应答 |
| ② 首份通告丢失 | 同上网格，cap=2，`lose_first_garp=true` | 恢复 **0.701 s**，`#7`（2.70s），GARP 2/1/**1**，恢复前丢失 **1** | ✅ 首份@2.0s 链路丢失且占额；第二份@2.5s 到达触发 `mac_moved P1→P2`；`#7` 恢复 |
| ③ 额度用尽后老化 | switch=1.5s，aging=2.0s，cap=1，`lose_first_garp=true` | 恢复 **2.000 s**，`#12`（3.50s，`flood_unknown_unicast`），GARP 1/0/**1**，恢复前丢失 **6** | ✅ 唯一 GARP 丢失、额度耗尽；VMAC 表项@3.427s 老化；`#12` 泛洪到 P1+P2，新机应答并在 P2 重新学习 |
| ④ 始终无应答 | switch=1.0s，aging=60s，cap=0 | **null（尚未恢复）**，切换后 8 探测全部 `forward:p1_old` 无应答 | ✅ `recovered=false`，报文“尚未恢复……” |
| ⑤ 泛洪镜像 | 观察 P1/P2，ingress+egress，上限 100，aging=0.6s（泛洪） | 副本 **18**、实收 **18**、缺失 `[]`；泛洪探测 #5 在 P1、P2 各有 egress 副本 #10/#11；每份实收帧原文长度/CRC 一致 | ✅ 泛洪发往两个选中端口各复制一份完整帧，标记端口/方向/副本编号；查询返回实收帧原文 |
| ⑥ 暂停/恢复 | 从暂停开始，3 端口双向；运行中 resume→pause→resume→pause→resume | 暂停 **2** 次、恢复 **3** 次，实收 37/37；`dropped_paused > 0`；暂停窗口内 MAC 学习/转发事件照常；业务恢复 0.500s | ✅ 运行中可暂停/恢复；暂停只停镜像，MAC 学习与业务转发照常 |
| ⑦ 满队列 | 上限 3，`drop_oldest`，出口节奏 0.35s/份 | 建 19 份、实收 11、缺失 `[3,5,7,9,10,12,14,16]` 全为 `replaced_older`；最新探测副本仍在实收列表；业务恢复 0.700s | ✅ 替换最早排队副本以保留最新现场；业务转发不受影响 |
| ⑧ 到期未收齐 | 上限 100，`mirror_loss_every_n=3`（模拟隧道丢副本），宽限 0.8s | 建 22 份、实收 15、缺失 `[3,6,9,12,15,18,21]` 全为 `missing_after_deadline`；`finalized=true`；`missing_probe_copies` 列出缺失探测副本 | ✅ 演练结束后有限收包时间到期仍未实收者列为缺失，查询沿用结算结果 |

场景⑤的真实泛洪镜像核对（HTTP 实跑，drill `32fc5a6b002a`；同为泛洪路径的复跑中取探测 #5 的画像）：

```
#5 探测帧路径 flood_unknown_unicast（egress p1_old + p2_new）
    镜像副本 #10  port=p1_old  direction=egress  status=received  @收到时刻
    镜像副本 #11  port=p2_new  direction=egress  status=received  @收到时刻
实收帧原文（例 copy #3）58 字节：dst=02:00:00:00:00:01 src=02:10:00:00:00:0a
    ethertype=0x0800，解析为 ICMP Echo Request seq=1，与探测帧逐字节一致
```

场景⑧的真实镜像结算（drill `c4f34613b011`，样本即
`docs/sample-mirror-deadline-result.json`）：`copies_created=22`、`received=15`、
`grace_s=0.8`、`finalized=true`、`missing_copy_ids=[3,6,9,12,15,18,21]`，
每个缺失编号原因均为 `missing_after_deadline`；其中 #3 与 #21 同时出现在
`missing_probe_copies`（分别是探测 #1 走旧 P1 的 egress 副本、探测 #8 走新 P2 的 egress 副本），
#9/#15 等则是新机 GARP 的 p2_new 入方向副本，同样如实列出。

场景③的真实事件时间线（摘自 `docs/sample-aging-result.json`，drill `11413d143cf3`）：

```
 0.023  mac_learned                 VMAC -> P1-旧机侧   （旧机基线 GARP 实收学习）
 1.501  switchover                 旧机静默 / 新机接管（实际切换时刻 1.501s）
 1.501  garp_emitted               第 1 份，sent_total=1 / quota=1
 1.501  garp_lost_before_switch    首份在到达交换机前丢失（仍占额度）
 3.427  mac_aged                    VMAC->P1 表项年龄超过 aging_s=2.0s，reaper 删除
 3.5008 switch_flood_unknown        dst=VMAC，egress=[p1_old, p2_new]
 3.5009 mac_learned                 VMAC -> P2-新机侧   （泛洪探测的新机应答源 MAC 重新学习）
 3.5009 recovery_detected           seq=#12，recovery_seconds_from_switch=1.9999
 8.3994 drill_completed             演练窗口结束
```

其他核对（均为本次实际执行）：

- `python3 -m py_compile app/*.py scripts/selftest.py` → OK；
- 内置控制台 JS 经 `node --check` 语法通过（含镜像表单/暂停恢复按钮/镜像副本与探测端口画像页签）；
- `docker-compose.yml` 经 PyYAML 解析，服务/端口/构建段正确；`scripts/run_selftest.sh` 经 `bash -n`；
- `GET /docs` → 200，页面引用本地 Swagger 资源；`OPENAPI` 的 `DrillConfig` 暴露全部镜像参数，
  且含 `/api/drills/{drill_id}/mirror`、`.../mirror/pause`、`.../mirror/resume`；
- `GET /` 控制台 → 200（24,971 字节）；`GET /api/drills/{id}/mirror` → 200，返回逐份帧原文；
- 参数非法（`mirror_ports=[]` 且启用镜像）→ `422` 中文校验错误；未知 drill 的 pause → `404`；
  演练结束后调用 pause/resume → `409` 并说明“演练已结束”；
- 服务日志（`/tmp/uvicorn_final2.log`）无 traceback；
- 自测过程中服务端顺序承载了多轮演练（HTTP 8 场景 + 进程内 8 场景），
  每个演练的 6 个业务 UDP 端点（镜像演练再加 1 个镜像接收端点）在结束/取消后均关闭。

---

## 4. 目录与接口一览

```
/workspace
├── Dockerfile                 # python:3.12-slim，pip 装 requirements，CMD uvicorn
├── docker-compose.yml         # app 服务，8000:8000，healthcheck
├── requirements.txt           # fastapi==0.115.6 / uvicorn[standard]==0.34.0 / pydantic==2.10.4
├── .dockerignore / .gitignore
├── app/
│   ├── main.py                # FastAPI 路由 + 本地 /docs + 静态挂载
│   ├── models.py              # DrillConfig / DrillResult 等
│   ├── engine.py              # 仿真引擎（UDP 隧道、交换机、时间线、度量）
│   ├── frames.py              # Ethernet/IPv4/ICMP/ARP 编解码
│   ├── dashboard.py           # 根路径控制台 HTML/JS
│   └── static/swagger/        # 本地化 Swagger UI 资源
├── scripts/
│   ├── selftest.py            # 8 场景 110 断言（HTTP / --inprocess）
│   └── run_selftest.sh        # Compose 一键自测
└── docs/
    ├── selftest-http-output.txt        # 最终一次 HTTP 自测完整原始输出（110/110）
    ├── sample-aging-result.json        # 场景③完整结构化结果样本
    └── sample-mirror-deadline-result.json  # 场景⑧结果 + /mirror 查询样本（含缺失编号）
```

主要接口：

- `GET /health` — 健康检查；
- `GET /docs` — Swagger UI（设参入口，含全部镜像参数）；`GET /openapi.json` — OpenAPI 3.1 描述；
- `GET /` — 可视化控制台（含镜像表单、暂停/恢复按钮、镜像副本与探测端口画像页签）；
- `GET /api/config/defaults` — 默认参数；
- `POST /api/drills` — 创建并后台运行演练（201，返回 `drill_id` 与镜像端口/上限）；
- `GET /api/drills` — 实例列表（含镜像开关/端口/暂停状态）；
- `GET /api/drills/{id}` — 完整 `DrillResult`：恢复指标、计数、`mac_table`、`events`、`probes`、`mirror`；
- `GET /api/drills/{id}/mirror` — 镜像专项：规则、计数、缺失编号与原因、每份副本的实收帧原文；
- `POST /api/drills/{id}/mirror/pause` — 运行中暂停镜像（结束/未启用 → `409`）；
- `POST /api/drills/{id}/mirror/resume` — 运行中恢复镜像并排空积压副本；
- `POST /api/drills/{id}/cancel` — 取消运行中的演练。

`DrillResult` 关键字段：`recovered`、`message`、`recovery_seconds_from_switch`、
`recovery_seconds_from_first_probe`、`recovery_probe_seq`、`first_reply_at_s`、
`switch_actual_at_s`、`lost_probes_before_recovery`、`probes_unanswered_after_switch`、
`probes_after_switch`、`garp_sent`/`garp_delivered`/`garp_lost`/`garp_quota`、
`mirror`（`MirrorResult`，未启用镜像时为 `null`），以及每条探测的 `switch_path` 与
每条事件的时间戳/级别/详情，可逐条审计。

`MirrorResult` 关键字段：`ports`/`directions`/`full_policy`/`cap`（所用规则）；
`copies_created`/`received`/`delivered`/`queue_depth`/`pending`/`dropped_paused`/
`dropped_queue_full`/`replaced_older`/`simulated_mirror_loss`（计数）；
`start_paused`/`paused`/`pause_count`/`resume_count`（暂停状态）；
`grace_s`/`drain_started_at_s`/`grace_deadline_at_s`/`finalized`/`finalized_at_s`（收包宽限与结算）；
`missing_copy_ids`/`missing_reasons`/`received_copy_ids`（**缺失编号与原因**）；
`matched_probe_ports`/`missing_probe_copies`（**探测帧走了哪个端口、漏了哪些副本**）；
`copies[]`（每份副本的端口/方向/状态/实收时刻/`raw_frame_hex`/SHA-256）。

---

## 5. 待补项与已知边界

1. **Docker Compose 未在本沙箱实跑**：环境无 Docker、无 root、user namespace 被禁。
   已用相同 uvicorn 命令与相同依赖版本完成等价实跑验证（8 场景 110 断言全过）；
   待有 Docker 的环境执行 `docker compose up --build` 与 `./scripts/run_selftest.sh`
   做最终容器内验收（脚本已会在容器内调用 `scripts/selftest.py`）。
2. **模型是逻辑仿真而非真实网络**：帧经本机 UDP 隧道传递，无真实网卡/线缆、无链路时延抖动、
   无重复/乱序/随机丢包；除“首份 GARP 丢失”外，镜像侧新增了确定性的
   `mirror_tx_interval_s`（出口节奏）与 `mirror_loss_every_n`（隧道丢副本）两种模拟。
   RTT 亚毫秒不代表现网。
3. **镜像队列容量是“副本数”而非字节数**：`mirror_copy_cap` 以副本份数计，便于演示；
   真实 SPAN 出口通常按带宽/字节计。另在暂停期间新副本不占编号（只计入 `dropped_paused`），
   因此缺失编号列表只覆盖“已分配编号”的副本。
4. **镜像只做单向复制、无汇聚口**：副本经独立 UDP 隧道送往同一进程内的镜像接收端，
   未模拟多个镜像目的口（一个副本发往多目的地）或镜像口自身的拥塞丢包；
   到期未收齐主要通过 `mirror_loss_every_n` 和慢出口+满队列叠加来复现。
5. **切换不触发端口 down 清表/TCN**：本演练刻意让旧表项保留至 GARP 迁移或老化，以观测老化恢复；
   真实交换机在端口 down 或收到拓扑变更通知时可能立即刷除 MAC 表，实测现网时需把这一行为纳入假设。
6. **协议为合成帧**：探测使用手工构造的标准 Ethernet/IPv4/ICMP 字节与自定义 `GVPN` 载荷，
   不是系统 `ping`；ARP 仅实现 GARP 与网关 ARP 应答，未实现完整 ARP 队列/重试；
   镜像封装头（`VGMIRR01`+编号/端口/方向/帧长）是本演练自定义的隧道标记，非 ERSPAN 等标准镜像协议。
7. **运维面较简**：结果存于单进程内存（重启丢失）、无鉴权/多用户、无 WebSocket 实时推送
   （控制台用 0.4s 轮询）、未提供 pcap 导出；镜像副本的帧原文以十六进制随 JSON 返回，
   大批量时响应体会变大（可用 `mirror_copy_cap` 控制）。
8. **浏览器渲染未人工点击验证**：Swagger UI 资源已本地化且 JS 通过语法解析、资源路由返回 200，
   但未在真实浏览器中执行渲染；建议首次在目标环境打开 `/docs` 与 `/` 做一次人工确认。
9. **测试资产**：当前验收以 `scripts/selftest.py` 的端到端断言为准（已是可重复的回归脚本），
   尚未补充 `pytest` 单元测试与 CI 工作流；后续可把 `--inprocess` 接入 CI 并增加
   帧校验和、老化边界、镜像编号连续性等纯单元用例。

---

## 6. 复现实验的最短路径

```bash
# 有 Docker：
docker compose up --build -d
./scripts/run_selftest.sh          # 期望末尾：汇总 110 条断言全部通过，自测结果 ✅

# 无 Docker（本仓库已验证）：
pip install -r requirements.txt
python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8000 &
python3 scripts/selftest.py        # 期望：8 场景 110/110 PASS
```

人工演示建议顺序：根页面预设 ① → 观察 `mac_moved` 与 0.3s 恢复；预设 ② → 观察
`garp_lost_before_switch`、#6 丢失与 0.7s 恢复；预设 ③ → 观察 `mac_aged → flood_unknown →
mac_learned(p2) → recovery` 的约 2s 老化恢复；预设 ④ → 观察“尚未恢复”。
镜像演示：打开“镜像副本”页签看端口/方向/副本编号与实收状态；点击“暂停镜像/恢复镜像”；
再用 `/docs` 的 `POST /api/drills` 设置 `mirror_copy_cap=3`+`drop_oldest` 观察满队列替换，
或 `mirror_loss_every_n=3` 观察宽限到期未收齐的 `missing_copy_ids`。
