"""单 VLAN 虚拟网关换机演练引擎。

拓扑（全部端点都在本机 127.0.0.1，UDP 载荷为完整以太网帧）::

    探测主机 H (02:10:00:00:00:0a, 192.168.10.10)
        │  UDP 隧道（原始 Ethernet 帧）
        ▼
    交换机 S  端口 P0(host) / P1(old) / P2(new)，各自一个临时 UDP 端口
        │            │                    │
        ▼            ▼                    ▼
      主机侧      旧路由器 R_old        新路由器 R_new
                 （初始active）         （切换后active）
                 二者共用虚拟 MAC 02:00:00:00:00:01 与 VIP 192.168.10.1

规则严格按题意：
* 交换机只按**实收帧**的源 MAC 学习端口；
* 已知单播按 MAC 表精确转发；未知单播（含老化删除后）向除入端口外所有端口泛洪；
* 广播/组播同样泛洪；
* MAC 表项按 ``aging_s`` 懒检查 + 周期扫描老化；
* 切换时刻旧机停止应答（静默），交换机不会因为旧机静默而主动清表；
* 新机在额度内发送无偿 ARP；首份可被模拟在到达交换机前丢弃，丢帧仍占额度；
* 恢复口径：只统计切换后发出的探测，以主机收到的**首个匹配应答**计时；
* 全程无应答则 ``recovered=False``，结论为“尚未恢复”。

交换机镜像口（SPAN，只观察、不影响学习/转发）：

* 入方向副本在交换机端口**实收**帧时复制；出方向副本在端口**实际发出**帧时复制；
* 每个副本带端口/方向/副本编号标记，经**独立的本机 UDP 端点**送往镜像接收端；
* 可从暂停开始、运行中暂停/恢复；暂停或队列满时业务与 MAC 学习照常；
* 队满按 ``mirror_full_policy``：替换最早排队（保最新现场）或丢弃新副本（留早期帧）；
* 演练结束后给镜像有限收包宽限，到期未实收的副本列为缺失并沿用结算结果。
"""

from __future__ import annotations

import asyncio
import hashlib
import socket
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Optional

from . import frames as F
from .models import (
    DrillConfig, DrillResult, MacEntryOut, ProbeRecordOut, EventOut, MirrorCopyOut, MirrorResult,
)

# ---- 演练固定身份（单 VLAN、单虚拟网关） ----
VIRTUAL_MAC = "02:00:00:00:00:01"
VIRTUAL_IP = "192.168.10.1"
HOST_MAC = "02:10:00:00:00:0a"
HOST_IP = "192.168.10.10"

VMAC_BYTES = F.str_mac(VIRTUAL_MAC)

# 交换机三个端口 ID 与中文标签
P_HOST = "p0_host"
P_OLD = "p1_old"
P_NEW = "p2_new"
SWITCH_PORTS = (P_HOST, P_OLD, P_NEW)
PORT_CODE = {P_HOST: 0, P_OLD: 1, P_NEW: 2}
PORT_LABEL = {
    P_HOST: "P0-主机侧",
    P_OLD: "P1-旧机侧",
    P_NEW: "P2-新机侧",
}
DIRECTION_LABEL = {"ingress": "入方向(交换机实收)", "egress": "出方向(端口实际发出)"}
_MISSING_REASON = {
    "dropped_paused": "镜像暂停期间丢弃",
    "dropped_queue_full": "队列满且规则为保留早期帧，新副本被丢弃",
    "replaced_older": "队列满且规则为保留最新现场，该早期副本被替换",
    "replaced_by_newer": "被更新的副本替换",
    "missing_after_deadline": "演练结束后收包宽限到期仍未实收",
    "sent": "已交隧道但宽限到期仍未实收（模拟隧道丢副本）",
    "queued": "宽限到期仍滞留在待发队列",
}


def _frame_probe_seq(frame: bytes) -> Optional[int]:
    """从完整以太网帧里取出 ICMP 探测序号（仅用于把副本与探测关联）。"""
    try:
        eth = F.parse_ethernet(frame)
    except ValueError:
        return None
    if eth.ethertype != F.ETH_P_IP:
        return None
    ip = F.parse_ipv4(eth.payload)
    if ip is None or ip.proto != 1 or ip.icmp is None:
        return None
    return ip.icmp.seq


# --------------------------------------------------------------------------- #
# UDP 端点：一个端点 = 一个“网卡/端口”的 UDP 隧道收尾
# --------------------------------------------------------------------------- #
class _UdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, endpoint: "UdpEndpoint") -> None:
        self._endpoint = endpoint

    def connection_made(self, transport: asyncio.BaseTransport) -> None:  # type: ignore[override]
        self._endpoint.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        # 所有处理都是同步、无阻塞的（拼帧/查表/立即 sendto），直接在事件循环中完成
        try:
            self._endpoint.on_data(data, addr)
        except Exception as exc:  # 单个帧处理异常不能拖垮整个演练
            self._endpoint.on_error(exc)

    def error_received(self, exc: Exception) -> None:  # pragma: no cover - 防御
        self._endpoint.on_error(exc)


class UdpEndpoint:
    """绑定 127.0.0.1 临时端口的 UDP 端点，收发的都是原始以太网帧字节。"""

    def __init__(self, name: str, on_data: Callable[[bytes, tuple[str, int]], None]) -> None:
        self.name = name
        self.on_data = on_data
        self.on_error: Callable[[Exception], None] = lambda exc: None
        self.transport: Optional[asyncio.DatagramTransport] = None
        self.addr: Optional[tuple[str, int]] = None

    async def start(self, loop: asyncio.AbstractEventLoop) -> None:
        transport, _protocol = await loop.create_datagram_endpoint(
            lambda: _UdpProtocol(self),
            local_addr=("127.0.0.1", 0),
            family=socket.AF_INET,
        )
        self.transport = transport  # type: ignore[assignment]
        sock = transport.get_extra_info("socket")
        self.addr = sock.getsockname()  # type: ignore[return-value]

    def send(self, data: bytes, target: tuple[str, int]) -> None:
        if self.transport is None:
            return
        self.transport.sendto(data, target)

    def close(self) -> None:
        if self.transport is not None:
            self.transport.close()
            self.transport = None


# --------------------------------------------------------------------------- #
# 内部记录
# --------------------------------------------------------------------------- #
@dataclass
class MacEntry:
    port: str
    last_seen_mono: float
    learn_count: int = 1


@dataclass
class ProbeRecord:
    seq: int
    sent_mono: float
    sent_t: float
    post_switch: bool
    path: Optional[str] = None
    reply_mono: Optional[float] = None
    reply_t: Optional[float] = None
    expected_mirror: Optional[set[tuple[str, str]]] = None


@dataclass
class MirrorCopy:
    """一份镜像副本的完整生命周期（待发队列 -> UDP 隧道 -> 镜像接收端实收）。"""

    copy_id: int
    port: str
    direction: str
    frame: bytes
    frame_kind: str
    frame_desc: str
    src_mac: str
    dst_mac: str
    created_mono: float
    created_t: float
    queued_mono: Optional[float] = None
    queued_t: Optional[float] = None
    delivered_mono: Optional[float] = None
    delivered_t: Optional[float] = None
    drain_started_t: Optional[float] = None
    received_mono: Optional[float] = None
    received_t: Optional[float] = None
    received_frame_len: Optional[int] = None
    received_datagram_len: Optional[int] = None
    status: str = "queued"
    source: Optional[str] = None


class DrillEngine:
    """一次演练实例的完整状态与时间线。"""

    def __init__(self, cfg: DrillConfig, drill_id: Optional[str] = None) -> None:
        self.cfg = cfg
        self.drill_id = drill_id or uuid.uuid4().hex[:12]

        # 时间基准：所有对外时间戳都是相对 t0 的秒数（真实 monotonic 墙钟）
        self.t0_mono = time.monotonic()
        self.created_at = datetime.now(timezone.utc).isoformat()

        self.status = "running"
        self.finished_at: Optional[str] = None
        self.finish_mono: Optional[float] = None
        self.run_task: Optional[asyncio.Task] = None

        # 事件流水（供 GET 结果与控制台展示）
        self.events: list[dict[str, Any]] = []

        # 交换机 MAC 学习表：MAC 字节 -> 表项
        self.mac_table: dict[bytes, MacEntry] = {}

        # 探测记录
        self.probes: dict[int, ProbeRecord] = {}
        self._next_seq = 0

        # 无偿 ARP 计数：sent=新机实发（含丢失），delivered=到达交换机，lost=链路丢弃
        self.garp_sent = 0
        self.garp_delivered = 0
        self.garp_lost = 0
        self._first_garp_drop_used = False

        # 角色状态
        self.old_active = True
        self.new_active = False
        self._host_arp_mac: Optional[str] = None

        # 切换/恢复锚点（相对 t0 秒）
        self.switch_mono: Optional[float] = None
        self.switch_t: Optional[float] = None
        self.first_post_probe_mono: Optional[float] = None
        self.first_post_probe_t: Optional[float] = None

        self.recovered = False
        self.recovery_mono: Optional[float] = None
        self.recovery_t: Optional[float] = None
        self.recovery_seq: Optional[int] = None
        self.lost_before_recovery = 0

        # 任务/端点生命周期
        self._closing = False
        self._tasks: list[asyncio.Task] = []
        self._endpoints: list[UdpEndpoint] = []
        self.host_ep: Optional[UdpEndpoint] = None
        self.old_ep: Optional[UdpEndpoint] = None
        self.new_ep: Optional[UdpEndpoint] = None
        self.sw_ports: dict[str, UdpEndpoint] = {}
        self.mirror_rx_ep: Optional[UdpEndpoint] = None

        # ---- 端口镜像（SPAN）状态：只观察，不影响学习/转发 ----
        # 待发队列里的副本已按“端口+方向+帧字节”准备好；暂停/队满只影响镜像。
        self.mirror_queue: list[MirrorCopy] = []
        self.mirror_copies: list[MirrorCopy] = []
        # 镜像接收端实收：copy_id -> (实收时刻, 数据报长度, 帧长, 实收帧字节)
        self.mirror_received: dict[int, tuple[float, int, int, bytes]] = {}
        self.mirror_invalid_receipts = 0
        self.mirror_copy_seq = 0
        # 队列满时被丢弃/替换的副本统计（它们同样分配了编号）
        self.mirror_dropped_paused = 0
        self.mirror_tx_last_mono: Optional[float] = None
        self.mirror_tx_sent_count = 0
        self.mirror_simulated_dropped = 0
        self.mirror_paused = bool(cfg.mirror_enabled and cfg.mirror_start_paused)
        self.mirror_pause_count = 0
        self.mirror_resume_count = 0
        self.mirror_drain_started_mono: Optional[float] = None
        self.mirror_grace_deadline_mono: Optional[float] = None
        self.mirror_finalized = False
        self.mirror_finalized_t: Optional[float] = None
        self._mirror_flush_task: Optional[asyncio.Task] = None

    # ------------------------------------------------------------------ #
    # 工具
    # ------------------------------------------------------------------ #
    def rel_t(self, mono: Optional[float] = None) -> float:
        return (mono if mono is not None else time.monotonic()) - self.t0_mono

    def log(self, event: str, level: str = "info", **detail: Any) -> dict[str, Any]:
        entry = {"t_s": round(self.rel_t(), 4), "level": level, "event": event, "detail": detail}
        self.events.append(entry)
        if len(self.events) > 3000:  # 保护内存
            del self.events[: len(self.events) - 3000]
        return entry

    async def sleep_until_rel(self, target_t: float) -> None:
        """睡到 t0 之后 target_t 秒的绝对时刻（避免任务调度漂移累积）。"""
        delay = self.t0_mono + target_t - time.monotonic()
        if delay > 0:
            await asyncio.sleep(delay)

    # ------------------------------------------------------------------ #
    # 生命周期
    # ------------------------------------------------------------------ #
    async def run(self) -> None:
        try:
            await self._setup_network()
            self._emit_started()

            # t≈0：旧机先发一份基线无偿 ARP，让交换机通过“实收源 MAC”
            # 真实地学到 VMAC -> P1（而不是直接写死表项）。
            await asyncio.sleep(0.02)
            self._emit_baseline_garp()

            self._tasks = [
                asyncio.create_task(self._aging_reaper(), name="aging-reaper"),
                asyncio.create_task(self._switch_schedule(), name="switch-schedule"),
                asyncio.create_task(self._probe_schedule(), name="probe-schedule"),
            ]

            # 演练窗口 = 探测停止时刻 + 1 秒收包宽限；镜像另有独立、有限的收包时间
            end_s = self.cfg.probe_stop_s + 1.0
            await self.sleep_until_rel(end_s)
            await self._finish()
        except asyncio.CancelledError:
            await self._cleanup()
            self.status = "cancelled"
            self.finished_at = datetime.now(timezone.utc).isoformat()
            self.finish_mono = time.monotonic()
            self.log("drill_cancelled", level="warning")
            raise
        except Exception as exc:  # 引擎异常要在结果里可见，而不是让任务静默死掉
            self.status = "failed"
            self.finished_at = datetime.now(timezone.utc).isoformat()
            self.finish_mono = time.monotonic()
            self.log("engine_error", level="error", error_type=type(exc).__name__, error=str(exc))
            await self._cleanup()

    async def _setup_network(self) -> None:
        loop = asyncio.get_running_loop()

        self.host_ep = UdpEndpoint("host", self._on_host_datagram)
        self.old_ep = UdpEndpoint("old", self._on_old_datagram)
        self.new_ep = UdpEndpoint("new", self._on_new_datagram)
        self.sw_ports = {
            p: UdpEndpoint(f"switch-{p}", lambda data, addr, port=p: self._on_switch_datagram(port, data))
            for p in SWITCH_PORTS
        }
        if self.cfg.mirror_enabled:
            # 镜像接收端 = 独立的本机 UDP 端点（与业务端点分离），只收镜像副本、不回发业务帧
            self.mirror_rx_ep = UdpEndpoint("mirror-rx", self._on_mirror_datagram)

        endpoints = [self.host_ep, self.old_ep, self.new_ep, *self.sw_ports.values()]
        if self.mirror_rx_ep is not None:
            endpoints.append(self.mirror_rx_ep)
        for ep in endpoints:
            await ep.start(loop)
            ep.on_error = lambda exc, name=ep.name: self.log(
                "udp_endpoint_error", level="warning", endpoint=name, error=str(exc)
            )
            self._endpoints.append(ep)

        if self.cfg.mirror_enabled:
            self.log(
                "mirror_configured",
                ports=self.cfg.mirror_ports,
                port_labels={p: PORT_LABEL[p] for p in self.cfg.mirror_ports},
                directions=self.cfg.mirror_directions,
                cap=self.cfg.mirror_copy_cap,
                full_policy=self.cfg.mirror_full_policy,
                start_paused=self.cfg.mirror_start_paused,
                receiver=f"127.0.0.1:{self.mirror_rx_ep.addr[1]}",  # type: ignore[union-attr]
                note="入方向=交换机端口实收帧；出方向=端口实际发出帧；"
                     "副本经独立 UDP 隧道送达镜像接收端，可在结果中查得实收帧原文",
            )
            if self.mirror_paused:
                self.log(
                    "mirror_paused",
                    level="warning", by="config", action="start_paused",
                    note="镜像自暂停状态开始：只停镜像采集，MAC 学习与业务转发照常",
                )

    def _emit_started(self) -> None:
        endpoints = {
            "host": f"127.0.0.1:{self.host_ep.addr[1]}",  # type: ignore[union-attr]
            "old": f"127.0.0.1:{self.old_ep.addr[1]}",  # type: ignore[union-attr]
            "new": f"127.0.0.1:{self.new_ep.addr[1]}",  # type: ignore[union-attr]
            **{p: f"127.0.0.1:{self.sw_ports[p].addr[1]}" for p in SWITCH_PORTS},  # type: ignore[index]
        }
        if self.mirror_rx_ep is not None:
            endpoints["mirror_rx"] = f"127.0.0.1:{self.mirror_rx_ep.addr[1]}"  # type: ignore[union-attr]
        self.log(
            "drill_started",
            config=self.cfg.model_dump(),
            identities={
                "virtual_mac": VIRTUAL_MAC,
                "virtual_ip": VIRTUAL_IP,
                "host_mac": HOST_MAC,
                "host_ip": HOST_IP,
            },
            udp_endpoints=endpoints,
            transport="本机 UDP 数据报承载完整 Ethernet II 帧字节；每个端口为独立临时 UDP 端点",
        )

    async def _finish(self) -> None:
        if self.status != "running":
            return
        self._closing = True
        for task in self._tasks:
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._stop_mirror_flusher()

        # 演练结束后给镜像留一段有限的收包时间：把队列里剩余的副本尽快排空，
        # 到期时仍未实收的副本列为缺失；查询随后沿用这份结算结果。
        if self.mirror_enabled:
            for copy in self.mirror_queue:
                copy.drain_started_t = round(self.rel_t(), 4)
            self.mirror_drain_started_mono = time.monotonic()
            grace = self._mirror_grace_s()
            self.mirror_grace_deadline_mono = self.mirror_drain_started_mono + grace
            self.log(
                "mirror_drain_started",
                queued=len(self.mirror_queue),
                grace_s=grace,
                deadline_at_s=round(self.rel_t(self.mirror_grace_deadline_mono), 4),
                note="演练结束，镜像队列开始排空并在宽限期内收包；到期未实收即列为缺失",
            )
            # 演练结束后的排空按上限节奏进行（若有 mirror_tx_interval_s），但要在宽限内完成
            self._drain_mirror_queue(limit=self._mirror_drain_limit(grace))
            delay = self.mirror_grace_deadline_mono - time.monotonic()
            if delay > 0:
                await asyncio.sleep(delay)
            if self._mirror_queue_depth() > 0:
                # 宽限到期仍有副本滞留（例如镜像出口节奏很慢）：不再发送，直接结算为缺失
                self.log(
                    "mirror_queue_left_at_deadline", level="warning",
                    queued=self._mirror_queue_depth(),
                    note="收包宽限到期队列仍有副本，未再发送，按缺失结算",
                )
            else:
                # 宽限时长可能不足排空（例如镜像出口很慢），结算前把能发的再发一次
                self._drain_mirror_queue()
            self._finalize_mirror()
            self._stop_mirror_flusher()

        await self._cleanup()

        self.status = "completed"
        self.finished_at = datetime.now(timezone.utc).isoformat()
        self.finish_mono = time.monotonic()
        summary = self._counters()
        self.log(
            "drill_completed",
            recovered=self.recovered,
            recovery_seconds_from_switch=self._recovery_seconds(),
            **summary,
            mirror=self._mirror_counters() if self.mirror_enabled else None,
            message=self._build_message(),
        )

    async def _cleanup(self) -> None:
        self._closing = True
        for ep in self._endpoints:
            ep.close()
        self._endpoints.clear()

    def request_cancel(self) -> None:
        """供 API 取消：取消主 run 任务，run 内捕获 CancelledError 并清理。"""
        if self.run_task is not None and not self.run_task.done():
            self.run_task.cancel()

    # ------------------------------------------------------------------ #
    # 镜像口径
    # ------------------------------------------------------------------ #
    @property
    def mirror_enabled(self) -> bool:
        return bool(self.cfg.mirror_enabled)

    def _mirror_grace_s(self) -> float:
        """镜像收包宽限：有限时长，随队列内尚未发出的副本量缩放。"""
        return round(min(3.0, max(0.8, 0.4 + 0.1 * self._mirror_queue_depth())), 3)

    def _mirror_queue_depth(self) -> int:
        return len(self.mirror_queue)

    def _all_mirror_copies(self) -> list[MirrorCopy]:
        """全部已分配编号的副本（含被队满规则丢弃/替换的），按编号排序。"""
        return sorted(self.mirror_copies, key=lambda c: c.copy_id)

    def _mirror_drain_limit(self, grace: float) -> int:
        """宽限期内在给定发送节奏下最多能排空的副本数。"""
        if self.cfg.mirror_tx_interval_s <= 0:
            return self._mirror_queue_depth()
        return max(1, min(self._mirror_queue_depth(), int(grace / self.cfg.mirror_tx_interval_s)))

    # ------------------------------------------------------------------ #
    # 镜像口：暂停/恢复、入队、发送、接收、结算
    # ------------------------------------------------------------------ #
    def pause_mirror(self, by: str = "api") -> dict[str, Any]:
        """运行中暂停镜像采集（只停镜像；MAC 学习与业务转发照常）。"""
        if not self.mirror_enabled:
            return {"ok": False, "reason": "本次演练未启用镜像口"}
        if self.status != "running":
            return {"ok": False, "reason": f"演练已结束（status={self.status}），无法暂停镜像"}
        if self.mirror_paused:
            return {"ok": True, "reason": "镜像已处于暂停状态"}
        self.mirror_paused = True
        self.mirror_pause_count += 1
        self._stop_mirror_flusher()
        self.log(
            "mirror_paused", level="warning", by=by,
            action="pause",
            queued=self._mirror_queue_depth(),
            note="镜像采集已暂停：暂停期间产生的副本不再入队（丢弃并计减少）；业务照常",
        )
        return {"ok": True, "reason": "镜像已暂停"}

    def resume_mirror(self, by: str = "api") -> dict[str, Any]:
        """运行中恢复镜像采集，并立即排空暂停期间积压的副本。"""
        if not self.mirror_enabled:
            return {"ok": False, "reason": "本次演练未启用镜像口"}
        if self.status != "running":
            return {"ok": False, "reason": f"演练已结束（status={self.status}），无法恢复镜像"}
        if not self.mirror_paused:
            return {"ok": True, "reason": "镜像已在采集状态"}
        self.mirror_paused = False
        self.mirror_resume_count += 1
        for copy in self.mirror_queue:
            if copy.drain_started_t is None:
                copy.drain_started_t = round(self.rel_t(), 4)
        self._drain_mirror_queue()
        self.log(
            "mirror_resumed", by=by, action="resume",
            queued_drained=len(self.mirror_queue),
            note="镜像采集已恢复：积压副本开始经独立 UDP 隧道排空",
        )
        return {"ok": True, "reason": "镜像已恢复并开始排空积压副本"}

    def _mirror_copy(
        self, port: str, direction: str, frame: bytes, *, source: Optional[str] = None
    ) -> Optional[MirrorCopy]:
        """按观察端口/方向复制一份完整以太网帧并放入待发队列。

        * 暂停时不复制（不占编号，计入 dropped_paused 的独立计数）；
        * 队列满时按 ``mirror_full_policy``：drop_oldest 替换最早排队的副本（保留最新现场），
          drop_newest 则留住早期帧、丢弃新副本；
        * 任何情况下都不影响业务帧的转发与 MAC 学习。
        """
        if not self.mirror_enabled:
            return None
        if port not in self.cfg.mirror_ports or direction not in self.cfg.mirror_directions:
            return None
        if self.mirror_paused:
            self.mirror_dropped_paused += 1
            self.log(
                "mirror_copy_dropped_paused", level="warning",
                port_id=port, port_label=PORT_LABEL[port], direction=direction,
                reason="镜像暂停中，新副本直接丢弃（不占编号）；业务转发不受影响",
            )
            return None

        kind, desc = self._describe_frame(frame)
        self.mirror_copy_seq += 1
        copy = MirrorCopy(
            copy_id=self.mirror_copy_seq,
            port=port,
            direction=direction,
            frame=frame,
            frame_kind=kind,
            frame_desc=desc,
            src_mac=F.mac_str(frame[6:12]),
            dst_mac=F.mac_str(frame[0:6]),
            created_mono=time.monotonic(),
            created_t=self.rel_t(),
        )

        if len(self.mirror_queue) >= self.cfg.mirror_copy_cap:
            # 队列满：drop_oldest 替换最早排队的副本（保留最新现场），
            # drop_newest 留住早期帧、丢弃新到的副本。
            if self.cfg.mirror_full_policy == "drop_oldest":
                replaced = self.mirror_queue.pop(0)
                replaced.status = "replaced_older"
                replaced.source = source
                self.log(
                    "mirror_copy_replaced", level="warning",
                    replaced_copy_id=replaced.copy_id, new_copy_id=copy.copy_id,
                    port_id=replaced.port, direction=replaced.direction,
                    policy="drop_oldest",
                    note="队列已满：替换最早排队的副本以保留最新现场；被替换者列入缺失",
                )
            else:
                copy.status = "dropped_queue_full"
                copy.source = source or "mirror_delivery"
                self.log(
                    "mirror_copy_dropped_full", level="warning",
                    copy_id=copy.copy_id, port_id=port, direction=direction,
                    policy="drop_newest",
                    note="队列已满：留住早期帧，丢弃新到副本；业务转发不受影响",
                )
                return None

        copy.status = "queued"
        copy.queued_mono = time.monotonic()
        copy.queued_t = self.rel_t()
        self.mirror_queue.append(copy)
        self.mirror_copies.append(copy)
        self._ensure_mirror_flusher()
        if len(self.mirror_queue) == self.cfg.mirror_copy_cap:
            self.log(
                "mirror_queue_full", level="warning",
                depth=len(self.mirror_queue), cap=self.cfg.mirror_copy_cap,
                policy=self.cfg.mirror_full_policy,
                note="镜像待发队列已达上限；业务转发与 MAC 学习照常，仅镜像按规则丢弃/替换",
            )
        return copy

    def _describe_frame(self, frame: bytes) -> tuple[str, str]:
        """给出帧的简要类型与描述（仅用于结果展示，不改写帧字节）。"""
        try:
            eth = F.parse_ethernet(frame)
        except ValueError:
            return "other", "非法/过短的以太网帧"
        if eth.ethertype == F.ETH_P_ARP:
            arp = F.parse_arp(eth.payload)
            if arp is not None:
                if arp.sender_ip == F.str_ip(VIRTUAL_IP) and arp.target_ip == F.str_ip(VIRTUAL_IP):
                    return "garp", f"无偿ARP {F.mac_str(arp.sender_mac)} -> {F.ip_str(arp.sender_ip)}"
                return "arp", f"ARP op={arp.opcode} {F.ip_str(arp.sender_ip)} -> {F.ip_str(arp.target_ip)}"
            return "arp", "ARP"
        if eth.ethertype == F.ETH_P_IP:
            ip = F.parse_ipv4(eth.payload)
            if ip is not None and ip.icmp is not None:
                kind = "probe_icmp" if ip.icmp.icmp_type == F.ICMP_ECHO_REQUEST else "icmp_reply"
                label = "ICMP 探测" if ip.icmp.icmp_type == F.ICMP_ECHO_REQUEST else "ICMP 应答"
                return kind, f"{label} seq={ip.icmp.seq} {F.ip_str(ip.src)} -> {F.ip_str(ip.dst)}"
            return "other", "IPv4 其它"
        return "other", f"ethertype=0x{eth.ethertype:04x}"

    def _ensure_mirror_flusher(self) -> None:
        if not self.mirror_enabled or self.mirror_paused:
            return
        if self._mirror_flush_task is None or self._mirror_flush_task.done():
            self._mirror_flush_task = asyncio.get_running_loop().create_task(
                self._mirror_flusher()
            )

    async def _mirror_flusher(self) -> None:
        """队列排空任务：按副本编号顺序逐份交到独立 UDP 隧道。

        ``mirror_tx_interval_s`` 用于模拟镜像出口带宽有限：每份副本之间至少间隔该时长，
        队列因此会积压到上限，触发满队列规则（业务转发不受影响）。
        """
        try:
            while self.mirror_enabled and not self.mirror_paused and not self._closing:
                if not self.mirror_queue:
                    break
                wait = 0.0
                if self.cfg.mirror_tx_interval_s > 0 and self.mirror_tx_last_mono is not None:
                    wait = self.mirror_tx_last_mono + self.cfg.mirror_tx_interval_s - time.monotonic()
                if wait > 0:
                    await asyncio.sleep(wait)
                    continue
                self._drain_mirror_queue(limit=1)
                if not self.mirror_queue:
                    break
                await asyncio.sleep(0)
        except asyncio.CancelledError:
            pass
        except Exception as exc:  # 镜像异常不能拖垮业务演练
            self.log("mirror_flush_error", level="error", error_type=type(exc).__name__, error=str(exc))

    def _stop_mirror_flusher(self) -> None:
        task = self._mirror_flush_task
        self._mirror_flush_task = None
        if task is not None and not task.done():
            task.cancel()

    def _drain_mirror_queue(self, limit: Optional[int] = None) -> None:
        """把队列中的副本按 FIFO 逐份发送（每份一个独立 UDP 数据报）。"""
        if not self.mirror_enabled or self.mirror_rx_ep is None:
            return
        nudged = 0
        while self.mirror_queue and (limit is None or nudged < limit):
            copy = self.mirror_queue.pop(0)
            if copy.status != "queued":
                continue
            target = self.mirror_rx_ep.addr
            if target is None:
                self._closing = True
                break
            self.mirror_tx_sent_count += 1
            if (
                self.cfg.mirror_loss_every_n > 0
                and self.mirror_tx_sent_count % self.cfg.mirror_loss_every_n == 0
            ):
                # 模拟镜像隧道丢副本：业务帧仍已转发，只影响镜像实收
                self.mirror_simulated_dropped += 1
                copy.status = "sent"
                copy.delivered_mono = time.monotonic()
                copy.delivered_t = self.rel_t()
                copy.source = "simulated_mirror_loss"
                self.log(
                    "mirror_copy_simulated_lost", level="warning",
                    copy_id=copy.copy_id, every_n=self.cfg.mirror_loss_every_n,
                    note="按 mirror_loss_every_n 模拟副本在镜像隧道内丢失，宽限到期将列为缺失",
                )
                nudged += 1
                self.mirror_tx_last_mono = time.monotonic()
                continue
            tag = F.build_mirror_datagram(
                copy.copy_id, PORT_CODE[copy.port],
                1 if copy.direction == "egress" else 0, copy.frame,
            )
            self.mirror_rx_ep.send(tag, target)
            copy.status = "sent"
            copy.delivered_mono = time.monotonic()
            copy.delivered_t = self.rel_t()
            nudged += 1
            self.mirror_tx_last_mono = time.monotonic()
            got = self.mirror_received.get(copy.copy_id)
            if got is not None:
                copy.received_mono, copy.received_datagram_len, copy.received_frame_len, _raw = got
                copy.received_t = self.rel_t(copy.received_mono)
                copy.status = "received"

    def _on_mirror_datagram(self, data: bytes, addr: tuple[str, int]) -> None:
        """镜像接收端实收：记录实收编号/时刻/长度，并按封装核对完整帧字节。"""
        if not self.cfg.mirror_enabled:
            return
        parsed = F.parse_mirror_datagram(data)
        if parsed is None:
            self.mirror_invalid_receipts += 1
            self.log("mirror_invalid_receipt", level="warning", datagram_len=len(data))
            return
        copy_id, port_code, direction_code, frame = parsed
        now_mono = time.monotonic()
        if copy_id in self.mirror_received:
            self.mirror_invalid_receipts += 1
            self.log("mirror_duplicate_receipt", level="warning", copy_id=copy_id)
            return
        self.mirror_received[copy_id] = (now_mono, len(data), len(frame), frame)
        known = None
        for c in self._all_mirror_copies():
            if c.copy_id == copy_id:
                known = c
                break
        if known is not None:
            # 即便编号属于被队满替换的副本（正常不会收到），也如实记为实收
            known.received_mono = now_mono
            known.received_t = self.rel_t(now_mono)
            known.received_datagram_len = len(data)
            known.received_frame_len = len(frame)
            if known.status != "received":
                known.status = "received"
        self.log(
            "mirror_copy_received",
            copy_id=copy_id,
            port_id=next((p for p, code in PORT_CODE.items() if code == port_code), None),
            direction="egress" if direction_code else "ingress",
            datagram_len=len(data),
            frame_len=len(frame),
            frame_sha256=hashlib.sha256(frame).hexdigest(),
        )

    def _finalize_mirror(self) -> None:
        """按宽限到期时刻结算：到期仍未实收的副本一律列为缺失，此后查询沿用该结果。"""
        if not self.mirror_enabled or self.mirror_finalized:
            return
        missing = []
        for copy in self._all_mirror_copies():
            if copy.status == "received" or copy.copy_id in self.mirror_received:
                continue
            if copy.status in ("replaced_older", "replaced_by_newer", "dropped_queue_full"):
                continue
            copy.status = "missing_after_deadline"
            missing.append(copy.copy_id)
        self.mirror_finalized = True
        self.mirror_finalized_t = self.rel_t()
        self.log(
            "mirror_finalized",
            received=len(self.mirror_received),
            missing_after_deadline=len(missing),
            missing_copy_ids=sorted(missing),
            grace_deadline_at_s=(
                round(self.rel_t(self.mirror_grace_deadline_mono), 4)
                if self.mirror_grace_deadline_mono is not None else None
            ),
            note="收包宽限到期：未实收副本列为缺失；后续查询沿用本次结算结果",
        )

    def _mirror_counters(self) -> dict[str, Any]:
        return {
            "copies_created": len(self._all_mirror_copies()),
            "queued": self._mirror_queue_depth(),
            "received": len(self.mirror_received),
            "invalid_receipts": self.mirror_invalid_receipts,
            "dropped_paused": self.mirror_dropped_paused,
        }

    # ------------------------------------------------------------------ #
    # 发送路径
    # ------------------------------------------------------------------ #
    def _sw_addr(self, port: str) -> tuple[str, int]:
        return self.sw_ports[port].addr  # type: ignore[return-value]

    def _peer_addr(self, port: str) -> tuple[str, int]:
        if port == P_HOST:
            return self.host_ep.addr  # type: ignore[return-value]
        if port == P_OLD:
            return self.old_ep.addr  # type: ignore[return-value]
        return self.new_ep.addr  # type: ignore[return-value]

    def _emit_baseline_garp(self) -> None:
        """旧机在 t≈0 发出的基线无偿 ARP（不属于新机额度）。"""
        frame = F.build_garp_frame(VIRTUAL_MAC, VIRTUAL_IP)
        self.old_ep.send(frame, self._sw_addr(P_OLD))  # type: ignore[union-attr]
        self.log(
            "baseline_garp_sent",
            by="old",
            frame_len=len(frame),
            note="旧机初始在线，先发一份无偿 ARP 让交换机学到 VMAC->P1",
        )

    def _send_new_garp(self, index: int) -> None:
        """新机发出第 index 份无偿 ARP。

        实发计数在“调用发送”时立即 +1 —— 即使随后被模拟链路丢弃，
        也按题意计入实发数并占用额度。
        """
        self.garp_sent += 1
        frame = F.build_garp_frame(VIRTUAL_MAC, VIRTUAL_IP)
        self.log(
            "garp_emitted",
            index=index,
            sent_total=self.garp_sent,
            quota=self.cfg.garp_max,
            frame_len=len(frame),
            by="new",
        )

        # 首份通告丢失模拟：在“到达交换机之前”丢弃（不调用对交换机的 UDP 发送）
        if self.cfg.lose_first_garp and index == 1 and not self._first_garp_drop_used:
            self._first_garp_drop_used = True
            self.garp_lost += 1
            self.log(
                "garp_lost_before_switch",
                level="warning",
                index=index,
                lost_total=self.garp_lost,
                sent_total=self.garp_sent,
                quota=self.cfg.garp_max,
                reason="模拟首份通告在到达交换机前丢失；丢帧同样计入实发数并占用额度",
            )
            return

        self.new_ep.send(frame, self._sw_addr(P_NEW))  # type: ignore[union-attr]

    # ------------------------------------------------------------------ #
    # 时间线任务
    # ------------------------------------------------------------------ #
    async def _probe_schedule(self) -> None:
        k = 0
        while not self._closing:
            send_t = self.cfg.probe_start_s + k * self.cfg.probe_interval_s
            if send_t > self.cfg.probe_stop_s + 1e-9:
                break
            await self.sleep_until_rel(send_t)
            if self._closing:
                return

            self._next_seq += 1
            seq = self._next_seq
            now_mono = time.monotonic()
            post_switch = (
                self.switch_mono is not None and now_mono >= self.switch_mono - 1e-9
            )
            rec = ProbeRecord(
                seq=seq,
                sent_mono=now_mono,
                sent_t=self.rel_t(now_mono),
                post_switch=post_switch,
            )
            self.probes[seq] = rec
            if post_switch and self.first_post_probe_mono is None:
                self.first_post_probe_mono = now_mono
                self.first_post_probe_t = rec.sent_t

            frame = F.build_probe_frame(
                HOST_MAC, VIRTUAL_MAC, HOST_IP, VIRTUAL_IP, seq, now_mono
            )
            self.host_ep.send(frame, self._sw_addr(P_HOST))  # type: ignore[union-attr]
            self.log(
                "probe_sent",
                seq=seq,
                at_s=round(rec.sent_t, 4),
                post_switch=post_switch,
                frame_len=len(frame),
                dst_mac=VIRTUAL_MAC,
                dst_ip=VIRTUAL_IP,
            )
            k += 1

    async def _switch_schedule(self) -> None:
        await self.sleep_until_rel(self.cfg.switch_at_s)
        if self._closing:
            return

        # ---- 切换动作：旧机静默、新机接管；记录实际切换时刻 ----
        self.old_active = False
        self.new_active = True
        self.switch_mono = time.monotonic()
        self.switch_t = self.rel_t(self.switch_mono)
        self.log(
            "switchover",
            level="warning",
            configured_at_s=self.cfg.switch_at_s,
            actual_at_s=round(self.switch_t, 4),
            old_role="旧路由器停止转发（对收到的帧不再应答）",
            new_role="新路由器以同一虚拟 MAC/IP 接管",
            note="交换机不会因旧机静默而清表：VMAC 仍指向 P1，直到新机 GARP 重新学习或表项老化",
        )

        # ---- 新机在额度内补发无偿 ARP：offset 之后按 interval 排列 ----
        for index in range(1, self.cfg.garp_max + 1):
            if self._closing:
                return
            if index == 1:
                if self.cfg.garp_start_offset_s > 0:
                    await asyncio.sleep(self.cfg.garp_start_offset_s)
            else:
                await asyncio.sleep(self.cfg.garp_interval_s)
            if self._closing:
                return
            self._send_new_garp(index)

    async def _aging_reaper(self) -> None:
        # 扫描粒度取老化时间的 1/20，并限制在 20ms~200ms，保证秒级配置下事件及时
        interval = max(0.02, min(0.2, self.cfg.aging_s / 20.0))
        while not self._closing:
            await asyncio.sleep(interval)
            now_mono = time.monotonic()
            for mac, entry in list(self.mac_table.items()):
                age = now_mono - entry.last_seen_mono
                if age > self.cfg.aging_s:
                    self.mac_table.pop(mac, None)
                    self.log(
                        "mac_aged",
                        mac=F.mac_str(mac),
                        port_id=entry.port,
                        port_label=PORT_LABEL[entry.port],
                        age_s=round(age, 4),
                        aging_s=self.cfg.aging_s,
                        is_virtual_mac=mac == VMAC_BYTES,
                        effect="表项已删除；后续发往该 MAC 的单播将按未知单播泛洪",
                    )

    # ------------------------------------------------------------------ #
    # 交换机收帧处理（核心学习/转发逻辑）
    # ------------------------------------------------------------------ #
    def _on_switch_datagram(self, ingress: str, data: bytes) -> None:
        try:
            frame = F.parse_ethernet(data)
        except ValueError as exc:
            self.log("switch_bad_frame", level="warning", ingress=ingress, error=str(exc))
            return

        src_mac = frame.src_mac
        dst_mac = frame.dst_mac
        src_text = F.mac_str(src_mac)
        raw = data  # 镜像入方向使用隧道里收到的原始字节，保证逐字节一致

        # 0) 镜像口（入方向）：以交换机端口**实收**为准，先复制一份完整帧。
        #    镜像只观察，不改变下面的学习与转发。
        self._mirror_copy(ingress, "ingress", raw)

        # 1) 按实收帧源 MAC 学习端口（任何 ethertype 都学）
        self._learn_source(ingress, src_mac, src_text, frame.ethertype)

        # 2) 统计从 P2 到达的新机无偿 ARP（基线旧 GARP 不计入新机额度结果）
        arp_info = None
        if frame.ethertype == F.ETH_P_ARP:
            arp_info = F.parse_arp(frame.payload)
            if (
                arp_info is not None
                and arp_info.opcode == F.ARP_OP_REQUEST
                and arp_info.sender_ip == F.str_ip(VIRTUAL_IP)
                and arp_info.target_ip == F.str_ip(VIRTUAL_IP)
            ):
                if ingress == P_NEW:
                    self.garp_delivered += 1
                    self.log(
                        "garp_delivered_to_switch",
                        delivered_total=self.garp_delivered,
                        ingress=ingress,
                        src_mac=src_text,
                        note="交换机已按源 MAC 处理该通告（学习/迁移见 mac_learned/mac_moved）",
                    )
                elif ingress == P_OLD:
                    self.log("baseline_garp_received_on_switch", ingress=ingress, src_mac=src_text)

        # 3) 转发决策
        path = self._forward(ingress, frame, dst_mac)

        # 4) 把交换机决策回注到对应探测记录，便于结果核对路径
        if frame.ethertype == F.ETH_P_IP:
            ip_info = F.parse_ipv4(frame.payload)
            if (
                ip_info is not None
                and ip_info.proto == 1
                and ip_info.icmp is not None
                and ip_info.icmp.icmp_type == F.ICMP_ECHO_REQUEST
                and ip_info.dst == F.str_ip(VIRTUAL_IP)
            ):
                rec = self.probes.get(ip_info.icmp.seq)
                if rec is not None:
                    rec.path = path
                    # 按“实际路径”登记该探测帧**应出现**的镜像副本（端口+方向）：
                    # 入方向=交换机实收该探测的端口；出方向=交换机实际发出该帧的端口。
                    expected: set[tuple[str, str]] = set()
                    if ingress in self.cfg.mirror_ports and "ingress" in self.cfg.mirror_directions:
                        expected.add((ingress, "ingress"))
                    if path.startswith("forward:"):
                        out_port = path.split(":", 1)[1]
                        if (
                            out_port in self.cfg.mirror_ports
                            and "egress" in self.cfg.mirror_directions
                        ):
                            expected.add((out_port, "egress"))
                    elif path in ("flood_broadcast", "flood_unknown_unicast"):
                        for port in (p for p in SWITCH_PORTS if p != ingress):
                            if (
                                port in self.cfg.mirror_ports
                                and "egress" in self.cfg.mirror_directions
                            ):
                                expected.add((port, "egress"))
                    rec.expected_mirror = expected

    def _learn_source(self, ingress: str, src_mac: bytes, src_text: str, ethertype: int) -> None:
        now_mono = time.monotonic()
        entry = self.mac_table.get(src_mac)
        if entry is None:
            self.mac_table[src_mac] = MacEntry(port=ingress, last_seen_mono=now_mono)
            self.log(
                "mac_learned",
                mac=src_text,
                port_id=ingress,
                port_label=PORT_LABEL[ingress],
                ethertype=f"0x{ethertype:04x}",
                is_virtual_mac=src_mac == VMAC_BYTES,
            )
            return

        if entry.port != ingress:
            old_port = entry.port
            age = now_mono - entry.last_seen_mono
            entry.port = ingress
            entry.last_seen_mono = now_mono
            entry.learn_count += 1
            self.log(
                "mac_moved",
                level="warning" if src_mac == VMAC_BYTES else "info",
                mac=src_text,
                old_port_id=old_port,
                old_port_label=PORT_LABEL[old_port],
                new_port_id=ingress,
                new_port_label=PORT_LABEL[ingress],
                age_before_move_s=round(age, 4),
                learn_count=entry.learn_count,
                is_virtual_mac=src_mac == VMAC_BYTES,
            )
        else:
            # 同端口重复源帧：刷新老化计时器（不逐条打日志，避免噪声）
            entry.last_seen_mono = now_mono
            entry.learn_count += 1

    def _egress(self, port: str, raw: bytes) -> None:
        """交换机从某端口实际发出一个帧；镜像出方向以**实际发出**为准。"""
        self._mirror_copy(port, "egress", raw)
        self.sw_ports[port].send(raw, self._peer_addr(port))

    def _forward(self, ingress: str, frame: F.EthernetFrame, dst_mac: bytes) -> str:
        """返回本次转发路径的可读描述，同时实际发出 UDP 帧。"""
        dst_text = F.mac_str(dst_mac)

        # 广播/组播：泛洪到除入端口外的所有端口
        if frame.is_broadcast:
            egress = [p for p in SWITCH_PORTS if p != ingress]
            raw = self._frame_bytes(frame)
            for port in egress:
                self._egress(port, raw)
            self.log(
                "switch_flood_broadcast",
                dst_mac=dst_text,
                ingress=ingress,
                egress_ports=egress,
            )
            return "flood_broadcast"

        # 已知单播查找（附带老化判定）
        entry = self.mac_table.get(dst_mac)
        if entry is not None and time.monotonic() - entry.last_seen_mono > self.cfg.aging_s:
            self.mac_table.pop(dst_mac, None)
            self.log(
                "mac_aged_on_lookup",
                mac=dst_text,
                port_id=entry.port,
                age_s=round(time.monotonic() - entry.last_seen_mono, 4),
                aging_s=self.cfg.aging_s,
                is_virtual_mac=dst_mac == VMAC_BYTES,
            )
            entry = None

        if entry is None:
            # 未知单播：泛洪（除入端口）
            egress = [p for p in SWITCH_PORTS if p != ingress]
            raw = self._frame_bytes(frame)
            for port in egress:
                self._egress(port, raw)
            self.log(
                "switch_flood_unknown",
                level="warning" if dst_mac == VMAC_BYTES else "info",
                dst_mac=dst_text,
                ingress=ingress,
                egress_ports=egress,
                reason="MAC 表无表项或表项已老化，未知单播泛洪",
                reaches_new=P_NEW in egress,
            )
            return "flood_unknown_unicast"

        # 已知单播：仅从学习端口转发
        out_port = entry.port
        if out_port == ingress:
            self.log(
                "switch_forward_skip_ingress",
                dst_mac=dst_text, ingress=ingress,
            )
            return f"drop_same_ingress:{out_port}"

        raw = self._frame_bytes(frame)
        self._egress(out_port, raw)
        self.log(
            "switch_forward",
            dst_mac=dst_text,
            ingress=ingress,
            egress_port=out_port,
            egress_label=PORT_LABEL[out_port],
            mac_age_s=round(time.monotonic() - entry.last_seen_mono, 4),
        )
        return f"forward:{out_port}"

    @staticmethod
    def _frame_bytes(frame: F.EthernetFrame) -> bytes:
        """把解析后的帧重新序列化（与收到的字节等价；首部字段均原样保留）。"""
        return F.build_ethernet(frame.dst_mac, frame.src_mac, frame.ethertype, frame.payload)

    # ------------------------------------------------------------------ #
    # 主机收帧：应答匹配与恢复判定
    # ------------------------------------------------------------------ #
    def _on_host_datagram(self, data: bytes, addr: tuple[str, int]) -> None:
        try:
            frame = F.parse_ethernet(data)
        except ValueError:
            return

        if frame.ethertype == F.ETH_P_ARP:
            arp = F.parse_arp(frame.payload)
            if arp is not None and arp.sender_ip == F.str_ip(VIRTUAL_IP):
                mac_text = F.mac_str(arp.sender_mac)
                if self._host_arp_mac != mac_text:
                    self._host_arp_mac = mac_text
                    self.log(
                        "host_arp_learned",
                        ip=VIRTUAL_IP,
                        mac=mac_text,
                        opcode=arp.opcode,
                        note="主机从（无偿）ARP 获知虚拟网关 MAC；两机共用同一 VMAC",
                    )
            return

        if frame.ethertype != F.ETH_P_IP:
            return
        ip_info = F.parse_ipv4(frame.payload)
        if (
            ip_info is None
            or ip_info.proto != 1
            or ip_info.icmp is None
            or ip_info.icmp.icmp_type != F.ICMP_ECHO_REPLY
            or ip_info.src != F.str_ip(VIRTUAL_IP)
        ):
            return

        seq = ip_info.icmp.seq
        rec = self.probes.get(seq)
        if rec is None or rec.reply_mono is not None:
            return  # 非本演练探测或重复应答

        now_mono = time.monotonic()
        rec.reply_mono = now_mono
        rec.reply_t = self.rel_t(now_mono)
        rtt_ms = (now_mono - rec.sent_mono) * 1000.0
        self.log(
            "probe_reply_received",
            seq=seq,
            reply_at_s=round(rec.reply_t, 4),
            rtt_ms=round(rtt_ms, 3),
            post_switch=rec.post_switch,
            switch_path=rec.path,
        )

        # 恢复判定：只认切换后发出的探测，按首个实收应答计时
        if rec.post_switch and not self.recovered:
            self.recovered = True
            self.recovery_mono = now_mono
            self.recovery_t = rec.reply_t
            self.recovery_seq = seq
            # 恢复瞬间快照：此前已发、但此刻仍无应答的切换后探测 = “此前丢失的探测”
            self.lost_before_recovery = sum(
                1
                for r in self.probes.values()
                if r.post_switch and r.sent_mono < now_mono and r.reply_mono is None
            )
            self.log(
                "recovery_detected",
                level="success",
                recovery_seq=seq,
                first_reply_at_s=round(self.recovery_t, 4),
                switch_actual_at_s=round(self.switch_t or 0.0, 4),
                recovery_seconds_from_switch=round(self._recovery_seconds() or 0.0, 4),
                recovery_seconds_from_first_probe=round(
                    (self.recovery_t - self.first_post_probe_t)
                    if self.first_post_probe_t is not None else 0.0, 4
                ),
                lost_probes_before_recovery=self.lost_before_recovery,
                switch_path=rec.path,
                message="收到切换后首个匹配应答，虚拟网关业务恢复",
            )

    # ------------------------------------------------------------------ #
    # 路由器收帧：只有 active 角色才转发/应答
    # ------------------------------------------------------------------ #
    def _on_old_datagram(self, data: bytes, addr: tuple[str, int]) -> None:
        if not self.old_active:
            # 切换后旧机已退出：UDP 端点仍在（模拟链路/设备仍在），但不再转发任何帧
            return
        self._router_handle("old", self.old_ep, P_OLD, data)  # type: ignore[arg-type]

    def _on_new_datagram(self, data: bytes, addr: tuple[str, int]) -> None:
        if not self.new_active:
            # 切换前新机为备用，保持静默（不占虚拟 MAC 转发）
            return
        self._router_handle("new", self.new_ep, P_NEW, data)  # type: ignore[arg-type]

    def _router_handle(self, role: str, ep: UdpEndpoint, sw_port: str, data: bytes) -> None:
        try:
            frame = F.parse_ethernet(data)
        except ValueError:
            return

        # ARP：应答对 VIP 的 ARP 请求
        if frame.ethertype == F.ETH_P_ARP:
            arp = F.parse_arp(frame.payload)
            if (
                arp is not None
                and arp.opcode == F.ARP_OP_REQUEST
                and arp.target_ip == F.str_ip(VIRTUAL_IP)
            ):
                reply = F.build_arp_reply_frame(
                    VIRTUAL_MAC, VIRTUAL_IP, frame.src_mac, arp.sender_ip
                )
                ep.send(reply, self._sw_addr(sw_port))
                self.log(
                    "router_arp_reply", by=role,
                    from_mac=VIRTUAL_MAC, to_mac=F.mac_str(frame.src_mac),
                )
            return

        if frame.ethertype != F.ETH_P_IP:
            return
        ip_info = F.parse_ipv4(frame.payload)
        if (
            ip_info is None
            or ip_info.proto != 1
            or ip_info.icmp is None
            or ip_info.icmp.icmp_type != F.ICMP_ECHO_REQUEST
            or ip_info.dst != F.str_ip(VIRTUAL_IP)
        ):
            return

        icmp = ip_info.icmp
        reply_icmp = F.build_icmp_echo(
            F.ICMP_ECHO_REPLY, icmp.ident, icmp.seq, icmp.data
        )
        reply_ip = F.build_ipv4(
            ip_info.dst, ip_info.src, 1, reply_icmp, ident=icmp.ident
        )
        # 应答帧：目的 MAC = 探测方（主机）源 MAC；源 MAC = 共用虚拟 MAC
        reply_frame = F.build_ethernet(frame.src_mac, VMAC_BYTES, F.ETH_P_IP, reply_ip)
        ep.send(reply_frame, self._sw_addr(sw_port))
        self.log("router_echo_reply", by=role, seq=icmp.seq, frame_len=len(reply_frame))

    # ------------------------------------------------------------------ #
    # 统计与结果
    # ------------------------------------------------------------------ #
    def _counters(self) -> dict[str, int]:
        post = [r for r in self.probes.values() if r.post_switch]
        answered = sum(1 for r in post if r.reply_mono is not None)
        return {
            "probes_total": len(self.probes),
            "probes_after_switch": len(post),
            "probes_answered_after_switch": answered,
            "probes_unanswered_after_switch": len(post) - answered,
        }

    def _recovery_seconds(self) -> Optional[float]:
        if self.recovered and self.recovery_t is not None and self.switch_t is not None:
            return round(self.recovery_t - self.switch_t, 4)
        return None

    def _recovery_from_first_probe(self) -> Optional[float]:
        if (
            self.recovered
            and self.recovery_t is not None
            and self.first_post_probe_t is not None
        ):
            return round(self.recovery_t - self.first_post_probe_t, 4)
        return None

    def _mirror_result(self) -> MirrorResult:
        """汇总镜像规则、计数、缺失编号与逐份明细（查询时按最终状态生成）。"""
        cfg = self.cfg
        copies = self._all_mirror_copies()

        def is_received(c: MirrorCopy) -> bool:
            return c.copy_id in self.mirror_received

        received = [c for c in copies if is_received(c)]
        pending = [
            c for c in copies
            if not is_received(c)
            and c.status in ("queued", "sent", "missing_after_deadline")
            and c.status != "received"
        ]
        dropped_paused = [c for c in copies if c.status == "dropped_paused"]
        dropped_paused_count = self.mirror_dropped_paused
        dropped_full = [c for c in copies if c.status == "dropped_queue_full"]
        replaced = [c for c in copies if c.status in ("replaced_older", "replaced_by_newer")]

        missing_ids: list[int] = []
        reasons: dict[str, str] = {}
        for c in copies:
            if is_received(c):
                continue
            if c.status in ("dropped_paused", "dropped_queue_full",
                            "replaced_older", "replaced_by_newer", "missing_after_deadline"):
                missing_ids.append(c.copy_id)
                reasons[str(c.copy_id)] = (
                    "missing_after_deadline"
                    if c.status == "missing_after_deadline"
                    else c.status
                )

        out_copies: list[MirrorCopyOut] = []
        for c in copies:
            got = self.mirror_received.get(c.copy_id)
            raw = got[3] if got is not None else None
            if is_received(c):
                status = "received"
            elif c.status == "missing_after_deadline":
                status = "missing_after_deadline"
            elif c.status in ("dropped_paused", "dropped_queue_full",
                              "replaced_older", "replaced_by_newer"):
                status = c.status
            elif c.status in ("queued", "sent"):
                # 查询发生在结算前（轮询中）：如实显示“已交隧道但尚未实收”或“仍在队列”
                status = "sent" if c.status == "sent" else "queued"
            else:
                status = c.status
            out_copies.append(MirrorCopyOut(
                copy_id=c.copy_id,
                port_id=c.port,
                port_label=PORT_LABEL[c.port],
                direction=c.direction,
                frame_kind=c.frame_kind,
                frame_desc=c.frame_desc,
                created_at_s=round(c.created_t, 4),
                dst_mac=c.dst_mac,
                src_mac=c.src_mac,
                frame_len=len(c.frame),
                queued_at_s=round(c.queued_t, 4) if c.queued_t is not None else None,
                delivered_at_s=round(c.delivered_t, 4) if c.delivered_t is not None else None,
                drain_started_at_s=c.drain_started_t,
                received_at_s=round(float(got[0]) - self.t0_mono, 4) if got is not None else None,
                received_datagram_len=got[1] if got is not None else None,
                received_frame_len=got[2] if got is not None else None,
                received_frame_sha256=hashlib.sha256(raw).hexdigest() if raw is not None else None,
                raw_frame_hex=raw.hex() if raw is not None else None,
                status=status,
                source=c.source,
            ))

        # ---- 探测帧的端口画像：应出现 / 实收 / 缺失（按端口+方向）----
        matched: list[dict[str, Any]] = []
        missing_copies: list[dict[str, Any]] = []
        for seq in sorted(self.probes):
            rec = self.probes[seq]
            if rec.expected_mirror is None:
                continue
            probe_copies = [c for c in copies if c.frame_kind == "probe_icmp" and c.frame is not None and _frame_probe_seq(c.frame) == seq]
            for port, direction in sorted(rec.expected_mirror):
                candidates = [c for c in probe_copies if c.port == port and c.direction == direction]
                if not candidates:
                    continue
                # 同一 (探测序号, 端口, 方向) 正常情况下只产生一份；若有多份取最早的
                c = candidates[0]
                if is_received(c):
                    matched.append({
                        "probe_seq": seq,
                        "copy_id": c.copy_id,
                        "port_id": port,
                        "port_label": PORT_LABEL[port],
                        "direction": direction,
                        "direction_label": DIRECTION_LABEL[direction],
                        "received_at_s": round(float(self.mirror_received[c.copy_id][0]) - self.t0_mono, 4),
                        "frame_desc": c.frame_desc,
                    })
                else:
                    missing_copies.append({
                        "probe_seq": seq,
                        "copy_id": c.copy_id,
                        "port_id": port,
                        "port_label": PORT_LABEL[port],
                        "direction": direction,
                        "direction_label": DIRECTION_LABEL[direction],
                        "status": c.status,
                        "reason": _MISSING_REASON.get(c.status, c.status),
                    })

        return MirrorResult(
            enabled=True,
            ports=list(cfg.mirror_ports),
            directions=list(cfg.mirror_directions),
            full_policy=cfg.mirror_full_policy,
            cap=cfg.mirror_copy_cap,
            tx_interval_s=cfg.mirror_tx_interval_s,
            loss_every_n=cfg.mirror_loss_every_n,
            queue_depth=self._mirror_queue_depth(),
            copies_created=len(copies),
            requested_directions_note="入方向以交换机端口实收帧为准；出方向以交换机端口实际发出为准",
            start_paused=cfg.mirror_start_paused,
            paused=self.mirror_paused,
            pause_count=self.mirror_pause_count,
            resume_count=self.mirror_resume_count,
            delivered=sum(1 for c in copies if c.delivered_mono is not None),
            received=len(received),
            pending=len(pending),
            dropped_paused=dropped_paused_count + len(dropped_paused),
            dropped_queue_full=len(dropped_full),
            replaced_older=sum(1 for c in copies if c.status == "replaced_older"),
            replaced_by_newer=len(replaced),
            simulated_mirror_loss=self.mirror_simulated_dropped,
            invalid_receipts=self.mirror_invalid_receipts,
            grace_s=(
                round(self.mirror_grace_deadline_mono - self.mirror_drain_started_mono, 3)
                if (self.mirror_grace_deadline_mono is not None
                    and self.mirror_drain_started_mono is not None)
                else 0.0
            ),
            drain_started_at_s=(
                round(self.mirror_drain_started_mono - self.t0_mono, 4)
                if self.mirror_drain_started_mono is not None else None
            ),
            grace_deadline_at_s=(
                round(self.mirror_grace_deadline_mono - self.t0_mono, 4)
                if self.mirror_grace_deadline_mono is not None else None
            ),
            finalized=self.mirror_finalized,
            finalized_at_s=self.mirror_finalized_t,
            missing_copy_ids=sorted(missing_ids),
            received_copy_ids=sorted(self.mirror_received),
            missing_reasons=reasons,
            matched_probe_ports=matched,
            missing_probe_copies=missing_copies,
            copies=out_copies,
        )

    def _build_message(self) -> str:
        if self.status == "failed":
            return "演练引擎异常终止，详见 events 中的 engine_error。"
        if self.status == "cancelled":
            return "演练已被手动取消。"
        if self.recovered:
            return (
                f"已恢复：切换后第 {self.recovery_seq} 号探测收到首个实收应答，"
                f"距切换 {self._recovery_seconds():.3f} 秒"
            )
        return "尚未恢复：演练窗口结束前，未收到任何切换后探测的匹配应答。"

    def to_result(self) -> DrillResult:
        counters = self._counters()
        if self.recovered:
            lost_before = self.lost_before_recovery
        else:
            # 未恢复时，切换后所有未应答探测都属于“此前丢失”的口径
            lost_before = counters["probes_unanswered_after_switch"]

        mac_out = [
            MacEntryOut(
                mac=F.mac_str(mac),
                port_id=entry.port,
                port_label=PORT_LABEL[entry.port],
                age_s=round(time.monotonic() - entry.last_seen_mono, 4),
                learn_count=entry.learn_count,
            )
            for mac, entry in sorted(
                self.mac_table.items(),
                key=lambda kv: (kv[0] != VMAC_BYTES, F.mac_str(kv[0])),
            )
        ]
        probe_out = [
            ProbeRecordOut(
                seq=r.seq,
                sent_at_s=round(r.sent_t, 4),
                post_switch=r.post_switch,
                switch_path=r.path,
                reply_at_s=round(r.reply_t, 4) if r.reply_t is not None else None,
                answered=r.reply_mono is not None,
            )
            for r in (self.probes[s] for s in sorted(self.probes))
        ]
        event_out = [EventOut(**e) for e in self.events]

        elapsed = None
        if self.finish_mono is not None:
            elapsed = round(self.finish_mono - self.t0_mono, 4)

        return DrillResult(
            drill_id=self.drill_id,
            status=self.status,
            config=self.cfg,
            created_at=self.created_at,
            finished_at=self.finished_at,
            elapsed_s=elapsed,
            recovered=self.recovered,
            message=self._build_message(),
            switch_actual_at_s=round(self.switch_t, 4) if self.switch_t is not None else None,
            first_post_switch_probe_at_s=(
                round(self.first_post_probe_t, 4)
                if self.first_post_probe_t is not None else None
            ),
            first_reply_at_s=round(self.recovery_t, 4) if self.recovery_t is not None else None,
            recovery_probe_seq=self.recovery_seq,
            recovery_seconds_from_switch=self._recovery_seconds(),
            recovery_seconds_from_first_probe=self._recovery_from_first_probe(),
            lost_probes_before_recovery=lost_before,
            garp_quota=self.cfg.garp_max,
            garp_sent=self.garp_sent,
            garp_delivered=self.garp_delivered,
            garp_lost=self.garp_lost,
            mac_table=mac_out,
            events=event_out,
            probes=probe_out,
            mirror=self._mirror_result() if self.mirror_enabled else None,
            **counters,
        )
