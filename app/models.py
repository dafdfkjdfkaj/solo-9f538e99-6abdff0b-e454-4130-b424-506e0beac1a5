"""FastAPI 请求/响应数据模型。

``DrillConfig`` 的字段就是 Swagger（/docs）中 "Try it out" 可设置的演练参数。
四个题目点名的参数为：

* ``probe_start_s`` / ``probe_interval_s`` / ``probe_stop_s`` —— 探测时刻；
* ``switch_at_s`` —— 虚拟网关换机（旧机→新机）时刻；
* ``aging_s`` —— 交换机 MAC 表项老化时间；
* ``garp_max`` —— 新机无偿 ARP 通告发包上限（丢失也占额度）。

镜像口（SPAN）相关字段：``mirror_enabled`` / ``mirror_ports`` / ``mirror_directions`` /
``mirror_copy_cap`` / ``mirror_full_policy`` / ``mirror_start_paused``（另有
``mirror_tx_interval_s`` 与 ``mirror_loss_every_n`` 两个模拟开关）。
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field, model_validator

SwitchPortId = Literal["p0_host", "p1_old", "p2_new"]
MirrorDirection = Literal["ingress", "egress"]
MirrorFullPolicy = Literal["drop_newest", "drop_oldest"]


class DrillConfig(BaseModel):
    # ---- 探测节奏（相对演练启动 t=0 的秒数，真实墙钟驱动） ----
    probe_start_s: float = Field(
        default=0.3, gt=0, le=300,
        title="探测开始时刻(秒)",
        description="探测客户端开始发送 ICMP 样例帧的时刻，相对演练启动 t=0。",
        json_schema_extra={"example": 0.3},
    )
    probe_interval_s: float = Field(
        default=0.4, gt=0, le=60,
        title="探测间隔(秒)",
        description="相邻两次探测帧的发送间隔。",
        json_schema_extra={"example": 0.4},
    )
    probe_stop_s: float = Field(
        default=12.0, gt=0, le=600,
        title="探测停止时刻(秒)",
        description="在该时刻（含）之前按固定网格发送探测；演练在其后再留 1 秒收包宽限。",
        json_schema_extra={"example": 12.0},
    )

    # ---- 换机时刻 ----
    switch_at_s: float = Field(
        default=4.0, ge=0, le=600,
        title="切换时刻(秒)",
        description="旧路由器停止转发、新路由器接管虚拟 MAC/IP 的时刻。"
                    "恢复时长以该时刻（实际执行时刻）为起点计量；"
                    "只有该时刻之后发出的探测计入恢复判定。",
        json_schema_extra={"example": 4.0},
    )

    # ---- 交换机老化 ----
    aging_s: float = Field(
        default=5.0, gt=0, le=300,
        title="MAC表项老化时间(秒)",
        description="交换机 MAC 学习表项在多少秒内未被源 MAC 帧刷新即老化删除。"
                    "表项存在但指向已静默旧机端口时，单播仍只会送往旧端口；"
                    "老化后未知单播才会泛洪到新机。",
        json_schema_extra={"example": 5.0},
    )

    # ---- 无偿 ARP 额度与丢失模拟 ----
    garp_max: int = Field(
        default=3, ge=0, le=20,
        title="无偿ARP发包上限(份)",
        description="新机在切换后最多实际发出的无偿 ARP 通告份数（额度）。"
                    "被模拟链路丢弃的通告同样计入实发数并占用额度。0 表示不发通告。",
        json_schema_extra={"example": 3},
    )
    garp_interval_s: float = Field(
        default=0.5, gt=0, le=30,
        title="无偿ARP间隔(秒)",
        description="相邻两份无偿 ARP 通告之间的间隔。",
        json_schema_extra={"example": 0.5},
    )
    garp_start_offset_s: float = Field(
        default=0.0, ge=0, le=30,
        title="首份通告延迟(秒)",
        description="切换时刻之后延迟多久发出第一份无偿 ARP，默认 0（切换即发）。",
        json_schema_extra={"example": 0.0},
    )
    lose_first_garp: bool = Field(
        default=False,
        title="模拟首份通告丢失",
        description="为 true 时，新机发出的第一份无偿 ARP 在到达交换机之前被丢弃；"
                    "该份仍计入 garp_sent 实发数与 garp_lost 丢失数，并消耗一个额度。",
        json_schema_extra={"example": False},
    )

    # ---- 交换机镜像口（端口镜像 / SPAN） ----
    mirror_enabled: bool = Field(
        default=False,
        title="启用交换机镜像口",
        description="为 true 时启用端口镜像：把观察端口上实收（ingress）与/"
                    "或实际发出（egress）的帧复制一份，经独立的本机 UDP 隧道送往镜像接收端。"
                    "镜像不影响 MAC 学习与业务转发。",
        json_schema_extra={"example": True},
    )
    mirror_ports: list[SwitchPortId] = Field(
        default_factory=lambda: ["p1_old", "p2_new"],
        title="观察端口",
        description="从 p0_host / p1_old / p2_new 中选 1~3 个端口作为镜像源端口。",
        json_schema_extra={"example": ["p1_old", "p2_new"]},
    )
    mirror_directions: list[MirrorDirection] = Field(
        default_factory=lambda: ["ingress", "egress"],
        title="镜像收发方向",
        description="ingress=端口实收的帧（交换机的实际入向）；"
                    "egress=端口实际发出的帧（交换机的实际出向）。至少选一个。",
        json_schema_extra={"example": ["ingress", "egress"]},
    )
    mirror_copy_cap: int = Field(
        default=8, ge=1, le=500,
        title="待发镜像副本数上限",
        description="镜像待发队列能同时容纳的副本数（容量上限）。队列满且镜像开启时，"
                    "按 mirror_full_policy 处理；暂停时新副本直接丢弃。"
                    "该上限只影响镜像，MAC 学习与业务转发照常。",
        json_schema_extra={"example": 8},
    )
    mirror_full_policy: MirrorFullPolicy = Field(
        default="drop_oldest",
        title="队列满时的处理规则",
        description="drop_oldest=替换最早排队的副本以保留最新现场（被替换者列为缺失）；"
                    "drop_newest=优雅留住早期帧，丢弃新到的副本（被丢弃者列为缺失）。",
        json_schema_extra={"example": "drop_oldest"},
    )
    mirror_start_paused: bool = Field(
        default=False,
        title="镜像从暂停状态开始",
        description="为 true 时演练启动即暂停镜像采集，需调用运行中的 resume 接口恢复。"
                    "暂停只影响镜像，业务转发与 MAC 学习照常。",
        json_schema_extra={"example": False},
    )
    mirror_tx_interval_s: float = Field(
        default=0.0, ge=0, le=5,
        title="镜像发送节奏(秒/份)",
        description="镜像拷贝通道每份副本之间的最小间隔，用于模拟镜像出口带宽有限、"
                    "业务突发时待发队列会积压到上限。0 表示不限制（立即排空）。",
        json_schema_extra={"example": 0.0},
    )
    mirror_loss_every_n: int = Field(
        default=0, ge=0, le=1000,
        title="模拟镜像隧道丢副本（每 N 份丢 1 份）",
        description="仅用于验证“演练结束后宽限到期仍未实收即列为缺失”的结算逻辑："
                    "N>0 时每第 N 份副本在发往镜像接收端的隧道中被模拟丢弃；0=不丢。"
                    "丢副本只影响镜像，业务转发与 MAC 学习照常。",
        json_schema_extra={"example": 0},
    )

    @model_validator(mode="after")
    def _validate_schedule(self) -> "DrillConfig":
        if self.probe_stop_s < self.probe_start_s:
            raise ValueError("probe_stop_s 必须不早于 probe_start_s")
        if self.mirror_enabled:
            if not self.mirror_ports:
                raise ValueError("启用镜像时 mirror_ports 至少要选一个观察端口")
            if not self.mirror_directions:
                raise ValueError("启用镜像时 mirror_directions 至少要选一个方向")
            if len(set(self.mirror_ports)) != len(self.mirror_ports):
                raise ValueError("mirror_ports 不能包含重复端口")
            if len(set(self.mirror_directions)) != len(self.mirror_directions):
                raise ValueError("mirror_directions 不能包含重复方向")
        # 计算探测网格，保证切换之后至少有一个探测点（否则无法按题意测量）
        t = self.probe_start_s
        has_post_switch_probe = False
        while t <= self.probe_stop_s + 1e-9:
            if t >= self.switch_at_s - 1e-9:
                has_post_switch_probe = True
            t += self.probe_interval_s
        if not has_post_switch_probe:
            raise ValueError(
                "切换时刻之后必须至少安排一个探测点：请增大 probe_stop_s、"
                "减小 switch_at_s 或减小 probe_interval_s"
            )
        return self


class DrillAccepted(BaseModel):
    drill_id: str = Field(description="演练实例 ID，用于轮询结果")
    status: str = Field(description="初始状态，通常为 running")
    result_url: str = Field(description="结果与事件日志的查询路径")
    docs_url: str = "/docs"
    mirror_ports: list[str] = Field(description="本次演练的镜像观察端口")
    mirror_copy_cap: int = Field(description="本次演练的镜像待发副本上限")


class MirrorControlAccepted(BaseModel):
    drill_id: str
    action: str = Field(description="pause 或 resume")
    mirror_paused: bool = Field(description="动作执行后的镜像暂停状态")
    status: str = Field(description="演练状态（可能已结束）")
    note: str


class ProbeRecordOut(BaseModel):
    seq: int
    sent_at_s: float = Field(description="发送时刻（相对演练启动，秒）")
    post_switch: bool = Field(description="是否为切换后发出的探测（恢复判定口径）")
    switch_path: Optional[str] = Field(
        default=None,
        description="交换机转发决策，如 forward:p1_old / flood_unknown_unicast / flood_broadcast",
    )
    reply_at_s: Optional[float] = Field(default=None, description="主机收到匹配应答的时刻（秒）")
    answered: bool


class MirrorCopyOut(BaseModel):
    """一份镜像副本的最终去向（查询接口据此逐份核对）。"""

    copy_id: int
    port_id: str = Field(description="被镜像的交换机端口")
    port_label: str
    direction: str = Field(description="ingress=端口实收；egress=端口实际发出")
    frame_kind: str = Field(description="帧类型：probe_icmp / garp / icmp_reply / arp / other")
    frame_desc: str
    created_at_s: float = Field(description="产生镜像副本的时刻（相对演练启动，秒）")
    dst_mac: str
    src_mac: str
    frame_len: int
    queued_at_s: Optional[float] = Field(default=None, description="副本排入待发队列的时刻")
    delivered_at_s: Optional[float] = Field(default=None, description="副本交到 UDP 隧道发往镜像口的时刻")
    drain_started_at_s: Optional[float] = Field(
        default=None, description="镜像恢复/开始排空时该副本仍排队，记录当时的时刻"
    )
    received_at_s: Optional[float] = Field(default=None, description="镜像接收端实收时刻")
    received_datagram_len: Optional[int] = Field(default=None, description="镜像接收端实收的 UDP 数据报长度")
    received_frame_len: Optional[int] = Field(default=None, description="镜像接收端按封装解出的帧长")
    received_frame_sha256: Optional[str] = Field(default=None, description="实收帧字节的 SHA-256")
    raw_frame_hex: Optional[str] = Field(default=None, description="实收帧原文（十六进制逐字节）")
    status: str = Field(
        description="queued=在队列未及发出；sent=已交UDP隧道；received=镜像端实收；"
                    "dropped_paused=暂停期间丢弃；dropped_queue_full=队满丢弃；"
                    "replaced_older=队满替换更早副本；replaced_by_newer=被更新的副本替换；"
                    "missing_after_deadline=演练结束后收包宽限到期仍未实收"
    )
    source: Optional[str] = Field(
        default=None,
        description="dropped_queue_full / replaced_older 时为 'business_forward' 或 'mirror_delivery'，"
                    "表示业务转发或镜像发送通道被队列容量放慢/丢弃（只影响镜像，业务帧仍已转发）",
    )


class MirrorResult(BaseModel):
    """端口镜像汇总：规则、计数、缺失副本编号与逐份明细。"""

    enabled: bool
    ports: list[str] = Field(default_factory=list, description="观察端口")
    directions: list[str] = Field(default_factory=list, description="镜像方向")
    full_policy: str = Field(description="队列满规则：drop_oldest=保最新 / drop_newest=留早期")
    cap: int = Field(description="待发副本数上限")
    tx_interval_s: float = Field(description="镜像出口模拟节奏（秒/份；0=立即排空）")
    loss_every_n: int = Field(description="模拟镜像隧道每 N 份丢 1 份（0=不丢）")
    queue_depth: int = Field(description="当前仍在队列中的副本数")
    copies_created: int = Field(description="已创建的镜像副本总数（编号 1..N）")
    requested_directions_note: str = Field(
        description="方向口径说明：入方向以交换机端口实收为准，出方向以端口实际发出为准"
    )

    start_paused: bool = Field(description="是否从暂停开始")
    paused: bool = Field(description="演练结束时镜像是否仍处于暂停")
    pause_count: int = Field(description="运行中被暂停的次数")
    resume_count: int = Field(description="运行中被恢复的次数")

    delivered: int = Field(description="已交到 UDP 隧道发往镜像接收端的副本数")
    received: int = Field(description="镜像接收端已实收且帧长/编号核对通过的副本数")
    pending: int = Field(description="收包宽限到期时仍未实收的副本数（不含队满丢弃/替换）")
    dropped_paused: int = Field(description="暂停期间未分配编号、直接丢弃的副本数（不进入缺失编号列表）")
    dropped_queue_full: int
    replaced_older: int = Field(description="drop_oldest 规则下被更新副本替换掉的早期副本数")
    replaced_by_newer: int = Field(description="被更新副本替换掉的副本数（含上述）")
    invalid_receipts: int = Field(description="镜像接收端收到但封装无效的 UDP 数据报数")
    simulated_mirror_loss: int = Field(description="按 mirror_loss_every_n 模拟在镜像隧道内丢失的副本数")

    grace_s: float = Field(description="演练结束后的镜像收包宽限时长（秒）")
    drain_started_at_s: Optional[float] = Field(default=None, description="镜像开始排空的时刻")
    grace_deadline_at_s: Optional[float] = Field(default=None, description="收包宽限到期时刻")
    finalized: bool = Field(description="是否已按到期时刻结算（后续查询沿用该结果）")
    finalized_at_s: Optional[float] = Field(default=None, description="结算发生时刻")

    missing_copy_ids: list[int] = Field(
        default_factory=list, description="缺失副本编号（按规则被丢弃/替换，或宽限到期未实收）"
    )
    received_copy_ids: list[int] = Field(default_factory=list, description="已实收副本编号（去重）")
    missing_reasons: dict[str, str] = Field(
        default_factory=dict, description="缺失编号 -> 原因：dropped_paused / dropped_queue_full / "
                                          "replaced_older / replaced_by_newer / missing_after_deadline"
    )
    matched_probe_ports: list[dict[str, Any]] = Field(
        default_factory=list,
        description="按端口/方向实际实收的副本（含副本编号、端口、方向、帧号、时刻），"
                    "用来说明“探测帧走了哪个端口、镜像口漏了哪些副本”",
    )
    missing_probe_copies: list[dict[str, Any]] = Field(
        default_factory=list, description="应出现但缺失的探测镜像副本（按端口/方向）"
    )
    copies: list[MirrorCopyOut] = Field(default_factory=list, description="全部副本的最终去向明细")


class EventOut(BaseModel):
    t_s: float
    level: str
    event: str
    detail: dict[str, Any] = Field(default_factory=dict)


class MacEntryOut(BaseModel):
    mac: str
    port_id: str
    port_label: str
    age_s: float
    learn_count: int


class DrillResult(BaseModel):
    drill_id: str
    status: str = Field(description="running / completed / failed / cancelled")
    config: DrillConfig
    created_at: str
    finished_at: Optional[str] = None
    elapsed_s: Optional[float] = None

    # ---- 恢复度量（核心结论） ----
    recovered: bool = Field(description="切换后是否收到首个实收应答")
    message: str
    switch_actual_at_s: Optional[float] = Field(default=None, description="切换实际执行时刻")
    first_post_switch_probe_at_s: Optional[float]
    first_reply_at_s: Optional[float] = Field(description="首个实收应答到达主机的时刻")
    recovery_probe_seq: Optional[int]
    recovery_seconds_from_switch: Optional[float] = Field(
        default=None,
        description="恢复时长 = 首个实收应答时刻 - 切换实际时刻；始终无应答为 null（尚未恢复）",
    )
    recovery_seconds_from_first_probe: Optional[float] = Field(
        default=None, description="参考口径：首个应答时刻 - 切换后首条探测发送时刻"
    )

    # ---- 丢失/实发计数 ----
    probes_total: int
    probes_after_switch: int
    probes_answered_after_switch: int
    lost_probes_before_recovery: int = Field(
        description="恢复瞬间之前，切换后已发但未收到应答的探测数；未恢复时等于全部未应答探测数"
    )
    probes_unanswered_after_switch: int = Field(
        description="演练结束时切换后仍无匹配应答的探测总数"
    )
    garp_quota: int
    garp_sent: int = Field(description="新机无偿 ARP 实际发出份数（含在链路中丢失的）")
    garp_delivered: int = Field(description="实际到达交换机并被学习处理的份数")
    garp_lost: int = Field(description="模拟在到达交换机前丢失的份数")

    # ---- 可核对明细 ----
    mac_table: list[MacEntryOut] = Field(default_factory=list)
    events: list[EventOut] = Field(default_factory=list)
    probes: list[ProbeRecordOut] = Field(default_factory=list)
    mirror: Optional[MirrorResult] = Field(
        default=None, description="端口镜像汇总；mirror_enabled=false 时为 null"
    )
