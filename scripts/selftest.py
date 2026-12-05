#!/usr/bin/env python3
"""虚拟网关换机演练 —— 自测脚本（仅用 Python 标准库）。

覆盖题目要求的三类必测场景 + 一个“始终无应答”兜底场景：

1. normal  正常换机：首份无偿 ARP 即到达交换机，VMAC 立即迁到新机端口；
2. loss    首份通告丢失：首份 GARP 在到达交换机前被丢（占额度），第二份到达后恢复；
3. aging   额度用尽后的老化：garp_max=1 且首份丢失，额度耗尽；旧表项老化后
           未知单播泛洪到新机，由新机应答完成恢复；
4. never   始终无应答：garp_max=0 且老化时间很长，演练窗口内不恢复，
           结果必须明确报“尚未恢复”。

另有三个镜像口（SPAN）场景：

5. mirror_flood   泛洪发往两个选中端口时各复制一份完整以太网帧，标记端口/方向/副本编号，
                  经独立本机 UDP 送到镜像接收端，查询返回实收帧原文；
6. mirror_pause   镜像从暂停开始，运行中恢复→暂停→恢复；暂停期间业务与 MAC 学习照常；
7. mirror_full    满队列：drop_oldest 替换最早排队副本（保留最新现场）；
8. mirror_deadline 演练结束后的宽限到期仍未实收的副本列为缺失，后续查询沿用该结果。

用法：
    python scripts/selftest.py                      # 对 http://127.0.0.1:8000 跑 HTTP 自测
    BASE_URL=http://host:8000 python scripts/selftest.py
    python scripts/selftest.py --inprocess         # 不依赖 HTTP，直接在进程内跑引擎
    python scripts/selftest.py --scenario aging     # 只跑某个场景
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parent.parent
VIRTUAL_MAC = "02:00:00:00:00:01"

PASS = "PASS"
FAIL = "FAIL"


# --------------------------------------------------------------------------- #
# 场景定义：参数与断言
# --------------------------------------------------------------------------- #
def check_common(name: str, cfg: dict[str, Any], r: dict[str, Any]) -> list[tuple[bool, str, str]]:
    out: list[tuple[bool, str, str]] = []
    out.append((r.get("status") == "completed", "演练正常结束", f"status={r.get('status')}"))
    errs = [e for e in r.get("events", []) if e.get("event") == "engine_error"]
    out.append((not errs, "无引擎异常事件", json.dumps(errs[:1], ensure_ascii=False)))
    out.append((r.get("config", {}).get("switch_at_s") == cfg["switch_at_s"],
                "结果回显配置一致", f"switch_at_s={r.get('config', {}).get('switch_at_s')}"))
    return out


def find_events(r: dict[str, Any], event_name: str) -> list[dict[str, Any]]:
    return [e for e in r.get("events", []) if e.get("event") == event_name]


def vmac_events(r: dict[str, Any], event_name: str) -> list[dict[str, Any]]:
    return [
        e for e in find_events(r, event_name)
        if e.get("detail", {}).get("mac") == VIRTUAL_MAC
    ]


def probe(r: dict[str, Any], seq: int) -> dict[str, Any] | None:
    for p in r.get("probes", []):
        if p["seq"] == seq:
            return p
    return None


def checks_normal(cfg, r):
    c = check_common("normal", cfg, r)
    c += [
        (r["recovered"] is True, "正常换机后应恢复", f"recovered={r['recovered']}"),
        (r["recovery_probe_seq"] == 6, "恢复探测应为切换后首条探测 #6(t=2.3s)",
         f"seq={r['recovery_probe_seq']}"),
        (r["recovery_seconds_from_switch"] is not None
         and 0.15 <= r["recovery_seconds_from_switch"] <= 0.8,
         "恢复时长约 0.3s（首份 GARP 立即学习，下一个探测点到达）",
         f"recovery={r['recovery_seconds_from_switch']}s"),
        (abs((r["first_post_switch_probe_at_s"] or 0) - 2.3) < 0.15,
         "切换后首条探测时刻 ≈2.3s", f"t={r['first_post_switch_probe_at_s']}"),
        (r["garp_sent"] == 3 and r["garp_delivered"] == 3 and r["garp_lost"] == 0,
         "GARP 实发3/到达3/丢失0",
         f"sent={r['garp_sent']} delivered={r['garp_delivered']} lost={r['garp_lost']}"),
        (r["lost_probes_before_recovery"] == 0, "恢复前无丢失探测（#6 即首条切换后探测）",
         f"lost_before={r['lost_probes_before_recovery']}"),
        (r["probes_after_switch"] == 9, "切换后共 9 个探测点(2.3~5.5)",
         f"after={r['probes_after_switch']}"),
        (r["probes_unanswered_after_switch"] == 0, "演练结束时切换后探测全部有应答",
         f"unanswered={r['probes_unanswered_after_switch']}"),
    ]
    p6 = probe(r, 6)
    c.append((p6 is not None and p6["answered"] and p6["switch_path"] == "forward:p2_new",
              "#6 经交换机精确转发到新机 P2 并应答",
              f"path={p6['switch_path'] if p6 else None} answered={p6['answered'] if p6 else None}"))
    moved = [e for e in vmac_events(r, "mac_moved")
             if e["detail"].get("new_port_id") == "p2_new"]
    c.append((bool(moved), "事件流含 VMAC 从 P1 迁移到 P2 的 mac_moved",
              json.dumps(moved[-1]["detail"] if moved else {}, ensure_ascii=False)))
    c.append((bool(find_events(r, "recovery_detected")), "存在 recovery_detected 事件", ""))
    return c


def checks_loss(cfg, r):
    c = check_common("loss", cfg, r)
    c += [
        (r["recovered"] is True, "首份丢失、第二份到达后应恢复", f"recovered={r['recovered']}"),
        (r["recovery_probe_seq"] == 7, "恢复探测应为 #7(t=2.7s，第二份 GARP 于2.5s 到达)",
         f"seq={r['recovery_probe_seq']}"),
        (r["recovery_seconds_from_switch"] is not None
         and 0.5 <= r["recovery_seconds_from_switch"] <= 1.2,
         "恢复时长约 0.7s（等待第二份 GARP + 下一个探测点）",
         f"recovery={r['recovery_seconds_from_switch']}s"),
        (r["garp_sent"] == 2 and r["garp_lost"] == 1 and r["garp_delivered"] == 1,
         "GARP 实发2（含丢失1）/到达1，丢失占额度",
         f"sent={r['garp_sent']} lost={r['garp_lost']} delivered={r['garp_delivered']}"),
        (r["lost_probes_before_recovery"] == 1, "恢复前恰有 1 个丢失探测 #6(2.3s 仍走旧 P1)",
         f"lost_before={r['lost_probes_before_recovery']}"),
        (r["probes_unanswered_after_switch"] == 1, "结束时仅 #6 无应答",
         f"unanswered={r['probes_unanswered_after_switch']}"),
        (bool(find_events(r, "garp_lost_before_switch")),
         "事件流含首份 GARP 链路丢失事件",
         json.dumps(find_events(r, "garp_lost_before_switch")[:1], ensure_ascii=False)),
    ]
    p6, p7 = probe(r, 6), probe(r, 7)
    c.append((p6 is not None and not p6["answered"] and p6["switch_path"] == "forward:p1_old",
              "#6 仍按旧表项转发到已静默的 P1，无应答（丢失）",
              f"path={p6['switch_path'] if p6 else None} answered={p6['answered'] if p6 else None}"))
    c.append((p7 is not None and p7["answered"] and p7["switch_path"] == "forward:p2_new",
              "#7 经更新后的表项转发到 P2 新机并应答",
              f"path={p7['switch_path'] if p7 else None} answered={p7['answered'] if p7 else None}"))
    moved = [e for e in vmac_events(r, "mac_moved")
             if e["detail"].get("new_port_id") == "p2_new"]
    c.append((bool(moved), "第二份 GARP 触发 VMAC P1→P2 迁移",
              json.dumps(moved[-1]["detail"] if moved else {}, ensure_ascii=False)))
    return c


def checks_aging(cfg, r):
    c = check_common("aging", cfg, r)
    aged = vmac_events(r, "mac_aged") + vmac_events(r, "mac_aged_on_lookup")
    relearn_p2 = [e for e in vmac_events(r, "mac_learned")
                  if e["detail"].get("port_id") == "p2_new"]
    flood = [
        e for e in find_events(r, "switch_flood_unknown")
        if e.get("detail", {}).get("dst_mac") == VIRTUAL_MAC
    ]
    c += [
        (r["recovered"] is True, "额度用尽且无 GARP 成功时，老化+泛洪后仍应恢复",
         f"recovered={r['recovered']}"),
        (r["recovery_probe_seq"] == 12, "恢复探测应为 #12(t=3.5s，老化后首个网格探测)",
         f"seq={r['recovery_probe_seq']}"),
        (r["recovery_seconds_from_switch"] is not None
         and 1.7 <= r["recovery_seconds_from_switch"] <= 2.8,
         "恢复时长≈老化时间(2s)量级：切换1.5s + 旧表项约3.4s老化 + 探测网格",
         f"recovery={r['recovery_seconds_from_switch']}s"),
        (r["garp_sent"] == 1 and r["garp_lost"] == 1 and r["garp_delivered"] == 0,
         "唯一一份 GARP 丢失、额度(1)用尽、零到达",
         f"sent={r['garp_sent']} lost={r['garp_lost']} delivered={r['garp_delivered']} quota={r['garp_quota']}"),
        (r["lost_probes_before_recovery"] == 6,
         "恢复前 #6~#11 共 6 个探测被送往旧 P1 而丢失",
         f"lost_before={r['lost_probes_before_recovery']}"),
        (r["probes_unanswered_after_switch"] == 6, "结束时恰有这 6 个探测无应答",
         f"unanswered={r['probes_unanswered_after_switch']}"),
        (bool(aged), "事件流含 VMAC 表项老化事件（reaper 或查表老化）",
         json.dumps(aged[-1]["detail"] if aged else {}, ensure_ascii=False)),
        (bool(flood), "事件流含 VMAC 未知单播泛洪事件",
         json.dumps(flood[-1]["detail"] if flood else {}, ensure_ascii=False)),
        (bool(relearn_p2), "泛洪探测得到新机应答后，交换机在 P2 重新学到 VMAC",
         json.dumps(relearn_p2[-1]["detail"] if relearn_p2 else {}, ensure_ascii=False)),
    ]
    p11, p12 = probe(r, 11), probe(r, 12)
    c.append((p11 is not None and not p11["answered"] and p11["switch_path"] == "forward:p1_old",
              "#11(t=3.2s) 老化前仍转发旧 P1，丢失",
              f"path={p11['switch_path'] if p11 else None} answered={p11['answered'] if p11 else None}"))
    c.append((p12 is not None and p12["answered"]
              and p12["switch_path"] == "flood_unknown_unicast",
              "#12(t=3.5s) 表项已老化，走未知单播泛洪到达新机并拿到应答",
              f"path={p12['switch_path'] if p12 else None} answered={p12['answered'] if p12 else None}"))
    return c


def checks_never(cfg, r):
    c = check_common("never", cfg, r)
    post = [p for p in r.get("probes", []) if p["post_switch"]]
    c += [
        (r["recovered"] is False, "无通告且老化未到：必须判定未恢复", f"recovered={r['recovered']}"),
        (r["recovery_seconds_from_switch"] is None and r["recovery_probe_seq"] is None
         and r["first_reply_at_s"] is None,
         "恢复时长/序号/首个应答时刻均为 null",
         f"recovery={r['recovery_seconds_from_switch']} seq={r['recovery_probe_seq']}"),
        ("尚未恢复" in r.get("message", ""), "结论报文明确包含“尚未恢复”", r.get("message", "")),
        (r["garp_sent"] == 0, "garp_max=0 时不发任何通告", f"sent={r['garp_sent']}"),
        (r["probes_after_switch"] == 8 and len(post) == 8, "切换后共 8 个探测",
         f"after={r['probes_after_switch']} probes_len={len(post)}"),
        (r["probes_unanswered_after_switch"] == 8
         and r["lost_probes_before_recovery"] == 8,
         "8 个切换后探测全部丢失并计入丢失数",
         f"unanswered={r['probes_unanswered_after_switch']} lost={r['lost_probes_before_recovery']}"),
        (all((not p["answered"]) and p["switch_path"] == "forward:p1_old" for p in post),
         "所有切换后探测均被送往旧 P1 且无应答",
         "; ".join(f"#{p['seq']}:{p['switch_path']}" for p in post)),
        (not find_events(r, "recovery_detected"), "不应出现 recovery_detected 事件", ""),
    ]
    return c


# --------------------------------------------------------------------------- #
# 镜像口（SPAN）场景：断言辅助
# --------------------------------------------------------------------------- #
def mirror_of(r: dict[str, Any]) -> dict[str, Any]:
    return r.get("mirror") or {}


def mirror_copy_by_id(r: dict[str, Any], copy_id: int) -> dict[str, Any] | None:
    for c in mirror_of(r).get("copies", []):
        if c["copy_id"] == copy_id:
            return c
    return None


def mirror_probe_matches(r: dict[str, Any], seq: int) -> list[dict[str, Any]]:
    return [m for m in mirror_of(r).get("matched_probe_ports", []) if m["probe_seq"] == seq]


def mirror_copy_hex_matches_frame(copy: dict[str, Any]) -> bool:
    """核对实收帧原文：十六进制可解码、长度与帧长一致、SHA-256 与原文一致。"""
    import hashlib
    raw = copy.get("raw_frame_hex")
    if not raw:
        return False
    try:
        data = bytes.fromhex(raw)
    except ValueError:
        return False
    return (
        len(data) == copy.get("received_frame_len") == copy.get("frame_len")
        and hashlib.sha256(data).hexdigest() == copy.get("received_frame_sha256")
    )


def checks_mirror_flood(cfg, r):
    c = check_common("mirror_flood", cfg, r)
    m = mirror_of(r)
    c += [
        (bool(m), "结果包含镜像汇总 mirror", f"mirror={bool(m)}"),
        (m.get("ports") == cfg["mirror_ports"], "观察端口回显一致",
         f"ports={m.get('ports')}"),
        (m.get("directions") == cfg["mirror_directions"], "镜像方向回显一致",
         f"directions={m.get('directions')}"),
        (m.get("cap") == cfg["mirror_copy_cap"], "待发副本上限回显一致",
         f"cap={m.get('cap')}"),
        (m.get("full_policy") == cfg["mirror_full_policy"], "队满规则回显一致",
         f"policy={m.get('full_policy')}"),
        ("实收" in m.get("requested_directions_note", ""), "方向口径说明包含实收/实际发出",
         m.get("requested_directions_note", "")),
        (m.get("copies_created", 0) > 0, "已创建镜像副本", f"created={m.get('copies_created')}"),
        (m.get("received", 0) == m.get("copies_created", 0)
         and m.get("received", 0) > 0,
         "全部副本在宽限内被镜像接收端实收",
         f"received={m.get('received')} created={m.get('copies_created')}"),
        (m.get("pending") == 0 and m.get("finalized") is True,
         "结算：无到期未收副本且已 finalize", f"pending={m.get('pending')} finalized={m.get('finalized')}"),
        (m.get("missing_copy_ids") == [], "无缺失副本编号", f"missing={m.get('missing_copy_ids')}"),
        (m.get("received_copy_ids") == list(range(1, m.get("copies_created", 0) + 1)),
         "实收编号覆盖 1..N（端口+方向+副本编号标记完整）",
         f"received={m.get('received_copy_ids')}"),
    ]
    # 泛洪：两个选中端口各一份完整帧（出方向 p1/p2 各一份；被选端口上实收的各一份）
    ids = []
    for port in ("p1_old", "p2_new"):
        ids.append((port, "ingress"))
        ids.append((port, "egress"))
    c.append((all(any(cp["port_id"] == p and cp["direction"] == d
                    and cp["status"] == "received" for cp in m.get("copies", []))
              for p, d in ids),
              "两个选中端口的 ingress/egress 各有一份实收副本",
              f"pairs={ids}"))
    # 找到实际走未知单播泛洪的探测（老化后泛洪到 P1/P2），核对端口画像各一份
    flood_probes = [p for p in r.get("probes", [])
                    if p.get("switch_path") == "flood_unknown_unicast"]
    c.append((bool(flood_probes), "存在被交换机泛洪的探测帧",
              "; ".join(f"#{p['seq']}" for p in flood_probes)))
    probe_pairs = {}
    for p in flood_probes:
        probe_pairs[p["seq"]] = sorted(
            (x["port_id"], x["direction"]) for x in mirror_probe_matches(r, p["seq"])
        )
    c.append((bool(probe_pairs) and all(pairs == [("p1_old", "egress"), ("p2_new", "egress")]
                                        for pairs in probe_pairs.values()),
              "泛洪探测帧在 P1/P2 各有出方向镜像副本（端口画像）",
              json.dumps(probe_pairs, ensure_ascii=False)))
    bad = [cp["copy_id"] for cp in m.get("copies", [])
           if cp["status"] == "received" and not mirror_copy_hex_matches_frame(cp)]
    c.append((not bad, "每份实收副本的十六进制原文长度/SHA-256 与帧一致", f"bad={bad}"))
    # 实收帧原文可直接解析为完整 Ethernet 帧
    import struct
    bad2 = [cp["copy_id"] for cp in m.get("copies", [])
            if cp["status"] == "received"
            and (len(bytes.fromhex(cp["raw_frame_hex"])) < 14
                 or struct.unpack("!H", bytes.fromhex(cp["raw_frame_hex"])[12:14])[0]
                 not in (0x0800, 0x0806))]
    c.append((not bad2, "实收帧原文为完整 Ethernet II（ethertype 0x0800/0x0806）", f"bad={bad2}"))
    c.append((not [e for e in r.get("events", []) if e.get("event") == "engine_error"],
              "泛洪镜像不影响业务：无引擎异常", ""))
    c.append((r["recovered"] is True, "镜像开启时业务仍按常恢复（业务转发不受影响）",
              f"recovered={r['recovered']}"))
    return c


def checks_mirror_pause(cfg, r, actor: str = "selftest"):
    c = check_common("mirror_pause", cfg, r)
    m = mirror_of(r)
    c += [
        (bool(m), "结果包含镜像汇总", f"mirror={bool(m)}"),
        (m.get("start_paused") is True, "镜像按配置从暂停开始", f"start_paused={m.get('start_paused')}"),
        (m.get("pause_count", 0) >= 2 and m.get("resume_count", 0) >= 3,
         "运行中至少暂停 2 次、恢复 3 次（含从暂停开始后的首次恢复）",
         f"pause={m.get('pause_count')} resume={m.get('resume_count')}"),
        (m.get("paused") is False, "演练结束时镜像处于恢复状态", f"paused={m.get('paused')}"),
        (m.get("dropped_paused", 0) > 0, "暂停期间确有副本被丢弃（镜像采集确实停止）",
         f"dropped_paused={m.get('dropped_paused')}"),
        (len(mirror_of(r).get("copies", [])) > 0, "恢复采集后仍产生并实收副本",
         f"copies={len(m.get('copies', []))}"),
        (any(e.get("event") == "mirror_paused" for e in r.get("events", [])
             if e["detail"].get("by") == actor),
         f"事件流含 {actor} 触发的 mirror_paused",
         json.dumps([e for e in r.get("events", []) if e.get("event") == "mirror_paused"][:2],
                    ensure_ascii=False)),
        (r["recovered"] is True, "镜像暂停/恢复期间业务照常恢复", f"recovered={r['recovered']}"),
    ]
    # 暂停窗口内的 MAC 学习照常：事件里应有暂停期间发生的 mac_learned/mac_moved
    paused_at = [e["t_s"] for e in r.get("events", []) if e["event"] == "mirror_paused"
                 and e["detail"].get("by") == actor]
    resumed_at = [e["t_s"] for e in r.get("events", []) if e["event"] == "mirror_resumed"
                  and e["detail"].get("by") == actor]
    learn_in_pause = []
    for start in paused_at:
        later = [t for t in resumed_at if t > start]
        end = later[0] if later else (r.get("elapsed_s") or 0)
        learn_in_pause += [e for e in r.get("events", [])
                           if start < e["t_s"] < end
                           and e["event"] in ("mac_learned", "mac_moved", "switch_flood_unknown",
                                              "switch_forward", "switch_forward_skip_ingress",
                                              "probe_sent")]
    c.append((bool(learn_in_pause), "暂停期间 MAC 学习/业务转发事件照常记录（业务未停）",
              f"pause windows={paused_at} learn={len(learn_in_pause)}"))
    moved_any = [e for e in r.get("events", []) if e["event"] == "mac_moved"]
    c.append((bool(moved_any), "镜像暂停期间仍发生 VMAC 迁移学习（业务转发未被镜像拖停）",
              json.dumps(moved_any[:1], ensure_ascii=False)))
    return c


def checks_mirror_full(cfg, r):
    c = check_common("mirror_full", cfg, r)
    m = mirror_of(r)
    c += [
        (bool(m), "结果包含镜像汇总", f"mirror={bool(m)}"),
        (m.get("full_policy") == "drop_oldest", "所用规则为 drop_oldest（保留最新现场）",
         f"policy={m.get('full_policy')}"),
        (m.get("replaced_older", 0) > 0, "确有早期排队副本被替换（满队列发生）",
         f"replaced_older={m.get('replaced_older')}"),
        (m.get("dropped_queue_full") == 0, "drop_oldest 规则下不出现“丢弃新副本”",
         f"dropped_queue_full={m.get('dropped_queue_full')}"),
        (len(m.get("missing_copy_ids", [])) > 0, "缺失副本编号已列出",
         f"missing={m.get('missing_copy_ids')}"),
        (all(m.get("missing_reasons", {}).get(str(i)) == "replaced_older"
             for i in m.get("missing_copy_ids", [])),
         "每个缺失编号都标注原因为 replaced_older",
         json.dumps(m.get("missing_reasons"), ensure_ascii=False)),
        (m.get("finalized") is True and m.get("pending") == 0,
         "满队列后仍完成结算，队列无滞留",
         f"finalized={m.get('finalized')} pending={m.get('pending')}"),
    ]
    # 最新副本保留：最晚产生的探测副本仍在实收列表里
    late = [cp for cp in m.get("copies", []) if cp.get("frame_kind") == "probe_icmp"]
    if late:
        last = max(late, key=lambda cp: cp["created_at_s"])
        c.append((last["status"] in ("received", "sent") and last["copy_id"] not in m.get("missing_copy_ids", []),
                  "最新现场（最后产生的探测副本）未被丢弃",
                  f"last_copy=#{last['copy_id']} status={last['status']}"))
    c.append((r["recovered"] is True, "镜像队列满不影响业务恢复", f"recovered={r['recovered']}"))
    return c


def checks_mirror_deadline(cfg, r):
    c = check_common("mirror_deadline", cfg, r)
    m = mirror_of(r)
    c += [
        (bool(m), "结果包含镜像汇总", f"mirror={bool(m)}"),
        (m.get("finalized") is True, "演练结束后的宽限到期已结算", f"finalized={m.get('finalized')}"),
        (m.get("grace_s", 0) > 0, "存在有限的镜像收包宽限时间", f"grace={m.get('grace_s')}"),
        (m.get("pending", 0) > 0, "确有到期仍未实收的副本", f"pending={m.get('pending')}"),
        (len(m.get("missing_copy_ids", [])) == m.get("pending"),
         "缺失编号数与到期未实收数一致",
         f"missing={m.get('missing_copy_ids')} pending={m.get('pending')}"),
        (all(m.get("missing_reasons", {}).get(str(i)) == "missing_after_deadline"
             for i in m.get("missing_copy_ids", [])),
         "缺失编号原因为 missing_after_deadline",
         json.dumps(m.get("missing_reasons"), ensure_ascii=False)),
        (m.get("simulated_mirror_loss", 0) > 0, "按每 N 份丢 1 份模拟隧道丢副本",
         f"simloss={m.get('simulated_mirror_loss')}"),
        (len(m.get("missing_probe_copies", [])) > 0,
         "探测端口画像列出缺失的探测副本（可查镜像口漏了哪些副本）",
         json.dumps(m.get("missing_probe_copies")[:2], ensure_ascii=False)),
    ]
    # 缺的副本确有编号且不在实收列表
    miss_ids = [x["copy_id"] for x in m.get("missing_probe_copies", [])]
    c.append((all(i not in m.get("received_copy_ids", []) for i in miss_ids),
              "缺失的探测副本编号确实不在实收列表",
              f"missing_probe={miss_ids}"))
    return c


SCENARIOS: list[dict[str, Any]] = [
    {
        "key": "normal",
        "title": "场景① 正常换机（首份 GARP 正常到达）",
        "cfg": {
            "probe_start_s": 0.3, "probe_interval_s": 0.4, "probe_stop_s": 5.6,
            "switch_at_s": 2.0, "aging_s": 6.0,
            "garp_max": 3, "garp_interval_s": 0.5, "garp_start_offset_s": 0.0,
            "lose_first_garp": False,
        },
        "check": checks_normal,
        "duration_hint_s": 6.6,
    },
    {
        "key": "loss",
        "title": "场景② 首份通告丢失（丢帧占额度，第二份成功）",
        "cfg": {
            "probe_start_s": 0.3, "probe_interval_s": 0.4, "probe_stop_s": 5.6,
            "switch_at_s": 2.0, "aging_s": 6.0,
            "garp_max": 2, "garp_interval_s": 0.5, "garp_start_offset_s": 0.0,
            "lose_first_garp": True,
        },
        "check": checks_loss,
        "duration_hint_s": 6.6,
    },
    {
        "key": "aging",
        "title": "场景③ 额度用尽后的老化（唯一 GARP 丢失，老化后泛洪恢复）",
        "cfg": {
            "probe_start_s": 0.2, "probe_interval_s": 0.3, "probe_stop_s": 7.4,
            "switch_at_s": 1.5, "aging_s": 2.0,
            "garp_max": 1, "garp_interval_s": 0.5, "garp_start_offset_s": 0.0,
            "lose_first_garp": True,
        },
        "check": checks_aging,
        "duration_hint_s": 8.4,
    },
    {
        "key": "never",
        "title": "场景④ 始终无应答（无 GARP、老化未到，报尚未恢复）",
        "cfg": {
            "probe_start_s": 0.2, "probe_interval_s": 0.25, "probe_stop_s": 3.0,
            "switch_at_s": 1.0, "aging_s": 60.0,
            "garp_max": 0, "garp_interval_s": 0.5, "garp_start_offset_s": 0.0,
            "lose_first_garp": False,
        },
        "check": checks_never,
        "duration_hint_s": 4.0,
    },
    {
        "key": "mirror_flood",
        "title": "场景⑤ 泛洪镜像（两选中端口各一份，查询返回实收帧原文）",
        "cfg": {
            "probe_start_s": 0.3, "probe_interval_s": 0.4, "probe_stop_s": 3.4,
            "switch_at_s": 1.2, "aging_s": 0.6,
            "garp_max": 0, "garp_interval_s": 0.5, "garp_start_offset_s": 0.0,
            "lose_first_garp": False,
            "mirror_enabled": True, "mirror_ports": ["p1_old", "p2_new"],
            "mirror_directions": ["ingress", "egress"], "mirror_copy_cap": 100,
            "mirror_full_policy": "drop_oldest", "mirror_start_paused": False,
        },
        "check": checks_mirror_flood,
        "duration_hint_s": 5.4,
    },
    {
        "key": "mirror_pause",
        "title": "场景⑥ 镜像从暂停开始 + 运行中暂停/恢复（业务照常）",
        "cfg": {
            "probe_start_s": 0.3, "probe_interval_s": 0.4, "probe_stop_s": 5.4,
            "switch_at_s": 1.4, "aging_s": 3.0,
            "garp_max": 2, "garp_interval_s": 0.5, "garp_start_offset_s": 0.15,
            "lose_first_garp": False,
            "mirror_enabled": True, "mirror_ports": ["p0_host", "p1_old", "p2_new"],
            "mirror_directions": ["ingress", "egress"], "mirror_copy_cap": 100,
            "mirror_full_policy": "drop_oldest", "mirror_start_paused": True,
        },
        "check": checks_mirror_pause,
        "duration_hint_s": 7.4,
        "mirror_actions": [
            (1.0, "resume"), (1.6, "pause"), (2.2, "resume"), (2.7, "pause"), (3.1, "resume"),
        ],
    },
    {
        "key": "mirror_full",
        "title": "场景⑦ 满队列 drop_oldest（替换最早排队，保留最新现场）",
        "cfg": {
            "probe_start_s": 0.2, "probe_interval_s": 0.3, "probe_stop_s": 2.6,
            "switch_at_s": 1.0, "aging_s": 0.8,
            "garp_max": 0, "garp_interval_s": 0.5, "garp_start_offset_s": 0.0,
            "lose_first_garp": False,
            "mirror_enabled": True, "mirror_ports": ["p1_old", "p2_new"],
            "mirror_directions": ["ingress", "egress"], "mirror_copy_cap": 3,
            "mirror_full_policy": "drop_oldest", "mirror_tx_interval_s": 0.35,
            "mirror_start_paused": False,
        },
        "check": checks_mirror_full,
        "duration_hint_s": 4.4,
    },
    {
        "key": "mirror_deadline",
        "title": "场景⑧ 到期未收齐（宽限到期仍无实收者列为缺失）",
        "cfg": {
            "probe_start_s": 0.2, "probe_interval_s": 0.3, "probe_stop_s": 2.4,
            "switch_at_s": 1.0, "aging_s": 6.0,
            "garp_max": 2, "garp_interval_s": 0.5, "garp_start_offset_s": 0.0,
            "lose_first_garp": False,
            "mirror_enabled": True, "mirror_ports": ["p1_old", "p2_new"],
            "mirror_directions": ["ingress", "egress"], "mirror_copy_cap": 100,
            "mirror_loss_every_n": 3, "mirror_start_paused": False,
        },
        "check": checks_mirror_deadline,
        "duration_hint_s": 4.2,
    },
]


# --------------------------------------------------------------------------- #
# HTTP 执行器
# --------------------------------------------------------------------------- #
def http_json(method: str, url: str, payload: dict | None = None, timeout: float = 10.0):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, method=method,
        headers={"Content-Type": "application/json"} if data else {},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read().decode("utf-8")
        return resp.status, (json.loads(body) if body else None)


def wait_http(base: str, drill_id: str, deadline_s: float = 120.0) -> dict[str, Any]:
    deadline = time.monotonic() + deadline_s
    last: dict[str, Any] = {}
    while time.monotonic() < deadline:
        try:
            _, r = http_json("GET", f"{base}/api/drills/{drill_id}", timeout=5)
            last = r
            if r.get("status") in ("completed", "failed", "cancelled"):
                return r
        except (urllib.error.URLError, TimeoutError) as exc:
            print(f"    ...轮询异常重试: {exc}")
        time.sleep(0.25)
    raise TimeoutError(f"演练 {drill_id} 在 {deadline_s}s 内未结束，最后状态={last.get('status')}")


def run_http(base: str, only: str | None) -> list[tuple[str, bool, list[tuple[bool, str, str]]]]:
    # 先核对 /docs 与健康检查
    print("== 服务可达性 ==")
    try:
        with urllib.request.urlopen(f"{base}/health", timeout=5) as resp:
            health = json.loads(resp.read().decode())
            print(f"  GET /health -> {resp.status} {health}")
            assert health.get("status") == "ok"
        with urllib.request.urlopen(f"{base}/docs", timeout=5) as resp:
            docs_html = resp.read().decode("utf-8", errors="replace")
            print(f"  GET /docs  -> {resp.status} bytes={len(docs_html)} "
                  f"swagger_ui={'swagger-ui' in docs_html.lower()}")
            assert resp.status == 200 and "swagger" in docs_html.lower()
        _, spec = http_json("GET", f"{base}/openapi.json")
        paths = spec.get("paths", {})
        assert "/api/drills" in paths and "/api/drills/{drill_id}" in paths
        assert "/api/drills/{drill_id}/mirror" in paths
        assert "/api/drills/{drill_id}/mirror/pause" in paths
        assert "/api/drills/{drill_id}/mirror/resume" in paths
        print("  GET /openapi.json 含 /api/drills、结果、/mirror、pause、resume ✓")
        # DrillConfig 模型里镜像参数可在 /docs 设置
        schemas = spec.get("components", {}).get("schemas", {})
        props = schemas.get("DrillConfig", {}).get("properties", {})
        for key in ("mirror_enabled", "mirror_ports", "mirror_directions",
                    "mirror_copy_cap", "mirror_full_policy", "mirror_start_paused"):
            assert key in props, f"DrillConfig 缺少镜像参数 {key}"
        print("  DrillConfig 暴露镜像观察端口/方向/副本上限/满队列规则 ✓")
    except Exception as exc:
        print(f"[FATAL] 无法访问 {base}：{type(exc).__name__}: {exc}")
        print("        请先启动服务：docker compose up --build  或  "
              "uvicorn app.main:app --host 0.0.0.0 --port 8000")
        raise SystemExit(2)

    results = []
    for sc in SCENARIOS:
        if only and sc["key"] != only:
            continue
        print(f"\n== {sc['title']} ==")
        print(f"  配置: {json.dumps(sc['cfg'], ensure_ascii=False)}")
        t0 = time.monotonic()
        status, accepted = http_json("POST", f"{base}/api/drills", sc["cfg"], timeout=15)
        assert status == 201, f"POST 失败 status={status} body={accepted}"
        drill_id = accepted["drill_id"]
        print(f"  已创建 drill_id={drill_id}，等待演练结束（约 {sc['duration_hint_s']}s）...")

        # 镜像运行中动作：按相对创建时刻的延迟调用 pause/resume
        actions = sc.get("mirror_actions") or []
        actions_started = time.monotonic()
        for delay_s, action in actions:
            remain = delay_s - (time.monotonic() - actions_started)
            if remain > 0:
                time.sleep(remain)
            try:
                st, body = http_json(
                    "POST", f"{base}/api/drills/{drill_id}/mirror/{action}", timeout=5
                )
                print(f"  [{action}] -> {st} {body}")
            except urllib.error.HTTPError as exc:
                print(f"  [{action}] -> HTTP {exc.code} {exc.read().decode()}")

        r = wait_http(base, drill_id)
        wall = time.monotonic() - t0
        print(f"  结束 status={r['status']} 墙钟={wall:.1f}s "
              f"恢复={r['recovered']} 恢复耗时={r['recovery_seconds_from_switch']}s")
        # 镜像专项查询（HTTP：直接调用 /mirror 端点，验证“查询返回实收的帧原文”）
        if r.get("mirror"):
            st, mr = http_json("GET", f"{base}/api/drills/{drill_id}/mirror", timeout=10)
            r["mirror"] = mr
            print(f"  GET /mirror -> {st} copies={mr.get('copies_created')} "
                  f"received={mr.get('received')} missing={mr.get('missing_copy_ids')}")
        checks = sc["check"](sc["cfg"], r, actor="api") if sc["key"] == "mirror_pause" \
            else sc["check"](sc["cfg"], r)
        results.append((sc["key"], True, checks))
        for ok, desc, detail in checks:
            print(f"  [{PASS if ok else FAIL}] {desc}" + (f"  | {detail}" if (detail and not ok) else ""))
    return results


# --------------------------------------------------------------------------- #
# 进程内执行器（无需 HTTP/容器，便于开发期快速核对）
# --------------------------------------------------------------------------- #
def run_inprocess(only: str | None) -> list[tuple[str, bool, list[tuple[bool, str, str]]]]:
    sys.path.insert(0, str(REPO_ROOT))
    # 以 -I 风格隔离? 这里是用户主动运行的自测脚本，需要正常导入 app
    from app.engine import DrillEngine  # noqa: E402
    from app.models import DrillConfig  # noqa: E402

    results = []
    for sc in SCENARIOS:
        if only and sc["key"] != only:
            continue
        print(f"\n== {sc['title']} ==")
        print(f"  配置: {json.dumps(sc['cfg'], ensure_ascii=False)}")

        async def _one() -> dict[str, Any]:
            engine = DrillEngine(DrillConfig(**sc["cfg"]))

            async def _driver() -> None:
                started = time.monotonic()
                for delay_s, action in sc.get("mirror_actions") or []:
                    remain = delay_s - (time.monotonic() - started)
                    if remain > 0:
                        await asyncio.sleep(remain)
                    res = engine.resume_mirror("selftest") if action == "resume" \
                        else engine.pause_mirror("selftest")
                    print(f"  [{action}@{delay_s:.1f}s] -> {res}")

            engine.run_task = asyncio.create_task(engine.run())
            if sc.get("mirror_actions"):
                await asyncio.gather(engine.run_task, _driver())
            else:
                await engine.run_task
            return engine.to_result().model_dump()

        t0 = time.monotonic()
        r = asyncio.run(_one())
        print(f"  结束 status={r['status']} 墙钟={time.monotonic() - t0:.1f}s "
              f"恢复={r['recovered']} 恢复耗时={r['recovery_seconds_from_switch']}s")
        if r.get("mirror"):
            print(f"  镜像: copies={r['mirror']['copies_created']} received={r['mirror']['received']} "
                  f"missing={r['mirror']['missing_copy_ids']} finalized={r['mirror']['finalized']}")
        checks = sc["check"](sc["cfg"], r, actor="selftest") if sc["key"] == "mirror_pause" \
            else sc["check"](sc["cfg"], r)
        results.append((sc["key"], True, checks))
        for ok, desc, detail in checks:
            print(f"  [{PASS if ok else FAIL}] {desc}" + (f"  | {detail}" if (detail and not ok) else ""))
    return results


# --------------------------------------------------------------------------- #
def main() -> int:
    parser = argparse.ArgumentParser(description="虚拟网关换机演练自测")
    parser.add_argument("--base-url", default=os.environ.get("BASE_URL", "http://127.0.0.1:8000"))
    parser.add_argument("--inprocess", action="store_true", help="直接在进程内运行引擎，不走 HTTP")
    parser.add_argument("--scenario", choices=[s["key"] for s in SCENARIOS], help="只运行指定场景")
    args = parser.parse_args()

    print("=" * 78)
    print("虚拟网关换机断时长演练 · 自测")
    print(f"模式: {'inprocess' if args.inprocess else 'HTTP ' + args.base_url}")
    print("=" * 78)

    if args.inprocess:
        results = run_inprocess(args.scenario)
    else:
        results = run_http(args.base_url.rstrip("/"), args.scenario)

    total = sum(len(chks) for _, _, chks in results)
    failed = [(key, desc, detail) for key, _, chks in results for ok, desc, detail in chks if not ok]
    print("\n" + "=" * 78)
    print(f"汇总: 场景 {len(results)} 个，断言 {total} 条，通过 {total - len(failed)} 条，失败 {len(failed)} 条")
    if failed:
        for key, desc, detail in failed:
            print(f"  [FAIL][{key}] {desc} | {detail}")
        print("自测结果: ❌ 未通过")
        return 1
    print("自测结果: ✅ 全部通过")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
