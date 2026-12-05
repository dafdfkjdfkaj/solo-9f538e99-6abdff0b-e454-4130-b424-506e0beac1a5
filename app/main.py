"""FastAPI 应用：虚拟网关换机断时长演练台。

启动（容器内）::

    uvicorn app.main:app --host 0.0.0.0 --port 8000

启动后：

* http://localhost:8000/docs  —— Swagger，可直接设置探测/切换时刻、老化时间、
  无偿 ARP 上限、首份丢失开关并发起演练；
* http://localhost:8000/     —— 内置控制台（同构表单 + 实时事件/计数）；
* http://localhost:8000/api/drills/{id} —— 轮询完整结果与事件流。
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

from . import __version__
from .dashboard import INDEX_HTML
from .engine import DrillEngine
from .models import DrillAccepted, DrillConfig, DrillResult, MirrorControlAccepted, MirrorResult

STATIC_DIR = Path(__file__).resolve().parent / "static"

API_DESCRIPTION = """
## 单 VLAN 虚拟网关换机断时长演练（含交换机镜像口）

本机用 **UDP 数据报承载完整样例以太网帧**，模拟：

* 探测主机 → 交换机 P0；旧/新两台路由器分别接交换机 P1/P2；
* 旧机与新机**共用虚拟 MAC** `02:00:00:00:00:01` 与虚拟 IP `192.168.10.1`；
* 演练开始时旧机已在线，交换机通过旧机基线无偿 ARP **真实学到 `VMAC → P1`**；
* 到达 `switch_at_s` 时旧机停止转发、新机接管；
* 交换机只按**实收帧源 MAC** 学习；未知单播（表项缺失/老化）向其余端口**泛洪**；
* 新机在 `garp_max` 额度内补发无偿 ARP；`lose_first_garp=true` 时首份通告
  在到达交换机前被丢弃，**丢失也占额度**；
* 恢复时长只以**切换后发出的探测**为准，按主机收到的**首个匹配应答**计算
  （`recovery_seconds_from_switch = 首个应答时刻 - 实际切换时刻`）；
* 演练结束仍无应答则 `recovered=false`，结论为“**尚未恢复**”。

### 交换机镜像口（端口镜像 / SPAN）

在 `POST /api/drills` 的请求体里用 `mirror_enabled` 打开镜像：

* `mirror_ports` 选观察端口（`p0_host` / `p1_old` / `p2_new`），
  `mirror_directions` 选 `ingress`（端口实收）/ `egress`（端口实际发出）；
* `mirror_copy_cap` 为**待发镜像副本数上限**；`mirror_full_policy` 决定队满时
  `drop_oldest` 替换最早排队的副本来保留最新现场，还是 `drop_newest` 留住早期帧；
* `mirror_start_paused=true` 让镜像从暂停状态开始，可用
  `POST /api/drills/{id}/mirror/pause` 与 `.../mirror/resume` 在运行中暂停/恢复；
* 每个被镜像的帧复制一份**完整以太网帧**，标记端口、方向和副本编号，
  经**独立的本机 UDP 隧道**送往镜像接收端；`GET /api/drills/{id}/mirror` 返回
  镜像接收端**实收的帧原文**、缺失副本编号与所用规则；
* 泛洪到两个选中端口时各复制一份（各带自己的 `copy_id`）；
* 镜像暂停或队列满时，**MAC 学习与业务转发照常**；
* 演练结束后给镜像留一段**有限的收包时间**，到期仍未实收的副本列为缺失，
  后续查询沿用这份结算结果。

### 使用方式

1. 在 `/docs` 打开 `POST /api/drills`，填写参数（或用默认值）后 **Execute**；
2. 复制返回的 `drill_id`，轮询 `GET /api/drills/{drill_id}`（或打开根页面看实时面板）；
3. 结果中包含恢复耗时、恢复探测序号、恢复前丢失探测数、GARP 实发/到达/丢失数，
   以及完整事件流、每条探测的交换机路径与全部镜像副本明细，可逐项核对。
4. 镜像专项查询：`GET /api/drills/{id}/mirror`（逐份帧原文 + 缺失编号 + 规则）。

自测脚本：`scripts/selftest.py`（覆盖正常换机、首份通告丢失、额度用尽后老化、
始终无应答；镜像泛洪复制、暂停/恢复、满队列与到期未收齐）。
"""

app = FastAPI(
    title="虚拟网关换机断时长演练台",
    version=__version__,
    description=API_DESCRIPTION,
    terms_of_service="本地演练工具，仅使用 127.0.0.1 UDP 与合成以太网帧，不接触真实网络设备。",
    # /docs 改为本地托管 Swagger UI 资源（app/static/swagger），离线环境也可打开
    docs_url=None,
    redoc_url=None,
)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

# 内存注册表：演练实例随进程存活；单次演练结束后 UDP 端点即关闭
DRILLS: dict[str, DrillEngine] = {}


@app.get("/docs", include_in_schema=False)
def custom_swagger_ui() -> HTMLResponse:
    return get_swagger_ui_html(
        openapi_url="/openapi.json",
        title="虚拟网关换机断时长演练台 · /docs",
        swagger_js_url="/static/swagger/swagger-ui-bundle.js",
        swagger_css_url="/static/swagger/swagger-ui.css",
        swagger_favicon_url="/static/swagger/favicon-32x32.png",
    )


@app.get("/health", tags=["meta"], summary="健康检查")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "vgw-switch-drill", "version": __version__}


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def console_page() -> HTMLResponse:
    return HTMLResponse(INDEX_HTML)


@app.get(
    "/api/config/defaults",
    response_model=DrillConfig,
    tags=["config"],
    summary="获取默认演练参数（与 /docs 表单默认值一致）",
)
def default_config() -> DrillConfig:
    return DrillConfig()


@app.post(
    "/api/drills",
    response_model=DrillAccepted,
    tags=["drill"],
    summary="发起一次换机演练（参数在请求体中设置）",
    status_code=201,
)
async def create_drill(cfg: DrillConfig) -> DrillAccepted:
    """创建并后台运行一次演练；立即返回 drill_id，用 GET 轮询结果。"""
    engine = DrillEngine(cfg)
    DRILLS[engine.drill_id] = engine
    engine.run_task = asyncio.create_task(engine.run())
    return DrillAccepted(
        drill_id=engine.drill_id,
        status=engine.status,
        result_url=f"/api/drills/{engine.drill_id}",
        mirror_ports=list(cfg.mirror_ports) if cfg.mirror_enabled else [],
        mirror_copy_cap=cfg.mirror_copy_cap,
    )


@app.get(
    "/api/drills",
    tags=["drill"],
    summary="列出本进程内的演练实例",
)
def list_drills() -> list[dict[str, object]]:
    return [
        {
            "drill_id": engine.drill_id,
            "status": engine.status,
            "recovered": engine.recovered,
            "message": engine._build_message(),
            "created_at": engine.created_at,
            "switch_at_s": engine.cfg.switch_at_s,
            "aging_s": engine.cfg.aging_s,
            "garp_max": engine.cfg.garp_max,
            "lose_first_garp": engine.cfg.lose_first_garp,
            "mirror_enabled": engine.cfg.mirror_enabled,
            "mirror_ports": engine.cfg.mirror_ports if engine.cfg.mirror_enabled else [],
            "mirror_paused": engine.mirror_paused,
        }
        for engine in sorted(DRILLS.values(), key=lambda e: e.created_at, reverse=True)
    ]


@app.get(
    "/api/drills/{drill_id}/mirror",
    response_model=MirrorResult,
    tags=["mirror"],
    summary="查询镜像口结果：实收帧原文、缺失副本编号、所用规则",
)
def get_mirror(drill_id: str) -> MirrorResult:
    engine = DRILLS.get(drill_id)
    if engine is None:
        raise HTTPException(status_code=404, detail=f"未知演练 ID: {drill_id}")
    if not engine.mirror_enabled:
        raise HTTPException(status_code=404, detail="该演练未启用镜像口（mirror_enabled=false）")
    return engine._mirror_result()


@app.post(
    "/api/drills/{drill_id}/mirror/pause",
    response_model=MirrorControlAccepted,
    tags=["mirror"],
    summary="运行中暂停镜像（只停镜像，业务转发与 MAC 学习照常）",
)
def pause_mirror(drill_id: str) -> MirrorControlAccepted:
    engine = DRILLS.get(drill_id)
    if engine is None:
        raise HTTPException(status_code=404, detail=f"未知演练 ID: {drill_id}")
    res = engine.pause_mirror(by="api")
    if not res["ok"]:
        raise HTTPException(status_code=409, detail=res["reason"])
    return MirrorControlAccepted(
        drill_id=drill_id, action="pause", mirror_paused=engine.mirror_paused,
        status=engine.status, note=res["reason"],
    )


@app.post(
    "/api/drills/{drill_id}/mirror/resume",
    response_model=MirrorControlAccepted,
    tags=["mirror"],
    summary="运行中恢复镜像并排空积压副本",
)
def resume_mirror(drill_id: str) -> MirrorControlAccepted:
    engine = DRILLS.get(drill_id)
    if engine is None:
        raise HTTPException(status_code=404, detail=f"未知演练 ID: {drill_id}")
    res = engine.resume_mirror(by="api")
    if not res["ok"]:
        raise HTTPException(status_code=409, detail=res["reason"])
    return MirrorControlAccepted(
        drill_id=drill_id, action="resume", mirror_paused=engine.mirror_paused,
        status=engine.status, note=res["reason"],
    )


@app.get(
    "/api/drills/{drill_id}",
    response_model=DrillResult,
    tags=["drill"],
    summary="查询演练结果、计数与完整事件流",
)
def get_drill(drill_id: str) -> DrillResult:
    engine = DRILLS.get(drill_id)
    if engine is None:
        raise HTTPException(status_code=404, detail=f"未知演练 ID: {drill_id}")
    return engine.to_result()


@app.post(
    "/api/drills/{drill_id}/cancel",
    tags=["drill"],
    summary="取消正在运行的演练",
)
async def cancel_drill(drill_id: str) -> dict[str, object]:
    engine = DRILLS.get(drill_id)
    if engine is None:
        raise HTTPException(status_code=404, detail=f"未知演练 ID: {drill_id}")
    engine.request_cancel()
    return {"drill_id": drill_id, "cancel_requested": True, "status": engine.status}
