"""虚拟网关换机断时长单 VLAN 演练台（含交换机端口镜像口）。

模块划分：
- ``app.frames``  样例以太网帧（Ethernet II / IPv4 / ICMP / ARP）的手工编解码，
                  以及镜像副本的隧道封装（标记头 + 完整帧）编解码；
- ``app.models``  FastAPI 请求/响应模型与参数校验（含镜像观察端口/方向/副本上限）；
- ``app.engine``  单 VLAN 虚拟网络、UDP 帧隧道、交换机 MAC 学习/老化/泛洪、
                  探测与无偿 ARP 时间线、恢复度量；镜像副本入队/暂停/恢复/排空/收包/结算；
- ``app.main``    FastAPI 路由、/docs 接口与内置控制台页面。
"""

__version__ = "1.0.0"
