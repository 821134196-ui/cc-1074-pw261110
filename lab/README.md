# 双栈出口切换演习（隔离本地网络模型）

在无 root、无 netns/iproute2 的受限环境里，用纯 Python 标准库实现的**离散事件网络仿真器**，
高保真演练「旧出口承载存量 IPv4 会话、新出口承接 IPv6」的双栈出口切换。仿真器逐跳转发、
按地址族独立查表，并复刻了 Linux 路由器的关键数据面/控制面语义。

## 文件

| 文件 | 作用 |
|---|---|
| `engine.py` | 仿真引擎：Packet/Link/Host/Router/Sim。含 FIB 最长前缀选路、流钉住、NAT conntrack、uRPF、TTL、PMTU/PTB |
| `topology.py` | 演习拓扑与地址/路由装配（全部使用 RFC5737/ RFC3849 文档保留地址）|
| `drill.py` | 分阶段演习主脚本，34 项带预期的自动核对，退出码反映成败 |

运行：

```bash
python3 -I drill.py          # -I 隔离模式，不加载当前目录第三方模块
```

## 拓扑

```
H1(双栈) --ACCESS-- R1(分批更新的虚拟路由器) --R1-OLD--> PE_OLD(NAT,旧出口) --PE_OLD-INT--> INET(v4公网)
                          |                          \--PE_OLD-SVR--> SVR(双归属)
                          +--R1-NEW--> PE_NEW(新出口) ----PE_NEW-SVR(MTU1280)--/
                          +--CTRL-----> PE_NEW(带外控制面)
```

- 旧出口 PE_OLD：v4+v6，对 v4 做源 NAT（conntrack 是 v4-only 会话的公网身份）。
- 新出口 PE_NEW：以 v6 为主、无 v4 公网、无 NAT；到 SVR 链路 MTU=1280，制造 PMTU 差异。
- SVR 双归属，回程路由可独立切换，用于制造和收敛「非对称窗口」。

## 仿真语义 ↔ 真实 Linux 对应

| 仿真器概念 | 真实系统对应 |
|---|---|
| `Router.fib[af]` 最长前缀 + metric | `ip route` 每地址族独立路由表、前缀长度优先再比 metric |
| `Router.pins` 流钉住 | conntrack/ECMP hash/策略路由对已建立五元组保持出接口（flow pinning）|
| `Router.conntrack` + 反向还原 | nf_conntrack NAT 表项，回包按后 NAT 五元组反向翻译 |
| `_rpf_check` strict/loose | `net.ipv4.conf.*.rp_filter` 与 IPv6 uRPF；strict 在非对称路径丢包 |
| DF/超限 → `_send_ptb` | ICMP Frag Needed (type3/code4) 与 ICMPv6 Packet Too Big (type2)，PMTUD |
| `Host.quic` CID 不变改源址 | QUIC 连接迁移（connection migration）|
| `Host.tcp_reconnect` 新 socket/端口 | TCP 无连接迁移，中断后只能应用层重连 |
| `Router.flush_pins/age` | 会话老化、conntrack 超时回收或路由器重启后按 FIB 重新选路 |

## 六个阶段与结论

0. **基线**：v4/v6 默认都走旧出口；建立 F1(v4-only TCP)、F2(固定地址 TCP)、F3(QUIC) 三条流，
   验证流钉住与 NAT 建表。
1. **第 1 批更新（仅 R1）**：v6 默认路由切到新出口、v4 不动。新 v6 流走 PE_NEW，但 SVR 回程
   未更新 → **非对称窗口**（去 PE_NEW、回 PE_OLD）。同时演示控制报文从带外 CTRL 路径到达时，
   strict uRPF 丢弃、loose uRPF 放行——收敛期应保持 loose/监视模式。
2. **PMTU**：1400 字节 DF 包在 PE_NEW(MTU1280) 触发 ICMPv6 PTB，逐跳回到 H1，主机按 1280 降包后通过。
3. **第 2 批更新（SVR 侧）**：回程 metric 切换，路由恢复对称，去/回都走新出口。
4. **两类传输的区别**：
   - **地址不变型 F2**：只要流钉住表在，同五元组老流保持旧出口（按流保持）；清表/老化后，
     同一五元组按当前可达性迁到新出口（地址不变，迁移对传输层透明）。
   - **地址变化型 F3（QUIC）**：源址变化即五元组变化，但 CID 保持，连接迁移后会话不中断、无需重连。
5. **只能重连的会话 F1**：v4-only TCP 的身份绑死在 PE_OLD 的 conntrack 上。错误地提前下旧出口 →
   老 socket 超时死亡、死 socket 无法续传；新出口无 v4 公网，重连也失败。旧出口在位时重连才成功。
6. **安全退役的路由视图（三闸门）**：仅当 R1 视图同时满足
   ① R1-OLD 无残留流钉住、② FIB 中旧接口仅剩直连管理路由（无缺省/业务前缀）、
   ③ PE_OLD conntrack 排空，才授权摘路由→断链路。退役后 v6 业务无损；v4-only 业务必须先完成
   双栈改造或保留 v4 出口，否则无路由——这正是 F1 类负载不能随出口硬切的根本原因。

## 关键工程要点

- **回包可能先走旧出口**：非对称窗口内，回包从 R1-OLD 进入 R1。strict uRPF 会误杀，收敛期用 loose。
- **控制报文可能走另一条路径**：PTB 等 ICMP/ICMPv6 不与数据流同路径，uRPF 与 ACL 需放行控制报文。
- **按流保持 vs 按可达性迁移**的分界是「流钉住/conntrack 表项是否仍在」，与地址是否变化正交：
  地址不变可在表项老化后透明迁移；地址变化则依赖传输层是否支持连接迁移（QUIC 可以、TCP 不行）。
- **下旧出口的判断依据是路由视图里的表项状态，不是物理链路是否空闲。**
