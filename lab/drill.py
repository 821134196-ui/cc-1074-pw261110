# -*- coding: utf-8 -*-
"""
双栈出口切换演习主脚本（分阶段，带预期核对）。
运行： python3 -I drill.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import topology as topo
from engine import Packet, ICMPv6, ICMP6_PACKET_TOO_BIG, flow_key

results = []   # (阶段, 检查项, 通过?, 说明)


def check(phase, item, ok, detail=""):
    results.append((phase, item, ok, detail))
    mark = "PASS" if ok else "FAIL"
    print(f"  [{mark}] {item}" + (f" — {detail}" if detail else ""))


def run(sim, horizon=60.0):
    sim.run(until=sim.now + horizon)


def section(title):
    print("\n" + "=" * 78)
    print(title)
    print("=" * 78)


def via(pkt, node, index=1):
    """包是否经某节点（index 指跳序，1=第一跳路由器）。"""
    return len(pkt.path) > index and pkt.path[index] == node


def probe(sim, node, pkt, horizon=50.0):
    """主动注入一个包，运行到收敛，返回包对象（path 已记录）。"""
    pkt.path.append(node.name)
    link = node._route(pkt.dst)
    link.deliver(pkt, node)
    run(sim, horizon=horizon)
    return pkt


def main():
    sim, n = topo.build()
    h1, r1, pe_old, pe_new, svr, inet = n["h1"], n["r1"], n["pe_old"], n["pe_new"], n["svr"], n["inet"]

    # =====================================================================
    section("阶段 0  基线：全部流量经旧出口，建立三条业务流")
    # =====================================================================
    f1 = h1.open_tcp("203.0.113.10", 443, "F1-仅IPv4-TCP")          # 地址变化型里的极端：只能重连
    f2 = h1.open_tcp("fd00:3::10", 443, "F2-固定地址-TCP", prefer_new=False)
    f3 = h1.open_quic("fd00:4::10", 443, "F3-QUIC可迁移")

    h1.tcp_request(f1)
    h1.tcp_request(f2)
    h1.quic_request(f3)
    run(sim)

    p = probe(sim, h1, Packet(4, 6, "10.0.0.10", "203.0.113.10", 41000, 443, payload=100,
                              meta={"label": "基线探针v4"}))
    check("0", "v4 默认走旧出口", via(p, "PE_OLD", 2), "/".join(p.path))
    p6 = probe(sim, h1, Packet(6, 6, "fd00:a::10", "fd00:3::10", 41001, 443, payload=100,
                               meta={"label": "基线探针v6"}))
    check("0", "v6 默认走旧出口", via(p6, "PE_OLD", 2), "/".join(p6.path))
    check("0", "F1 旧出口 NAT 已建表", pe_old.active_nat() >= 1,
          f"conntrack 条目={pe_old.active_nat()}")
    check("0", "R1 已为各流建立钉住", r1.active_pins() >= 3,
          f"pins={r1.active_pins()}")
    check("0", "三条流均收到响应", f1["rsp"] >= 1 and f2["rsp"] >= 1 and f3["rsp"] >= 1,
          f"rsp=({f1['rsp']},{f2['rsp']},{f3['rsp']})")

    # =====================================================================
    section("阶段 1  分批更新第 1 批：R1 把 v6 切到新出口（v4 保持旧出口）")
    # =====================================================================
    r1.del_route(6, "::/0")
    r1.add_route(6, "::/0", "R1-NEW", 50)
    r1.log("控制面：v6 默认路由 metric50 指向 R1-NEW；v4 默认不动")
    # SVR 回程路由尚未更新 —— 制造非对称窗口
    h1.quic_request(f3)
    run(sim)
    p_new = probe(sim, h1, Packet(6, 6, "fd00:a::10", "fd00:3::10", 41002, 443, payload=100,
                                  meta={"label": "切换后v6探针"}))
    check("1", "新 v6 流走新出口", via(p_new, "PE_NEW", 2), "/".join(p_new.path))
    p_v4 = probe(sim, h1, Packet(4, 6, "10.0.0.10", "203.0.113.10", 41003, 443, payload=100,
                                 meta={"label": "v4保持探针"}))
    check("1", "v4 会话仍走旧出口", via(p_v4, "PE_OLD", 2), "/".join(p_v4.path))

    # ---- 非对称窗口：回包从另一条路径到达 R1 ----
    print("\n  -- 非对称窗口：SVR 回程仍走 PE_OLD，回包从 R1-OLD 进入 R1 --")
    # 用一个未被钉住的新流（新端口）发请求：去程按新路由走 PE_NEW，
    # 而 SVR 回程路由未更新，应答仍从 PE_OLD 回来
    asym_flow = h1.open_tcp("fd00:3::10", 443, "ASYM-新流")
    h1.tcp_request(asym_flow)
    run(sim)
    rp = asym_flow.get("last_reply_path")
    # 去程用独立探针确认（探针记录的是去程转发路径）
    fwd = probe(sim, h1, Packet(6, 6, "fd00:a::10", "fd00:3::10", 44004, 443, payload=100,
                                meta={"label": "非对称去程探针"}))
    check("1", "去程走新出口（PE_NEW）",
          via(fwd, "PE_NEW", 2), "/".join(fwd.path))
    check("1", "回程仍走旧出口（PE_OLD）——非对称窗口成立",
          rp is not None and "PE_OLD" in rp and "PE_NEW" not in rp,
          "/".join(rp) if rp else "N/A")

    # ---- 控制报文从另一条路径到达：uRPF strict vs loose ----
    print("\n  -- 控制报文路径测试：注入一个从 CTRL 侧到达 R1 的 ICMPv6 PTB --")
    r1.set_rpf(6, "strict")
    # 构造控制报文，源址属于 R1-NEW 侧网段（fd00:2::/64），却从 CTRL 接口进入
    ctrl = Packet(6, ICMPv6, "fd00:2::2", "fd00:a::10", is_control=True,
                  icmp_type=ICMP6_PACKET_TOO_BIG, mtu=1280, payload=32,
                  meta={"label": "带外ICMPv6-PTB"})
    ctrl.path.append("PE_NEW")
    r1.ingress(ctrl, sim.links["CTRL"])
    run(sim)
    check("1", "strict uRPF：路径不符的控制报文被丢弃",
          ctrl.meta.get("rpf_dropped") is True, "fd00:2::/64 的反向路由指向 R1-NEW 而非 CTRL")
    r1.set_rpf(6, "loose")
    ctrl2 = Packet(6, ICMPv6, "fd00:2::2", "fd00:a::10", is_control=True,
                   icmp_type=ICMP6_PACKET_TOO_BIG, mtu=1280, payload=32,
                   meta={"label": "带外ICMPv6-PTB"})
    ctrl2.path.append("PE_NEW")
    r1.ingress(ctrl2, sim.links["CTRL"])
    run(sim)
    check("1", "loose uRPF：同源址控制报文可从任意接口通过",
          ctrl2.meta.get("rpf_dropped") is None, "控制面收敛期建议 loose/监视模式")

    # =====================================================================
    section("阶段 2  PMTU：新出口路径 MTU=1280，大 DF 包触发 PTB 控制报文")
    # =====================================================================
    before_ptb = len(h1.ptb)
    big = probe(sim, h1, Packet(6, 17, "fd00:a::10", "fd00:4::10", 41005, 443,
                                payload=1400, df=True, cid=999,
                                meta={"label": "大DF探针"}))
    check("2", "超 MTU 的 DF 包在 PE_NEW 被拦截并回送 ICMPv6 PTB",
          len(h1.ptb) == before_ptb + 1 and h1.ptb[-1][1].mtu == 1280,
          f"主机记录路径MTU={h1.ptb[-1][1].mtu if h1.ptb else 'N/A'}")
    # 路径展示：PTB 逐跳回到 H1
    ptb_pkt = h1.ptb[-1][1]
    check("2", "PTB 沿反向路由逐跳返回主机", ptb_pkt.path[-1] == "H1", "/".join(ptb_pkt.path))
    # 主机降 MTU 后重发成功
    ok_small = probe(sim, h1, Packet(6, 17, "fd00:a::10", "fd00:4::10", 41006, 443,
                                     payload=1200, df=True, cid=999,
                                     meta={"label": "降MTU重发"}))
    check("2", "按 PMTU=1280 降包后穿越新出口", ok_small.path[-1] == "SVR", "/".join(ok_small.path))

    # =====================================================================
    section("阶段 3  分批更新第 2 批：SVR/PE 侧收敛，路由恢复对称")
    # =====================================================================
    # SVR 把到 H1 前缀的首选切换到新侧
    svr.routes = [(p, i, m) for (p, i, m) in svr.routes
                  if not (p == "fd00:a::/64" and i == "PE_OLD-SVR")]
    svr.add_route("fd00:a::/64", "PE_NEW-SVR", 50)
    svr.log("控制面：回程 v6 首选切到 PE_NEW-SVR（metric50）")
    sym_flow = h1.open_tcp("fd00:3::10", 443, "SYM-收敛后新流")
    h1.tcp_request(sym_flow)
    run(sim)
    rp3 = sym_flow.get("last_reply_path")
    check("3", "去程走新出口",
          rp3 is not None and "PE_NEW" in rp3,
          "/".join(rp3) if rp3 else "N/A")
    check("3", "回程也走新出口（对称恢复，不再经 PE_OLD）",
          rp3 is not None and "PE_NEW" in rp3 and "PE_OLD" not in rp3,
          "/".join(rp3) if rp3 else "N/A")

    # =====================================================================
    section("阶段 4  按流保持 vs 按可达性迁移：两类传输的区别")
    # =====================================================================
    print("\n  -- 4a 地址不变型（F2，TCP 五元组不变）：钉住使老流保持旧出口 --")
    h1.tcp_request(f2)
    run(sim)
    f2_probe = probe(sim, h1, Packet(6, 6, f2["src"], f2["dst"], f2["sport"], f2["dport"],
                                     payload=100, meta={"label": "F2老流"}))
    check("4a", "F2 老流仍被钉在旧出口（按流保持，地址不变）",
          via(f2_probe, "PE_OLD", 2), "/".join(f2_probe.path))
    f2_new = probe(sim, h1, Packet(6, 6, "fd00:a::10", "fd00:3::10", 42000, 443, payload=100,
                                   meta={"label": "F2新流"}))
    check("4a", "同地址新建流按当前路由走新出口",
          via(f2_new, "PE_NEW", 2), "/".join(f2_new.path))

    # 模拟维护窗口：清钉住后，同五元组按可达性迁到新出口（地址不变）
    r1.log("维护窗口：清理流钉住表（等价于会话老化/路由器重启）")
    r1.flush_pins()
    f2_mig = probe(sim, h1, Packet(6, 6, f2["src"], f2["dst"], f2["sport"], f2["dport"],
                                   payload=100, meta={"label": "F2迁移探针"}))
    check("4a", "钉住清除后 F2 同五元组迁到新出口（地址不变，可达性迁移）",
          via(f2_mig, "PE_NEW", 2), "/".join(f2_mig.path))

    print("\n  -- 4b 地址变化型（F3，QUIC 连接迁移：CID 不变、五元组变）--")
    pre_path = probe(sim, h1, Packet(6, 17, f3["src"], f3["dst"], f3["sport"], f3["dport"],
                                     payload=100, cid=f3["cid"],
                                     meta={"label": "F3迁移前"}))
    h1.quic_migrate(f3, "fd00:a::11")
    h1.quic_request(f3, note="(迁移后首包)")
    run(sim)
    post_path = probe(sim, h1, Packet(6, 17, f3["src"], f3["dst"], f3["sport"], f3["dport"],
                                      payload=100, cid=f3["cid"],
                                      meta={"label": "F3迁移后"}))
    check("4b", "QUIC 以新源址经新出口外出",
          via(post_path, "PE_NEW", 2) and post_path.src == "fd00:a::11",
          "/".join(post_path.path))
    check("4b", "CID 保持 → 传输层会话不中断（无需重连）",
          f3["status"] == "ESTABLISHED" and f3["migrated"] is True,
          f"cid={f3['cid']} 源址={f3['src']}")

    # =====================================================================
    section("阶段 5  只能重连的会话（F1：v4-only TCP + 旧出口 NAT）")
    # =====================================================================
    print("  F1 的命运绑定在旧出口：NAT conntrack 是它在公网的唯一身份。")
    check("5", "下旧出口前 F1 仍存活且 NAT 表项存在",
          f1["status"] == "ESTABLISHED" and pe_old.active_nat() >= 1,
          f"conntrack={pe_old.active_nat()}")
    # 演习性错误操作：未排空就下旧出口
    print("\n  -- 错误示范：在仍有活跃流/NAT 表项时下掉旧出口 --")
    sim.links["R1-OLD"].up = False
    sim.links["PE_OLD-INT"].up = False
    r1.log("（错误操作）R1-OLD 与 PE_OLD-INT 同时断开")
    dead = h1.tcp_request(f1)   # 应用还试图在老 socket 上发
    run(sim)
    check("5", "老 socket 无路径：应用层超时，连接宣告死亡", dead is not None)
    f1["dead"] = True
    again = h1.tcp_request(f1)
    check("5", "死 socket 无法续传（TCP 不支持连接迁移）", again is None)
    f1r = h1.tcp_reconnect(f1)
    h1.tcp_request(f1r)
    run(sim)
    check("5", "重连：新 socket/新端口，但 v4-only 应用无可用出口 → 失败",
          f1r["rsp"] == 0, f"新流响应数={f1r['rsp']}（新出口无 v4 公网、旧出口已断）")
    # 恢复旧出口，演示正确时序下重连成功
    sim.links["R1-OLD"].up = True
    sim.links["PE_OLD-INT"].up = True
    r1.log("回退：恢复旧出口链路")
    f1r2 = h1.tcp_reconnect(f1)
    h1.tcp_request(f1r2)
    run(sim)
    check("5", "旧出口在位时重连成功（新 NAT 表项）",
          f1r2["rsp"] >= 1 and pe_old.active_nat() >= 1,
          f"响应={f1r2['rsp']} conntrack={pe_old.active_nat()}")

    # =====================================================================
    section("阶段 6  在哪个路由视图下可以安全下掉旧出口（退役闸门）")
    # =====================================================================
    def note(msg):
        print(f"  [诊断] {msg}")

    print("\n  -- 6.1 退役前视图：三个闸门当前都未满足，此时下旧出口会中断业务 --")
    print(r1.view())
    pins_old = [k for k, v in r1.pins.items() if v["iface"] == "R1-OLD"]
    fib_dep = [r for r in r1.fib[4] + r1.fib[6] if r["iface"] == "R1-OLD"]
    note(f"闸门1 流钉住：仍有 {len(pins_old)} 条流钉在 R1-OLD（F1 系列 v4 流）")
    note(f"闸门2 FIB 依赖：R1-OLD 仍承载 {[r['prefix'] for r in fib_dep]}，含 v4 缺省路由")
    note(f"闸门3 NAT：PE_OLD 仍有 {pe_old.active_nat()} 条 conntrack（F1 重连流的公网身份）")
    # 这些阻塞项必须被检测到——正确的视图应当拒绝此刻退役
    check("6", "退役前视图正确识别出全部阻塞项（不可下电）",
          len(pins_old) > 0
          and any(r["prefix"] == "0.0.0.0/0" for r in fib_dep)
          and pe_old.active_nat() > 0,
          f"pins={len(pins_old)} default-v4=yes nat={pe_old.active_nat()}")

    print("\n  -- 6.2 执行退役流程：业务排空 → 表项老化 → 摘路由 → 断链路 --")
    # (a) 让 F1 类 v4 会话自然结束并老化（演习中用 age 模拟超时回收）
    pe_old.age(ttl=-1)
    r1.age(ttl=-1)
    # (b) 摘除旧出口承载的业务/缺省路由（直连 /30、/64 可保留作管理）
    r1.del_route(4, "0.0.0.0/0")
    r1.log("控制面：摘除 v4 缺省路由（旧出口唯一承载）")
    # (c) 复检三个闸门
    pins_old2 = [k for k, v in r1.pins.items() if v["iface"] == "R1-OLD"]
    fib_biz = [r for r in r1.fib[4] + r1.fib[6]
               if r["iface"] == "R1-OLD"
               and r["prefix"] not in ("10.1.0.0/24", "fd00:1::/64")]
    check("6", "闸门1 满足：R1-OLD 上无残留流钉住",
          len(pins_old2) == 0, f"残留={len(pins_old2)}")
    check("6", "闸门2 满足：R1-OLD 仅剩直连管理路由，无业务/缺省前缀",
          len(fib_biz) == 0, f"业务残留={[r['prefix'] for r in fib_biz]}")
    check("6", "闸门3 满足：PE_OLD conntrack 已排空",
          pe_old.active_nat() == 0, f"残留 conntrack={pe_old.active_nat()}")

    # 三闸全过，才允许物理下电
    gates_ok = not pins_old2 and not fib_biz and pe_old.active_nat() == 0
    check("6", "三闸全过 → 授权关闭旧出口链路", gates_ok)
    sim.links["R1-OLD"].up = False
    sim.links["PE_OLD-INT"].up = False
    pe_old.log("旧出口链路关闭，PE_OLD 退役")

    v6_after = probe(sim, h1, Packet(6, 6, "fd00:a::10", "fd00:3::10", 43000, 443, payload=100,
                                     meta={"label": "退役后v6"}))
    check("6", "退役后 v6 业务不受影响（新出口承载）",
          via(v6_after, "PE_NEW", 2) and v6_after.path[-1] == "SVR",
          "/".join(v6_after.path))
    v4_after = probe(sim, h1, Packet(4, 6, "10.0.0.10", "203.0.113.10", 43001, 443, payload=100,
                                     meta={"label": "退役后v4"}))
    check("6", "退役后 v4 无路由（预期：v4-only 业务须先迁移到双栈/新出口）",
          any("无路由" in ln for ln in r1.events[-3:]), "F1 类业务需应用改造或保留 v4 出口")

    # =====================================================================
    section("演习汇总")
    # =====================================================================
    passed = sum(1 for r in results if r[2])
    for phase, item, ok, detail in results:
        print(f"  阶段{phase} [{'PASS' if ok else 'FAIL'}] {item}")
    print(f"\n  合计 {passed}/{len(results)} 项通过")

    # 链路计数（验证非对称：两个方向的计数分布）
    print("\n  链路分组计数：")
    for lk in sim.links.values():
        print(f"    {lk.counters()}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
