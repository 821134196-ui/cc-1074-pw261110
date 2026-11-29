# -*- coding: utf-8 -*-
"""
双栈出口切换演练拓扑（隔离本地网络，全部地址保留在文档/测试网段）：

                         +------------------+
                         |       INET       |  203.0.113.10 (公网服务)
                         |  (v4 only host)  |
                         +--------+---------+
                                  | PE_OLD-INT (v4, NAT 出口, MTU1500)
  +--------+   ACCESS   +---------+----------+  R1-OLD   +----------------+
  |   H1   |------------|         R1         |-----------|     PE_OLD     |
  | 双栈   |  MTU1500   |  虚拟路由器(分批   |           | 旧出口/NAT/v4+v6|
  +--------+            |   更新的那台)     |           +-------+--------+
 10.0.0.10              |  uRPF/流钉住      |                   | PE_OLD-SVR
 fd00:a::10             +----+--------+-----+                   | MTU1500
 fd00:a::11(新源址)          |R1-NEW  |CTRL                      |
                             |        |(控制面带外)        +------+-----+
                      +------+--------+------+             |            |
                      |        PE_NEW        |-------------+    SVR     |
                      | 新出口 (v6 为主,无NAT)| PE_NEW-SVR  | 双栈双归属  |
                      +----------------------+  MTU1280    +------------+
  SVR: fd00:3::10(旧侧) fd00:4::10(新侧) 10.3.0.10(v4 旧侧)
"""
from engine import Sim, Link, Host, Router


def af_of(prefix):
    return 6 if ":" in prefix else 4


def build():
    sim = Sim()
    h1 = sim.add_node(Host(sim, "H1"))
    r1 = sim.add_node(Router(sim, "R1"))
    pe_old = sim.add_node(Router(sim, "PE_OLD", nat=True))
    pe_new = sim.add_node(Router(sim, "PE_NEW"))
    svr = sim.add_node(Host(sim, "SVR"))
    inet = sim.add_node(Host(sim, "INET"))

    # ---- 链路（PE_NEW-SVR 设 1280，制造路径 MTU 差异）----
    sim.add_link(Link(sim, "ACCESS", h1, r1, mtu=1500))
    sim.add_link(Link(sim, "R1-OLD", r1, pe_old, mtu=1500))
    sim.add_link(Link(sim, "R1-NEW", r1, pe_new, mtu=1500))
    sim.add_link(Link(sim, "CTRL", r1, pe_new, mtu=1500))
    sim.add_link(Link(sim, "PE_OLD-SVR", pe_old, svr, mtu=1500))
    sim.add_link(Link(sim, "PE_NEW-SVR", pe_new, svr, mtu=1280))
    sim.add_link(Link(sim, "PE_OLD-INT", pe_old, inet, mtu=1500))

    # ---- 地址 ----
    h1.add_addr("10.0.0.10")
    h1.add_addr("fd00:a::10")
    h1.add_addr("fd00:a::11")           # 新源址（QUIC 迁移用）

    for af, addr in [(4, "10.0.0.1"), (6, "fd00:a::1")]:
        r1.add_addr(addr)
    r1.add_addr("10.1.0.1");  r1.add_addr("fd00:1::1")
    r1.add_addr("10.2.0.1");  r1.add_addr("fd00:2::1")
    r1.add_addr("10.9.0.1");  r1.add_addr("fd00:9::1")

    pe_old.add_addr("10.1.0.2");  pe_old.add_addr("fd00:1::2")
    pe_old.add_addr("10.3.0.1");  pe_old.add_addr("fd00:3::1")
    pe_old.add_addr("198.51.100.1")
    pe_old.public_v4 = "198.51.100.10"     # NAT 池地址

    pe_new.add_addr("10.2.0.2");  pe_new.add_addr("fd00:2::2")
    pe_new.add_addr("10.9.0.2");  pe_new.add_addr("fd00:9::2")
    pe_new.add_addr("fd00:4::1")

    svr.add_addr("10.3.0.10")
    svr.add_addr("fd00:3::10")    # 旧侧服务地址
    svr.add_addr("fd00:4::10")    # 新侧服务地址

    inet.add_addr("203.0.113.10")
    inet.add_route("0.0.0.0/0", "PE_OLD-INT")

    # ---- 直连网段（uRPF 反向校验与直连转发依赖）----
    connected = {
        "ACCESS":      (r1, ["10.0.0.0/24", "fd00:a::/64"]),
        "R1-OLD":      (None, ["10.1.0.0/24", "fd00:1::/64"]),
        "R1-NEW":      (None, ["10.2.0.0/24", "fd00:2::/64"]),
        "CTRL":        (None, ["10.9.0.0/24", "fd00:9::/64"]),
        "PE_OLD-SVR":  (None, ["10.3.0.0/24", "fd00:3::/64"]),
        "PE_NEW-SVR":  (None, ["fd00:4::/64"]),
        "PE_OLD-INT":  (None, ["198.51.100.0/24", "203.0.113.0/24"]),
    }
    link_ends = {
        "R1-OLD": (r1, pe_old), "R1-NEW": (r1, pe_new), "CTRL": (r1, pe_new),
        "PE_OLD-SVR": (pe_old, svr), "PE_NEW-SVR": (pe_new, svr),
        "PE_OLD-INT": (pe_old, inet),
    }
    for lname, (_, prefixes) in connected.items():
        if lname == "ACCESS":
            for pfx in prefixes:
                r1.add_route(af_of(pfx), pfx, "ACCESS", 10)
            continue
        for pfx in prefixes:
            for end in link_ends[lname]:
                end.add_route(af_of(pfx), pfx, lname, 10)

    # ---- H1：默认网关 R1 ----
    h1.add_route("0.0.0.0/0", "ACCESS")
    h1.add_route("::/0", "ACCESS")

    # ---- R1 基线：v4/v6 默认都走旧出口 ----
    r1.add_route(4, "0.0.0.0/0", "R1-OLD", 100)
    r1.add_route(6, "::/0", "R1-OLD", 100)
    # 控制面带外网的明细路由（演习后期启用，已在直连段加入 fd00:9::/64 / 10.9.0.0/24）

    # ---- PE_OLD（NAT 出口）----
    pe_old.add_route(4, "10.0.0.0/8", "R1-OLD", 100)
    pe_old.add_route(4, "0.0.0.0/0", "PE_OLD-INT", 50)
    pe_old.add_route(6, "fd00:a::/64", "R1-OLD", 100)
    pe_old.add_route(6, "fd00::/8", "R1-OLD", 200)
    pe_old.add_route(6, "fd00:3::/64", "PE_OLD-SVR", 100)
    pe_old.add_route(6, "fd00:4::/64", "PE_OLD-SVR", 100)

    # ---- PE_NEW（新出口，v6 为主，无 v4 公网）----
    pe_new.add_route(4, "10.0.0.0/8", "R1-NEW", 100)
    pe_new.add_route(6, "fd00:a::/64", "R1-NEW", 100)
    pe_new.add_route(6, "fd00::/8", "R1-NEW", 200)
    pe_new.add_route(6, "fd00:3::/64", "PE_NEW-SVR", 100)
    pe_new.add_route(6, "fd00:4::/64", "PE_NEW-SVR", 100)

    # ---- SVR：回程最初只认旧侧（非对称窗口的根源）----
    svr.add_route(6, "fd00:a::/64", "PE_OLD-SVR", 100)
    svr.add_route(4, "10.0.0.0/8", "PE_OLD-SVR", 100)
    svr.add_route(6, "fd00:a::/64", "PE_NEW-SVR", 200)  # 先以高 metric 预埋
    svr.add_route(4, "0.0.0.0/0", "PE_OLD-SVR", 100)

    # uRPF 默认 loose（Linux 常见运营态），strict 段落演习中临时切换
    for r in (r1, pe_old, pe_new):
        r.set_rpf(4, "loose")
        r.set_rpf(6, "loose")

    return sim, dict(h1=h1, r1=r1, pe_old=pe_old, pe_new=pe_new, svr=svr, inet=inet)
