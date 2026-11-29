# -*- coding: utf-8 -*-
"""
离散事件网络仿真引擎（纯标准库）。

建模对象：
  - Packet : 分组（五元组 + 控制报文标志 + DF/MTU/TTL）
  - Link   : 双向链路（每方向独立 MTU、延迟、逐包计数）
  - Node   : 节点基类（Host/Router 公共能力）
  - Host   : 主机（应用层 socket/QUIC 连接、源址选择、PTB 记录）
  - Router : 路由器（按 AF 的 FIB、流钉住表、NAT conntrack、rp_filter、
             TTL、MTU 检出并生成 ICMP/ICMPv6 PTB）
  - Sim    : 事件堆与全局时钟
"""
import heapq
from dataclasses import dataclass, field
from typing import Optional

# 协议号（取与 Linux 约定一致的数值，仅用于显示）
PROTO_TCP = 6
PROTO_UDP = 17
PROTO_QUIC = 17          # QUIC 承载于 UDP
ICMPv4 = 1
ICMPv6 = 58

# ICMP / ICMPv6 类型
ICMP4_PTB = 3            # Destination Unreachable, code 4 = frag needed
ICMP6_PACKET_TOO_BIG = 2


def af_of(addr: str) -> int:
    return 6 if ":" in addr else 4


def flow_key(pkt) -> tuple:
    return (pkt.af, pkt.proto, pkt.src, pkt.sport, pkt.dst, pkt.dport)


def rev_key(pkt) -> tuple:
    return (pkt.af, pkt.proto, pkt.dst, pkt.dport, pkt.src, pkt.sport)


@dataclass
class Packet:
    af: int
    proto: int
    src: str
    dst: str
    sport: int = 0
    dport: int = 0
    payload: int = 0
    ttl: int = 64
    df: bool = False
    is_control: bool = False
    icmp_type: Optional[int] = None
    icmp_code: int = 0
    mtu: Optional[int] = None
    cid: Optional[int] = None          # QUIC Connection ID
    seq: int = 0
    first_hop: Optional[str] = None    # 入链路记录用
    path: list = field(default_factory=list)
    meta: dict = field(default_factory=dict)

    @property
    def size(self) -> int:
        l3 = 40 if self.af == 6 else 20
        l4 = 0 if self.is_control else (8 if self.proto in (PROTO_TCP, PROTO_UDP) else 0)
        return l3 + l4 + self.payload

    def summary(self) -> str:
        if self.is_control:
            name = "ICMPv6-PTB" if self.af == 6 else "ICMP-FragNeeded"
            return f"{name}(mtu={self.mtu}) {self.src}->{self.dst}"
        pr = {PROTO_TCP: "TCP", PROTO_UDP: "UDP/QUIC"}.get(self.proto, str(self.proto))
        cid = f" cid={self.cid}" if self.cid is not None else ""
        return (f"{pr} {self.src}:{self.sport} -> {self.dst}:{self.dport} "
                f"len={self.size}{' DF' if self.df else ''}{cid} seq={self.seq}")


class Link:
    """双向点到点链路；两个方向可分别设置 MTU。"""

    def __init__(self, sim, name, a, b, mtu=9000, delay=1.0, mtu_rev=None):
        self.sim = sim
        self.name = name
        self.a, self.b = a, b
        self.mtu_ab = mtu
        self.mtu_ba = mtu if mtu_rev is None else mtu_rev
        self.delay = delay
        self.up = True
        self.pkts_ab = 0
        self.pkts_ba = 0
        a.ifaces.append(self)
        b.ifaces.append(self)

    def peer(self, node):
        return self.b if node is self.a else self.a

    def ingress_iface(self, receiver):
        """receiver 收到包时，包从哪个接口名进入。"""
        return f"{receiver.name}<-{self.name}"

    def mtu_towards(self, sender) -> int:
        return self.mtu_ab if sender is self.a else self.mtu_ba

    def deliver(self, pkt, sender):
        if not self.up:
            sender.log(f"链路 {self.name} 已断开，丢弃 {pkt.summary()}")
            return
        if sender is self.a:
            self.pkts_ab += 1
        else:
            self.pkts_ba += 1
        self.sim.schedule(self.delay, self.peer(sender).ingress, pkt, self)

    def counters(self):
        return f"{self.name}[a->b={self.pkts_ab} b->a={self.pkts_ba}]"


class Node:
    def __init__(self, sim, name):
        self.sim = sim
        self.name = name
        self.ifaces: list[Link] = []
        self.addrs: dict[int, list[str]] = {4: [], 6: []}
        self.events: list[str] = []

    def log(self, msg):
        line = f"t={self.sim.now:6.1f} {self.name:>8}: {msg}"
        self.sim.trace.append(line)
        self.events.append(line)

    def owns_addr(self, addr):
        return addr in self.addrs[af_of(addr)]

    def ingress(self, pkt, link):
        pkt.path.append(self.name)
        if pkt.ttl <= 1 and not pkt.is_control:
            self.log(f"TTL 到期丢弃 {pkt.summary()}")
            return
        pkt.ttl -= 1
        if self.owns_addr(pkt.dst):
            self.local_deliver(pkt, link)
        else:
            self.forward(pkt, link)

    def local_deliver(self, pkt, link):
        raise NotImplementedError

    def forward(self, pkt, link):
        raise NotImplementedError

    def send_out(self, pkt, link):
        self.log(f"发出 {pkt.summary()} 经 {link.name}")
        link.deliver(pkt, self)


class Sim:
    def __init__(self):
        self.now = 0.0
        self.q = []
        self.seq = 0
        self.nodes = {}
        self.links = {}
        self.trace: list[str] = []

    def add_node(self, node):
        self.nodes[node.name] = node
        return node

    def add_link(self, link):
        self.links[link.name] = link
        return link

    def schedule(self, delay, fn, *args):
        heapq.heappush(self.q, (self.now + delay, self.seq, fn, args))
        self.seq += 1

    def run(self, until=1000.0, quiet=True):
        while self.q:
            t, _, fn, args = heapq.heappop(self.q)
            if t > until:
                heapq.heappush(self.q, (t, self.seq, fn, args))
                self.seq += 1
                break
            self.now = t
            fn(*args)

    def path_of(self, pkt):
        return " -> ".join(pkt.path)


class Host(Node):
    """带最小传输/应用语义的主机：TCP 式 socket 与 QUIC 式连接。"""

    def __init__(self, sim, name):
        super().__init__(sim, name)
        self.sockets = {}          # (proto, sport, daddr, dport) -> 应用流记录
        self.quic = {}             # cid -> 连接状态
        self.routes = []           # [(prefix, link, metric)]
        self.ptb = []              # 收到的 PTB 控制报文
        self.server_replies = 0
        self._port = 40000

    def add_addr(self, addr):
        self.addrs[af_of(addr)].append(addr)

    def add_route(self, af, prefix=None, iface_name=None, metric=100):
        # 兼容两种调用：add_route(prefix, iface[, metric]) 或
        #              add_route(af, prefix, iface[, metric])
        if isinstance(af, str):
            prefix, iface_name, metric = af, prefix, iface_name if iface_name is not None else 100
        self.routes.append((prefix, iface_name, metric))

    def _iface(self, name):
        for lk in self.ifaces:
            if lk.name == name:
                return lk
        raise KeyError(name)

    def _route(self, dst):
        import ipaddress
        best = None
        best_plen = -1
        for prefix, iface, metric in self.routes:
            net = ipaddress.ip_network(prefix, strict=False)
            if ipaddress.ip_address(dst) in net:
                if net.prefixlen > best_plen or (
                        net.prefixlen == best_plen and metric < best[2]):
                    best, best_plen = (prefix, iface, metric), net.prefixlen
        if best is None:
            return self.ifaces[0] if self.ifaces else None
        return self._iface(best[1])

    def src_select(self, dst, prefer_new=False):
        af = af_of(dst)
        cands = self.addrs[af]
        if prefer_new and len(cands) > 1:
            return cands[-1]
        return cands[0]

    # ---- 应用 API ----
    def open_tcp(self, dst, dport, label, prefer_new=False):
        sport = self._port
        self._port += 1
        src = self.src_select(dst, prefer_new)
        rec = {"label": label, "proto": PROTO_TCP, "sport": sport,
               "dst": dst, "dport": dport, "src": src, "req": 0, "rsp": 0,
               "status": "ESTABLISHED", "dead": False}
        self.sockets[(PROTO_TCP, sport, dst, dport)] = rec
        return rec

    def open_quic(self, dst, dport, label, prefer_new=False):
        cid = 1000 + len(self.quic)
        src = self.src_select(dst, prefer_new)
        sport = self._port
        self._port += 1
        con = {"label": label, "cid": cid, "sport": sport, "dst": dst,
               "dport": dport, "src": src, "req": 0, "rsp": 0,
               "status": "ESTABLISHED", "migrated": False}
        self.quic[cid] = con
        return con

    def tcp_request(self, rec, size=100, df=False):
        if rec["dead"]:
            self.log(f"[{rec['label']}] socket 已死，无法在原连接上发送（只能重连）")
            return None
        rec["req"] += 1
        pkt = Packet(4 if "." in rec["dst"] else 6, PROTO_TCP,
                     rec["src"], rec["dst"], rec["sport"], rec["dport"],
                     payload=size, df=df, seq=rec["req"])
        pkt.meta["label"] = rec["label"]
        self.log(f"[{rec['label']}] 发送请求 {pkt.summary()}")
        self._originate(pkt)
        return pkt

    def quic_request(self, con, size=100, df=False, note=""):
        con["req"] += 1
        pkt = Packet(6, PROTO_QUIC, con["src"], con["dst"], con["sport"],
                     con["dport"], payload=size, df=df, cid=con["cid"],
                     seq=con["req"])
        pkt.meta["label"] = con["label"] + note
        self.log(f"[{con['label']}{note}] 发送 {pkt.summary()}")
        self._originate(pkt)
        return pkt

    def quic_migrate(self, con, new_src):
        """QUIC 连接迁移：CID 不变，五元组变化（地址变化型传输）。"""
        old = con["src"]
        con["src"] = new_src
        con["migrated"] = True
        self.log(f"[{con['label']}] 连接迁移 CID={con['cid']} 源址 {old} -> {new_src}（CID 保持）")

    def tcp_reconnect(self, old_rec, prefer_new=False):
        """TCP 只能重连：新 socket、新端口、（可能）新源址。"""
        self.log(f"[{old_rec['label']}] 应用层重连（旧 socket 已失效，必须新建）")
        return self.open_tcp(old_rec["dst"], old_rec["dport"],
                             old_rec["label"] + "(重连)", prefer_new=prefer_new)

    def _originate(self, pkt):
        pkt.path.append(self.name)
        link = self._route(pkt.dst)
        if link is None:
            self.log(f"无路由，丢弃 {pkt.summary()}")
            return
        self.send_out(pkt, link)

    def forward(self, pkt, link):
        out = self._route(pkt.dst)
        if out is None:
            self.log(f"无路由丢弃 {pkt.summary()}")
            return
        self.log(f"转发 {pkt.summary()} 经 {out.name}")
        out.deliver(pkt, self)

    def local_deliver(self, pkt, link):
        if pkt.is_control:
            self.ptb.append((self.sim.now, pkt))
            self.log(f"收到控制报文 {pkt.summary()}（入接口 {link.name}，"
                     f"路径 {'/'.join(pkt.path)}）→ 记录路径 MTU={pkt.mtu}")
            return
        key = (pkt.proto, pkt.dport, pkt.src, pkt.sport)
        rec = self.sockets.get(key)
        # QUIC：按 CID 归属本端连接，且必须是应答方向（dport 为本端 sport）
        con = None
        if pkt.cid is not None:
            cand = self.quic.get(pkt.cid)
            if cand and cand["sport"] == pkt.dport and cand["dst"] == pkt.src:
                con = cand
        who = rec if rec else con
        if who is None:
            # 服务端侧：无本地 socket 记录，按无状态应答处理（仅对请求方向应答一次）
            if pkt.meta.get("is_reply"):
                self.log(f"无主应答包，丢弃 {pkt.summary()}")
                return
            self.server_replies += 1
            self.log(f"[服务端] 收到 {pkt.summary()}（入路径 {'/'.join(pkt.path)}）→ 应答")
            reply = Packet(pkt.af, pkt.proto, pkt.dst, pkt.src, pkt.dport, pkt.sport,
                           payload=40, cid=pkt.cid, seq=pkt.seq)
            reply.meta["label"] = "服务端响应"
            reply.meta["is_reply"] = True
            reply.path.append(self.name)
            out = self._route(reply.dst)
            self.send_out(reply, out)
            return
        who["rsp"] += 1
        who["last_reply_path"] = list(pkt.path)
        self.log(f"[{who['label']}] 收到响应 seq={pkt.seq}（回程路径 {'/'.join(pkt.path)}）")
        # 客户端是请求发起方：响应到此为止，不再应答（避免回环）


class Router(Node):
    """
    路由器：
      fib[af] : [(prefix, iface, metric)]  最长前缀 + metric 选路
      pins    : 流钉住表（按规范化五元组钉到出接口，带寿命）
      conntrack: 旧出口 NAT 表
      rpf[af] : 'strict' | 'loose' | 'off'
    """

    def __init__(self, sim, name, nat=False):
        super().__init__(sim, name)
        self.fib = {4: [], 6: []}
        self.pins = {}
        self.conntrack = {}
        self.rpf = {4: "loose", 6: "loose"}
        self.nat = nat
        self.public_v4 = None
        self._nat_port = 50000

    # ---- 控制面 ----
    def add_addr(self, addr):
        self.addrs[af_of(addr)].append(addr)

    def add_route(self, af, prefix, iface_name, metric=100):
        self.fib[af].append({"prefix": prefix, "iface": iface_name, "metric": metric})
        self.fib[af].sort(key=lambda r: (-len(r["prefix"].split("/")[0].split(".")[0])
                                         if af == 4 else -len(r["prefix"]), r["metric"]))

    def del_route(self, af, prefix):
        before = len(self.fib[af])
        self.fib[af] = [r for r in self.fib[af] if r["prefix"] != prefix]
        return len(self.fib[af]) != before

    def set_rpf(self, af, mode):
        self.rpf[af] = mode
        self.log(f"设置 rp_filter(af{af})={mode}")

    def flush_pins(self):
        self.pins.clear()
        self.conntrack.clear()

    def age(self, ttl=50.0):
        now = self.sim.now
        self.pins = {k: v for k, v in self.pins.items() if now - v["since"] < ttl}
        self.conntrack = {k: v for k, v in self.conntrack.items()
                          if now - v["since"] < ttl}

    # ---- 数据面 ----
    def _iface(self, name):
        for lk in self.ifaces:
            if lk.name == name:
                return lk
        raise KeyError(name)

    def _match(self, af, addr):
        import ipaddress
        best = None
        best_plen = -1
        for r in self.fib[af]:
            net = ipaddress.ip_network(r["prefix"], strict=False)
            if ipaddress.ip_address(addr) in net:
                if net.prefixlen > best_plen or (
                        net.prefixlen == best_plen and r["metric"] < best["metric"]):
                    best, best_plen = r, net.prefixlen
        return best

    def ingress(self, pkt, link):
        pkt.path.append(self.name)
        if pkt.is_control:
            # 控制报文也走转发，但不参与流钉住/NAT；仍受 rp_filter 约束
            self._rpf_check(pkt, link)
            if pkt.meta.get("rpf_dropped"):
                return
            self.forward(pkt, link, control=True)
            return
        if pkt.ttl <= 1:
            self.log(f"TTL 到期丢弃 {pkt.summary()}")
            return
        pkt.ttl -= 1
        if self.owns_addr(pkt.dst):
            self.local_deliver(pkt, link)
            return
        # 反向 NAT（回包先还原，再做 uRPF 与查表）。
        # 回包五元组 == conntrack 后 NAT 五元组的反向，这里以 post-key 直接索引。
        if self.nat and pkt.proto in (PROTO_TCP, PROTO_UDP):
            ct = self.conntrack.get(flow_key(pkt))
            if ct is None:
                # 退一步：按 (pub,pub_port) 匹配，兼容不同方向的入包
                ct = next((c for c in self.conntrack.values()
                           if pkt.dst == c["pub"] and pkt.dport == c["pub_port"]), None)
            if ct:
                pkt.meta["is_reply"] = True
                self.log(f"NAT 还原 {pkt.dst}:{pkt.dport} -> {ct['orig_src']}:{ct['orig_sport']}")
                pkt.dst, pkt.dport = ct["orig_src"], ct["orig_sport"]
        if not self._rpf_check(pkt, link):
            return
        self.forward(pkt, link)

    def _rpf_check(self, pkt, link):
        mode = self.rpf[pkt.af]
        if mode == "off":
            return True
        rev = self._match(pkt.af, pkt.src)
        if rev is None:
            pkt.meta["rpf_dropped"] = True
            self.log(f"uRPF({mode}) 丢弃：无源址路由 {pkt.summary()} 入接口 {link.name}")
            return False
        if mode == "strict" and rev["iface"] != link.name:
            pkt.meta["rpf_dropped"] = True
            self.log(f"uRPF(strict) 丢弃：{pkt.src} 的反向路由指向 {rev['iface']}，"
                     f"实际从 {link.name} 进入（非对称路径）")
            return False
        return True

    def forward(self, pkt, link, control=False):
        route = self._match(pkt.af, pkt.dst)
        if route is None:
            self.log(f"无路由丢弃 {pkt.summary()}")
            return
        out_name = route["iface"]
        is_reply = pkt.meta.get("is_reply", False)
        # 仅对请求方向（非应答、非控制）做流钉住；回包按 FIB 正常转发
        if not control and not is_reply and pkt.proto in (PROTO_TCP, PROTO_UDP):
            key = flow_key(pkt)
            pin = self.pins.get(key)
            if pin is None:
                self.pins[key] = {"iface": out_name, "since": self.sim.now,
                                  "label": pkt.meta.get("label", "")}
                self.log(f"新流钉住 {pkt.meta.get('label','')} {pkt.src}:{pkt.sport} "
                         f"-> 出接口 {out_name}")
            else:
                out_name = pin["iface"]
        out = self._iface(out_name)
        # 正向 NAT（仅旧出口上联方向、且为新的向外请求；应答包绝不做正向 NAT）
        if (self.nat and not control and not is_reply and pkt.proto in (PROTO_TCP, PROTO_UDP)
                and out.name == "PE_OLD-INT"):
            ct = next((c for c in self.conntrack.values()
                       if (c["orig_src"], c["orig_sport"], c["orig_dst"], c["orig_dport"])
                       == (pkt.src, pkt.sport, pkt.dst, pkt.dport)), None)
            if ct is None:
                ct = {"pub": self.public_v4, "pub_port": self._nat_port,
                      "orig_src": pkt.src, "orig_sport": pkt.sport,
                      "orig_dst": pkt.dst, "orig_dport": pkt.dport,
                      "since": self.sim.now}
                self._nat_port += 1
                post_key = (pkt.af, pkt.proto, self.public_v4, ct["pub_port"],
                            pkt.dst, pkt.dport)
                self.conntrack[post_key] = ct
                self.log(f"NAT 转换 {pkt.src}:{pkt.sport} -> {self.public_v4}:{ct['pub_port']}")
            pkt.src, pkt.sport = self.public_v4, ct["pub_port"]
        # MTU 检查：DF 且超限 → 生成 PTB
        mtu = out.mtu_towards(self)
        if pkt.size > mtu:
            if pkt.df or pkt.af == 6:
                self.log(f"MTU 超限：{pkt.summary()} len={pkt.size} > {out.name} MTU={mtu}，"
                         f"生成 {'ICMPv6' if pkt.af == 6 else 'ICMP'} Packet-Too-Big")
                self._send_ptb(pkt, link, mtu)
                return
        self.log(f"转发 {pkt.summary()} 经 {out.name}")
        out.deliver(pkt, self)

    def _send_ptb(self, pkt, ingress_link, mtu):
        # PTB 发回给原始发送者，沿反向路由逐跳回去
        ctrl = Packet(pkt.af, ICMPv6 if pkt.af == 6 else ICMPv4,
                      src=self._addr_for(pkt.af, ingress_link), dst=pkt.src,
                      is_control=True,
                      icmp_type=ICMP6_PACKET_TOO_BIG if pkt.af == 6 else ICMP4_PTB,
                      mtu=mtu, payload=32)
        ctrl.meta["label"] = "PTB 控制报文"
        ctrl.path.append(self.name)
        back = self._match(pkt.af, pkt.src)
        if back is None:
            self.log("PTB 无反向路由，丢弃控制报文")
            return
        self.log(f"控制报文出发：{ctrl.summary()} 经 {back['iface']}")
        self._iface(back["iface"]).deliver(ctrl, self)

    def _addr_for(self, af, link):
        # 优先选用与入链路同名约定的地址，退回首地址
        token = link.name.split("-")[0]
        for addr in self.addrs[af]:
            if token in link.name:
                return addr
        return self.addrs[af][0]

    def local_deliver(self, pkt, link):
        self.log(f"（本机地址）收到 {pkt.summary()}")

    # ---- 视图查询 ----
    def view(self):
        lines = [f"== 路由视图 {self.name} =="]
        for af in (4, 6):
            for r in self.fib[af]:
                lines.append(f"  v{af} {r['prefix']:<24} dev {r['iface']:<12} metric {r['metric']}")
        if self.pins:
            lines.append("  流钉住表:")
            for k, v in self.pins.items():
                lines.append(f"    {v['label']:<16} {k[2]}:{k[3]} -> {k[4]} dev {v['iface']}")
        if self.conntrack:
            lines.append("  NAT conntrack:")
            for k, v in self.conntrack.items():
                lines.append(f"    {v['orig_src']}:{v['orig_sport']} <-> "
                             f"{v['pub']}:{v['pub_port']} (since t={v['since']:.0f})")
        return "\n".join(lines)

    def active_pins(self):
        return len(self.pins)

    def active_nat(self):
        return len(self.conntrack)
