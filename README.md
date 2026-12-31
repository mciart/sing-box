# sing-box

The universal proxy platform.

[![Packaging status](https://repology.org/badge/vertical-allrepos/sing-box.svg)](https://repology.org/project/sing-box/versions)

## Documentation

https://sing-box.sagernet.org

## 与原版 sing-box 的差异

这一支基于 v1.15.0-beta.8。运行时和原版不同的地方有协议嗅探、urltest 选择、ACME 申请时临时放行 HTTP-01 端口、resolved 服务多开与指定 DNS 出口、DNS 策略（`ipv4_only`/`ipv6_only`/`prefer_ipv4`/`prefer_ipv6`）全记录过滤、通用多 IP 监听（`listen` 支持 IP 数组），以及发布时用的编译流程。

### 协议嗅探

新增两个 TCP 探测器，都看连接的第一段数据，不看端口。

- `minecraft`：Minecraft Java 握手。包号是 `0x00`，下一状态是 `1`、`2` 或 `3`。握手里的服务器地址记成域名；Forge 附加数据只保留 `\0` 前面的主机名。
- `terraria`：泰拉瑞亚连接请求。小端长度、包号 `1`，版本字符串是 `Terraria` 加数字，例如 `Terraria279`。这个字符串记到客户端字段。

没有写 `sniffer` 列表时，默认嗅探包含这两个。单独指定时要写上名字，例如 `"sniffer": ["minecraft", "terraria"]`。路由可以用 `"protocol": "minecraft"` 或 `"protocol": "terraria"`。

### urltest

TCP、UDP 和 ICMP 共用同一次选择，只保留一个 `selected`。探测仍然是一条 HTTP 请求，不为 UDP 再测一次。结果按出站名字存一条，不再分成 TCP 和 UDP 两份。

每个出口维护一个包含成功与失败结果的统一滑动窗口（`window`，默认 `10`，旧字段 `samples` 仍兼容）。

- 判死条件：连续探测失败达到 `max_failures`（默认 `2`），或窗口内失败次数 ≥ 2 且丢包率达到 `max_loss_rate`（默认 `0.2`，即最近 10 次失败 ≥ 2 次），立即标记不可用并切换出口。设为 `max_failures: 1` 时，第一次探测失败就切换。
- 恢复防抖：被标记不可用的出口必须连续探测成功 `recovery_consecutive` 次（默认 `3`），且窗口丢包率回落到 `max_loss_rate` 以下，才重新视为健康；避免半死不活线路反复横跳。若当前使用的备用出口也挂掉，可应急切到已开始响应的恢复中出口。

`mode` 为 `auto` 或 `fallback`，默认 `auto`。

- `auto` 使用综合代价打分：`score = P50 + 2 × jitter + loss_rate × 500ms`（`jitter` 为相邻成功样本延迟差值的平均值）。另一个健康出口的综合分必须低过 `tolerance`，并且连续 `consecutive` 次（默认 `3`）成立，才切换。
- `fallback` 按 `outbounds` 的顺序当优先级，不比较快慢。当前主线触发判死条件后立刻切备线；主线满足恢复防抖条件后再切回。

被动失败快探：单次用户连接失败仍不会清掉记录或直接换出口；但当当前选中的出口在 5 秒内对 ≥ 2 个不同目标域名/IP 出现拨号失败时，会立即触发一次主动探测（受 `fast_probe_cooldown` 冷却限制，默认 `3s`），配合较长的 `interval`（如 `30s`）也能在 3–5 秒内完成故障切换。

`interrupt_exist_connections` 默认仍是 `false`。只有 `selected` 真正换成另一个出口时，才打断这个组自己拨出去的内部连接，例如 DNS。用户正在看的视频保持不断。

```json
{
  "type": "urltest",
  "tag": "urltest",
  "outbounds": ["de", "us"],
  "url": "https://cp.cloudflare.com/generate_204",
  "interval": "30s",
  "mode": "auto",
  "tolerance": 100,
  "window": 10,
  "max_loss_rate": 0.2,
  "consecutive": 3,
  "recovery_consecutive": 3,
  "max_failures": 2,
  "fast_probe_cooldown": "3s",
  "interrupt_exist_connections": false
}
```

`fallback` 把顺序写成优先级即可，例如 `"outbounds": ["de", "us"]`、`"mode": "fallback"`。

### ACME 防火墙

ACME certificate provider 增加 `open_firewall`。为 `true` 时，HTTP-01 质询开始后，在已有的 `inet`、`ip`、`ip6` filter input 链最前面插入 `tcp dport 80 accept`。端口跟着 `alternative_http_port`，没写就是 80。规则的 userdata 是 `sing-box-acme`。质询成功、失败，或这个 provider 停止时，只删这些规则。

规则通过 netlink 写进内核，不改 `/etc/nftables.conf`。断电重启后内核规则清空，端口回到配置文件里的状态。sing-box 崩溃而机器没重启时，规则会留到下次启动，启动时会先清掉带这个 userdata 的规则。不需要配置表名。

`open_firewall_only_address` 为 true 时，HTTP-01 只绑定正在签发的 IP，`ss` 看到的是该地址的 80，不是 `*:80`。防火墙规则同样只放行这个目的地址，例如 `tcp dport 80 ip daddr 203.0.113.5 accept`。同一个 provider 的其他地址等这次质询结束再绑定。标识符是域名时没有唯一目的地址，退回监听并放行所有地址，并记一条警告。

链的表名不限。没有 filter input 链时不插规则：mangle、nat、forward 或其他钩子不挡发往本机的新连接，内核默认放行。有 filter input 时，规则插在该链最前面，能压住这条链后面的 drop 和 `policy drop`。prerouting 上的 drop 不在这里处理。

不能靠另建一张优先级 `filter - 1` 的表。`accept` 只结束当前链，包还会继续进入后面的链。`policy drop` 的 filter input 优先级是 0，更早的 accept 挡不住它。

DNS-01，或 `disable_http_challenge` 为 true 时，不插规则。需要 root 或 `CAP_NET_ADMIN`。插规则失败只记日志，证书申请继续。质询过程中执行 `nft -f /etc/nftables.conf` 会 `flush table inet filter`，临时规则会被清掉。

### Resolved 服务

`resolved` 服务新增两个可选字段：`disable_dbus` 和 `dns_server`。

- `disable_dbus`：默认 `false`。设为 `true` 时不注册 D-Bus `org.freedesktop.resolve1`，只启动 UDP/TCP 监听，允许在同一个配置文件中配置多个 `resolved` 服务监听不同 IP 或端口。同一时刻仍只允许最多一个未禁用 D-Bus 的 `resolved` 服务。
- `dns_server`：指定该 `resolved` 服务使用的 DNS 服务器 `tag`。不填时走默认配置文件的 `dns.rules` 和 `dns.final`；填写后 UDP 和 TCP 查询都会优先实时读取 `/etc/hosts`，未命中再走指定的 DNS 服务器。

```json
{
  "services": [
    {
      "type": "resolved",
      "tag": "resolved-default",
      "listen": "127.0.0.53",
      "listen_port": 53
    },
    {
      "type": "resolved",
      "tag": "resolved-out-1",
      "listen": "127.0.0.53",
      "listen_port": 5301,
      "disable_dbus": true,
      "dns_server": "dns-out-1"
    },
    {
      "type": "resolved",
      "tag": "resolved-out-2",
      "listen": "127.0.0.53",
      "listen_port": 5302,
      "disable_dbus": true,
      "dns_server": "dns-out-2"
    }
  ]
}
```

配合 Linux nftables 可以做到对外同一端口（例如 `53`），按不同的 `meta mark` 分流到不同 `resolved` 服务：

```nft
table inet dns_route {
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        meta mark 0x1 udp dport 53 redirect to :5301
        meta mark 0x1 tcp dport 53 redirect to :5301
        meta mark 0x2 udp dport 53 redirect to :5302
        meta mark 0x2 tcp dport 53 redirect to :5302
    }
}
```

### DNS 策略过滤（ipv4_only / ipv6_only / prefer_ipv4 / prefer_ipv6）

DNS 策略不仅作用于 sing-box 自身拨号，也完整作用于对外/代理转发的 DNS 响应：

- **`ipv4_only` / `ipv6_only`**：直接拦截对应 `AAAA` / `A` 查询，并无条件过滤响应中的禁用地址族：
  - **`HTTPS`（Type 65）与 `SVCB`（Type 64）**：`ipv6_only` 剔除 `ipv4hint`，`ipv4_only` 剔除 `ipv6hint`，同时保留 `alpn`、`ech`、`port` 等参数；若 `mandatory` 中包含被剔除的 key 一并移除（清空时移除整项 `mandatory` 以符合 RFC 9460）。
  - **Answer / Authority / Additional（Extra）段**：一并剔除禁用地址族的 `A` 或 `AAAA` 附加记录（例如 `HTTPS`、`SVCB`、`SRV`、`MX` 响应附带的胶水记录，或 `ANY` 响应中的地址记录）。
- **`prefer_ipv4` / `prefer_ipv6`**：
  - **对 `A` / `AAAA` 查询**：当目标域名存在首选地址族记录时（例如 `prefer_ipv6` 下存在 `AAAA`，或 `prefer_ipv4` 下存在 `A`，探测复用缓存与并发去重），对非首选地址族查询返回空 `NOERROR`，使下游客户端与浏览器真正优先走首选协议；若域名为单栈（无首选地址族记录），则正常放行回退到另一地址族，不影响单栈站点访问。
  - **对 `HTTPS` / `SVCB` 与 `Answer`/`Ns`/`Extra` 段**：当同记录或目标域名存在首选地址族时，剔除非首选 hint（并清理 `mandatory`）与附加地址记录；若仅存在非首选地址族，则原样保留。
  - **对 sing-box 内部 `Lookup`**：仍按首选地址族在前、另一地址族在后排序，保留拨号回退能力。
- **DNSSEC 规范处理**：仅在响应内容实际被改写或剔除时，将 `AD` 标志置为 `false` 并移除对应记录类型的 `RRSIG`；未改动的响应保持原样。
- **缓存隔离**：DNS 缓存中保存未过滤的原始响应，每次命中缓存返回前再按当前查询策略过滤，避免不同规则间互相污染缓存。

### 多 IP 监听

所有使用通用监听配置（`ListenOptions`）的 inbound、endpoint 与 service（包括 `trojan`、`vless`、`vmess`、`http`、`socks`、`mixed`、`shadowsocks`、`hysteria2`、`openvpn`、`resolved` 等），`listen` 字段同时兼容单个 IP 字符串与 IP 数组：

```json
{
  "listen": ["192.0.2.1", "2001:db8::1"],
  "listen_port": 443
}
```

TCP 监听会将多个地址上的 listener 聚合为统一的 `net.Listener`；UDP 监听会按客户端来源记录对应的监听 socket，确保回包源 IP 与客户端连接的目标 IP 一致。省略 `listen` 或只写单个 IP 时行为与原版完全一致。

### 发布

版本号使用 `v<上游版本>-mciart-N`。`N` 从 0 开始，每发布一次加 1。当前开发分支为 `v1.14.13-mciart`（保留历史分支 `v1.14.4-mciart`、`v1.14.7-mciart`、`v1.14.9-mciart`、`v1.14.10-mciart`、`v1.14.11-mciart`、`v1.14.12-mciart`）。

- `v1.14.4-mciart-0`：Minecraft 与泰拉瑞亚探测。
- `v1.14.4-mciart-1`：在上一版上加入 TCP、UDP、ICMP 共用一次选择的 urltest。
- `v1.14.4-mciart-2`：申请 ACME 证书时，在已有的 filter input 链临时放行 HTTP-01 端口。
- `v1.14.4-mciart-3`：支持配置多个 resolved 服务（`disable_dbus`）并可选指定 `dns_server` 出口。
- `v1.14.4-mciart-4`：指定 `dns_server` 的 resolved 服务优先实时读取 `/etc/hosts`，未命中再走指定的 DNS 服务器。
- `v1.14.7-mciart-5`：同步上游 `v1.14.7`，并为 `urltest` 加入统一滑窗与丢包/抖动综合打分、恢复防抖以及被动失败触发主动快探。
- `v1.14.7-mciart-6`：增强 DNS `ipv4_only` / `ipv6_only` 策略过滤，覆盖 `HTTPS`/`SVCB` hint 与 `mandatory`、`Answer`/`Ns`/`Extra` 附加地址记录、DNSSEC `RRSIG`/`AD` 清理与缓存策略隔离。
- `v1.14.9-mciart-7`：同步上游 `v1.14.9`，并为 `prefer_ipv4` / `prefer_ipv6` 补齐代理/下游 DNS 全记录优先过滤（含单栈自动回退）。
- `v1.14.10-mciart-7`：同步上游 `v1.14.10`。
- `v1.14.10-mciart-8`：通用 `listen` 字段支持填写多个 IP（字符串或数组），TCP/UDP 全协议兼容。
- `v1.14.11-mciart-8`：同步上游 `v1.14.11`。
- `v1.14.12-mciart-8`：同步上游 `v1.14.12`。
- `v1.14.13-mciart-8`：同步上游 `v1.14.13`。
- `v1.15.0-beta.8-mciart-8`（Pre-release）：同步上游 `v1.15.0-beta.8`（含 SSTP、NetBird、新 Go TUN 协议栈及通用多 IP 监听）。

打上 `v*` 标签后，`.github/workflows/release.yml` 交叉编译 sing-box 本体并发布到 GitHub Releases。编译标签使用 `release/DEFAULT_BUILD_TAGS_OTHERS`，关闭 CGO，不包含 naive outbound。程序里的版本号取自标签名。

## License

```
Copyright (C) 2022 by nekohasekai <contact-sagernet@sekai.icu>

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program. If not, see <http://www.gnu.org/licenses/>.

In addition, no derivative work may use the name or imply association
with this application without prior consent.
```