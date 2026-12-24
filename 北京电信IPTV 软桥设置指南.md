# 北京电信IPTV 软桥设置指南

本文整理自 `192.168.5.1`（Nokia XG-040G-TF / PonWrt / OpenWrt）上已经稳定运行的北京电信 IPTV 软桥配置，说明当前手工配置、等价 `luci-app-iptv` 配置方式、防火墙规则及验证排障方法。

> 文中涉及的 PPPoE 账号密码、LOID、PON SN、WireGuard 密钥等敏感信息均已脱敏，实际部署时请替换为现场参数。

## 1. 场景与网络拓扑

单个 PON 口同时承载上网和 IPTV：

- 上网：`pon0.41`（VLAN 41）用于 PPPoE WAN。
- IPTV 业务：`pon0.45`（VLAN 45）承载 DHCP、鉴权、EPG、HTTP、点播以及 IGMP 上下行。
- IPTV 组播：`pon0.3501`（VLAN 3501）只承载 IPv4 组播下行。
- 机顶盒口：`lan4` 以 untagged 方式加入 `br-iptv`。
- Trunk/子接口口：`lan2` 继续留在 `br-lan` 提供普通 LAN；另建 `lan2.45` 加入 `br-iptv`，向接在 `lan2` 下的 Armbian/软路由透传 VLAN 45 IPTV 流量。
- 普通 LAN：`br-lan` 只保留 `lan1`、`lan2`、`lan3`。

```text
光纤
  |
 pon0
  ├── pon0.41 (VLAN 41) ──> pppoe-wan / 上网
  ├── pon0.45 (VLAN 45) ──┐
  └── pon0.3501 (VLAN 3501)┼──> br-iptv
                           │      ├── lan4 (untagged，机顶盒)
                           │      └── lan2.45 (VLAN 45 tagged，Armbian)
                           │
 lan2 ─────────────────────┴──> br-lan (untagged，普通 LAN)
 lan1 / lan3 ──────────────────> br-lan
```

## 2. 关键参数

| 项目 | 取值 | 说明 |
| --- | --- | --- |
| 上联设备 | `pon0` | PON 口 |
| 上网 VLAN | `41` | `pon0.41`，PPPoE |
| 业务 VLAN | `45` | `pon0.45`，双向业务与 IGMP |
| 组播 VLAN | `3501` | `pon0.3501`，只下行 IPv4 组播，关闭 MAC 学习 |
| 网桥 | `br-iptv` | `stp=0`、`igmp_snooping=0` |
| IPTV 接口 | `iptv` | `br-iptv`，`proto=none`、`auto=1`、`delegate=0` |
| 机顶盒口 | `lan4` | untagged 加入 `br-iptv`，从 `br-lan` 移出 |
| 透传口 | `lan2:45` | `lan2` 留在 `br-lan`，`lan2.45` 加入 `br-iptv` |
| 组播放行范围 | `224.0.0.0/4` | 仅 IPv4 组播下行到 LAN 口 |
| 防火墙挂载 | `/etc/iptv.nft` | firewall4 `include`，`ruleset-append` |

## 3. 当前 5.1 手工配置

5.1 当前没有安装 `luci-app-iptv`，IPTV 相关配置直接写在 `/etc/config/network`、`/etc/iptv.nft` 和 `/etc/config/firewall` 中。

### 3.1 网络配置 `/etc/config/network`

```uci
config device
	option name 'br-lan'
	option type 'bridge'
	list ports 'lan1'
	list ports 'lan2'
	list ports 'lan3'

config interface 'lan'
	option device 'br-lan'
	option proto 'static'
	option ip6assign '60'
	list ipaddr '192.168.5.1/24'
	option ip6class 'wan_6'

config interface 'wan'
	option device 'pon0.41'
	option proto 'pppoe'
	option username '<北京电信PPPoE账号>'
	option password '<北京电信PPPoE密码>'
	option norelease '1'

config device 'wan_vlan41'
	option name 'pon0.41'
	option type '8021q'
	option ifname 'pon0'
	option vid '41'

config device 'iptv_p45'
	option name 'pon0.45'
	option type '8021q'
	option ifname 'pon0'
	option vid '45'

config device 'iptv_l45'
	option name 'lan2.45'
	option type '8021q'
	option ifname 'lan2'
	option vid '45'

config device 'iptv_p3501'
	option name 'pon0.3501'
	option type '8021q'
	option ifname 'pon0'
	option vid '3501'
	option learning '0'

config device 'iptv_br'
	option name 'br-iptv'
	option type 'bridge'
	list ports 'pon0.45'
	list ports 'pon0.3501'
	list ports 'lan2.45'
	list ports 'lan4'
	option stp '0'
	option igmp_snooping '0'

config interface 'iptv'
	option device 'br-iptv'
	option proto 'none'
	option auto '1'
	option delegate '0'
```

要点：

- `lan4` 已从 `br-lan` 的 `ports` 中移除，只存在于 `br-iptv`。
- `lan2` 仍在 `br-lan`，同时通过 `lan2.45` 接入 `br-iptv`；这是同一物理口同时承载普通 LAN 和 IPTV VLAN 的关键。
- `pon0.3501` 必须设置 `learning '0'`，避免从组播 VLAN 学习源 MAC 并污染桥转发表。
- `br-iptv` 关闭 STP 和 IGMP snooping，组播转发范围完全交由 nft 规则控制。

### 3.2 nftables 规则 `/etc/iptv.nft`

```nft
table bridge iptv
flush table bridge iptv

table bridge iptv {
	chain iptv_forward {
		# 业务 VLAN：机顶盒口(lan4) 与 Armbian 口(lan2.45) 双向放行（DHCP/EPG/HTTP/IGMP）
		iifname { "lan4", "lan2.45" } oifname "pon0.45" counter accept
		iifname "pon0.45" oifname { "lan4", "lan2.45" } counter accept

		# 组播 VLAN：只允许 IPv4 组播下行到两个口
		iifname "pon0.3501" oifname { "lan4", "lan2.45" } \
			ether type ip ip daddr 224.0.0.0/4 counter accept

		# 两个 VLAN 之间禁止互串
		iifname "pon0.45" oifname "pon0.3501" counter drop
		iifname "pon0.3501" oifname "pon0.45" counter drop

		# 兜底：其余（泛洪、未知单播、ARP 污染、lan↔lan）全部丢弃
		counter drop
	}

	chain forward {
		type filter hook forward priority filter; policy accept;
		meta ibrname "br-iptv" jump iptv_forward
	}
}
```

规则说明：

| 规则 | 作用 |
| --- | --- |
| `{lan4, lan2.45}` ↔ `pon0.45` accept | 业务 VLAN 双向放行，承载 DHCP、鉴权、EPG、HTTP、点播和 IGMP |
| `pon0.3501` → `{lan4, lan2.45}` daddr `224.0.0.0/4` accept | 组播 VLAN 只允许 IPv4 组播下行 |
| `pon0.45` ↔ `pon0.3501` drop | 业务 VLAN 与组播 VLAN 严格隔离，防止互串 |
| 兜底 `drop` | 丢弃 LAN 口之间的互访、未知单播、ARP 污染和其他桥转发流量 |
| `meta ibrname "br-iptv" jump iptv_forward` | 只对 `br-iptv` 网桥应用过滤规则 |

> `table bridge iptv` + `flush table bridge iptv` 的组合用于保证 firewall4 多次 reload 时规则幂等重建。

### 3.3 防火墙 include `/etc/config/firewall`

```uci
config include 'iptv_include'
	option type 'nftables'
	option path '/etc/iptv.nft'
	option position 'ruleset-append'
	option enabled '1'
```

### 3.4 升级保留 `/etc/sysupgrade.conf`

将手工维护的规则文件加入 sysupgrade 保留列表：

```text
/etc/iptv.nft
```

### 3.5 手工配置生效与验证

```sh
# 校验 nft 语法
nft -c -f /etc/iptv.nft

# 提交并重载防火墙和网络
uci commit network
uci commit firewall
/etc/init.d/firewall reload
ubus call network reload
```

查看结果：

```sh
ip -br link
bridge link
bridge vlan show
nft list table bridge iptv
```

预期：

- `br-lan` 成员：`lan1`、`lan2`、`lan3`
- `br-iptv` 成员：`lan4`、`lan2.45`、`pon0.45`、`pon0.3501`
- `lan2.45` 处于 forwarding，`pon0.3501` 的 `learning` 为关闭
- `nft list table bridge iptv` 能正常输出规则和计数器

## 4. 使用 `luci-app-iptv` 配置（等价方案）

仓库中的 `luci-app-iptv` 已支持多 LAN 口和每口可选 VLAN，可完全通过 LuCI 界面生成与 5.1 等价的功能。

在全新配置环境下，进入 LuCI「网络 → IPTV」并按如下填写：

| LuCI 字段 | 配置值 |
| --- | --- |
| Enable | 开启 |
| IPTV LAN ports | `lan4`、`lan2:45` |
| Uplink device | `pon0` |
| Service VLAN | `45` |
| Multicast VLAN | `3501` |
| IGMP upstream VLAN | 留空（默认走业务 VLAN），或填 `45` |

说明：

- `lan4`：untagged 独立机顶盒口，应用时会从 `br-lan` 移出。
- `lan2:45`：在 `lan2` 上创建 VLAN 45 子接口 `lan2.45`，父端口 `lan2` 继续留在 `br-lan`。
- 组播 VLAN 会自动设置 `learning='0'`。
- IGMP 留空时默认走业务 VLAN，与 5.1 当前配置一致。
- `luci-app-iptv` 生成的设备名与手工配置不同，但二层和 nft 语义等价：

| 手工配置 | `luci-app-iptv` 生成 |
| --- | --- |
| `pon0.45` | `ct-iptv-svc` |
| `pon0.3501` | `ct-iptv-mc` |
| `lan2.45` | `lan2.45` |
| 防火墙 include `iptv_include` | 防火墙 include `luci_iptv` |

注意：`luci-app-iptv` 只按全新配置管理自己的 `luci_iptv*` 配置段，不负责接管已有手工 `iptv_*` 配置。启用前应确保设备上没有旧的手工 IPTV 配置，避免同名 `br-iptv` 冲突。

## 5. 流量路径说明

### 5.1 业务流（VLAN 45）

1. 机顶盒从 `lan4` 发送 untagged 报文，进入 `br-iptv`。
2. nft 规则允许 `lan4` → `pon0.45`，`pon0.45` 打上 VLAN 45 标签上送到 OLT。
3. OLT 返回的 VLAN 45 报文从 `pon0.45` 进入，剥掉 VLAN 标签后在 `br-iptv` 内转发给 `lan4` 或 `lan2.45`。
4. `lan2.45` 在出口重新打上 VLAN 45 标签，供 `lan2` 下的 Armbian 使用。

### 5.2 组播流（VLAN 3501）

1. OLT 将组播 VLAN 3501 报文从 `pon0.3501` 送入 `br-iptv`。
2. `pon0.3501` 关闭 MAC 学习，避免组播源 MAC 污染网桥 FDB。
3. nft 只允许目的地址为 `224.0.0.0/4` 的 IPv4 组播发往 `lan4` 和 `lan2.45`。
4. IGMP Join/Leave 查询仍走业务 VLAN 45，由其双向放行规则承载。

## 6. 排障检查项

| 现象 | 检查重点 |
| --- | --- |
| 机顶盒获取不到 IP 或鉴权失败 | 检查 `pon0.45` 是否存在、业务 VLAN 45 是否与运营商一致、`lan4` 是否在 `br-iptv` 中、nft 业务规则计数器是否增长 |
| 直播黑屏/组播不通 | 检查 `pon0.3501` 是否 up、`learning=0`、nft 规则是否只放行 `224.0.0.0/4`、IGMP 是否走业务 VLAN 45 |
| `lan2` 下普通设备断网 | 确认 `lan2` 仍在 `br-lan`，只有 `lan2.45` 在 `br-iptv`；不要把 `lan2` 本身从 `br-lan` 移除 |
| IPTV 与普通 LAN 互访异常 | 这是预期行为，兜底 `drop` 会丢弃 `br-iptv` 内的未知转发和 LAN 口互访 |
| 防火墙 reload 后规则丢失或重复 | 确认 `/etc/iptv.nft` 开头保留 `table bridge iptv` 与 `flush table bridge iptv`，`firewall.iptv_include` 为 `enabled=1` |
| 升级后手工规则消失 | 确认 `/etc/sysupgrade.conf` 中包含 `/etc/iptv.nft` |

常用诊断命令：

```sh
# 查看网桥成员和端口状态
bridge link

# 查看 nft 规则及计数器
nft list table bridge iptv

# 只看 iptv 相关日志
logread -e iptv

# 抓取业务 VLAN 和组播 VLAN 报文
tcpdump -i pon0.45 -n
tcpdump -i pon0.3501 -n
```

## 7. 安全与维护注意事项

- 本文档已对 PPPoE 账号密码、LOID、PON SN、WireGuard 密钥等敏感信息做脱敏处理，请勿将真实凭据提交到公共仓库。
- `/etc/iptv.nft` 每次修改后先执行 `nft -c -f /etc/iptv.nft` 校验，再重载防火墙。
- 手工配置方式下需要将 `/etc/iptv.nft` 加入 `/etc/sysupgrade.conf`；使用 `luci-app-iptv` 时规则文件在开机阶段重新生成，无需手工保留。
- 不要同时启用 5.1 手工 `iptv_*` 配置和 `luci-app-iptv`，两者会创建同名 `br-iptv` 网桥并产生冲突。
- 组播 VLAN 只允许下行 IPv4 组播，不要放开其他流量，避免 IPTV VLAN 与普通 LAN 互相污染。
