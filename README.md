# OpenWrt PON userspace

| Package / 软件包 | Version / 版本 | Purpose / 用途 |
| --- | --- | --- |
| `airoha-pond` | 0.3.0 | OMCI and OAM protocol agent / OMCI 与 OAM 协议代理 |
| `airoha-ponctl` | 0.2.0 | Line configuration and status / 线路配置与状态 |
| `airoha-pon-debug` | 0.1.0 | Capture and diagnostics / 抓包与诊断 |
| `luci-app-pon` | 0.1.0 | PON interface and board identity editor / PON 界面与板级身份编辑 |
| `luci-app-iptv` | 0.1.0 | IPTV bridge configuration / IPTV 桥接配置 |

Board identity layout: [IDENTITY.md](IDENTITY.md).

## GPON additions / GPON 新增内容

- **GPON line mode in LuCI and documentation / LuCI 与文档支持 GPON 模式**
  - `luci-app-pon` now exposes `gpon` in the line-mode selector and shows the
    serial-number and Registration-ID fields for it.
  - LuCI 线路模式新增 `gpon`，并为 GPON 显示 SN 与 Registration-ID 配置项。
- **GPON PLOAM password configuration / GPON PLOAM 密码配置**
  - `/etc/config/pon` adds `option ploam_password`, applied by
    `/etc/init.d/pon` to
    `/sys/class/net/<pon>/xpon/ploam_password`.
  - The kernel driver accepts up to ten ASCII bytes or 20 hex digits and sends
    the password three times when the OLT sends `Request_Password`.
  - LuCI exposes the setting under the GPON line mode.
  - 新增 `ploam_password` 配置，由初始化脚本写入内核 sysfs；驱动在 OLT
    请求密码时连发 3 次。
- **OMCI agent selection / OMCI 代理选择**
  - `airoha-pond` documents and tests that `gpon` uses the OMCI agent, the
    same path as the GPON-family OMCI modes.
  - `airoha-pond` 明确 `gpon` 使用 OMCI 代理，并增加对应测试。
- **Mode documentation / 模式文档**
  - The daemon README now lists `gpon` and the GPON PLOAM password option.
  - 守护进程 README 已补充 `gpon` 与 PLOAM 密码说明。

The GPON kernel driver marks its implementation as complete and awaiting
hardware/line testing; these userspace changes provide the matching line-mode,
identity, and PLOAM-password configuration.

GPON 内核驱动已标记为“已完成、待测试”；本仓库提供配套的线路模式、身份和
PLOAM 密码配置。
