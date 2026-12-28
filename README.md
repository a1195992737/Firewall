# vps-stealth-init

适用于 **Debian 12/13** 和 **Ubuntu 22.04/24.04** 的新购 VPS 隐身加固与一键初始化中文交互面板，防止干净 IP 因开放端口暴露被全网扫描器探测和标记。

## 一键启动交互式菜单

在任意 Debian / Ubuntu VPS 上直接执行即可启动中文交互面板：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/a1195992737/Firewall/main/vps-init.sh)
```

或者安装到本地方便随时输入 `vps-init` 调出菜单：

```bash
curl -fsSL https://raw.githubusercontent.com/a1195992737/Firewall/main/vps-init.sh -o /usr/local/bin/vps-init
chmod +x /usr/local/bin/vps-init
vps-init
```

---

## 菜单功能一览

启动后顶部自动展示实时状态面板（系统、本机 IP、当前 SSH 来源 IP、SSH 端口、BBR/FQ、ZRAM、防火墙状态、已静默拦截包数、固定白名单、ASN 白名单以及是否检测到外部脚本残留脏表）：

1. **一键全新 VPS 初始化**：交互确认 SSH 端口（默认 `55555`）、ZRAM 大小（默认 `1G`）、BBR+FQ、固定白名单 IP 与可选 ASN 白名单（一路回车即可用默认值）。
2. **防火墙管理**：
   - 修改固定白名单 IP（全端口 + Ping，自动保留现有 ASN，自动附带当前 `$SSH_CLIENT` 防锁死）
   - 设置 / 刷新 ASN 白名单（自动从 RIPEstat 拉取最新 BGP 前缀并聚合 IPv4/IPv6，支持限定端口如 `35222`，自动保留现有固定 IP）
   - 清空 ASN 白名单
   - 一键清理第三方脚本（如 `sing-box` 一键脚本）生成的 `iptables-nft` 脏表并重载
   - 查看完整 `nftables` 规则与实时拦截计数
3. **修改 SSH 端口**（自动 `sshd -t` 校验并备份原配置，兼容 `ssh.service` / `ssh.socket`）
4. **开启 / 调整 ZRAM 交换空间**（`zramctl --find` 动态热创建，优选 `zstd` 回退 `lz4`，支持重复执行与重启）
5. **开启 TCP BBR + FQ**（自动持久化）
6. **系统全量状态验收**
7. **重启 VPS**
8. **检查并更新脚本**：从 GitHub Raw 拉取最新版，自动做 `bash -n` 语法校验与 SHA256 比对，更新后原地无缝重载（更新源地址会自动记住在 `/etc/vps-stealth-init.conf`，也可在脚本顶部修改 `DEFAULT_UPDATE_URL`）。

> 提示：脚本同时保留了无交互命令行参数（运行 `vps-init --help` 查看），方便自动化批量部署。
