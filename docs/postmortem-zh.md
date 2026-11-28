# 一个伪装成 kworker 的后门：KVM VPS 上 qemu-guest-agent 的风险、取证与最小权限加固

> 本文所有主机名、IP、端口、凭据与商家名称均已脱敏。配套开源检测与加固工具见本仓库：[pittzhang20260507/vps-qga-guard](https://github.com/pittzhang20260507/vps-qga-guard)。

## 一句话结论

KVM VPS 的宿主机可以通过 `qemu-guest-agent`（下称 QGA）直接以 `root` 身份在你的虚拟机里执行命令、读写任意文件、修改 SSH 公钥或密码，**全程绕过 SSH，不留任何登录记录**。

在商家条款允许的前提下，应该把 12 个高危 QGA 接口封掉；同时保留 `nftables` 默认丢弃白名单作为外围兜底；但**封接口挡不住真正控制宿主机的人，真正靠得住的防线是持续检测**。本文记录一次真实取证过程，并开源一套在多台 Linux KVM VPS 上长期运行的轻量级纯 Bash 检测与加固方案。

---

## 1. 发现了什么

在一台海外 Linux KVM VPS 的例行巡检里，进程列表中出现了一个看起来像内核线程的异常进程：

- 进程名伪装成 `[kworker/u8:9]`，混在正常内核工作线程中极难肉眼察觉；
- 但检查 `/proc/<pid>/exe` 指向 `/usr/bin/python3`——**真正的 Linux 内核线程没有 `/proc/<pid>/exe`**，仅凭这一条就能 100% 定性为伪装进程；
- 该进程在一个高位 TCP 端口监听带账密认证的 SOCKS5 代理；
- 持久化方式是写入 `/usr/lib/systemd/system/dbus-system-sync.service`（描述伪装成 `System cache sync daemon`），使用 `exec -a "[kworker/u8:9]"` 拉起隐藏目录中的 Python 脚本，并配置 `Restart=always`。该 unit 不属于任何 `dpkg` 软件包。

文件创建时间戳显示植入时间比发现早了一个多月。

---

## 2. 它是怎么进来的（脱敏日志取证）

检查植入当天前后数小时的 `auth.log`，对应时间点**没有任何 SSH 登录记录**，`/root/.ssh/authorized_keys` 也没有被篡改。由于 `journalctl` 已轮转，进一步翻查归档的 `/var/log/syslog.*.gz`，还原出精确到秒的完整注入链路（以下日志已做脱敏处理）：

```text
# 1) 宿主机侧探活 + 环境探测（检查 python/bash/systemctl、端口与是否已植入）
2026-10-25T14:42:28Z <host> qemu-ga: info: guest-ping called
2026-10-25T14:42:31Z <host> qemu-ga: info: guest-exec called: "/bin/sh -c for c in python3 python bash systemctl; ... echo PORTS: ... echo PROXYD: $(ss -tlnpH | grep -cE 'kworker|ksoftirqd')"

# 2) 3 秒后通过 guest-exec 投递 base64 编码的 Python SOCKS5 并注册 systemd 服务
2026-10-25T14:42:34Z <host> qemu-ga: info: guest-exec called: "/bin/sh -c set -e ... base64 -d > \"$D/xkb-comp.dat\" ... cat > /usr/lib/systemd/system/dbus-system-sync.service ... ExecStartPost=... iptables -I INPUT 1 -p tcp --dport <HIGH_PORT> -j ACCEPT ..."

# 3) systemd 日志直接坐实由 qemu-guest-agent.service 触发重载并启动后门
2026-10-25T14:42:34Z <host> systemd[1]: Reloading requested from client PID <PID> ('systemctl') (unit qemu-guest-agent.service)...
2026-10-25T14:42:35Z <host> systemd[1]: Started dbus-system-sync.service - System cache sync daemon.
```

### 为什么最后没造成实质损失？`nftables` 独立表救了一命

更值得记录的是植入完成 **2 秒后** 发生的事：

```text
2026-10-25T14:42:41Z <host> kernel: NFT_DROP: IN=ens3 ... SRC=<REDACTED> DST=<REDACTED> PROTO=TCP DPT=<HIGH_PORT> SYN
2026-10-25T14:42:42Z <host> kernel: NFT_DROP: IN=ens3 ... SRC=<REDACTED> DST=<REDACTED> PROTO=TCP DPT=<HIGH_PORT> SYN
2026-10-25T14:42:44Z <host> kernel: NFT_DROP: IN=ens3 ... SRC=<REDACTED> DST=<REDACTED> PROTO=TCP DPT=<HIGH_PORT> SYN
```

攻击脚本的 `ExecStartPost` 只往 `iptables`（即 `table ip filter` 的 `INPUT` 链）插入了放行规则，却忽略了这台机器运行着独立的 **`nftables` `table inet filter`（`policy drop` 白名单模式）**。

在 Linux Netfilter 中，入站数据包必须**同时通过同一 hook 优先级上的所有表**——哪怕 `table ip filter` 放行了，只要 `table inet filter` 不放行，包依然会被直接丢弃：

```mermaid
flowchart LR
    H["失陷宿主机 / 虚拟化层"] -->|"virtio-serial<br/>guest-exec (root)"| QGA["qemu-guest-agent"]
    QGA -->|"落盘 + daemon-reload"| SVC["dbus-system-sync.service<br/>伪装 [kworker/u8:9]"]
    SVC -->|"ExecStartPost"| IPT["iptables (table ip filter)<br/>ACCEPT tcp dpt:HIGH_PORT"]
    ATK["外部连接验收 (2s 后)"] --> IPT
    IPT -->|"通过 ip filter"| NFT["nftables (table inet filter)<br/>policy drop 白名单"]
    NFT -->|"3 次 SYN 全部 NFT_DROP"| DROP["拦截归零 · 后续无再连接"]
```

复查归档至今的全部 `syslog`：该端口总共就只有植入后 2 秒那 3 条被丢弃的 SYN，`iptables` 放行规则计数器为 `0 packets / 0 bytes`，进程开机运行一周多累计 CPU 仅几十毫秒。攻击者验收连不通，便放弃了这台节点。

---

## 3. 应急处置流程

发现异常后按标准应急顺序处理，避免破坏现场：

1. **先取证再清理**：将 `/proc/<pid>` 状态、恶意 systemd 文件、载荷脚本与 SHA-256、监听端口、`iptables`/`nftables` 规则与日志片段全部打包留存在仅 root 可读的取证目录，再停服务、删文件、清规则。
2. **全量横向排查**：用同一套特征（伪装内核线程、基线外端口、非软件包 systemd 文件、`qemu-ga` 历史 `guest-exec` 日志）只读快扫其余所有服务器，确认未扩散。
3. **按泄露假设处理凭据**：凡曾存放在该机上的业务凭据或令牌按已泄露处理并轮换；机上不存放可登录其他节点的 SSH 私钥，避免单点波及全局。
4. **向服务商留档反馈**：开启面板 2FA，提交取证摘要与工单留痕。

---

## 4. `qemu-guest-agent` 最小权限加固：12 封 30 留

直接卸载或完全禁用 `qemu-guest-agent` 会影响商家面板监控、软关机和快照冻结，甚至触发部分商家的条款处罚。用 `qemu-ga --block-rpcs=help` 可以查看当前版本支持的全部 RPC（以 QEMU 10.2.1 为例共 42 个），按风险分为两类：

### 必须封禁的 12 个高危接口

| 接口 | 风险说明 |
|---|---|
| `guest-exec`, `guest-exec-status` | 直接以 root 执行任意命令（本次事件直接入口） |
| `guest-file-open/close/read/write/seek/flush`（6 个） | 读写任意文件——**最容易漏封**，只封 exec 不封写文件，照样能写 cron/systemd 提权或窃取配置 |
| `guest-ssh-get/add/remove-authorized-keys`（3 个） | 读取或植入 SSH 公钥 |
| `guest-set-user-password` | 重置任意系统用户密码 |

### 保留放行的 30 个常规接口

包括 `guest-ping`、`guest-info`、`guest-get-osinfo`、网卡/磁盘/CPU/负载只读统计、`guest-shutdown`、快照用 `guest-fsfreeze-*`、`guest-set-time`、`guest-fstrim` 等。保留它们后，常规商家的面板监控、软关机、在线快照均可照常工作。

### 配置与验证（含回滚）

将仓库里的 [`qemu-ga.conf.example`](../qemu-ga.conf.example) 复制到 `/etc/qemu/qemu-ga.conf`：

```ini
# /etc/qemu/qemu-ga.conf
[general]
block-rpcs=guest-exec,guest-exec-status,guest-file-open,guest-file-close,guest-file-read,guest-file-write,guest-file-seek,guest-file-flush,guest-ssh-get-authorized-keys,guest-ssh-add-authorized-keys,guest-ssh-remove-authorized-keys,guest-set-user-password
```

重启并**实测验证默认路径确实生效**：

```bash
systemctl restart qemu-guest-agent
qemu-ga -D | grep block-rpcs                         # 应列出全部 12 个接口
QGA_CONF=/nonexistent qemu-ga -D | grep block-rpcs   # 应为空：证明默认路径确实被读取
```

回滚命令：`rm /etc/qemu/qemu-ga.conf && systemctl restart qemu-guest-agent`

两个实战踩坑提醒：
1. **别被 `--help` 排版误导**：部分 Ubuntu/Debian 版本的 `qemu-ga --help` 会把默认路径打印得像嵌套目录（`/etc/qemu/qemu-ga.conf/qemu-ga.conf`），但实际默认读取的就是 `/etc/qemu/qemu-ga.conf`（与 [QEMU 官方文档](https://www.qemu.org/docs/master/interop/qemu-ga.html) 一致），用上面两条 `qemu-ga -D` 一验便知。
2. **老字段名已废弃**：旧版本配置项叫 `blacklist`，QEMU 9.1 起已移除，现在统一使用 `block-rpcs`。

### 动手前务必先看商家 ToS

部分 VPS 商家在服务条款中明确**禁止以任何形式禁用或限制 Guest Agent**（违者停机处罚），且商家自己的合规巡检脚本就会通过 `guest-exec` 在客户机内跑 `/bin/sh`。

遇到这类机器，**不要强行封禁 QGA**，而是：
- 保持 `nftables` 默认丢弃白名单；
- 机上不存放任何敏感数据或跨机私钥（纯无状态节点）；
- 只部署下面的检测脚本，并在配置中通过 `QGA_NOTE` 给告警打标签（**标注来源而非静默屏蔽**）。

---

## 5. 开源检测脚本：`qga-guard.sh`

封接口只是抬高批量自动化利用的门槛，挡不住直接控制宿主机磁盘的人。因此我把生产环境在用的轻量级纯 Bash 入侵检测脚本脱敏开源到了本仓库（[`qga-guard.sh`](../qga-guard.sh)），不依赖额外软件包，单次运行仅约 0.1–0.3 秒 CPU、~10 MB 内存，每小时检查 4 项：

1. **伪装内核线程**：遍历 `/proc/[0-9]*`，找出 `argv0` 以 `[` 开头但 `/proc/<pid>/exe` 指向真实可执行文件的进程（0 误报）。
2. **基线外监听端口**：按 `协议 + 端口 + 进程名` 对比基线，过滤进程重启 PID 变化与动态 UDP 转发端口噪声。
3. **非 `dpkg` 软件包管理的 systemd 文件**：计算 `/etc/systemd/system`、`/usr/lib/systemd/system` 等目录下未归属任何软件包的 unit / drop-in 哈希，捕获新增或篡改。
4. **`qemu-ga` 高危调用日志**：增量扫描 `journalctl -t qemu-ga` 中出现的 `guest-exec`、`guest-file-*`、`guest-ssh-*`、`guest-set-user-password`。

特性与使用方式（详见 [README.md](../README.md)）：
- 支持 `--dry`（只读测试，不发告警不改状态）与 `--accept`（确认变更合法后更新基线，自动带时间戳备份旧基线）；
- 可选 Telegram 告警，不配 Token 时直接写日志；同一告警最多提醒 `MAX_REPEAT`（默认 2）次后静默直至变化；支持 `ALERT_HOURS` 静默时段（暂存而不丢弃）；
- 上线前可用无害命令自测验收：
  ```bash
  bash -c 'exec -a "[kworker/u8:9]" sleep 120' &
  python3 -m http.server 48551 --bind 127.0.0.1 &
  qga-guard.sh --dry
  kill %1 %2
  ```

---

## 6. 边界与局限

- 本脚本运行在用户态，无法发现从内核层隐藏进程与端口的内核级 Rootkit；
- 对真正掌控宿主机物理磁盘/内存的攻击者，客户机内任何软件防御都有理论上限——**核心私钥与敏感数据不要放在不可信的小厂 VPS 上**，确认宿主机失陷后最稳妥的长期选择仍是迁移供应商。

---

## 附：KVM VPS 5 分钟自查清单

- [ ] 是否存在 `argv0` 以 `[` 开头但 `/proc/<pid>/exe` 存在的进程
- [ ] `ss -tulnp` 中是否有不认识的监听端口
- [ ] `/etc/systemd/system` 与 `/usr/lib/systemd/system` 下是否有不属于任何软件包的 `.service`
- [ ] `journalctl -t qemu-ga` 或归档 `/var/log/syslog*.gz` 中是否有非预期的 `guest-exec` 调用
- [ ] 核对商家 ToS 后，按需配置 `/etc/qemu/qemu-ga.conf` 封禁 12 个高危 RPC，并保持 `nftables` 默认丢弃白名单
