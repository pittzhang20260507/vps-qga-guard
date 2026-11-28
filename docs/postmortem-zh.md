# 一个伪装成 kworker 的后门：KVM VPS 上 qemu-guest-agent 的风险、取证与最小权限加固

> 本文所有主机名、公网 IP、具体端口、凭据与服务商名称均已脱敏，但时间精度、内核/防火墙机制与命令输出均来自真机原始日志复核。配套开源检测与加固工具见本仓库：[pittzhang20260507/vps-qga-guard](https://github.com/pittzhang20260507/vps-qga-guard)。

## 一句话结论

KVM VPS 的宿主机可以通过 `qemu-guest-agent`（下称 QGA）直接以 `root` 身份在客户机里执行命令、读写任意文件、修改 SSH 公钥或密码，**全程绕过 SSH，不留任何登录记录**。

在商家条款允许的前提下，应通过 `/etc/qemu/qemu-ga.conf` 封禁 12 个高危 QGA 接口，同时保持独立的 `nftables` 默认丢弃白名单作为外围兜底；但**封接口挡不住真正控制宿主机磁盘的人，真正靠得住的防线是持续检测**。本文还原一次精确到毫秒的真实日志取证过程，拆解双重进程伪装与 Netfilter 拦截原理，并开源一套多台 KVM VPS 长期实测运行的轻量级纯 Bash 检测与加固方案。

---

## 1. 发现了什么（异常特征与双重伪装）

在一台海外 Linux KVM VPS（Ubuntu 26.04 LTS）的例行巡检里，进程列表中出现了一个混在内核线程里的异常进程：

- **双重进程名伪装**：
  1. 启动命令用 `bash -c 'exec -a "[kworker/u8:9]" /usr/bin/python3 ...'` 篡改 `/proc/<pid>/cmdline`（`argv[0]`），让 `ps`/`htop` 显示为 `[kworker/u8:9]`；
  2. Python 脚本内部再调用 `ctypes.CDLL(None).prctl(15, b"kworker/u8:9", 0, 0, 0)`（`PR_SET_NAME=15`）篡改 `/proc/<pid>/comm`，连 `systemctl status` 与 `ss -p` 显示的线程名一起伪装。
- **0 误报定性铁证**：检查 `/proc/<pid>/exe` 指向 `/usr/bin/python3.14`——**真正的 Linux 内核线程没有 `/proc/<pid>/exe` 符号链接**，仅凭这一条即可 100% 识别。
- **功能载荷**：隐藏目录 `/usr/share/.sys-cache-<随机6位>/xkb-comp.dat`（仅 85 行纯标准库 Python 代码，无命令执行功能，只做带随机账密认证的 TCP SOCKS5 流量转发，监听 `0.0.0.0:<HIGH_PORT>`）。
- **持久化方式**：写入 `/usr/lib/systemd/system/dbus-system-sync.service`（故意放在 `/usr/lib/` 而非 `/etc/` 以混充系统发行版自带单元，描述伪装成 `System cache sync daemon`，配置 `Restart=always`、`RestartSec=5`，且不属于任何 `dpkg` 软件包）。

文件 `Birth`/`Modify` 时间戳精确落在 2026 年 10 月下旬，比发现早了一个多月。

---

## 2. 精确到毫秒的入侵取证（为什么不能只查 `journalctl`）

### 取证踩坑提醒：先查归档 `syslog.*.gz`
事发时间距发现超过一个月，直接跑 `journalctl -u qemu-guest-agent` 与 `last` 均返回空（日志已轮转）。但 rsyslog 按周轮转保留的 `/var/log/syslog.4.gz` 与 `/var/log/auth.log.4.gz` 完整保存了事发当天的原始记录。

首先核对 `auth.log.4.gz` 与 SSH 状态：
- 事发窗口前后 2 小时内**没有任何 SSH 登录**（最近一次正常维护会话在近 2 小时前就已干净断开）；
- `/root/.ssh/authorized_keys` 的 `Modify`/`Change`/`Birth` 均停留在初始装机日期，无任何篡改；机上未存放跨机 SSH 私钥。

接着在 `/var/log/syslog.4.gz` 中抓到了精确到毫秒的 **QGA 宿主机注入全链路**（已脱敏）：

| 时间（UTC） | 日志来源 | 关键行为（脱敏） |
|---|---|---|
| `14:39:17.019` | `qemu-ga` | `info: guest-ping called` — 宿主机侧首次探活 |
| `14:42:28.695` | `qemu-ga` | `info: guest-ping called` — 动手前二次探活 |
| `14:42:31.253` | `qemu-ga` | `info: guest-exec called` — 执行环境侦察（查 `python3/python/bash/systemctl`、监听端口、`kworker\|ksoftirqd` 是否已部署） |
| `14:42:33.505` | `qemu-ga` | `info: guest-exec-status called, pid: <PID_1>` — 拉回侦察输出 |
| `14:42:34.787` | `qemu-ga` | `info: guest-exec called` — 投递自动化部署脚本（校验 Python ≥ 2.7 → 建隐藏目录 → Base64 解码落盘 SOCKS5 → 写 `/usr/lib/systemd/system/dbus-system-sync.service` → `daemon-reload` + `enable --now` → 写 `iptables` 规则 → `sleep 2` 核验监听并输出 `DEPLOY_DONE`） |
| `14:42:34.824` | `systemd[1]` | `Reloading requested from client PID <PID> ('systemctl') (unit qemu-guest-agent.service)...` — **cgroup 级直接归因：systemd 明确记录重载请求来自 `qemu-guest-agent.service`** |
| `14:42:35.592` | `systemd[1]` | `Started dbus-system-sync.service - System cache sync daemon.` |
| `14:42:37.022` / `39.304` | `qemu-ga` | 连续 2 次 `guest-exec-status called, pid: <PID_2>` — 攻击者取回 `LISTEN_OK` 与 `DEPLOY_DONE` |
| **`14:42:41.695` / `42.703` / `44.711`** | **`kernel`** | **部署完成仅 2.4 秒后，外部来源发起 3 次 TCP SYN 验收连接（1s/2s 退避重传、同一 SEQ），全部触发 `NFT_DROP` 被防火墙丢弃！** |

原始脱敏日志关键片段：

```text
2026-10-25T14:42:31.253080+00:00 <host> qemu-ga: info: guest-exec called: "/bin/sh -c for c in python3 python bash systemctl; do printf \"%s=\" \"$c\"; command -v \"$c\" 2>/dev/null || echo NONE; done\necho PORTS: $(ss -tlnH | ...)\necho PROXYD: $(ss -tlnpH | grep -cE 'kworker|ksoftirqd')"
2026-10-25T14:42:34.787230+00:00 <host> qemu-ga: info: guest-exec called: "/bin/sh -c set -e ... | base64 -d > \"$D/xkb-comp.dat\" ... cat > /usr/lib/systemd/system/dbus-system-sync.service <<EOF ... ExecStartPost=/bin/sh -c \"iptables -C INPUT -p tcp --dport <HIGH_PORT> -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p tcp --dport <HIGH_PORT> -j ACCEPT || true\" ... systemctl daemon-reload; systemctl enable --now dbus-system-sync ... echo DEPLOY_DONE"
2026-10-25T14:42:34.824624+00:00 <host> systemd[1]: Reloading requested from client PID <PID> ('systemctl') (unit qemu-guest-agent.service)...
2026-10-25T14:42:35.592884+00:00 <host> systemd[1]: Started dbus-system-sync.service - System cache sync daemon.
2026-10-25T14:42:41.695639+00:00 <host> kernel: NFT_DROP: IN=ens3 OUT= ... SRC=<REDACTED> DST=<REDACTED> LEN=52 PROTO=TCP SPT=<SPT> DPT=<HIGH_PORT> SEQ=<SEQ> SYN
2026-10-25T14:42:42.703667+00:00 <host> kernel: NFT_DROP: IN=ens3 OUT= ... SRC=<REDACTED> DST=<REDACTED> LEN=52 PROTO=TCP SPT=<SPT> DPT=<HIGH_PORT> SEQ=<SEQ> SYN
2026-10-25T14:42:44.711681+00:00 <host> kernel: NFT_DROP: IN=ens3 OUT= ... SRC=<REDACTED> DST=<REDACTED> LEN=52 PROTO=TCP SPT=<SPT> DPT=<HIGH_PORT> SEQ=<SEQ> SYN
```

### 为什么最后零实质损失？Netfilter 双表机制拆解

攻击脚本的 `ExecStartPost` 执行了 `iptables -I INPUT 1 -p tcp --dport <HIGH_PORT> -j ACCEPT`，在 Ubuntu 26.04（`iptables-nft` 后端）中，这条规则只写入了 `table ip filter` 的 `chain INPUT`。

但这台服务器同时运行着独立的 **`nftables` `table inet filter`（`type filter hook input priority filter; policy drop;` 白名单模式）**。在 Linux Netfilter 架构中，同一 hook 点上多个不同表的 base chain 会**串联评估**：一个数据包必须在所有表里都被放行才能进入协议栈；任意一张表判 `drop`，包立即终止。

```mermaid
flowchart LR
    H["失陷宿主机 / 虚拟化层"] -->|"virtio-serial<br/>guest-exec (root)"| QGA["qemu-guest-agent"]
    QGA -->|"落盘 + daemon-reload"| SVC["dbus-system-sync.service<br/>exec -a + prctl 伪装 [kworker/u8:9]"]
    SVC -->|"ExecStartPost"| IPT["table ip filter / INPUT<br/>iptables ACCEPT tcp dpt:HIGH_PORT"]
    ATK["外部连接验收 (2.4s 后)"] --> IPT
    IPT -->|"ip filter 放行"| NFT["table inet filter / input<br/>nftables policy drop 白名单"]
    NFT -->|"3 次 SYN 全部 NFT_DROP"| DROP["拦截归零 · 后续无再连接"]
```

交叉核验结果完全一致：
- 归档至今全部 5 份 `syslog` 中，`DPT=<HIGH_PORT>` **仅出现上述 3 次被丢弃的 SYN**，此后一个多月 0 访问；
- `iptables -L INPUT -n -v` 对应放行规则计数器为 **`0 packets / 0 bytes`**；
- 后门进程开机常驻 8 天多累计 CPU 仅 **66 ms**。攻击者验收超时后直接弃用了该节点。

---

## 3. 应急处置流程

发现异常后按标准顺序处理，避免破坏取证现场：

1. **先取证再清理**：将 `/proc/<pid>` 信息、恶意 systemd unit、载荷脚本及 SHA-256、监听端口、`iptables`/`nftables` 规则与日志片段打包存档到仅 root 可读的目录，再停用并删除服务、隐藏目录与 `iptables` 规则。
2. **全量横向排查**：用同一套特征（伪装内核线程、基线外端口、非软件包 systemd 文件、`qemu-ga` 历史 `guest-exec` 日志）只读快扫其余全部节点，确认未扩散，同时盘点全网哪些 KVM 节点运行着未限制的 `qemu-guest-agent`。
3. **按泄露假设轮换凭据**：对曾落盘在该机上的业务令牌按已泄露处理；坚持“任何 VPS 不存放跨机 SSH 私钥”，将单机沦陷的爆炸半径控制在单台无状态节点内。
4. **商家面板加固与留痕**：开启面板 2FA，附脱敏取证摘要提工单留档。

---

## 4. `qemu-guest-agent` 最小权限加固：12 封 30 留

直接卸载或完全禁用 `qemu-guest-agent` 会影响常规商家的面板监控、软关机和快照冻结，甚至触发部分商家的条款处罚。通过 `qemu-ga --block-rpcs=help` 查看当前版本支持的全部 RPC（以 QEMU 10.2.1 为例共 42 个），按风险分为两类：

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

重启并**用 `-D` 实测验证默认配置路径确实生效**：

```bash
systemctl restart qemu-guest-agent
qemu-ga -D | grep block-rpcs                         # 应列出全部 12 个接口
QGA_CONF=/nonexistent qemu-ga -D | grep block-rpcs   # 应为空：证明默认路径确实被读取
```

回滚命令：`rm /etc/qemu/qemu-ga.conf && systemctl restart qemu-guest-agent`

两个实战踩坑提醒：
1. **别被 `--help` 排版误导**：部分 Ubuntu/Debian 版本的 `qemu-ga --help` 会把默认路径打印得像嵌套目录（`/etc/qemu/qemu-ga.conf/qemu-ga.conf`），但实机验证默认读取的仍是 `/etc/qemu/qemu-ga.conf`（与 [QEMU 官方文档](https://www.qemu.org/docs/master/interop/qemu-ga.html) 一致），以 `qemu-ga -D` 实测为准。
2. **老字段名已废弃**：旧版本配置项叫 `blacklist`，QEMU 9.1 起已移除，现在统一使用 `block-rpcs`。

### 动手前务必先看商家 ToS

部分 VPS 商家在服务条款中明确**禁止以任何形式卸载、禁用或限制 Guest Agent**（违者直接停机处罚），且商家自己的合规巡检脚本会周期性通过 `guest-exec` 在客户机内跑 `/bin/sh`。

遇到这类机器，**不要擅自封禁 QGA**，而是：
- 保持独立 `nftables` 默认丢弃白名单；
- 机上不存放任何敏感数据或跨机私钥（纯无状态节点）；
- 只部署下面的检测脚本，并在 `qga-guard.env` 里用 `QGA_NOTE` 给告警打标签（**标注来源而非静默屏蔽**）。

---

## 5. 开源检测脚本：`qga-guard.sh`

封接口只是抬高批量自动化利用的门槛，挡不住直接控制宿主机磁盘的人。因此将多机生产环境实测运行的轻量级纯 Bash 入侵检测脚本脱敏开源到了本仓库（[`qga-guard.sh`](../qga-guard.sh)），零额外依赖，单次运行仅约 0.1–0.3 秒 CPU、~10 MB 内存，每小时检查 4 项：

1. **伪装内核线程**：遍历 `/proc/[0-9]*`，找出 `argv0` 以 `[` 开头但 `/proc/<pid>/exe` 指向真实可执行文件的进程（0 误报）。
2. **基线外监听端口**：按 `协议 + 端口 + 进程名` 对比基线，过滤进程重启 PID 变化与动态 UDP 转发端口噪声。
3. **非 `dpkg` 软件包管理的 systemd 文件**：计算 `/etc/systemd/system`、`/usr/lib/systemd/system` 等目录下未归属任何软件包的 unit / drop-in SHA-256，捕获新增或篡改。
4. **`qemu-ga` 高危调用日志**：增量扫描 `journalctl -t qemu-ga` 中出现的 `guest-exec`、`guest-file-*`、`guest-ssh-*`、`guest-set-user-password`。

特性与无害验收方式（完整安装步骤见 [README.md](../README.md)）：
- 支持 `--dry`（只读测试，不发告警不改状态）与 `--accept`（确认合法变更后更新基线，自动带时间戳备份旧基线）；
- 支持可选 Telegram 告警（不配 Token 时直接写日志）、`MAX_REPEAT`（默认 2 次后静默防刷屏）与 `ALERT_HOURS`（夜间暂存、白天补发）；
- 上线前可用无害命令自测：
  ```bash
  bash -c 'exec -a "[kworker/u8:9]" sleep 120' &
  python3 -m http.server 48551 --bind 127.0.0.1 &
  qga-guard.sh --dry
  kill %1 %2
  ```

---

## 6. 边界与局限

- 本脚本运行在用户态，无法发现从内核层隐藏进程与端口的内核级 Rootkit；
- 对真正掌控宿主机物理磁盘/内存的攻击者，客户机内任何软件防御都有理论上限——**核心私钥与敏感数据不要放在不可信的 VPS 上**，确认宿主机失陷后最稳妥的长期选择仍是迁移供应商。

---

## 附：KVM VPS 5 分钟自查清单

- [ ] 是否存在 `argv0` 以 `[` 开头但 `/proc/<pid>/exe` 存在的进程
- [ ] `ss -tulnp` 中是否有不认识的监听端口
- [ ] `/etc/systemd/system` 与 `/usr/lib/systemd/system` 下是否有不属于任何软件包的 `.service`
- [ ] `journalctl -t qemu-ga` 与**归档 `/var/log/syslog*.gz`** 中是否有非预期的 `guest-exec` 调用
- [ ] 核对商家 ToS 后，按需配置 `/etc/qemu/qemu-ga.conf` 封禁 12 个高危 RPC，并保持独立 `nftables` `table inet filter (policy drop)` 白名单
