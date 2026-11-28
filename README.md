# vps-qga-guard

Lightweight intrusion check + qemu-guest-agent hardening for Linux KVM VPS (Debian / Ubuntu).
One bash script, no new packages, ~0.1-0.3 s CPU and ~10 MB per hourly run.

> **Read your provider's Terms of Service first.** Some providers require qemu-guest-agent
> and run their own checks through `guest-exec`; restricting it can get your VPS suspended.
> In that case skip step 1 and use only the detection script (it labels, never hides, those calls).

- Incident postmortem & hardening writeup (Chinese): [一个伪装成 kworker 的后门：KVM VPS 上 qemu-guest-agent 的风险、取证与最小权限加固](docs/postmortem-zh.md)


## Why
A VPS provider's host (or anyone who controls it) can talk to your VM through qemu-guest-agent (QGA).
Several QGA commands let the host run programs, read/write any file, or replace SSH keys and
passwords inside your VM - no SSH login, nothing in `auth.log`.
Blocking those commands raises the cost of abuse; it cannot stop someone who owns the host
(they can still read the disk). **Detection is the real defence**, so this repo has both.

## 1. Harden qemu-guest-agent (optional, check ToS first)
Blocks 12 high-risk RPCs, keeps the rest (ping, info, shutdown, fsfreeze for snapshots, time, fstrim ...):

| Blocked | Why |
|---|---|
| guest-exec, guest-exec-status | run any command as root |
| guest-file-open/close/read/write/seek/flush (6) | read / write any file |
| guest-ssh-get/add/remove-authorized-keys (3) | read / plant SSH keys |
| guest-set-user-password | reset any user's password |

```bash
qemu-ga --version                       # key name: block-rpcs (old name "blacklist" was removed in QEMU 9.1)
qemu-ga --block-rpcs=help               # RPCs your version has
cp qemu-ga.conf.example /etc/qemu/qemu-ga.conf
systemctl restart qemu-guest-agent
qemu-ga -D | grep block-rpcs            # must list the 12
QGA_CONF=/nonexistent qemu-ga -D | grep block-rpcs   # must be empty: proves the default path is read
```
Rollback: `rm /etc/qemu/qemu-ga.conf && systemctl restart qemu-guest-agent`

The default path is `/etc/qemu/qemu-ga.conf` (official docs: https://www.qemu.org/docs/master/interop/qemu-ga.html).
Some `--help` output looks like a nested path; it is not - verify with the two `-D` commands above.

## 2. Hourly detection: qga-guard.sh
| Check | Catches |
|---|---|
| Fake kernel thread | process whose name starts with `[` (e.g. `[kworker/u8:9]`) but has a real executable - real kernel threads have none |
| Listening ports vs baseline | new backdoor / proxy port (`proto port process`; PID and address ignored so restarts don't alert) |
| Unpackaged systemd files vs baseline | new or modified `.service/.timer/...` not owned by any dpkg package - typical persistence |
| qemu-ga journal | any `guest-exec`, `guest-file-*`, `guest-ssh-*`, `guest-set-user-password` call since last run |

Alerts: Telegram (optional) or the log. Same findings alerted at most `MAX_REPEAT` (2) times, then silent until
they change. Optional `ALERT_HOURS=9-21` to avoid night alerts (findings are held, not dropped).

### Install (root)
```bash
install -m 755 qga-guard.sh /usr/local/sbin/qga-guard.sh
install -d -m 700 /etc/qga-guard
install -m 600 qga-guard.env.example /etc/qga-guard/qga-guard.env   # edit: TG_TOKEN, CHAT_ID ...
qga-guard.sh --accept          # build baseline
cat /etc/qga-guard/baseline/ports /etc/qga-guard/baseline/units   # READ IT: every line must be known
install -m 644 qga-guard.cron /etc/cron.d/qga-guard
install -m 644 qga-guard.logrotate /etc/logrotate.d/qga-guard
qga-guard.sh --dry             # expect: no findings
```
A baseline taken on an already-compromised host just hides the backdoor - review it line by line.

### Daily use
- `qga-guard.sh --dry` - print report, change nothing
- `qga-guard.sh --accept` - after a legitimate change (new service, upgrade); old baseline kept as `*.bak-<ts>`
- Expected one-off alerts: containerd / k3s random `127.0.0.1` stream port after restart or upgrade -> check, then `--accept`.

### Test it (harmless)
```bash
bash -c 'exec -a "[kworker/u8:9]" sleep 120' &            # fake kernel thread
python3 -m http.server 48551 --bind 127.0.0.1 &            # new port
qga-guard.sh --dry                                         # both reported
kill %1 %2
```

### Uninstall
```bash
rm /etc/cron.d/qga-guard /etc/logrotate.d/qga-guard /usr/local/sbin/qga-guard.sh
rm -r /etc/qga-guard /var/lib/qga-guard; rm -f /var/log/qga-guard.log*
```

## Limits
- Debian/Ubuntu only (uses dpkg file lists). Run as root (needs `/proc/*/exe` and `ss -p` for all processes).
- A rootkit that hides processes/ports from the kernel's own views will hide from this too.
- Someone with host access can bypass anything inside the VM. Keep secrets off the VPS, use provider
  panel 2FA, and treat a confirmed host-side compromise as "move to another provider".

## License
MIT
