#!/usr/bin/env bash
# ==============================================================================
# BloodDog — Linux 单文件应急取证采集脚本 (零依赖 · 严格只读 · 安全限流)
#
# 用法 (发给运维直接执行即可，无需安装任何软件包):
#   sudo bash triage_linux.sh
#   (非 root 账号也可直接运行 bash triage_linux.sh，脚本会自动降级跳过无权项)
#
# 输出:
#   当前目录下生成 triage_<主机名>_<时间戳>.zip (若系统无 zip/python3 则自动降级为 .json.gz / .json)
#   将生成的文件发给安全分析人员，直接拖入 bloodog.html 即可可视化分析。
# ==============================================================================

set -u
export LC_ALL=C

SCRIPT_VER="2.0"
COLLECTED_AT="$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo '1970-01-01T00:00:00Z')"
TS_FILE="$(date -u '+%Y%m%d_%H%M%S' 2>/dev/null || echo 'snapshot')"
HOST_NAME="$(hostname 2>/dev/null || uname -n 2>/dev/null || echo 'unknown-linux')"
SAFE_HOST="$(printf '%s' "$HOST_NAME" | tr -cd 'A-Za-z0-9._-')"
[ -z "$SAFE_HOST" ] && SAFE_HOST="linux_host"

OUT_DIR="$(pwd)"
if [ "${1:-}" = "-o" ] && [ -n "${2:-}" ]; then
  OUT_DIR="$2"
  mkdir -p "$OUT_DIR" 2>/dev/null || OUT_DIR="$(pwd)"
fi

WORK_DIR="$(mktemp -d 2>/dev/null || echo "/tmp/bloodog_triage_$$")"
mkdir -p "$WORK_DIR/raw"
trap 'rm -rf "$WORK_DIR"' EXIT

echo "================================================================"
echo "  BloodDog Linux 应急取证只读采集器 v${SCRIPT_VER}"
echo "  主机: ${HOST_NAME} | 时间: ${COLLECTED_AT}"
echo "================================================================"

# Safe timeout wrapper so slow mounts/DNS never hang collection
run_t() {
  local sec="$1"; shift
  if command -v timeout >/dev/null 2>&1; then
    timeout "${sec}" "$@" 2>/dev/null || true
  else
    "$@" 2>/dev/null || true
  fi
}

# Pure awk JSON string escaper (zero jq/python dependency)
json_str() {
  printf '%s' "$1" | awk '
    BEGIN { ORS=""; print "\"" }
    {
      if (NR > 1) printf "\\n"
      gsub(/\\/, "\\\\")
      gsub(/"/, "\\\"")
      gsub(/\t/, "\\t")
      gsub(/\r/, "")
      gsub(/[\x00-\x1f]/, "")
      printf "%s", $0
    }
    END { print "\"" }
  '
}

WARNINGS_FILE="$WORK_DIR/warnings.txt"
: > "$WARNINGS_FILE"
add_warn() { printf '%s\n' "$1" >> "$WARNINGS_FILE"; }

IS_ROOT="false"
if [ "$(id -u 2>/dev/null || echo 1)" -eq 0 ]; then
  IS_ROOT="true"
else
  add_warn "当前以非 root 用户 ($(id -un 2>/dev/null)) 运行，部分 /proc exe、crontab、auth.log 与进程 PID 映射信息可能不完整。建议使用 sudo bash triage_linux.sh 运行。"
fi

# ------------------------------------------------------------------------------
# 1. Host Metadata, Hardware, Network Config, Disks & Security Posture
# ------------------------------------------------------------------------------
echo "[1/7] 采集主机画像、硬件规格、网卡配置、磁盘与安全基线..."
OS_PRETTY="$(awk -F= '/^PRETTY_NAME=/{gsub(/"/,"",$2); print $2; exit}' /etc/os-release 2>/dev/null || uname -o 2>/dev/null || echo 'Linux')"
KERNEL_VER="$(uname -r 2>/dev/null || echo '')"
ARCH_STR="$(uname -m 2>/dev/null || echo '')"
FQDN_STR="$(hostname -f 2>/dev/null || echo "$HOST_NAME")"
UPTIME_STR="$(uptime -p 2>/dev/null || uptime 2>/dev/null | sed 's/^ *//' || echo '')"
BOOT_TIME="$(uptime -s 2>/dev/null | sed 's/ /T/;s/$/Z/' || echo '')"
TZ_STR="$(date +%Z 2>/dev/null || echo 'UTC')"
CURR_USER="$(id -un 2>/dev/null || whoami 2>/dev/null || echo 'unknown')"
DOMAIN_STR="$(hostname -d 2>/dev/null || echo '')"

# Hardware specs (100% read-only /proc & /sys)
CPU_MODEL="$(awk -F: '/^model name/{gsub(/^[ \t]+/,"",$2); print $2; exit}' /proc/cpuinfo 2>/dev/null || awk -F: '/^Hardware/{gsub(/^[ \t]+/,"",$2); print $2; exit}' /proc/cpuinfo 2>/dev/null || echo '')"
CPU_CORES="$(nproc 2>/dev/null || grep -c '^processor' /proc/cpuinfo 2>/dev/null || echo 0)"
MEM_TOTAL_MB="$(awk '/^MemTotal:/{printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 0)"
MEM_USED_MB="$(awk '/^MemTotal:/{t=$2} /^MemAvailable:/{a=$2} /^MemFree:/{f=$2} END{avail=(a>0?a:f); printf "%d", (t-avail)/1024}' /proc/meminfo 2>/dev/null || echo 0)"
HW_VENDOR="$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null | tr -d '\0\r\n' || echo '')"
HW_MODEL="$(cat /sys/class/dmi/id/product_name 2>/dev/null | tr -d '\0\r\n' || echo '')"
HW_SERIAL="$(cat /sys/class/dmi/id/product_serial 2>/dev/null | tr -d '\0\r\n' || echo '')"
HW_UUID="$(cat /sys/class/dmi/id/product_uuid 2>/dev/null | tr -d '\0\r\n' || echo '')"
VIRT_STR="Physical"
if [ -f /.dockerenv ] || grep -qaE '(docker|kubepods|containerd)' /proc/1/cgroup 2>/dev/null; then
  VIRT_STR="Container (Docker/K8s)"
elif command -v systemd-detect-virt >/dev/null 2>&1; then
  V_DET="$(systemd-detect-virt 2>/dev/null || echo 'none')"
  [ -n "$V_DET" ] && [ "$V_DET" != "none" ] && VIRT_STR="VM ($V_DET)"
elif printf '%s %s' "$HW_VENDOR" "$HW_MODEL" | grep -qiE '(vmware|qemu|kvm|virtualbox|xen|hyper-v|amazon|google|alibaba|tencent|openstack)'; then
  VIRT_STR="VM (${HW_VENDOR:-Cloud})"
fi

IPS_RAW="$(run_t 5 ip -o -4 addr show | awk '$2 != "lo" {split($4,a,"/"); print a[1]}' | sort -u)"
if [ -z "$IPS_RAW" ]; then
  IPS_RAW="$(run_t 5 hostname -I | tr ' ' '\n' | grep -E '^[0-9]+\.' | sort -u)"
fi
printf '%s\n' "$IPS_RAW" > "$WORK_DIR/raw/ips.txt"
run_t 5 uname -a > "$WORK_DIR/raw/uname.txt"
run_t 5 ip addr > "$WORK_DIR/raw/ip_addr.txt"
run_t 5 ip route > "$WORK_DIR/raw/ip_route.txt"
run_t 5 ip neigh > "$WORK_DIR/raw/arp_neigh.txt"
cat /etc/hosts 2>/dev/null > "$WORK_DIR/raw/hosts.txt" || true

# Structured Network Interfaces
IFACES_JSON="$WORK_DIR/ifaces.jsonl"
: > "$IFACES_JSON"
awk '
  function jesc(s,    r) { r = s; gsub(/\\/, "\\\\", r); gsub(/"/, "\\\"", r); gsub(/[\001-\037]/, "", r); return "\"" r "\"" }
  function jarr(s,    n, a, i, out) {
    if (s == "") return "[]"
    n = split(s, a, "|"); out = "["
    for (i = 1; i <= n; i++) out = out (i > 1 ? "," : "") jesc(a[i])
    return out "]"
  }
  function flush_if() {
    if (name == "") return
    printf "{\"name\":%s,\"mac\":%s,\"ipv4\":%s,\"ipv6\":%s,\"status\":%s,\"mtu\":%d}\n", \
      jesc(name), jesc(mac), jarr(v4), jarr(v6), jesc(status), mtu + 0
  }
  /^[0-9]+: / {
    flush_if()
    name = $2; sub(/:$/, "", name); sub(/@.*/, "", name)
    mac = ""; v4 = ""; v6 = ""; mtu = 0; status = "DOWN"
    if (match($0, /mtu [0-9]+/)) mtu = substr($0, RSTART + 4, RLENGTH - 4) + 0
    if (match($0, /state [A-Z]+/)) {
      st = substr($0, RSTART + 6, RLENGTH - 6)
      status = (st == "UP" ? "UP" : (st == "DOWN" ? "DOWN" : ($3 ~ /UP/ ? "UP" : "UNKNOWN")))
    } else if ($3 ~ /UP/) status = "UP"
    next
  }
  /link\/ether / { mac = tolower($2); next }
  /^[[:space:]]+inet / { v4 = (v4 == "" ? $2 : v4 "|" $2); next }
  /^[[:space:]]+inet6 / { v6 = (v6 == "" ? $2 : v6 "|" $2); next }
  END { flush_if() }
' "$WORK_DIR/raw/ip_addr.txt" > "$IFACES_JSON"

DEFAULT_GW="$(awk '/^default via /{print $3 ($5 != "" ? " ("$5")" : ""); exit}' "$WORK_DIR/raw/ip_route.txt" 2>/dev/null || echo '')"
awk '/^nameserver[[:space:]]+/{print $2}' /etc/resolv.conf 2>/dev/null | sort -u > "$WORK_DIR/raw/dns.txt" || true

HOSTS_JSON="$WORK_DIR/hosts_entries.jsonl"
: > "$HOSTS_JSON"
awk '
  function jesc(s,    r) { r = s; gsub(/\\/, "\\\\", r); gsub(/"/, "\\\"", r); return "\"" r "\"" }
  { sub(/#.*/, ""); gsub(/^[[:space:]]+|[[:space:]]+$/, "") }
  NF >= 2 {
    ip = $1
    if ((ip == "127.0.0.1" || ip == "::1") && $2 ~ /^(localhost|localhost\.localdomain|ip6-.*)$/) next
    hs = ""
    for (i = 2; i <= NF; i++) hs = hs (i > 2 ? "," : "") jesc($i)
    printf "{\"ip\":%s,\"hostnames\":[%s]}\n", jesc(ip), hs
  }
' "$WORK_DIR/raw/hosts.txt" | head -n 60 > "$HOSTS_JSON"

ARP_JSON="$WORK_DIR/arp.jsonl"
: > "$ARP_JSON"
awk '
  function jesc(s,    r) { r = s; gsub(/\\/, "\\\\", r); gsub(/"/, "\\\"", r); return "\"" r "\"" }
  /lladdr/ {
    ip = $1; iface = ""; mac = ""; st = $NF
    for (i = 2; i <= NF; i++) {
      if ($i == "dev" && i < NF) iface = $(i+1)
      if ($i == "lladdr" && i < NF) mac = tolower($(i+1))
    }
    if (mac != "") printf "{\"ip\":%s,\"mac\":%s,\"iface\":%s,\"state\":%s}\n", jesc(ip), jesc(mac), jesc(iface), jesc(st)
  }
' "$WORK_DIR/raw/arp_neigh.txt" | head -n 80 > "$ARP_JSON"

# Disks
DISKS_JSON="$WORK_DIR/disks.jsonl"
: > "$DISKS_JSON"
run_t 5 df -kPT | awk '
  function jesc(s,    r) { r = s; gsub(/\\/, "\\\\", r); gsub(/"/, "\\\"", r); return "\"" r "\"" }
  NR == 1 { next }
  $2 ~ /^(tmpfs|devtmpfs|squashfs|proc|sysfs|cgroup|cgroup2|devpts|mqueue|shm|overlay|nsfs|tracefs)$/ { next }
  NF >= 7 {
    tot = ($3 + 0) / 1048576; used = ($4 + 0) / 1048576; pct = $6; gsub(/%/, "", pct)
    if (tot < 0.05) next
    mnt = ""; for (i = 7; i <= NF; i++) mnt = (mnt == "" ? $i : mnt " " $i)
    printf "{\"device\":%s,\"mountPoint\":%s,\"fsType\":%s,\"totalGb\":%.1f,\"usedGb\":%.1f,\"usedPercent\":%d}\n", \
      jesc($1), jesc(mnt), jesc($2), tot, used, pct + 0
  }
' > "$DISKS_JSON"

# Security Posture Controls
SEC_JSON="$WORK_DIR/sec_controls.jsonl"
: > "$SEC_JSON"
add_sec() {
  printf '{"name":%s,"status":%s,"detail":%s}\n' "$(json_str "$1")" "$(json_str "$2")" "$(json_str "$3")" >> "$SEC_JSON"
}
if command -v getenforce >/dev/null 2>&1; then
  SE_ST="$(getenforce 2>/dev/null || echo 'Unknown')"
  case "$SE_ST" in
    Enforcing) add_sec "SELinux 强制访问控制" "enabled" "Enforcing" ;;
    Permissive) add_sec "SELinux 强制访问控制" "warning" "Permissive（仅告警不拦截）" ;;
    *) add_sec "SELinux 强制访问控制" "disabled" "$SE_ST" ;;
  esac
elif [ -d /sys/kernel/security/apparmor ]; then
  add_sec "AppArmor 访问控制" "enabled" "内核 AppArmor 模块已激活"
else
  add_sec "MAC (SELinux / AppArmor)" "disabled" "未检测到 SELinux 或 AppArmor"
fi
if command -v ufw >/dev/null 2>&1; then
  UFW_ST="$(ufw status 2>/dev/null | head -n 1 || echo '')"
  case "$UFW_ST" in
    *inactive*) add_sec "主机防火墙 (UFW)" "disabled" "$UFW_ST" ;;
    *active*) add_sec "主机防火墙 (UFW)" "enabled" "$UFW_ST" ;;
    *) add_sec "主机防火墙 (UFW)" "unknown" "${UFW_ST:-需要 root 读取}" ;;
  esac
elif command -v firewall-cmd >/dev/null 2>&1; then
  FW_ST="$(firewall-cmd --state 2>/dev/null || echo 'unknown')"
  [ "$FW_ST" = "running" ] && add_sec "主机防火墙 (firewalld)" "enabled" "running" || add_sec "主机防火墙 (firewalld)" "disabled" "$FW_ST"
elif command -v iptables >/dev/null 2>&1; then
  IPT_CNT="$(iptables -S 2>/dev/null | wc -l | tr -d ' ')"
  [ "${IPT_CNT:-0}" -gt 3 ] && add_sec "主机防火墙 (iptables)" "enabled" "${IPT_CNT} 条规则" || add_sec "主机防火墙 (iptables)" "warning" "无显式拦截规则 (${IPT_CNT:-0} 条)"
fi
if [ -r /etc/ssh/sshd_config ]; then
  SSH_ROOT="$(awk '/^[[:space:]]*PermitRootLogin[[:space:]]+/{v=$2} END{print v}' /etc/ssh/sshd_config 2>/dev/null)"
  SSH_PASS="$(awk '/^[[:space:]]*PasswordAuthentication[[:space:]]+/{v=$2} END{print v}' /etc/ssh/sshd_config 2>/dev/null)"
  case "$SSH_ROOT" in
    no|prohibit-password|without-password) add_sec "SSH Root 密码登录限制" "enabled" "PermitRootLogin ${SSH_ROOT}" ;;
    yes) add_sec "SSH Root 密码登录限制" "disabled" "PermitRootLogin yes（高危）" ;;
    *) add_sec "SSH Root 登录策略" "warning" "默认配置（未显式禁用）" ;;
  esac
  case "$SSH_PASS" in
    no) add_sec "SSH 密码认证" "enabled" "仅允许密钥登录 (PasswordAuthentication no)" ;;
    yes) add_sec "SSH 密码认证" "warning" "允许密码暴力破解尝试 (PasswordAuthentication yes)" ;;
  esac
fi
ASLR_VAL="$(cat /proc/sys/kernel/randomize_va_space 2>/dev/null || echo '')"
if [ -n "$ASLR_VAL" ]; then
  [ "$ASLR_VAL" = "2" ] && add_sec "内核内存随机化 (ASLR)" "enabled" "Full ASLR (2)" || add_sec "内核内存随机化 (ASLR)" "warning" "randomize_va_space=${ASLR_VAL}"
fi

# ------------------------------------------------------------------------------
# 2. Processes (with /proc/<pid>/exe & deleted binary detection)
# ------------------------------------------------------------------------------
echo "[2/7] 采集运行进程树与可执行文件路径..."
PS_RAW="$WORK_DIR/raw/ps_aux.txt"
run_t 10 ps -eo pid=,ppid=,user:32=,pcpu=,pmem=,lstart=,comm=,args= > "$PS_RAW"

PROCS_JSON="$WORK_DIR/procs.jsonl"
: > "$PROCS_JSON"

# Fast zero-fork single-pass awk process + /proc/exe + /proc/cwd builder
PROC_LINKS="$WORK_DIR/raw/proc_links.txt"
ls -l /proc/[0-9]*/exe /proc/[0-9]*/cwd 2>/dev/null > "$PROC_LINKS" || true

awk -v links_file="$PROC_LINKS" '
  function jesc(s,    r) {
    r = s
    gsub(/\\/, "\\\\", r)
    gsub(/"/, "\\\"", r)
    gsub(/\t/, "\\t", r)
    gsub(/\r/, "", r)
    gsub(/[\001-\037]/, "", r)
    return "\"" r "\""
  }
  BEGIN {
    mon["Jan"]="01"; mon["Feb"]="02"; mon["Mar"]="03"; mon["Apr"]="04";
    mon["May"]="05"; mon["Jun"]="06"; mon["Jul"]="07"; mon["Aug"]="08";
    mon["Sep"]="09"; mon["Oct"]="10"; mon["Nov"]="11"; mon["Dec"]="12";
    while ((getline l < links_file) > 0) {
      if (match(l, /\/proc\/[0-9]+\/(exe|cwd) -> /)) {
        seg = substr(l, RSTART, RLENGTH)
        target = substr(l, RSTART + RLENGTH)
        split(seg, parts, "/")
        p = parts[3]
        kind = parts[4]
        sub(/ -> $/, "", kind)
        if (kind == "exe") exe_map[p] = target
        else if (kind == "cwd") cwd_map[p] = target
      }
    }
    close(links_file)
  }
  NF >= 11 {
    pid = $1; ppid = $2; user = $3; cpu = $4; mem = $5;
    if (pid !~ /^[0-9]+$/) next
    if (ppid !~ /^[0-9]+$/) ppid = 0
    if (cpu !~ /^[0-9.]+$/) cpu = 0
    if (mem !~ /^[0-9.]+$/) mem = 0
    m = mon[$7]; d = sprintf("%02d", $8 + 0); t = $9; y = $10;
    iso = (m != "" && y ~ /^[0-9]{4}$/) ? (y "-" m "-" d "T" t "Z") : ""
    comm = $11
    args = ""
    for (i = 12; i <= NF; i++) args = (args == "" ? $i : args " " $i)
    if (args == "") args = comm
    exep = (pid in exe_map) ? exe_map[pid] : ""
    cwdp = (pid in cwd_map) ? cwd_map[pid] : ""
    del = (index(exep, " (deleted)") > 0) ? "true" : "false"
    printf "{\"pid\":%s,\"ppid\":%s,\"user\":%s,\"name\":%s,\"exe\":%s,\"deleted\":%s,\"cmdline\":%s,\"startTime\":%s,\"cpu\":%s,\"mem\":%s,\"cwd\":%s}\n", \
      pid, ppid, jesc(user), jesc(comm), jesc(exep), del, jesc(args), jesc(iso), cpu, mem, jesc(cwdp)
  }
' "$PS_RAW" > "$PROCS_JSON"

# ------------------------------------------------------------------------------
# 3. Network Connections & Listening Ports
# ------------------------------------------------------------------------------
echo "[3/7] 采集网络连接与监听端口..."
NET_RAW="$WORK_DIR/raw/network.txt"
CONNS_JSON="$WORK_DIR/conns.jsonl"
: > "$CONNS_JSON"

if command -v ss >/dev/null 2>&1; then
  run_t 10 ss -tunap > "$NET_RAW"
  awk '
    NR == 1 { next }
    {
      proto = tolower($1)
      state = $2
      local = $5
      peer = $6
      proc = ""
      for (i = 7; i <= NF; i++) proc = proc " " $i
      pid = 0; pname = ""
      if (match(proc, /pid=[0-9]+/)) {
        pid = substr(proc, RSTART+4, RLENGTH-4)
      }
      if (match(proc, /"[^"]+"/)) {
        pname = substr(proc, RSTART+1, RLENGTH-2)
      }
      # Split ip:port from last colon
      lip = local; lport = 0
      if (match(local, /:[0-9*]+$/)) {
        lport_s = substr(local, RSTART+1)
        lip = substr(local, 1, RSTART-1)
        gsub(/^\[|\]$/, "", lip)
        gsub(/%.*$/, "", lip)
        lport = (lport_s ~ /^[0-9]+$/) ? lport_s : 0
      }
      rip = peer; rport = 0
      if (match(peer, /:[0-9*]+$/)) {
        rport_s = substr(peer, RSTART+1)
        rip = substr(peer, 1, RSTART-1)
        gsub(/^\[|\]$/, "", rip)
        gsub(/%.*$/, "", rip)
        rport = (rport_s ~ /^[0-9]+$/) ? rport_s : 0
      }
      if (state == "ESTAB") state = "ESTABLISHED"
      if (state == "UNCONN") state = "UNCONNECTED"
      gsub(/\\/, "\\\\", pname); gsub(/"/, "\\\"", pname)
      printf "{\"proto\":\"%s\",\"state\":\"%s\",\"localIp\":\"%s\",\"localPort\":%s,\"remoteIp\":\"%s\",\"remotePort\":%s,\"pid\":%s,\"processName\":\"%s\"}\n", proto, state, lip, lport, rip, rport, pid, pname
    }
  ' "$NET_RAW" > "$CONNS_JSON"
elif command -v netstat >/dev/null 2>&1; then
  run_t 10 netstat -tunap > "$NET_RAW"
  awk '
    /^(tcp|udp)/ {
      proto = tolower($1); local = $4; peer = $5;
      state = (proto ~ /^tcp/) ? $6 : "UNCONNECTED";
      pcol = (proto ~ /^tcp/) ? $7 : $6;
      pid = 0; pname = ""
      if (index(pcol, "/") > 0) {
        split(pcol, pa, "/")
        pid = (pa[1] ~ /^[0-9]+$/) ? pa[1] : 0
        pname = pa[2]
      }
      lip = local; lport = 0
      if (match(local, /:[0-9*]+$/)) {
        lport_s = substr(local, RSTART+1); lip = substr(local, 1, RSTART-1)
        lport = (lport_s ~ /^[0-9]+$/) ? lport_s : 0
      }
      rip = peer; rport = 0
      if (match(peer, /:[0-9*]+$/)) {
        rport_s = substr(peer, RSTART+1); rip = substr(peer, 1, RSTART-1)
        rport = (rport_s ~ /^[0-9]+$/) ? rport_s : 0
      }
      gsub(/\\/, "\\\\", pname); gsub(/"/, "\\\"", pname)
      printf "{\"proto\":\"%s\",\"state\":\"%s\",\"localIp\":\"%s\",\"localPort\":%s,\"remoteIp\":\"%s\",\"remotePort\":%s,\"pid\":%s,\"processName\":\"%s\"}\n", proto, state, lip, lport, rip, rport, pid, pname
    }
  ' "$NET_RAW" > "$CONNS_JSON"
else
  add_warn "系统缺少 ss 和 netstat，未能采集网络连接列表。"
fi

# ------------------------------------------------------------------------------
# 4. Persistence Mechanisms (Cron, Systemd, SSH keys, Preload, rc.local, Profiles)
# ------------------------------------------------------------------------------
echo "[4/7] 采集持久化自启动项 (Cron / Systemd / SSH Keys / Preload)..."
PERSIST_JSON="$WORK_DIR/persist.jsonl"
: > "$PERSIST_JSON"
P_IDX=0

add_persist() {
  P_IDX=$((P_IDX + 1))
  local cat="$1" name="$2" path="$3" cmd="$4" usr="$5" mod="$6"
  printf '{"id":"p_%d","category":%s,"name":%s,"path":%s,"command":%s,"user":%s,"enabled":true,"modifiedAt":%s}\n' \
    "$P_IDX" "$(json_str "$cat")" "$(json_str "$name")" "$(json_str "$path")" \
    "$(json_str "$cmd")" "$(json_str "$usr")" "$(json_str "$mod")" >> "$PERSIST_JSON"
}

file_mtime_iso() {
  local f="$1"
  if [ -e "$f" ]; then
    local epoch
    epoch="$(stat -c '%Y' "$f" 2>/dev/null || echo '')"
    if [ -n "$epoch" ]; then
      date -u -d "@$epoch" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo ''
      return
    fi
  fi
  echo ''
}

# 4a. Crontabs
for cf in /etc/crontab /etc/cron.d/* /var/spool/cron/* /var/spool/cron/crontabs/*; do
  [ -f "$cf" ] || continue
  mtime="$(file_mtime_iso "$cf")"
  cname="$(basename "$cf")"
  while IFS= read -r cline; do
    trimmed="$(printf '%s' "$cline" | sed 's/^[[:space:]]*//')"
    case "$trimmed" in ''|'#'*|SHELL=*|PATH=*|MAILTO=*|HOME=*) continue ;; esac
    add_persist "cron" "cron:$cname" "$cf" "$trimmed" "$cname" "$mtime"
  done < "$cf" 2>/dev/null || true
done

# 4b. Custom Systemd services in /etc/systemd/system
for sf in /etc/systemd/system/*.service /etc/systemd/system/*/*.service; do
  [ -f "$sf" ] && [ ! -L "$sf" ] || continue
  mtime="$(file_mtime_iso "$sf")"
  sname="$(basename "$sf")"
  exec_line="$(grep -E '^ExecStart=' "$sf" 2>/dev/null | head -n 1 | cut -d= -f2- || true)"
  svc_user="$(grep -E '^User=' "$sf" 2>/dev/null | head -n 1 | cut -d= -f2- || echo 'root')"
  [ -n "$exec_line" ] && add_persist "systemd" "$sname" "$sf" "$exec_line" "${svc_user:-root}" "$mtime"
done

# 4c. /etc/ld.so.preload & /etc/rc.local
if [ -f /etc/ld.so.preload ]; then
  mtime="$(file_mtime_iso /etc/ld.so.preload)"
  while IFS= read -r pl; do
    [ -z "$pl" ] && continue
    add_persist "preload" "ld.so.preload" "/etc/ld.so.preload" "$pl" "root" "$mtime"
  done < /etc/ld.so.preload 2>/dev/null || true
fi
if [ -f /etc/rc.local ]; then
  mtime="$(file_mtime_iso /etc/rc.local)"
  while IFS= read -r rl; do
    trimmed="$(printf '%s' "$rl" | sed 's/^[[:space:]]*//')"
    case "$trimmed" in ''|'#'*|'exit 0') continue ;; esac
    add_persist "startup" "rc.local" "/etc/rc.local" "$trimmed" "root" "$mtime"
  done < /etc/rc.local 2>/dev/null || true
fi

# 4d. SSH authorized_keys & suspicious shell profile lines
while IFS=: read -r uname _ uid _ _ uhome _; do
  [ -d "$uhome" ] || continue
  ak="$uhome/.ssh/authorized_keys"
  if [ -f "$ak" ]; then
    mtime="$(file_mtime_iso "$ak")"
    while IFS= read -r kline; do
      trimmed="$(printf '%s' "$kline" | sed 's/^[[:space:]]*//')"
      case "$trimmed" in ''|'#'*) continue ;; esac
      # Keep key type + fingerprint tail/comment (truncate huge base64 key cleanly)
      short_key="$(printf '%s' "$trimmed" | awk '{if(NF>=3) print $1" "substr($2,1,16)"... "$3; else print substr($0,1,60)}')"
      add_persist "ssh_key" "ssh_key:$uname" "$ak" "$short_key" "$uname" "$mtime"
    done < "$ak" 2>/dev/null || true
  fi
  for pf in "$uhome/.bashrc" "$uhome/.bash_profile" "$uhome/.zshrc"; do
    [ -f "$pf" ] || continue
    susp="$(grep -nE '(curl |wget |nc |ncat |/dev/tcp|base64 -d|python.*socket|bash -i|chmod \+x)' "$pf" 2>/dev/null | head -n 5 || true)"
    if [ -n "$susp" ]; then
      mtime="$(file_mtime_iso "$pf")"
      while IFS= read -r sline; do
        [ -n "$sline" ] && add_persist "profile" "$(basename "$pf"):$uname" "$pf" "$sline" "$uname" "$mtime"
      done <<< "$susp"
    fi
  done
done < /etc/passwd 2>/dev/null || true

# ------------------------------------------------------------------------------
# 5. Local Users & Privileged Groups
# ------------------------------------------------------------------------------
echo "[5/7] 采集本地账号与特权组..."
USERS_JSON="$WORK_DIR/users.jsonl"
: > "$USERS_JSON"
SUDO_MEMBERS="$(awk -F: '/^(sudo|wheel|admin):/{print $4}' /etc/group 2>/dev/null | tr ',' '\n' | sort -u)"

while IFS=: read -r uname _ uid gid _ uhome ushell; do
  [ -z "$uname" ] && continue
  # Include root, UID 0, UID >= 1000, or any interactive shell user
  is_login="false"
  case "$ushell" in
    */nologin|*/false|*/sync|*/halt|*/shutdown|'') is_login="false" ;;
    *) is_login="true" ;;
  esac
  if [ "$uid" != "0" ] && [ "$is_login" != "true" ] && [ "${uid:-999}" -lt 1000 ] 2>/dev/null; then
    continue
  fi
  is_priv="false"
  [ "$uid" = "0" ] && is_priv="true"
  if printf '%s\n' "$SUDO_MEMBERS" | grep -qx "$uname" 2>/dev/null; then
    is_priv="true"
  fi
  groups_str="$(id -Gn "$uname" 2>/dev/null | tr ' ' ',' || true)"
  groups_json="$(printf '%s' "$groups_str" | awk -F, '{
    printf "["
    for(i=1;i<=NF;i++){ if($i!=""){ if(c++) printf ","; gsub(/"/,"\\\"",$i); printf "\"%s\"", $i } }
    printf "]"
  }')"
  printf '{"username":%s,"uid":%s,"gid":%s,"shell":%s,"home":%s,"isPrivileged":%s,"hasPassword":true,"groups":%s}\n' \
    "$(json_str "$uname")" "$(json_str "$uid")" "$(json_str "$gid")" \
    "$(json_str "$ushell")" "$(json_str "$uhome")" "$is_priv" "$groups_json" >> "$USERS_JSON"
done < /etc/passwd 2>/dev/null || true

# ------------------------------------------------------------------------------
# 6. Logins, Auth Logs & Shell Command History
# ------------------------------------------------------------------------------
echo "[6/7] 采集登录记录、认证日志与历史命令..."
LOGINS_JSON="$WORK_DIR/logins.jsonl"
: > "$LOGINS_JSON"
CMDS_JSON="$WORK_DIR/cmds.jsonl"
: > "$CMDS_JSON"
EVENTS_JSON="$WORK_DIR/events.jsonl"
: > "$EVENTS_JSON"

# Recent successful logins via `last`
run_t 8 last -i -F -n 60 > "$WORK_DIR/raw/last.txt"
awk '
  /^$/ || /^wtmp begins/ || /^reboot/ { next }
  {
    user=$1; tty=$2; ip=$3;
    ts=$4" "$5" "$6" "$7" "$8;
    gsub(/"/, "\\\"", user); gsub(/"/, "\\\"", ip); gsub(/"/, "\\\"", tty);
    printf "{\"timestamp\":\"\",\"user\":\"%s\",\"sourceIp\":\"%s\",\"status\":\"success\",\"method\":\"%s\",\"detail\":\"%s\"}\n", user, ip, (tty ~ /pts/ ? "ssh" : "interactive"), ts
  }
' "$WORK_DIR/raw/last.txt" >> "$LOGINS_JSON"

# Recent failed logins via `lastb`
run_t 8 lastb -i -F -n 80 > "$WORK_DIR/raw/lastb.txt"
awk '
  /^$/ || /^btmp begins/ { next }
  {
    user=$1; tty=$2; ip=$3;
    ts=$4" "$5" "$6" "$7" "$8;
    gsub(/"/, "\\\"", user); gsub(/"/, "\\\"", ip);
    printf "{\"timestamp\":\"\",\"user\":\"%s\",\"sourceIp\":\"%s\",\"status\":\"failed\",\"method\":\"ssh\",\"detail\":\"%s\"}\n", user, ip, ts
  }
' "$WORK_DIR/raw/lastb.txt" >> "$LOGINS_JSON"

# Auth log key events (SSH Accepted / Failed / useradd / sudo)
AUTH_LOG=""
for candidate in /var/log/auth.log /var/log/secure; do
  [ -r "$candidate" ] && AUTH_LOG="$candidate" && break
done
if [ -n "$AUTH_LOG" ]; then
  tail -n 1500 "$AUTH_LOG" 2>/dev/null | grep -E '(Accepted |Failed password|Invalid user|useradd|usermod|sudo:)' | tail -n 120 > "$WORK_DIR/raw/auth_tail.txt" || true
  while IFS= read -r aline; do
    [ -z "$aline" ] && continue
    lvl="info"
    case "$aline" in
      *"Failed password"*|*"Invalid user"*) lvl="warning" ;;
      *"useradd"*|*"usermod"*) lvl="critical" ;;
    esac
    src_ip="$(printf '%s' "$aline" | grep -oE 'from ([0-9]{1,3}\.){3}[0-9]{1,3}' | awk '{print $2}' | head -n 1 || true)"
    ev_user="$(printf '%s' "$aline" | grep -oE 'for (invalid user )?[A-Za-z0-9._-]+' | awk '{print $NF}' | head -n 1 || true)"
    printf '{"timestamp":"","source":"auth.log","eventId":"SSH/AUTH","level":%s,"user":%s,"sourceIp":%s,"summary":%s,"detail":%s}\n' \
      "$(json_str "$lvl")" "$(json_str "$ev_user")" "$(json_str "$src_ip")" \
      "$(json_str "$(printf '%s' "$aline" | cut -c1-120)")" "$(json_str "$aline")" >> "$EVENTS_JSON"
  done < "$WORK_DIR/raw/auth_tail.txt"
fi

# Shell command histories (last 50 lines per user)
while IFS=: read -r uname _ uid _ _ uhome _; do
  [ -d "$uhome" ] || continue
  for hf in "$uhome/.bash_history" "$uhome/.zsh_history"; do
    [ -r "$hf" ] || continue
    shname="bash"
    case "$hf" in *zsh*) shname="zsh" ;; esac
    tail -n 50 "$hf" 2>/dev/null | while IFS= read -r cmdline; do
      case "$cmdline" in ''|'#'*) continue ;; esac
      # Strip zsh extended history prefix `: 1700000000:0;`
      clean_cmd="$(printf '%s' "$cmdline" | sed 's/^: [0-9]*:[0-9]*;//')"
      [ -z "$clean_cmd" ] && continue
      printf '{"timestamp":"","user":%s,"shell":%s,"command":%s}\n' \
        "$(json_str "$uname")" "$(json_str "$shname")" "$(json_str "$clean_cmd")" >> "$CMDS_JSON"
    done
  done
done < /etc/passwd 2>/dev/null || true

# ------------------------------------------------------------------------------
# 7. Suspicious Files in /tmp, /var/tmp, /dev/shm (recent or executable)
# ------------------------------------------------------------------------------
echo "[7/7] 排查临时目录可疑可执行文件与近期落地文件..."
FILES_JSON="$WORK_DIR/files.jsonl"
: > "$FILES_JSON"

for tdir in /tmp /var/tmp /dev/shm; do
  [ -d "$tdir" ] || continue
  run_t 5 find "$tdir" -xdev -maxdepth 2 -type f \( -perm /111 -o -name '.*' -o -name '*.sh' -o -name '*.py' -o -name '*.elf' -o -mtime -7 \) 2>/dev/null | head -n 60 | while IFS= read -r fpath; do
    [ -f "$fpath" ] || continue
    case "$fpath" in "$WORK_DIR"*) continue ;; esac
    meta="$(stat -c '%s|%A|%U|%Y' "$fpath" 2>/dev/null || echo '0|||0')"
    IFS='|' read -r fsize fmode fowner fepoch <<< "$meta"
    fmtime="$(date -u -d "@${fepoch:-0}" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo '')"
    reason="Suspicious file in $tdir"
    case "$fmode" in *x*) reason="Executable file in $tdir" ;; esac
    printf '{"path":%s,"size":%s,"mode":%s,"owner":%s,"modifiedAt":%s,"reason":%s}\n' \
      "$(json_str "$fpath")" "${fsize:-0}" "$(json_str "$fmode")" \
      "$(json_str "$fowner")" "$(json_str "$fmtime")" "$(json_str "$reason")" >> "$FILES_JSON"
  done
done

# ------------------------------------------------------------------------------
# Assemble final triage.json & Package
# ------------------------------------------------------------------------------
jsonl_to_array() {
  local f="$1"
  printf '['
  if [ -s "$f" ]; then
    awk 'NR>1{printf ","} {printf "%s", $0}' "$f"
  fi
  printf ']'
}

lines_to_json_array() {
  local f="$1"
  printf '['
  local first=1
  while IFS= read -r l; do
    [ -z "$l" ] && continue
    [ "$first" -eq 0 ] && printf ','
    first=0
    json_str "$l"
  done < "$f"
  printf ']'
}

TRIAGE_JSON="$WORK_DIR/triage.json"
{
  printf '{"schemaVersion":"2.0","kind":"host_triage","metadata":{'
  printf '"tool":"BloodDog-Triage","collectorVersion":%s,"collectedAt":%s,"os":"linux","osVersion":%s,"kernel":%s,"arch":%s,"hostname":%s,"fqdn":%s,"domain":%s,"ips":' \
    "$(json_str "$SCRIPT_VER")" "$(json_str "$COLLECTED_AT")" "$(json_str "$OS_PRETTY")" "$(json_str "$KERNEL_VER")" \
    "$(json_str "$ARCH_STR")" "$(json_str "$HOST_NAME")" "$(json_str "$FQDN_STR")" "$(json_str "$DOMAIN_STR")"
  lines_to_json_array "$WORK_DIR/raw/ips.txt"
  printf ',"currentUser":%s,"isElevated":%s,"uptime":%s,"bootTime":%s,"timezone":%s,"warnings":' \
    "$(json_str "$CURR_USER")" "$IS_ROOT" "$(json_str "$UPTIME_STR")" "$(json_str "$BOOT_TIME")" "$(json_str "$TZ_STR")"
  lines_to_json_array "$WARNINGS_FILE"
  printf '},"hardware":{"arch":%s,"cpuModel":%s,"cpuCores":%d,"memoryTotalMb":%d,"memoryUsedMb":%d,"manufacturer":%s,"model":%s,"serialNumber":%s,"uuid":%s,"virtualization":%s}' \
    "$(json_str "$ARCH_STR")" "$(json_str "$CPU_MODEL")" "${CPU_CORES:-0}" "${MEM_TOTAL_MB:-0}" "${MEM_USED_MB:-0}" \
    "$(json_str "$HW_VENDOR")" "$(json_str "$HW_MODEL")" "$(json_str "$HW_SERIAL")" "$(json_str "$HW_UUID")" "$(json_str "$VIRT_STR")"
  printf ',"networkConfig":{"interfaces":'
  jsonl_to_array "$IFACES_JSON"
  printf ',"defaultGateway":%s,"dnsServers":' "$(json_str "$DEFAULT_GW")"
  lines_to_json_array "$WORK_DIR/raw/dns.txt"
  printf ',"hostsEntries":'
  jsonl_to_array "$HOSTS_JSON"
  printf ',"arpNeighbors":'
  jsonl_to_array "$ARP_JSON"
  printf '},"disks":'
  jsonl_to_array "$DISKS_JSON"
  printf ',"securityControls":'
  jsonl_to_array "$SEC_JSON"
  printf ',"processes":'
  jsonl_to_array "$PROCS_JSON"
  printf ',"connections":'
  jsonl_to_array "$CONNS_JSON"
  printf ',"persistence":'
  jsonl_to_array "$PERSIST_JSON"
  printf ',"users":'
  jsonl_to_array "$USERS_JSON"
  printf ',"logins":'
  jsonl_to_array "$LOGINS_JSON"
  printf ',"commands":'
  jsonl_to_array "$CMDS_JSON"
  printf ',"suspiciousFiles":'
  jsonl_to_array "$FILES_JSON"
  printf ',"events":'
  jsonl_to_array "$EVENTS_JSON"
  printf '}\n'
} > "$TRIAGE_JSON"

BASE_OUT="triage_${SAFE_HOST}_${TS_FILE}"
FINAL_FILE=""

if command -v zip >/dev/null 2>&1; then
  FINAL_FILE="${OUT_DIR}/${BASE_OUT}.zip"
  (cd "$WORK_DIR" && zip -qr "$FINAL_FILE" triage.json raw/)
elif command -v python3 >/dev/null 2>&1; then
  FINAL_FILE="${OUT_DIR}/${BASE_OUT}.zip"
  python3 -c '
import os, sys, zipfile
root, out = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
    zf.write(os.path.join(root, "triage.json"), "triage.json")
    raw_dir = os.path.join(root, "raw")
    for fn in os.listdir(raw_dir):
        zf.write(os.path.join(raw_dir, fn), os.path.join("raw", fn))
' "$WORK_DIR" "$FINAL_FILE"
elif command -v gzip >/dev/null 2>&1; then
  FINAL_FILE="${OUT_DIR}/${BASE_OUT}.json.gz"
  gzip -c "$TRIAGE_JSON" > "$FINAL_FILE"
else
  FINAL_FILE="${OUT_DIR}/${BASE_OUT}.json"
  cp "$TRIAGE_JSON" "$FINAL_FILE"
fi

echo "================================================================"
echo "  采集完成！(严格只读，未对系统做任何修改)"
echo "  输出文件: ${FINAL_FILE}"
echo "  请将此文件直接拖入 BloodDog (bloodog.html) 进行可视化应急分析。"
echo "================================================================"
