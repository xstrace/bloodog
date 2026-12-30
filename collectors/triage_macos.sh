#!/usr/bin/env bash
# ==============================================================================
# BloodDog — macOS 单文件应急取证采集脚本 (零依赖 · 严格只读)
#
# 用法:
#   bash triage_macos.sh          (或 sudo bash triage_macos.sh 获取更完整网络/系统信息)
#
# 输出:
#   当前目录生成 triage_<主机名>_<时间戳>.zip，直接拖入 bloodog.html 即可可视化分析。
# ==============================================================================

set -u
export LC_ALL=C

SCRIPT_VER="2.0"
COLLECTED_AT="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
TS_FILE="$(date -u '+%Y%m%d_%H%M%S')"
HOST_NAME="$(scutil --get ComputerName 2>/dev/null || hostname -s 2>/dev/null || echo 'macos-host')"
SAFE_HOST="$(printf '%s' "$HOST_NAME" | tr -cd 'A-Za-z0-9._-')"
[ -z "$SAFE_HOST" ] && SAFE_HOST="macos_host"

OUT_DIR="$(pwd)"
[ "${1:-}" = "-o" ] && [ -n "${2:-}" ] && OUT_DIR="$2" && mkdir -p "$OUT_DIR"

WORK_DIR="$(mktemp -d /tmp/bloodog_mac_XXXXXX)"
mkdir -p "$WORK_DIR/raw"
trap 'rm -rf "$WORK_DIR"' EXIT

echo "================================================================"
echo "  BloodDog macOS 应急取证只读采集器 v${SCRIPT_VER}"
echo "  主机: ${HOST_NAME} | 时间: ${COLLECTED_AT}"
echo "================================================================"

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
IS_ROOT="false"
if [ "$(id -u)" -eq 0 ]; then
  IS_ROOT="true"
else
  printf '%s\n' "当前以普通用户 ($(id -un)) 运行，部分系统级进程网络映射建议用 sudo bash triage_macos.sh 采集。" >> "$WARNINGS_FILE"
fi

# 1. Host Metadata, Hardware, Network Config, Disks & Security Posture
echo "[1/7] 采集 macOS 主机画像、硬件、网卡、磁盘与安全基线..."
OS_VER="$(sw_vers -productName 2>/dev/null) $(sw_vers -productVersion 2>/dev/null) ($(sw_vers -buildVersion 2>/dev/null))"
KERNEL_VER="$(uname -r 2>/dev/null || echo '')"
ARCH_STR="$(uname -m 2>/dev/null || echo '')"
FQDN_STR="$(hostname -f 2>/dev/null || echo "$HOST_NAME")"
UPTIME_STR="$(uptime 2>/dev/null | sed 's/^ *//' || echo '')"
TZ_STR="$(date +%Z 2>/dev/null || echo 'UTC')"
CURR_USER="$(id -un 2>/dev/null || echo 'unknown')"

# Hardware specs
CPU_MODEL="$(sysctl -n machdep.cpu.brand_string 2>/dev/null || sysctl -n hw.model 2>/dev/null || echo 'Apple Silicon')"
CPU_CORES="$(sysctl -n hw.ncpu 2>/dev/null || echo 0)"
MEM_BYTES="$(sysctl -n hw.memsize 2>/dev/null || echo 0)"
MEM_TOTAL_MB="$(awk -v b="${MEM_BYTES:-0}" 'BEGIN { printf "%d", b / 1048576 }')"
MEM_USED_MB="$(vm_stat 2>/dev/null | awk '
  /page size of/ { gsub(/[^0-9]/, "", $8); ps = $8 + 0 }
  /Pages active:/ { gsub(/\./, "", $3); act = $3 + 0 }
  /Pages wired down:/ { gsub(/\./, "", $4); wired = $4 + 0 }
  /Pages occupied by compressor:/ { gsub(/\./, "", $5); comp = $5 + 0 }
  END { if (ps == 0) ps = 4096; printf "%d", ((act + wired + comp) * ps) / 1048576 }
')"
HW_MODEL="$(sysctl -n hw.model 2>/dev/null || echo '')"
IOREG_PLAT="$(ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null || true)"
HW_SERIAL="$(printf '%s\n' "$IOREG_PLAT" | awk -F'"' '/IOPlatformSerialNumber/{print $4; exit}')"
HW_UUID="$(printf '%s\n' "$IOREG_PLAT" | awk -F'"' '/IOPlatformUUID/{print $4; exit}')"
BOOT_EPOCH="$(sysctl -n kern.boottime 2>/dev/null | sed -n 's/.*sec = \([0-9]*\).*/\1/p')"
BOOT_TIME=""
[ -n "$BOOT_EPOCH" ] && BOOT_TIME="$(date -u -r "$BOOT_EPOCH" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo '')"
VIRT_STR="Physical"
sysctl -n machdep.cpu.features 2>/dev/null | grep -qw "VMM" && VIRT_STR="Virtual Machine"

# Network Interfaces, Gateway, DNS, Hosts, ARP
IFCONFIG_RAW="$WORK_DIR/raw/ifconfig.txt"
ifconfig 2>/dev/null > "$IFCONFIG_RAW" || true
awk '/inet / && $2 != "127.0.0.1" {print $2}' "$IFCONFIG_RAW" | sort -u > "$WORK_DIR/raw/ips.txt"
cat /etc/hosts 2>/dev/null > "$WORK_DIR/raw/hosts.txt" || true

IFACES_JSON="$WORK_DIR/ifaces.jsonl"
: > "$IFACES_JSON"
awk '
  function jesc(s,    r) {
    r = s; gsub(/\\/, "\\\\", r); gsub(/"/, "\\\"", r); gsub(/[\001-\037]/, "", r); return "\"" r "\""
  }
  function jarr(s,    n, a, i, out) {
    if (s == "") return "[]"
    n = split(s, a, "|"); out = "["
    for (i = 1; i <= n; i++) out = out (i > 1 ? "," : "") jesc(a[i])
    return out "]"
  }
  function flush_if() {
    if (name == "") return
    if (status == "") status = (flags ~ /UP/ ? "UP" : "DOWN")
    printf "{\"name\":%s,\"mac\":%s,\"ipv4\":%s,\"ipv6\":%s,\"status\":%s,\"mtu\":%d}\n", \
      jesc(name), jesc(mac), jarr(v4), jarr(v6), jesc(status), mtu + 0
  }
  /^[a-zA-Z0-9._-]+: flags=/ {
    flush_if()
    name = $1; sub(/:$/, "", name)
    flags = $2; mtu = 0; mac = ""; v4 = ""; v6 = ""; status = ""
    if (match($0, /mtu [0-9]+/)) { mtu = substr($0, RSTART + 4, RLENGTH - 4) + 0 }
    next
  }
  /^[[:space:]]+ether / { mac = tolower($2); next }
  /^[[:space:]]+inet / { v4 = (v4 == "" ? $2 : v4 "|" $2); next }
  /^[[:space:]]+inet6 / { ip6 = $2; sub(/%.*/, "", ip6); v6 = (v6 == "" ? ip6 : v6 "|" ip6); next }
  /^[[:space:]]+status: / { status = ($2 == "active" ? "UP" : "DOWN"); next }
  END { flush_if() }
' "$IFCONFIG_RAW" > "$IFACES_JSON"

GW_LINE="$(route -n get default 2>/dev/null || true)"
GW_IP="$(printf '%s\n' "$GW_LINE" | awk '/gateway:/{print $2; exit}')"
GW_IF="$(printf '%s\n' "$GW_LINE" | awk '/interface:/{print $2; exit}')"
DEFAULT_GW="$GW_IP"
[ -n "$GW_IP" ] && [ -n "$GW_IF" ] && DEFAULT_GW="${GW_IP} (${GW_IF})"

scutil --dns 2>/dev/null | awk '/nameserver\[[0-9]+\]/{print $3}' | sort -u > "$WORK_DIR/raw/dns.txt" || true

HOSTS_JSON="$WORK_DIR/hosts_entries.jsonl"
: > "$HOSTS_JSON"
awk '
  function jesc(s,    r) { r = s; gsub(/\\/, "\\\\", r); gsub(/"/, "\\\"", r); return "\"" r "\"" }
  { sub(/#.*/, ""); gsub(/^[[:space:]]+|[[:space:]]+$/, "") }
  NF >= 2 {
    ip = $1
    if ((ip == "127.0.0.1" || ip == "::1" || ip == "255.255.255.255") && $2 ~ /^(localhost|broadcasthost)$/) next
    hs = ""
    for (i = 2; i <= NF; i++) hs = hs (i > 2 ? "," : "") jesc($i)
    printf "{\"ip\":%s,\"hostnames\":[%s]}\n", jesc(ip), hs
  }
' "$WORK_DIR/raw/hosts.txt" | head -n 60 > "$HOSTS_JSON"

ARP_JSON="$WORK_DIR/arp.jsonl"
: > "$ARP_JSON"
arp -an 2>/dev/null > "$WORK_DIR/raw/arp.txt" || true
awk '
  function jesc(s,    r) { r = s; gsub(/\\/, "\\\\", r); gsub(/"/, "\\\"", r); return "\"" r "\"" }
  /\([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\) at [0-9a-f:]+/ {
    ip = $2; gsub(/^\(|\)$/, "", ip)
    mac = tolower($4)
    if (mac == "(incomplete)") next
    iface = ""
    for (i = 5; i <= NF; i++) if ($i == "on" && i < NF) iface = $(i+1)
    printf "{\"ip\":%s,\"mac\":%s,\"iface\":%s}\n", jesc(ip), jesc(mac), jesc(iface)
  }
' "$WORK_DIR/raw/arp.txt" | head -n 80 > "$ARP_JSON"

# Disks
DISKS_JSON="$WORK_DIR/disks.jsonl"
: > "$DISKS_JSON"
df -kP 2>/dev/null | awk '
  function jesc(s,    r) { r = s; gsub(/\\/, "\\\\", r); gsub(/"/, "\\\"", r); return "\"" r "\"" }
  NR == 1 { next }
  $1 ~ /^(devfs|map |com\.apple\.TimeMachine)/ { next }
  NF >= 6 {
    dev = $1; tot = ($2 + 0) / 1048576; used = ($3 + 0) / 1048576
    pct = $5; gsub(/%/, "", pct)
    mnt = ""; for (i = 6; i <= NF; i++) mnt = (mnt == "" ? $i : mnt " " $i)
    if (tot < 0.05) next
    printf "{\"device\":%s,\"mountPoint\":%s,\"fsType\":\"apfs\",\"totalGb\":%.1f,\"usedGb\":%.1f,\"usedPercent\":%d}\n", \
      jesc(dev), jesc(mnt), tot, used, pct + 0
  }
' > "$DISKS_JSON"

# Security Controls (macOS SIP, Gatekeeper, FileVault, Application Firewall, SSH)
SEC_JSON="$WORK_DIR/sec_controls.jsonl"
: > "$SEC_JSON"
add_sec() {
  printf '{"name":%s,"status":%s,"detail":%s}\n' "$(json_str "$1")" "$(json_str "$2")" "$(json_str "$3")" >> "$SEC_JSON"
}
SIP_OUT="$(csrutil status 2>/dev/null || echo 'unknown')"
case "$SIP_OUT" in
  *enabled*) add_sec "SIP (系统完整性保护)" "enabled" "$SIP_OUT" ;;
  *disabled*) add_sec "SIP (系统完整性保护)" "disabled" "$SIP_OUT" ;;
  *) add_sec "SIP (系统完整性保护)" "unknown" "$SIP_OUT" ;;
esac
GK_OUT="$(spctl --status 2>&1 || echo 'unknown')"
case "$GK_OUT" in
  *enabled*) add_sec "Gatekeeper 应用签名防护" "enabled" "$GK_OUT" ;;
  *disabled*) add_sec "Gatekeeper 应用签名防护" "disabled" "$GK_OUT" ;;
  *) add_sec "Gatekeeper 应用签名防护" "unknown" "$GK_OUT" ;;
esac
FV_OUT="$(fdesetup status 2>/dev/null || echo 'unknown')"
case "$FV_OUT" in
  *"FileVault is On"*) add_sec "FileVault 磁盘加密" "enabled" "$FV_OUT" ;;
  *"FileVault is Off"*) add_sec "FileVault 磁盘加密" "warning" "$FV_OUT" ;;
  *) add_sec "FileVault 磁盘加密" "unknown" "$FV_OUT" ;;
esac
FW_OUT="$(/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>/dev/null || echo 'unknown')"
case "$FW_OUT" in
  *enabled*|*"State = 1"*|*"State = 2"*) add_sec "macOS 应用防火墙" "enabled" "$FW_OUT" ;;
  *disabled*|*"State = 0"*) add_sec "macOS 应用防火墙" "disabled" "$FW_OUT" ;;
  *) add_sec "macOS 应用防火墙" "unknown" "$FW_OUT" ;;
esac
if launchctl list 2>/dev/null | grep -q 'com.openssh.sshd'; then
  add_sec "Remote Login (SSH 服务)" "warning" "sshd 正在运行（允许远程 SSH 登录）"
else
  add_sec "Remote Login (SSH 服务)" "enabled" "未开启远程 SSH 服务"
fi

# 2. Processes
echo "[2/7] 采集运行进程树..."
PS_RAW="$WORK_DIR/raw/ps.txt"
ps -axo pid=,ppid=,user=,pcpu=,pmem=,comm=,args= > "$PS_RAW" 2>/dev/null || true

PROCS_JSON="$WORK_DIR/procs.jsonl"
: > "$PROCS_JSON"
while IFS= read -r line; do
  [ -z "$line" ] && continue
  parsed="$(printf '%s\n' "$line" | awk '{
    pid=$1; ppid=$2; usr=$3; cpu=$4; mem=$5; comm=$6;
    args=""; for(i=7;i<=NF;i++) args=(args==""?$i:args" "$i);
    if(args=="") args=comm;
    printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", pid, ppid, usr, cpu, mem, comm, args
  }')"
  IFS=$'\t' read -r pid ppid puser pcpu pmem pcomm pargs <<< "$parsed"
  case "$pid" in ''|*[!0-9]*) continue ;; esac
  case "$ppid" in ''|*[!0-9]*) ppid=0 ;; esac
  bname="$(basename "$pcomm" 2>/dev/null || echo "$pcomm")"
  printf '{"pid":%s,"ppid":%s,"user":%s,"name":%s,"exe":%s,"deleted":false,"cmdline":%s,"startTime":"","cpu":%s,"mem":%s,"cwd":""}\n' \
    "$pid" "$ppid" "$(json_str "$puser")" "$(json_str "$bname")" "$(json_str "$pcomm")" \
    "$(json_str "$pargs")" "${pcpu:-0}" "${pmem:-0}" >> "$PROCS_JSON"
done < "$PS_RAW"

# 3. Network Connections via lsof (+c 0 prevents 9-char process name truncation)
echo "[3/7] 采集网络连接与监听端口 (lsof)..."
LSOF_RAW="$WORK_DIR/raw/lsof_net.txt"
lsof -i -n -P +c 0 2>/dev/null > "$LSOF_RAW" || lsof -i -n -P 2>/dev/null > "$LSOF_RAW" || true
CONNS_JSON="$WORK_DIR/conns.jsonl"
: > "$CONNS_JSON"
awk '
  NR==1 { next }
  {
    pname=$1; pid=($2 ~ /^[0-9]+$/) ? $2 : 0; proto=tolower($8); name=$9; state=$10;
    gsub(/^\(|\)$/, "", state);
    if (state == "") state = "UNCONNECTED";
    lip=""; lport=0; rip=""; rport=0;
    if (index(name, "->") > 0) {
      split(name, sp, "->");
      lpart=sp[1]; rpart=sp[2];
    } else {
      lpart=name; rpart="";
    }
    if (match(lpart, /:[0-9*]+$/)) {
      lport_s=substr(lpart, RSTART+1); lip=substr(lpart, 1, RSTART-1);
      gsub(/^\[|\]$/, "", lip);
      lport=(lport_s ~ /^[0-9]+$/) ? lport_s : 0;
    }
    if (rpart != "" && match(rpart, /:[0-9*]+$/)) {
      rport_s=substr(rpart, RSTART+1); rip=substr(rpart, 1, RSTART-1);
      gsub(/^\[|\]$/, "", rip);
      rport=(rport_s ~ /^[0-9]+$/) ? rport_s : 0;
    }
    gsub(/\\/, "\\\\", pname); gsub(/"/, "\\\"", pname);
    printf "{\"proto\":\"%s\",\"state\":\"%s\",\"localIp\":\"%s\",\"localPort\":%s,\"remoteIp\":\"%s\",\"remotePort\":%s,\"pid\":%s,\"processName\":\"%s\"}\n", proto, state, lip, lport, rip, rport, pid, pname
  }
' "$LSOF_RAW" > "$CONNS_JSON"

# 4. Persistence (LaunchAgents / LaunchDaemons / Cron / SSH Keys / Shell Profiles)
echo "[4/7] 采集持久化项 (LaunchAgents / LaunchDaemons / Cron / SSH Keys)..."
PERSIST_JSON="$WORK_DIR/persist.jsonl"
: > "$PERSIST_JSON"
P_IDX=0

add_persist() {
  P_IDX=$((P_IDX + 1))
  printf '{"id":"p_%d","category":%s,"name":%s,"path":%s,"command":%s,"user":%s,"enabled":true,"modifiedAt":%s}\n' \
    "$P_IDX" "$(json_str "$1")" "$(json_str "$2")" "$(json_str "$3")" \
    "$(json_str "$4")" "$(json_str "$5")" "$(json_str "$6")" >> "$PERSIST_JSON"
}

mac_mtime() {
  local epoch
  epoch="$(stat -f '%m' "$1" 2>/dev/null || echo '')"
  [ -n "$epoch" ] && date -u -r "$epoch" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo ''
}

for ldir in "$HOME/Library/LaunchAgents" /Library/LaunchAgents /Library/LaunchDaemons; do
  [ -d "$ldir" ] || continue
  for plist in "$ldir"/*.plist; do
    [ -f "$plist" ] || continue
    pname="$(basename "$plist")"
    mtime="$(mac_mtime "$plist")"
    prog="$(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments' "$plist" 2>/dev/null | tr '\n' ' ' | sed 's/Array { //;s/ }//;s/  */ /g' || true)"
    [ -z "$prog" ] && prog="$(/usr/libexec/PlistBuddy -c 'Print :Program' "$plist" 2>/dev/null || echo '(plist)')"
    add_persist "launchd" "$pname" "$plist" "$prog" "$CURR_USER" "$mtime"
  done
done

# User crontab
crontab -l 2>/dev/null | while IFS= read -r cl; do
  trimmed="$(printf '%s' "$cl" | sed 's/^[[:space:]]*//')"
  case "$trimmed" in ''|'#'*) continue ;; esac
  add_persist "cron" "crontab:$CURR_USER" "crontab" "$trimmed" "$CURR_USER" ""
done

# SSH authorized_keys & shell profiles
if [ -f "$HOME/.ssh/authorized_keys" ]; then
  mtime="$(mac_mtime "$HOME/.ssh/authorized_keys")"
  while IFS= read -r kl; do
    case "$kl" in ''|'#'*) continue ;; esac
    short_k="$(printf '%s' "$kl" | awk '{if(NF>=3) print $1" "substr($2,1,16)"... "$3; else print substr($0,1,60)}')"
    add_persist "ssh_key" "ssh_key:$CURR_USER" "$HOME/.ssh/authorized_keys" "$short_k" "$CURR_USER" "$mtime"
  done < "$HOME/.ssh/authorized_keys"
fi
for pf in "$HOME/.zshrc" "$HOME/.bash_profile" "$HOME/.bashrc"; do
  [ -f "$pf" ] || continue
  susp="$(grep -nE '(curl |wget |nc |/dev/tcp|base64 -D|base64 -d|python.*socket|osascript)' "$pf" 2>/dev/null | head -n 5 || true)"
  if [ -n "$susp" ]; then
    mtime="$(mac_mtime "$pf")"
    while IFS= read -r sl; do
      [ -n "$sl" ] && add_persist "profile" "$(basename "$pf")" "$pf" "$sl" "$CURR_USER" "$mtime"
    done <<< "$susp"
  fi
done

# 5. Local Users
echo "[5/7] 采集本地账号与管理员组..."
USERS_JSON="$WORK_DIR/users.jsonl"
: > "$USERS_JSON"
ADMINS="$(dscl . -read /Groups/admin GroupMembership 2>/dev/null | cut -d: -f2- || echo 'root')"
dscl . -list /Users UniqueID 2>/dev/null | awk '$2 == 0 || $2 >= 500 {print $1"\t"$2}' | while IFS=$'\t' read -r un uid; do
  case "$un" in _*) continue ;; esac
  is_priv="false"
  [ "$uid" = "0" ] && is_priv="true"
  printf '%s' "$ADMINS" | grep -qw "$un" 2>/dev/null && is_priv="true"
  uhome="$(dscl . -read "/Users/$un" NFSHomeDirectory 2>/dev/null | awk '{print $2}' || echo '')"
  ush="$(dscl . -read "/Users/$un" UserShell 2>/dev/null | awk '{print $2}' || echo '')"
  printf '{"username":%s,"uid":%s,"gid":"20","shell":%s,"home":%s,"isPrivileged":%s,"hasPassword":true,"groups":[]}\n' \
    "$(json_str "$un")" "$(json_str "$uid")" "$(json_str "$ush")" "$(json_str "$uhome")" "$is_priv" >> "$USERS_JSON"
done

# 6. Logins & Command History
echo "[6/7] 采集登录记录与终端命令历史..."
LOGINS_JSON="$WORK_DIR/logins.jsonl"
: > "$LOGINS_JSON"
last -50 2>/dev/null > "$WORK_DIR/raw/last.txt" || true
awk '
  /^$/ || /^wtmp begins/ || /^reboot/ || /^shutdown/ { next }
  {
    usr=$1; tty=$2; rest=""; for(i=3;i<=NF;i++) rest=rest" "$i;
    gsub(/"/,"\\\"",usr); gsub(/"/,"\\\"",rest);
    printf "{\"timestamp\":\"\",\"user\":\"%s\",\"sourceIp\":\"\",\"status\":\"success\",\"method\":\"%s\",\"detail\":\"%s\"}\n", usr, (tty ~ /ttys/ ? "terminal" : "interactive"), rest
  }
' "$WORK_DIR/raw/last.txt" >> "$LOGINS_JSON"

CMDS_JSON="$WORK_DIR/cmds.jsonl"
: > "$CMDS_JSON"
for hf in "$HOME/.zsh_history" "$HOME/.bash_history"; do
  [ -r "$hf" ] || continue
  shn="zsh"; case "$hf" in *bash*) shn="bash" ;; esac
  tail -n 60 "$hf" 2>/dev/null | while IFS= read -r cl; do
    clean="$(printf '%s' "$cl" | sed 's/^: [0-9]*:[0-9]*;//')"
    [ -z "$clean" ] && continue
    printf '{"timestamp":"","user":%s,"shell":%s,"command":%s}\n' \
      "$(json_str "$CURR_USER")" "$(json_str "$shn")" "$(json_str "$clean")" >> "$CMDS_JSON"
  done
done

# 7. Suspicious files in /tmp & /Users/Shared
echo "[7/7] 排查临时目录可疑文件..."
FILES_JSON="$WORK_DIR/files.jsonl"
: > "$FILES_JSON"
for td in /tmp /Users/Shared; do
  [ -d "$td" ] || continue
  find "$td" -maxdepth 2 -type f \( -perm +111 -o -name '*.sh' -o -name '*.py' -o -name '*.dmg' -o -name '*.pkg' \) 2>/dev/null | head -n 40 | while IFS= read -r fp; do
    case "$fp" in "$WORK_DIR"*) continue ;; esac
    fsize="$(stat -f '%z' "$fp" 2>/dev/null || echo 0)"
    fmode="$(stat -f '%Sp' "$fp" 2>/dev/null || echo '')"
    fown="$(stat -f '%Su' "$fp" 2>/dev/null || echo '')"
    fmtime="$(mac_mtime "$fp")"
    printf '{"path":%s,"size":%s,"mode":%s,"owner":%s,"modifiedAt":%s,"reason":%s}\n' \
      "$(json_str "$fp")" "${fsize:-0}" "$(json_str "$fmode")" "$(json_str "$fown")" \
      "$(json_str "$fmtime")" "$(json_str "Suspicious file in $td")" >> "$FILES_JSON"
  done
done

jsonl_to_array() {
  printf '['
  [ -s "$1" ] && awk 'NR>1{printf ","} {printf "%s", $0}' "$1"
  printf ']'
}
lines_to_json_array() {
  printf '['; local first=1
  while IFS= read -r l; do
    [ -z "$l" ] && continue
    [ "$first" -eq 0 ] && printf ','; first=0; json_str "$l"
  done < "$1"
  printf ']'
}

TRIAGE_JSON="$WORK_DIR/triage.json"
{
  printf '{"schemaVersion":"2.0","kind":"host_triage","metadata":{'
  printf '"tool":"BloodDog-Triage","collectorVersion":%s,"collectedAt":%s,"os":"macos","osVersion":%s,"kernel":%s,"arch":%s,"hostname":%s,"fqdn":%s,"domain":"","ips":' \
    "$(json_str "$SCRIPT_VER")" "$(json_str "$COLLECTED_AT")" "$(json_str "$OS_VER")" "$(json_str "$KERNEL_VER")" \
    "$(json_str "$ARCH_STR")" "$(json_str "$HOST_NAME")" "$(json_str "$FQDN_STR")"
  lines_to_json_array "$WORK_DIR/raw/ips.txt"
  printf ',"currentUser":%s,"isElevated":%s,"uptime":%s,"bootTime":%s,"timezone":%s,"warnings":' \
    "$(json_str "$CURR_USER")" "$IS_ROOT" "$(json_str "$UPTIME_STR")" "$(json_str "$BOOT_TIME")" "$(json_str "$TZ_STR")"
  lines_to_json_array "$WARNINGS_FILE"
  printf '},"hardware":{"arch":%s,"cpuModel":%s,"cpuCores":%d,"memoryTotalMb":%d,"memoryUsedMb":%d,"manufacturer":"Apple Inc.","model":%s,"serialNumber":%s,"uuid":%s,"virtualization":%s}' \
    "$(json_str "$ARCH_STR")" "$(json_str "$CPU_MODEL")" "${CPU_CORES:-0}" "${MEM_TOTAL_MB:-0}" "${MEM_USED_MB:-0}" \
    "$(json_str "$HW_MODEL")" "$(json_str "$HW_SERIAL")" "$(json_str "$HW_UUID")" "$(json_str "$VIRT_STR")"
  printf ',"networkConfig":{"interfaces":'; jsonl_to_array "$IFACES_JSON"
  printf ',"defaultGateway":%s,"dnsServers":' "$(json_str "$DEFAULT_GW")"
  lines_to_json_array "$WORK_DIR/raw/dns.txt"
  printf ',"hostsEntries":'; jsonl_to_array "$HOSTS_JSON"
  printf ',"arpNeighbors":'; jsonl_to_array "$ARP_JSON"
  printf '},"disks":'; jsonl_to_array "$DISKS_JSON"
  printf ',"securityControls":'; jsonl_to_array "$SEC_JSON"
  printf ',"processes":'; jsonl_to_array "$PROCS_JSON"
  printf ',"connections":'; jsonl_to_array "$CONNS_JSON"
  printf ',"persistence":'; jsonl_to_array "$PERSIST_JSON"
  printf ',"users":'; jsonl_to_array "$USERS_JSON"
  printf ',"logins":'; jsonl_to_array "$LOGINS_JSON"
  printf ',"commands":'; jsonl_to_array "$CMDS_JSON"
  printf ',"suspiciousFiles":'; jsonl_to_array "$FILES_JSON"
  printf ',"events":[]}\n'
} > "$TRIAGE_JSON"

FINAL_FILE="${OUT_DIR}/triage_${SAFE_HOST}_${TS_FILE}.zip"
(cd "$WORK_DIR" && zip -qr "$FINAL_FILE" triage.json raw/)

echo "================================================================"
echo "  采集完成！输出文件: ${FINAL_FILE}"
echo "  请将此文件直接拖入 BloodDog (bloodog.html) 进行可视化应急分析。"
echo "================================================================"
