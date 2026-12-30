<#
.SYNOPSIS
    BloodDog — Windows 单文件应急取证只读采集脚本 (零依赖 · PowerShell 5.1/7 原生运行)

.DESCRIPTION
    发给运维或现场人员直接运行即可，无需安装任何第三方软件或模块：
      powershell -ExecutionPolicy Bypass -File .\triage_windows.ps1

    严格只读：采集进程树、网络连接与监听端口、计划任务/服务/注册表启动项/WMI订阅、
    本地用户与管理员组、最近 7 天高危安全/RDP/PowerShell事件、命令历史及可疑临时目录文件，
    打包成单个 triage_<主机名>_<时间>.zip，直接拖入 bloodog.html 可视化分析。
#>

param(
    [string]$OutputDir = (Get-Location).Path,
    [int]$EventDays = 7
)

$ErrorActionPreference = "SilentlyContinue"
$ProgressPreference = "SilentlyContinue"

$CollectedAt = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$TsFile = (Get-Date).ToUniversalTime().ToString("yyyyMMdd_HHmmss")
$HostName = $env:COMPUTERNAME
$SafeHost = ($HostName -replace '[^A-Za-z0-9._-]', '_')
$WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("bloodog_win_" + [Guid]::NewGuid().ToString("N").Substring(0,8))
New-Item -ItemType Directory -Path (Join-Path $WorkDir "raw") -Force | Out-Null

$Warnings = New-Object System.Collections.Generic.List[string]
$IsElevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $IsElevated) {
    $Warnings.Add("当前未以管理员身份运行，Security 日志、部分系统进程命令行及 WMI 订阅可能无法读取。建议使用管理员 PowerShell 重新采集。")
}

Write-Host "================================================================" -ForegroundColor Cyan
Write-Host "  BloodDog Windows 应急取证只读采集器 v2.0" -ForegroundColor Cyan
Write-Host "  主机: $HostName | 管理员权限: $IsElevated | 时间: $CollectedAt"
Write-Host "================================================================" -ForegroundColor Cyan

# 1. Host Metadata, Hardware, Network Config, Disks & Security Posture
Write-Host "[1/7] 采集主机画像、硬件规格、网卡配置、磁盘与安全基线..."
$cs = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$bios = Get-CimInstance Win32_BIOS | Select-Object -First 1
$csp = Get-CimInstance Win32_ComputerSystemProduct | Select-Object -First 1
$ips = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -ne '127.0.0.1' -and $_.IPAddress -notlike '169.254.*' } | Select-Object -ExpandProperty IPAddress -Unique)
$uptimeSpan = (Get-Date) - $os.LastBootUpTime
$uptimeStr = "up {0}d {1}h {2}m" -f [int]$uptimeSpan.TotalDays, $uptimeSpan.Hours, $uptimeSpan.Minutes
$bootIso = if ($os.LastBootUpTime) { $os.LastBootUpTime.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") } else { "" }
$fqdn = if ($cs.PartOfDomain -and $cs.Domain) { "$HostName.$($cs.Domain)" } else { $HostName }
$memTotalMb = [int][math]::Round(([double]$cs.TotalPhysicalMemory / 1MB))
$memFreeMb = [int][math]::Round(([double]$os.FreePhysicalMemory / 1024))
$memUsedMb = [Math]::Max(0, $memTotalMb - $memFreeMb)
$virtStr = "Physical"
if (("$($cs.Manufacturer) $($cs.Model)") -match '(VMware|Virtual|KVM|QEMU|Hyper-V|Xen|Amazon|Google|Parallels)') {
    $virtStr = "VM ($($cs.Manufacturer))"
}
$hardware = [ordered]@{
    arch           = [string]$os.OSArchitecture
    cpuModel       = [string]$cpu.Name
    cpuCores       = [int]$cs.NumberOfLogicalProcessors
    memoryTotalMb  = $memTotalMb
    memoryUsedMb   = $memUsedMb
    manufacturer   = [string]$cs.Manufacturer
    model          = [string]$cs.Model
    serialNumber   = [string]$bios.SerialNumber
    uuid           = [string]$csp.UUID
    virtualization = $virtStr
}

# Network Interfaces, Gateway, DNS, Hosts, ARP
$ifacesList = New-Object System.Collections.Generic.List[object]
foreach ($nic in (Get-NetAdapter)) {
    $v4 = @(Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" })
    $v6 = @(Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv6 | Where-Object { $_.IPAddress -notlike 'fe80*' } | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" })
    $st = if ($nic.Status -eq 'Up') { 'UP' } else { 'DOWN' }
    $ifacesList.Add([ordered]@{
        name   = [string]$nic.Name
        mac    = ([string]$nic.MacAddress).ToLower().Replace('-', ':')
        ipv4   = $v4
        ipv6   = $v6
        status = $st
        mtu    = [int]$nic.MtuSize
        type   = [string]$nic.InterfaceDescription
    })
}
$defRoute = Get-NetRoute -DestinationPrefix "0.0.0.0/0" | Sort-Object RouteMetric | Select-Object -First 1
$defaultGw = if ($defRoute) { "$($defRoute.NextHop) ($($defRoute.InterfaceAlias))" } else { "" }
$dnsServers = @(Get-DnsClientServerAddress -AddressFamily IPv4 | ForEach-Object { $_.ServerAddresses } | Where-Object { $_ } | Select-Object -Unique)
$hostsEntries = New-Object System.Collections.Generic.List[object]
$hostsPath = "$env:SystemRoot\System32\drivers\etc\hosts"
if (Test-Path $hostsPath) {
    Get-Content $hostsPath | ForEach-Object {
        $line = ($_ -replace '#.*', '').Trim()
        if ($line) {
            $parts = $line -split '\s+'
            if ($parts.Length -ge 2 -and -not (($parts[0] -in @('127.0.0.1','::1')) -and $parts[1] -eq 'localhost')) {
                $hostsEntries.Add([ordered]@{ ip = $parts[0]; hostnames = @($parts[1..($parts.Length-1)]) })
            }
        }
    }
}
$arpList = New-Object System.Collections.Generic.List[object]
foreach ($n in (Get-NetNeighbor -AddressFamily IPv4 | Where-Object { $_.State -in @('Reachable','Stale','Permanent') } | Select-Object -First 60)) {
    if ($n.LinkLayerAddress -and $n.LinkLayerAddress -ne '00-00-00-00-00-00') {
        $arpList.Add([ordered]@{
            ip    = [string]$n.IPAddress
            mac   = ([string]$n.LinkLayerAddress).ToLower().Replace('-', ':')
            iface = [string]$n.InterfaceAlias
            state = [string]$n.State
        })
    }
}
$networkConfig = [ordered]@{
    interfaces     = @($ifacesList)
    defaultGateway = $defaultGw
    dnsServers     = $dnsServers
    hostsEntries   = @($hostsEntries)
    arpNeighbors   = @($arpList)
}

# Disks
$disksList = New-Object System.Collections.Generic.List[object]
foreach ($d in (Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3")) {
    $totGb = [math]::Round(([double]$d.Size / 1GB), 1)
    $usedGb = [math]::Round((([double]$d.Size - [double]$d.FreeSpace) / 1GB), 1)
    $pct = if ($d.Size -gt 0) { [int][math]::Round((([double]$d.Size - [double]$d.FreeSpace) / [double]$d.Size) * 100) } else { 0 }
    $disksList.Add([ordered]@{
        device      = [string]$d.DeviceID
        mountPoint  = [string]$d.DeviceID
        fsType      = [string]$d.FileSystem
        totalGb     = $totGb
        usedGb      = $usedGb
        usedPercent = $pct
    })
}

# Security Posture Controls
$secControls = New-Object System.Collections.Generic.List[object]
try {
    $mp = Get-MpComputerStatus
    if ($mp) {
        $secControls.Add([ordered]@{
            name   = "Windows Defender 实时防护"
            status = if ($mp.RealTimeProtectionEnabled) { "enabled" } else { "disabled" }
            detail = "RTP=$($mp.RealTimeProtectionEnabled) · AV=$($mp.AntivirusEnabled) · Sig=$($mp.AntivirusSignatureVersion)"
        })
    }
} catch {}
try {
    $fwProfs = @(Get-NetFirewallProfile)
    $offProfs = @($fwProfs | Where-Object { -not $_.Enabled } | Select-Object -ExpandProperty Name)
    $secControls.Add([ordered]@{
        name   = "Windows 防火墙"
        status = if ($offProfs.Count -eq 0) { "enabled" } else { "disabled" }
        detail = if ($offProfs.Count -eq 0) { "Domain / Private / Public 全部已启用" } else { "已关闭配置集: $($offProfs -join ', ')" }
    })
} catch {}
$uac = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name EnableLUA).EnableLUA
$secControls.Add([ordered]@{
    name   = "UAC 用户账户控制"
    status = if ($uac -eq 1) { "enabled" } else { "disabled" }
    detail = "EnableLUA=$uac"
})
$rdpDeny = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" -Name fDenyTSConnections).fDenyTSConnections
$secControls.Add([ordered]@{
    name   = "RDP 远程桌面服务"
    status = if ($rdpDeny -eq 1) { "enabled" } else { "warning" }
    detail = if ($rdpDeny -eq 1) { "已禁用 RDP (fDenyTSConnections=1)" } else { "已开启 RDP 远程桌面 (3389)" }
})

# 2. Processes
Write-Host "[2/7] 采集进程树、完整命令行与可执行路径..."
$procMap = @{}
$processes = New-Object System.Collections.Generic.List[object]
$wmiProcs = Get-CimInstance Win32_Process
foreach ($p in $wmiProcs) {
    $procMap[[int]$p.ProcessId] = $p.Name
    $owner = ""
    try {
        $ownObj = Invoke-CimMethod -InputObject $p -MethodName GetOwner
        if ($ownObj.ReturnValue -eq 0 -and $ownObj.User) {
            $owner = if ($ownObj.Domain) { "$($ownObj.Domain)\$($ownObj.User)" } else { $ownObj.User }
        }
    } catch {}
    $startIso = ""
    if ($p.CreationDate) {
        try { $startIso = $p.CreationDate.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") } catch {}
    }
    $processes.Add([ordered]@{
        pid       = [int]$p.ProcessId
        ppid      = [int]$p.ParentProcessId
        user      = $owner
        name      = [string]$p.Name
        exe       = [string]$p.ExecutablePath
        deleted   = $false
        cmdline   = if ($p.CommandLine) { [string]$p.CommandLine } else { [string]$p.Name }
        startTime = $startIso
        cpu       = 0
        mem       = [math]::Round(([double]$p.WorkingSetSize / 1MB), 1)
        cwd       = ""
    })
}

# 3. Network Connections
Write-Host "[3/7] 采集 TCP/UDP 网络连接与监听端口..."
$connections = New-Object System.Collections.Generic.List[object]
foreach ($c in (Get-NetTCPConnection)) {
    $pidVal = [int]$c.OwningProcess
    $pname = if ($procMap.ContainsKey($pidVal)) { $procMap[$pidVal] } else { "" }
    $stateStr = switch ($c.State.ToString()) {
        "Listen" { "LISTEN" }
        "Established" { "ESTABLISHED" }
        default { $c.State.ToString().ToUpper() }
    }
    $connections.Add([ordered]@{
        proto       = "tcp"
        state       = $stateStr
        localIp     = [string]$c.LocalAddress
        localPort   = [int]$c.LocalPort
        remoteIp    = [string]$c.RemoteAddress
        remotePort  = [int]$c.RemotePort
        pid         = $pidVal
        processName = [string]$pname
    })
}
foreach ($u in (Get-NetUDPEndpoint)) {
    $pidVal = [int]$u.OwningProcess
    $pname = if ($procMap.ContainsKey($pidVal)) { $procMap[$pidVal] } else { "" }
    $connections.Add([ordered]@{
        proto       = "udp"
        state       = "LISTEN"
        localIp     = [string]$u.LocalAddress
        localPort   = [int]$u.LocalPort
        remoteIp    = "0.0.0.0"
        remotePort  = 0
        pid         = $pidVal
        processName = [string]$pname
    })
}

# 4. Persistence (Registry Run, Scheduled Tasks, Non-Microsoft/Suspicious Services, WMI, Startup)
Write-Host "[4/7] 采集持久化项 (注册表 Run / 计划任务 / 服务 / WMI 订阅 / 启动目录)..."
$persistence = New-Object System.Collections.Generic.List[object]
$pIdx = 0
function Add-PersistItem($cat, $name, $path, $cmd, $usr, $mod) {
    $script:pIdx++
    $persistence.Add([ordered]@{
        id         = "p_$($script:pIdx)"
        category   = [string]$cat
        name       = [string]$name
        path       = [string]$path
        command    = [string]$cmd
        user       = [string]$usr
        enabled    = $true
        modifiedAt = [string]$mod
    })
}

# 4a. Registry Run / RunOnce
$runKeys = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
)
foreach ($rk in $runKeys) {
    if (Test-Path $rk) {
        $props = Get-ItemProperty -Path $rk
        foreach ($prop in $props.PSObject.Properties) {
            if ($prop.Name -in @("PSPath","PSParentPath","PSChildName","PSDrive","PSProvider")) { continue }
            Add-PersistItem "registry_run" $prop.Name $rk ([string]$prop.Value) $env:USERNAME ""
        }
    }
}

# 4b. Scheduled Tasks (exclude noisy built-in \Microsoft\Windows\* unless pointing to powershell/cmd/temp)
foreach ($t in (Get-ScheduledTask)) {
    if ($t.State -eq "Disabled") { continue }
    $acts = @($t.Actions | ForEach-Object { ($_.Execute + " " + $_.Arguments).Trim() }) -join " ; "
    if (-not $acts) { continue }
    $isBuiltin = ($t.TaskPath -like "\Microsoft\Windows\*")
    $looksSusp = ($acts -match '(powershell|pwsh|cmd\.exe|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|\\Temp\\|\\Public\\)')
    if ($isBuiltin -and -not $looksSusp) { continue }
    Add-PersistItem "scheduled_task" $t.TaskName ($t.TaskPath + $t.TaskName) $acts ([string]$t.Principal.UserId) ""
}

# 4c. Auto-start Services (focus on non-system32 or suspicious commandlines)
foreach ($svc in (Get-CimInstance Win32_Service | Where-Object { $_.StartMode -eq "Auto" -or $_.State -eq "Running" })) {
    $pn = [string]$svc.PathName
    if (-not $pn) { continue }
    $isSystem = ($pn -match '^"?C:\\Windows\\system32\\svchost\.exe')
    if ($isSystem) { continue }
    Add-PersistItem "service" $svc.Name $pn $pn ([string]$svc.StartName) ""
}

# 4d. WMI Permanent Event Subscriptions (high-signal persistence!)
foreach ($consumer in (Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer)) {
    Add-PersistItem "wmi" $consumer.Name "root\subscription:CommandLineEventConsumer" ([string]$consumer.CommandLineTemplate) "SYSTEM" ""
}
foreach ($consumer in (Get-CimInstance -Namespace root\subscription -ClassName ActiveScriptEventConsumer)) {
    Add-PersistItem "wmi" $consumer.Name "root\subscription:ActiveScriptEventConsumer" ([string]$consumer.ScriptText) "SYSTEM" ""
}

# 4e. Startup Folders
$startupDirs = @(
    "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup",
    "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"
)
foreach ($sd in $startupDirs) {
    if (Test-Path $sd) {
        Get-ChildItem -Path $sd -File | ForEach-Object {
            Add-PersistItem "startup" $_.Name $_.FullName $_.FullName $env:USERNAME $_.LastWriteTimeUtc.ToString("yyyy-MM-ddTHH:mm:ssZ")
        }
    }
}

# 5. Local Users & Administrators
Write-Host "[5/7] 采集本地用户与管理员组成员..."
$users = New-Object System.Collections.Generic.List[object]
$adminMembers = @()
try { $adminMembers = @(Get-LocalGroupMember -Group "Administrators" | Select-Object -ExpandProperty Name) } catch {}
foreach ($u in (Get-LocalUser)) {
    $isPriv = $false
    foreach ($am in $adminMembers) {
        if ($am -like "*\$($u.Name)" -or $am -eq $u.Name) { $isPriv = $true; break }
    }
    $users.Add([ordered]@{
        username     = [string]$u.Name
        uid          = [string]$u.SID.Value
        gid          = ""
        shell        = if ($u.Enabled) { "Enabled" } else { "Disabled" }
        home         = ""
        isPrivileged = $isPriv
        hasPassword  = [bool]$u.PasswordRequired
        groups       = if ($isPriv) { @("Administrators") } else { @("Users") }
    })
}

# 6. Key Security / System / PowerShell Events + PowerShell Command History
Write-Host "[6/7] 提取最近 $EventDays 天高危事件日志与 PowerShell 命令历史..."
$logins = New-Object System.Collections.Generic.List[object]
$events = New-Object System.Collections.Generic.List[object]
$commands = New-Object System.Collections.Generic.List[object]
$since = (Get-Date).AddDays(-$EventDays)

# Security Event IDs: 4624/4625 (Logon), 4720/4724/4725/4728/4732 (Acct/Group), 4698 (Task), 1102 (Log Clear)
$secIds = @(4624, 4625, 4720, 4724, 4725, 4728, 4732, 4698, 1102)
$secEvents = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = $secIds; StartTime = $since } -MaxEvents 250
foreach ($ev in $secEvents) {
    $ts = $ev.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $msg = ($ev.Message -split "`r?`n")[0]
    $xml = [xml]$ev.ToXml()
    $data = @{}
    foreach ($d in $xml.Event.EventData.Data) { $data[$d.Name] = $d.'#text' }
    $srcIp = [string]$data['IpAddress']
    $acct = [string]$data['TargetUserName']
    $ltype = [string]$data['LogonType']

    if ($ev.Id -in @(4624, 4625)) {
        if ($acct -match '\$$' -or $ltype -in @('0','5')) { continue }
        $m = switch ($ltype) { '10' { 'rdp' } '3' { 'network' } '2' { 'interactive' } default { "type_$ltype" } }
        $logins.Add([ordered]@{
            timestamp = $ts
            user      = $acct
            sourceIp  = if ($srcIp -and $srcIp -ne '-') { $srcIp } else { "" }
            status    = if ($ev.Id -eq 4624) { "success" } else { "failed" }
            method    = $m
            detail    = "LogonType=$ltype"
        })
    } else {
        $lvl = if ($ev.Id -in @(1102, 4720, 4728, 4732)) { "critical" } else { "warning" }
        $events.Add([ordered]@{
            timestamp = $ts
            source    = "Security"
            eventId   = [string]$ev.Id
            level     = $lvl
            user      = $acct
            sourceIp  = $srcIp
            summary   = $msg
            detail    = ($ev.Message.Substring(0, [Math]::Min(400, $ev.Message.Length)))
        })
    }
}

# System Event 7045 (New Service Installed) & 104 (Log Cleared)
foreach ($ev in (Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = @(7045, 104); StartTime = $since } -MaxEvents 60)) {
    $events.Add([ordered]@{
        timestamp = $ev.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        source    = "System"
        eventId   = [string]$ev.Id
        level     = "critical"
        user      = ""
        sourceIp  = ""
        summary   = ($ev.Message -split "`r?`n")[0]
        detail    = ($ev.Message.Substring(0, [Math]::Min(400, $ev.Message.Length)))
    })
}

# PowerShell ScriptBlock 4104 (suspicious snippets)
foreach ($ev in (Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; StartTime = $since } -MaxEvents 60)) {
    if ($ev.Message -match '(DownloadString|FromBase64String|Invoke-Expression|IEX|Net\.WebClient|Reflection\.Assembly|-enc|amsi|Mimikatz|SharpHound)') {
        $events.Add([ordered]@{
            timestamp = $ev.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
            source    = "PowerShell"
            eventId   = "4104"
            level     = "critical"
            user      = ""
            sourceIp  = ""
            summary   = "Suspicious PowerShell ScriptBlock"
            detail    = ($ev.Message.Substring(0, [Math]::Min(500, $ev.Message.Length)))
        })
    }
}

# PowerShell ConsoleHost_history.txt across user profiles
Get-ChildItem "C:\Users\*\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt" | ForEach-Object {
    $profUser = $_.FullName.Split('\')[2]
    Get-Content $_.FullName -Tail 60 | ForEach-Object {
        if ($_.Trim()) {
            $commands.Add([ordered]@{
                timestamp = ""
                user      = $profUser
                shell     = "powershell"
                command   = $_.Trim()
            })
        }
    }
}

# 7. Suspicious files in Public / Temp
Write-Host "[7/7] 排查 Public / Temp 可疑可执行文件..."
$suspFiles = New-Object System.Collections.Generic.List[object]
$checkDirs = @("C:\Users\Public", "C:\Windows\Temp", $env:TEMP)
foreach ($cd in $checkDirs) {
    if (-not (Test-Path $cd)) { continue }
    Get-ChildItem -Path $cd -Recurse -Depth 2 -File | Where-Object {
        $_.Extension -in @('.exe','.dll','.ps1','.bat','.vbs','.js','.hta','.zip','.7z') -and $_.LastWriteTime -gt $since
    } | Select-Object -First 40 | ForEach-Object {
        $suspFiles.Add([ordered]@{
            path       = $_.FullName
            size       = [long]$_.Length
            mode       = $_.Attributes.ToString()
            owner      = ""
            modifiedAt = $_.LastWriteTimeUtc.ToString("yyyy-MM-ddTHH:mm:ssZ")
            reason     = "Recent executable/script in $cd"
        })
    }
}

# Assemble & Zip
$snapshot = [ordered]@{
    schemaVersion    = "2.0"
    kind             = "host_triage"
    metadata         = [ordered]@{
        tool             = "BloodDog-Triage"
        collectorVersion = "2.0"
        collectedAt      = $CollectedAt
        os               = "windows"
        osVersion        = [string]$os.Caption
        kernel           = [string]$os.Version
        arch             = [string]$os.OSArchitecture
        hostname         = $HostName
        fqdn             = $fqdn
        domain           = [string]$cs.Domain
        ips              = $ips
        currentUser      = "$env:USERDOMAIN\$env:USERNAME"
        isElevated       = $IsElevated
        uptime           = $uptimeStr
        bootTime         = $bootIso
        timezone         = [TimeZoneInfo]::Local.StandardName
        warnings         = @($Warnings)
    }
    hardware         = $hardware
    networkConfig    = $networkConfig
    disks            = @($disksList)
    securityControls = @($secControls)
    processes        = @($processes)
    connections      = @($connections)
    persistence      = @($persistence)
    users            = @($users)
    logins           = @($logins)
    commands         = @($commands)
    suspiciousFiles  = @($suspFiles)
    events           = @($events)
}

$triageJsonPath = Join-Path $WorkDir "triage.json"
$snapshot | ConvertTo-Json -Depth 8 -Compress | Set-Content -Path $triageJsonPath -Encoding UTF8

$outZip = Join-Path $OutputDir ("triage_{0}_{1}.zip" -f $SafeHost, $TsFile)
if (Test-Path $outZip) { Remove-Item $outZip -Force }
Compress-Archive -Path $triageJsonPath -DestinationPath $outZip -CompressionLevel Optimal
Remove-Item -Path $WorkDir -Recurse -Force

Write-Host "================================================================" -ForegroundColor Green
Write-Host "  采集完成！(严格只读，未对系统做任何修改)" -ForegroundColor Green
Write-Host "  输出文件: $outZip" -ForegroundColor Green
Write-Host "  请将此文件直接拖入 BloodDog (bloodog.html) 进行可视化应急分析。" -ForegroundColor Green
Write-Host "================================================================" -ForegroundColor Green
