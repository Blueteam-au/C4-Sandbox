# EC2Launch runs this once on a fresh, English Windows Server Full Base instance.
# Only public configuration is templated into EC2 user data.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$controller = '@CONTROLLER@'
$port = @PORT@
$publicCertificate = '@CERTIFICATE@'
$lease = '@LEASE@'
$workspace = 'C:\Sandbox'
$account = 'C4Analyst'

function Send-Record([string]$text) {
    $bytes = [Text.Encoding]::UTF8.GetBytes($text + [char]10)
    $stream.Write($bytes, 0, $bytes.Length)
    $stream.Flush()
}

function Receive-Bytes([int]$count) {
    $buffer = New-Object byte[] $count
    $position = 0
    while ($position -lt $count) {
        $length = $stream.Read($buffer, $position, $count - $position)
        if ($length -eq 0) { throw 'Incomplete transfer' }
        $position += $length
    }
    return ,$buffer
}

function Enable-Audit([string]$name, [string]$setting) {
    & auditpol.exe /set "/subcategory:$name" $setting | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not enable Windows auditing' }
}

function Send-Audit($event) {
    $xml = [xml]$event.ToXml()
    $data = @{}
    foreach ($entry in $xml.Event.EventData.Data) { $data[$entry.Name] = $entry.'#text' }
    $mine = $data.SubjectUserSid -eq $sid -or $data.TargetUserSid -eq $sid
    $row = $null
    switch ($event.Id) {
        4688 {
            $processId = [int]$data.NewProcessId
            $tracked.Remove($processId)
            if ($mine) {
                $tracked[$processId] = $true
                $row = @{id=4688; pid=$processId; parent=[int]$data.ProcessId; target=$data.NewProcessName}
            }
        }
        4689 { $tracked.Remove([int]$data.ProcessId) }
        4663 {
            if ($mine -and $data.ObjectName.StartsWith($workspace + '\', [StringComparison]::OrdinalIgnoreCase)) {
                $row = @{id=4663; pid=[int]$data.ProcessId; target=$data.ObjectName; mask=$data.AccessMask}
            }
        }
        { $_ -in 5156, 5157 } {
            if ($tracked.ContainsKey([int]$data.ProcessID)) {
                $row = @{id=$event.Id; pid=[int]$data.ProcessID; target=($data.DestAddress + ':' + $data.DestPort)}
            }
        }
    }
    if ($row) {
        $row.target = $row.target.Substring(0, [Math]::Min($row.target.Length, 384))
        Send-Record ('C4_EVENT ' + ($row | ConvertTo-Json -Compress))
    }
}

try {
    # The instance is configured to terminate on shutdown even if the controller goes away.
    & shutdown.exe /s /t @WATCHDOG@ /f | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not set shutdown deadline' }
    New-NetFirewallRule -DisplayName 'C4 one-time provisioning and audit' -Direction Inbound -Action Allow -Protocol TCP -LocalPort $port -RemoteAddress $controller | Out-Null
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Any, $port)
    $listener.Start(1)
    $connection = $listener.AcceptTcpClient()
    $listener.Stop()
    if ($connection.Client.RemoteEndPoint.Address.ToString() -ne $controller) { throw 'Unexpected controller' }
    # The controller initiates the TCP connection. The guest verifies its TLS certificate.
    $validate = [Net.Security.RemoteCertificateValidationCallback]{
        param($sender, $certificate, $chain, $errors)
        return $null -ne $certificate -and [Convert]::ToBase64String($certificate.GetRawCertData()) -ceq $publicCertificate
    }
    $stream = [Net.Security.SslStream]::new($connection.GetStream(), $false, $validate)
    $stream.ReadTimeout = 90000
    $stream.WriteTimeout = 10000
    $stream.AuthenticateAsClient('c4-sandbox', $null, [Security.Authentication.SslProtocols]::Tls12, $false)
    Send-Record $lease

    # One bounded transfer. No commands, paths or executable launch directives are accepted.
    $passwordBytes = Receive-Bytes 36
    $password = ConvertTo-SecureString ([Text.Encoding]::ASCII.GetString($passwordBytes)) -AsPlainText -Force
    [Array]::Clear($passwordBytes, 0, $passwordBytes.Length)
    $user = New-LocalUser -Name $account -Password $password -UserMayNotChangePassword
    $password.Dispose()
    $sid = $user.SID.Value
    Add-LocalGroupMember -Group 'Remote Desktop Users' -Member $user
    New-Item -Path $workspace -ItemType Directory | Out-Null
    $acl = Get-Acl -Path $workspace -Audit
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($user.SID, 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    $acl.AddAuditRule([Security.AccessControl.FileSystemAuditRule]::new($user.SID, 'WriteData,AppendData,Delete', 'ContainerInherit,ObjectInherit', 'None', 'Success'))
    Set-Acl -Path $workspace -AclObject $acl
    $size = [BitConverter]::ToInt32((Receive-Bytes 4), 0)
    if ($size -lt 1 -or $size -gt @MAX_FILE@) { throw 'Invalid file size' }
    [IO.File]::WriteAllBytes("$workspace\sample.bin", (Receive-Bytes $size))
    $link = (New-Object -ComObject WScript.Shell).CreateShortcut("$env:PUBLIC\Desktop\Sandbox.lnk")
    $link.TargetPath = $workspace
    $link.Save()

    # A second boundary inside the guest complements the private subnet and security group.
    $denied = '@BLOCKED@'.Split(',')
    New-NetFirewallRule -DisplayName 'C4 protected destinations' -Direction Outbound -Action Block -RemoteAddress $denied | Out-Null
    $servers = '@DNS@'
    if ($servers) {
        $interface = Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1
        Set-DnsClientServerAddress -InterfaceIndex $interface.ifIndex -ServerAddresses $servers.Split(',')
    }
    Enable-Audit 'Process Creation' '/success:enable'
    Enable-Audit 'Process Termination' '/success:enable'
    Enable-Audit 'File System' '/success:enable'
    Enable-Audit 'Filtering Platform Connection' '/success:enable'
    Enable-Audit 'Filtering Platform Connection' '/failure:enable'
    $tracked = @{}
    $cursor = (Get-WinEvent -LogName Security -MaxEvents 1).RecordId
    $cert = Get-ChildItem 'Cert:\LocalMachine\Remote Desktop' | Sort-Object NotAfter -Descending | Select-Object -First 1
    if (!$cert) { throw 'RDP certificate unavailable' }
    $hash = [Security.Cryptography.SHA256]::Create().ComputeHash($cert.RawData)
    Send-Record ('C4_RDP ' + [BitConverter]::ToString($hash).Replace('-', '').ToLowerInvariant())

    # Start the user's clock only once the interactive shell exists.
    do {
        Start-Sleep -Seconds 1
        $shell = Get-Process -Name explorer -IncludeUserName -ErrorAction SilentlyContinue | Where-Object { $_.UserName -like "*\$account" }
    } until ($shell)
    Send-Record 'C4_READY'
    while ($true) {
        $xpath = "*[System[(EventID=4688 or EventID=4689 or EventID=4663 or EventID=5156 or EventID=5157) and EventRecordID > $cursor]]"
        try {
            $events = Get-WinEvent -LogName Security -FilterXPath $xpath -Oldest -MaxEvents 128 -ErrorAction Stop
        } catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
            $events = @()
        }
        foreach ($event in $events) {
            Send-Audit $event
            $cursor = $event.RecordId
        }
        $os = Get-CimInstance Win32_OperatingSystem
        $ram = [int](100 - 100 * $os.FreePhysicalMemory / $os.TotalVisibleMemorySize)
        $cpu = (Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'").PercentProcessorTime
        Send-Record "C4_LOAD $cpu $ram"
        Start-Sleep -Seconds 1
    }
} finally {
    if ($stream) { $stream.Dispose() }
    if ($connection) { $connection.Dispose() }
    if ($listener) { $listener.Stop() }
    Stop-Computer -Force
}
