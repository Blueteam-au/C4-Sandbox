# Parse the rendered EC2Launch script and exercise only its event translator.
# No Windows services, account operations, or cloud access are needed here.
$ErrorActionPreference = 'Stop'
$source = [Console]::In.ReadToEnd()
$errors = $null
$script = [Management.Automation.Language.Parser]::ParseInput($source, [ref]$null, [ref]$errors)
if ($errors.Count) { throw $errors[0] }
$function = $script.Find({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Send-Audit'
}, $false)
if (!$function) { throw 'Missing audit function' }
. ([scriptblock]::Create($function.Extent.Text))
function Send-Record([string]$text) { [Console]::WriteLine($text) }

function Submit-Fixture([int]$code, [hashtable]$fields) {
    $xml = '<Event><EventData>'
    foreach ($pair in $fields.GetEnumerator()) {
        $xml += '<Data Name="' + $pair.Key + '">' + $pair.Value + '</Data>'
    }
    $record = [pscustomobject]@{Id=$code; XML=$xml + '</EventData></Event>'}
    $record | Add-Member -MemberType ScriptMethod -Name ToXml -Value { return $this.XML }
    Send-Audit $record
}

$sid = 'S-1-5-21-1-2-3-1001'
$workspace = 'C:\Sandbox'
$tracked = @{}
$start = @{SubjectUserSid=$sid; NewProcessId='0x80'; ProcessId='0x20'; NewProcessName='C:\Windows\notepad.exe'}
$file = @{SubjectUserSid=$sid; ProcessId='0x80'; ObjectName='C:\Sandbox\notes.txt'; AccessMask='0x2'}
$network = @{ProcessID='128'; DestAddress='192.0.2.1'; DestPort='443'}
Submit-Fixture 5156 $network
Submit-Fixture 4688 $start
Submit-Fixture 4663 $file
$file.ObjectName = 'C:\Other\notes.txt'
Submit-Fixture 4663 $file
Submit-Fixture 5156 $network
$network.DestPort = '8080'
Submit-Fixture 5157 $network
Submit-Fixture 4689 @{ProcessId='0x80'}
Submit-Fixture 5156 $network
$start.SubjectUserSid = 'S-1-5-18'
Submit-Fixture 4688 $start
Submit-Fixture 5156 $network
