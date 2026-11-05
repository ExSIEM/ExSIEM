# ExSIEM — mock ScheduledTasks cmdlets for
# tests/agents-installed-agents-adopt-the-bootstrap-on-every-platform.test.ts.
#
# Prepended by fake-powershell.cjs to the agent's REAL program text when a
# PowerShell (pwsh) is available, so that text is parsed and executed by
# PowerShell itself. The task lives in the JSON file named by
# $env:EXSIEM_FAKE_TASK; the knobs and their meaning are the same as the
# emulator's in fake-powershell.cjs.

function Read-FakeState { Get-Content -Raw -LiteralPath $env:EXSIEM_FAKE_TASK | ConvertFrom-Json }
function Write-FakeState($s) { $s | ConvertTo-Json -Depth 8 | Set-Content -NoNewline -LiteralPath $env:EXSIEM_FAKE_TASK }
function Assert-FakeTask($s, $name, $taskPath) {
  if ($name -ne $s.task.name -or $taskPath -ne $s.task.taskPath) {
    throw "No MSFT_ScheduledTask objects found with property 'TaskName' equal to '$name'."
  }
}

function Get-ScheduledTask {
  param([string]$TaskName, [string]$TaskPath)
  $s = Read-FakeState
  if ($s.knobs.describeFails) { throw 'fake: describe fails' }
  Assert-FakeTask $s $TaskName $TaskPath
  $acts = @(foreach ($a in @($s.task.actions)) {
    [pscustomobject]@{ CimClass = [pscustomobject]@{ CimClassName = $a.type }; Execute = $a.execute; Arguments = $a.arguments; WorkingDirectory = $a.workingDirectory }
  })
  $trigs = @(foreach ($g in @($s.task.triggers)) { [pscustomobject]@{ CimClass = [pscustomobject]@{ CimClassName = $g } } })
  [pscustomobject]@{
    TaskName = $s.task.name; TaskPath = $s.task.taskPath; State = $s.task.state
    Principal = [pscustomobject]@{ UserId = $s.task.userId; LogonType = $s.task.logonType; RunLevel = $s.task.runLevel }
    Triggers = $trigs; Actions = $acts
  }
}

function Export-ScheduledTask {
  param([string]$TaskName, [string]$TaskPath)
  $s = Read-FakeState
  Assert-FakeTask $s $TaskName $TaskPath
  $e = { param($v) [System.Security.SecurityElement]::Escape([string]$v) }
  $uid = if ($s.task.userId -eq 'SYSTEM') { 'S-1-5-18' } else { $s.task.userId }
  $lines = @('<?xml version="1.0" encoding="UTF-16"?>', '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">', '  <Triggers>')
  foreach ($g in @($s.task.triggers)) { $lines += '    <BootTrigger><Enabled>true</Enabled></BootTrigger>' }
  $lines += '  </Triggers>'
  $lines += '  <Principals><Principal id="Author">'
  $lines += ('    <UserId>' + (& $e $uid) + '</UserId><RunLevel>HighestAvailable</RunLevel>')
  $lines += '  </Principal></Principals>'
  $lines += '  <Settings><RestartOnFailure><Interval>PT1M</Interval><Count>3</Count></RestartOnFailure><ExecutionTimeLimit>PT0S</ExecutionTimeLimit></Settings>'
  $lines += '  <Actions Context="Author">'
  foreach ($a in @($s.task.actions)) {
    $lines += ('    <Exec><Command>' + (& $e $a.execute) + '</Command><Arguments>' + (& $e $a.arguments) + '</Arguments><WorkingDirectory>' + (& $e $a.workingDirectory) + '</WorkingDirectory></Exec>')
  }
  $lines += '  </Actions>'
  $lines += '</Task>'
  $lines -join "`r`n"
}

function Set-ScheduledTask {
  param([Parameter(ValueFromPipeline = $true)]$InputObject)
  $s = Read-FakeState
  Assert-FakeTask $s $InputObject.TaskName $InputObject.TaskPath
  $from = $env:EXSIEM_PS_FROM
  if ($from -and $s.knobs.setFails) { throw 'fake: Set-ScheduledTask : Access is denied.' }
  if (-not $from -and $s.knobs.restoreArgsFails) { throw 'fake: Set-ScheduledTask (restore) : Access is denied.' }
  if ($from -and $s.knobs.setIgnored) { return $InputObject }
  $s.task.actions = @(foreach ($a in @($InputObject.Actions)) {
    [pscustomobject]@{ type = $a.CimClass.CimClassName; execute = $a.Execute; arguments = $a.Arguments; workingDirectory = $a.WorkingDirectory }
  })
  if ($from -and $s.knobs.setClobbers) { $s.task.actions[0].workingDirectory = 'C:\Elsewhere' }
  Write-FakeState $s
  $InputObject
}

function Register-ScheduledTask {
  param([string]$TaskName, [string]$TaskPath, [string]$Xml, [switch]$Force)
  $s = Read-FakeState
  Assert-FakeTask $s $TaskName $TaskPath
  if ($s.knobs.registerFails) { throw 'fake: Register-ScheduledTask : Access is denied.' }
  $doc = [xml]$Xml
  $s.task.actions = @(foreach ($x in @($doc.Task.Actions.Exec)) {
    [pscustomobject]@{ type = 'MSFT_TaskExecAction'; execute = [string]$x.Command; arguments = [string]$x.Arguments; workingDirectory = [string]$x.WorkingDirectory }
  })
  Write-FakeState $s
}
