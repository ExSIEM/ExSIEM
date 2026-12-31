/**
 * The Windows agent's two windows: the setup window ExSIEMAgent.exe shows when
 * it is double-clicked, and the notification-area icon (ExSIEMAgentTray.exe)
 * that people at the machine can keep.
 *
 * Both are Windows Forms, driven by Windows PowerShell 5.1 — present on every
 * supported Windows, nothing to download, nothing to sign separately. The same
 * rule as the rest of the installer holds (agent/exsiem-agent-sea.js, ps()):
 * the PROGRAM text is a constant, and every value it needs (a path, the server
 * address) arrives as an environment variable read with $env:, never spliced
 * into the script.
 *
 * SETUP WINDOW. The installer itself stays in Node (install() in
 * exsiem-agent-sea.js): the window only shows what it does. They talk over the
 * PowerShell process's standard streams, one line per message:
 *
 *   window → installer   START {"tray":true}      the person pressed Install
 *                        CANCEL                   …or Cancel, before anything ran
 *   installer → window   {"t":"step","n":3,"of":7,"title":"…"}
 *                        {"t":"line","text":"…","warn":false}
 *                        {"t":"done","ok":true,"verdict":"…","url":"https://…","log":"C:\\…"}
 *
 * In EXSIEM_UI_AUTOTEST=1 the window presses Install itself, and closes itself
 * when the installer is done, printing what it showed as GUI-… lines — so the
 * Windows lane exercises the real window, not a stand-in.
 *
 * NOTIFICATION-AREA ICON. Reads status.json (exsiem-statusfile.js), which any
 * signed-in user may read and only SYSTEM/Administrators may write. Green when
 * ExSIEM answered within three minutes, red when it has not, amber before the
 * agent has written anything. What it can do, from its menu:
 *   Show status…                     the fields of status.json, refreshed
 *   Open ExSIEM                      the server's address, in the browser
 *   Run diagnostics (Administrator)  ExSIEMAgent.exe --status, elevated
 *   Restart the agent (Administrator) ExSIEMAgent.exe --restart, elevated
 *   Agent console (Administrator)    ExSIEMAgent.exe --agent-console, elevated:
 *                                    the local console page (exsiem-console.js)
 *   Don't show this icon when I sign in   a per-user choice (HKCU)
 *   Close
 * It never holds a credential and cannot change the agent without the
 * Administrator prompt Windows shows for the two elevated items.
 */
"use strict";

const TRAY_EXE_NAME = "ExSIEMAgentTray.exe";
const TRAY_RUN_VALUE = "ExSIEM Agent Tray";
const RUN_KEY = "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run";
const ARP_KEY = "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\ExSIEMAgent";

/**
 * A copy of a PE image marked as a WINDOWS (GUI) subsystem program instead of a
 * CONSOLE one. The bytes are otherwise identical — the same Node, the same
 * agent — but Windows gives it no console window when it starts, which is what
 * an icon launched at every sign-in needs. (Node gives a GUI-subsystem process
 * a no-op stdout, so nothing it prints can fail.)
 *
 * The Subsystem field is the 16-bit value at offset 68 of the optional header:
 * e_lfanew (offset 0x3C) + 4 ("PE\0\0") + 20 (COFF header) + 68.
 */
function withGuiSubsystem(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 0x40 || buf.toString("latin1", 0, 2) !== "MZ") throw new Error("not a PE image (no MZ header)");
  const pe = buf.readUInt32LE(0x3c);
  if (pe + 24 + 70 > buf.length || buf.toString("latin1", pe, pe + 4) !== "PE\u0000\u0000") throw new Error("not a PE image (no PE signature)");
  const magic = buf.readUInt16LE(pe + 24);
  if (magic !== 0x10b && magic !== 0x20b) throw new Error(`unexpected optional-header magic 0x${magic.toString(16)}`);
  const at = pe + 24 + 68;
  const out = Buffer.from(buf);
  out.writeUInt16LE(2, at); // IMAGE_SUBSYSTEM_WINDOWS_GUI
  return out;
}

/** The Subsystem value of a PE image (2 GUI, 3 console), or null. */
function peSubsystem(buf) {
  try {
    if (buf.toString("latin1", 0, 2) !== "MZ") return null;
    const pe = buf.readUInt32LE(0x3c);
    if (buf.toString("latin1", pe, pe + 4) !== "PE\u0000\u0000") return null;
    return buf.readUInt16LE(pe + 24 + 68);
  } catch { return null; }
}

// ── registry: the icon at sign-in, and Apps & features ───────────────────────
// Set-ItemProperty on an existing key, never New-Item -Force: on a registry key
// that already exists, New-Item -Force REPLACES it, values and all — the Run key
// holds every other program's autostart.
const PS_TRAY_AUTOSTART_ON = [
  "$ErrorActionPreference = 'Stop'",
  "Set-ItemProperty -LiteralPath $env:EXSIEM_PS_RUNKEY -Name $env:EXSIEM_PS_RUNNAME -Value $env:EXSIEM_PS_RUNCMD -Type String",
  "(Get-ItemProperty -LiteralPath $env:EXSIEM_PS_RUNKEY -Name $env:EXSIEM_PS_RUNNAME).($env:EXSIEM_PS_RUNNAME)",
].join("\n");

const PS_TRAY_AUTOSTART_OFF = [
  "Remove-ItemProperty -LiteralPath $env:EXSIEM_PS_RUNKEY -Name $env:EXSIEM_PS_RUNNAME -ErrorAction SilentlyContinue",
  "Get-Process -Name 'ExSIEMAgentTray' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue",
].join("\n");

// The entry in Settings → Apps (and Programs and Features). Its key is ours
// alone, so creating it with -Force is right here.
const PS_ARP_REGISTER = [
  "$ErrorActionPreference = 'Stop'",
  "$k = $env:EXSIEM_PS_ARPKEY",
  "New-Item -Path $k -Force | Out-Null",
  "Set-ItemProperty -LiteralPath $k -Name DisplayName -Value 'ExSIEM Agent'",
  "Set-ItemProperty -LiteralPath $k -Name DisplayVersion -Value $env:EXSIEM_PS_VERSION",
  "Set-ItemProperty -LiteralPath $k -Name Publisher -Value 'ExSIEM'",
  "Set-ItemProperty -LiteralPath $k -Name InstallLocation -Value $env:EXSIEM_PS_DIR",
  "Set-ItemProperty -LiteralPath $k -Name DisplayIcon -Value $env:EXSIEM_PS_EXE",
  "Set-ItemProperty -LiteralPath $k -Name UninstallString -Value $env:EXSIEM_PS_UNINSTALL",
  "Set-ItemProperty -LiteralPath $k -Name URLInfoAbout -Value $env:EXSIEM_PS_URL",
  "Set-ItemProperty -LiteralPath $k -Name NoModify -Value 1 -Type DWord",
  "Set-ItemProperty -LiteralPath $k -Name NoRepair -Value 1 -Type DWord",
  "Set-ItemProperty -LiteralPath $k -Name EstimatedSize -Value ([int]$env:EXSIEM_PS_SIZEKB) -Type DWord",
  "(Get-ItemProperty -LiteralPath $k).DisplayName",
].join("\n");

const PS_ARP_REMOVE = "Remove-Item -LiteralPath $env:EXSIEM_PS_ARPKEY -Recurse -Force -ErrorAction SilentlyContinue";

// Uninstall's last act: the running executable cannot delete itself, so a
// detached PowerShell waits for that process to exit, then removes the folder.
// It used to try for ~23 s with every error suppressed; on the Windows runner
// the folder outlived it and nothing said why. Now it waits on the process
// itself, retries for 60 s, and when it still fails it writes the reason to
// EXSIEM_PS_LOG (in %TEMP%), which --uninstall names.
const PS_REMOVE_DIR_LATER = [
  "$dir = $env:EXSIEM_PS_DIR; $file = $env:EXSIEM_PS_FILE",
  "function Note($m) { try { Add-Content -LiteralPath $env:EXSIEM_PS_LOG -Value ((Get-Date -Format o) + ' ' + $m) } catch { } }",
  "Note ('removal started: folder=' + $dir + ' moved-exe=' + $file)",
  "try { Wait-Process -Id ([int]$env:EXSIEM_PS_PARENT) -Timeout 60 -ErrorAction SilentlyContinue } catch { }",
  "$last = ''",
  "for ($i = 0; $i -lt 60; $i++) {",
  "  if ($file -and (Test-Path -LiteralPath $file)) { try { [System.IO.File]::Delete($file) } catch { $last = $_.Exception.Message } }",
  "  if ($dir -and (Test-Path -LiteralPath $dir)) { try { [System.IO.Directory]::Delete($dir, $true) } catch { $last = $_.Exception.Message } }",
  "  if (-not ($file -and (Test-Path -LiteralPath $file)) -and -not ($dir -and (Test-Path -LiteralPath $dir))) { Note 'removal finished'; exit 0 }",
  "  Start-Sleep -Seconds 1",
  "}",
  "$left = ''",
  "if ($dir -and (Test-Path -LiteralPath $dir)) { $left = (Get-ChildItem -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue | Select-Object -First 10 | ForEach-Object { $_.FullName }) -join '; ' }",
  "Note ('could not remove: ' + $last + ' | folder: ' + $left + ' | moved-exe present: ' + [bool]($file -and (Test-Path -LiteralPath $file)))",
  "exit 1",
].join("\n");

// Stop the agent and every copy of it but the one asking (the uninstaller may
// itself be the installed executable).
const PS_STOP_AGENT = [
  "Stop-ScheduledTask -TaskName $env:EXSIEM_PS_TASK -ErrorAction SilentlyContinue",
  "$me = [int]$env:EXSIEM_PS_SELFPID",
  "Get-Process -Name 'ExSIEMAgent','ExSIEMAgentTray' -ErrorAction SilentlyContinue | Where-Object { $_.Id -ne $me } | Stop-Process -Force -ErrorAction SilentlyContinue",
].join("\n");

const PS_RESTART_TASK = [
  "$ErrorActionPreference = 'Stop'",
  "Stop-ScheduledTask -TaskName $env:EXSIEM_PS_TASK -ErrorAction SilentlyContinue",
  "Start-Sleep -Seconds 2",
  "Start-ScheduledTask -TaskName $env:EXSIEM_PS_TASK",
].join("\n");

// Start the icon for the person at the console WITHOUT the installer's
// Administrator token: Explorer opens the file in the signed-in user's own,
// unelevated session. (A tray started by the elevated installer would run
// elevated for the rest of the session.)
const PS_START_TRAY_AS_USER = "Start-Process -FilePath (Join-Path $env:WINDIR 'explorer.exe') -ArgumentList $env:EXSIEM_PS_TRAYEXE";

// ── the notification-area icon ───────────────────────────────────────────────
const TRAY_SCRIPT = String.raw`
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$statusPath = $env:EXSIEM_UI_STATUS
$agentExe = $env:EXSIEM_UI_EXE
$selfTest = $env:EXSIEM_UI_SELFTEST -eq '1'
$prefKey = 'HKCU:\Software\ExSIEM\Agent'
if (-not $selfTest) {
  $created = $false
  $script:mutex = New-Object System.Threading.Mutex($true, 'Local\ExSIEMAgentTray', [ref]$created)
  if (-not $created) { exit 0 }
  $pref = Get-ItemProperty -LiteralPath $prefKey -Name TrayHidden -ErrorAction SilentlyContinue
  if ($pref -and $pref.TrayHidden -eq 1) { exit 0 }
}

function New-DotIcon([System.Drawing.Color]$color) {
  $bmp = New-Object System.Drawing.Bitmap 16, 16
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
  $g.Clear([System.Drawing.Color]::Transparent)
  $g.FillEllipse((New-Object System.Drawing.SolidBrush $color), 1, 1, 14, 14)
  $g.DrawEllipse((New-Object System.Drawing.Pen ([System.Drawing.Color]::White), 1.5), 1, 1, 14, 14)
  $g.Dispose()
  [System.Drawing.Icon]::FromHandle($bmp.GetHicon())
}
$icons = @{
  ok      = New-DotIcon ([System.Drawing.Color]::FromArgb(22, 163, 74))
  bad     = New-DotIcon ([System.Drawing.Color]::FromArgb(220, 38, 38))
  unknown = New-DotIcon ([System.Drawing.Color]::FromArgb(217, 119, 6))
}

function Read-Status {
  # A direct open of the full path: signed-in users may read this one file but
  # not list the folder, and Get-Content can trip over the folder.
  try { return ([System.IO.File]::ReadAllText($statusPath) | ConvertFrom-Json) } catch { return $null }
}
function Get-Age([string]$iso) {
  if (-not $iso) { return $null }
  try {
    $t = [DateTimeOffset]::Parse($iso, [Globalization.CultureInfo]::InvariantCulture)
    return [int]([DateTimeOffset]::UtcNow - $t).TotalSeconds
  } catch { return $null }
}
function Get-Verdict($s) {
  if (-not $s) { return @{ state = 'unknown'; text = 'Waiting for the agent to report' } }
  $age = Get-Age ([string]$s.lastContactAt)
  if ($age -eq $null) {
    $why = 'no answer from ExSIEM yet'
    if ($s.lastFailure) { $why = [string]$s.lastFailure }
    return @{ state = 'bad'; text = "Not connected: $why" }
  }
  if ($age -gt 180) { return @{ state = 'bad'; text = "Not connected: last answer $([int]($age / 60)) min ago" } }
  return @{ state = 'ok'; text = "Connected: ExSIEM answered $($age)s ago" }
}
function Get-ServerUrl($s) {
  if ($s -and ([string]$s.serverUrl) -match '^https?://[^\s"]+$') { return [string]$s.serverUrl }
  return $null
}
function Start-Elevated([string]$arg) {
  try { Start-Process -FilePath $agentExe -ArgumentList $arg -Verb RunAs | Out-Null }
  catch { [System.Windows.Forms.MessageBox]::Show("Windows did not start it as Administrator: $($_.Exception.Message)", 'ExSIEM Agent') | Out-Null }
}

$notify = New-Object System.Windows.Forms.NotifyIcon
$menu = New-Object System.Windows.Forms.ContextMenuStrip
$header = $menu.Items.Add('ExSIEM Agent')
$header.Enabled = $false
[void]$menu.Items.Add('-')
$miStatus = $menu.Items.Add('Show status...')
$miOpen = $menu.Items.Add('Open ExSIEM')
$miDiag = $menu.Items.Add('Run diagnostics (Administrator)...')
$miRestart = $menu.Items.Add('Restart the agent (Administrator)...')
$miConsole = $menu.Items.Add('Agent console: settings, log, debug tools (Administrator)...')
[void]$menu.Items.Add('-')
$miHide = $menu.Items.Add("Don't show this icon when I sign in")
$miClose = $menu.Items.Add('Close')
$notify.ContextMenuStrip = $menu

$script:last = $null
$script:lastState = $null
function Update-Tray {
  $s = Read-Status
  $v = Get-Verdict $s
  $script:last = $s
  $notify.Icon = $icons[$v.state]
  $tip = "ExSIEM Agent - $($v.text)"
  if ($tip.Length -gt 63) { $tip = $tip.Substring(0, 60) + '...' }
  $notify.Text = $tip
  $header.Text = "ExSIEM Agent - $($v.text)"
  $miOpen.Enabled = [bool](Get-ServerUrl $s)
  if ($script:lastState -and $script:lastState -ne $v.state -and -not $selfTest) {
    if ($v.state -eq 'bad') { $notify.ShowBalloonTip(8000, 'ExSIEM Agent', $v.text, [System.Windows.Forms.ToolTipIcon]::Warning) }
    elseif ($v.state -eq 'ok') { $notify.ShowBalloonTip(5000, 'ExSIEM Agent', 'Connected to ExSIEM again.', [System.Windows.Forms.ToolTipIcon]::Info) }
  }
  $script:lastState = $v.state
  return $v
}

function Show-StatusWindow {
  $f = New-Object System.Windows.Forms.Form
  $f.Text = 'ExSIEM Agent status'
  $f.Size = New-Object System.Drawing.Size(520, 400)
  $f.StartPosition = 'CenterScreen'
  $f.FormBorderStyle = 'FixedDialog'
  $f.MaximizeBox = $false
  $f.Font = New-Object System.Drawing.Font('Segoe UI', 9)
  $grid = New-Object System.Windows.Forms.ListView
  $grid.View = 'Details'
  $grid.FullRowSelect = $true
  $grid.HeaderStyle = 'None'
  $grid.Location = New-Object System.Drawing.Point(12, 44)
  $grid.Size = New-Object System.Drawing.Size(480, 260)
  [void]$grid.Columns.Add('', 150)
  [void]$grid.Columns.Add('', 320)
  $title = New-Object System.Windows.Forms.Label
  $title.Location = New-Object System.Drawing.Point(12, 12)
  $title.Size = New-Object System.Drawing.Size(480, 24)
  $title.Font = New-Object System.Drawing.Font('Segoe UI', 11, [System.Drawing.FontStyle]::Bold)
  $fill = {
    $v = Update-Tray
    $s = $script:last
    $title.Text = $v.text
    if ($v.state -eq 'ok') { $title.ForeColor = [System.Drawing.Color]::FromArgb(22, 120, 60) } else { $title.ForeColor = [System.Drawing.Color]::FromArgb(180, 30, 30) }
    $grid.Items.Clear()
    $rows = @(
      @('Server', [string]$s.serverUrl), @('This computer', [string]$s.hostname), @('Agent ID', [string]$s.agentId),
      @('Agent version', [string]$s.agentVersion), @('Last answer from ExSIEM', [string]$s.lastContactAt),
      @('Registered', [string]$s.registeredAt), @('Last problem', [string]$s.lastFailure),
      @('Events sent', [string]$s.eventsSent), @('Waiting to send', [string]$s.eventsQueued),
      @('Running since', [string]$s.startedAt), @('Installed in', [string]$s.installDir)
    )
    foreach ($r in $rows) { $it = New-Object System.Windows.Forms.ListViewItem($r[0]); [void]$it.SubItems.Add($r[1]); [void]$grid.Items.Add($it) }
  }
  $btnRefresh = New-Object System.Windows.Forms.Button
  $btnRefresh.Text = 'Refresh'
  $btnRefresh.Location = New-Object System.Drawing.Point(12, 318)
  $btnRefresh.Add_Click($fill)
  $btnOpen = New-Object System.Windows.Forms.Button
  $btnOpen.Text = 'Open ExSIEM'
  $btnOpen.Size = New-Object System.Drawing.Size(110, 23)
  $btnOpen.Location = New-Object System.Drawing.Point(100, 318)
  $btnOpen.Add_Click({ $u = Get-ServerUrl $script:last; if ($u) { Start-Process $u } })
  $btnClose = New-Object System.Windows.Forms.Button
  $btnClose.Text = 'Close'
  $btnClose.Location = New-Object System.Drawing.Point(417, 318)
  $btnClose.Add_Click({ $f.Close() })
  $f.Controls.AddRange(@($title, $grid, $btnRefresh, $btnOpen, $btnClose))
  & $fill
  if ($selfTest) { $n = $grid.Items.Count; $f.Dispose(); return $n }
  [void]$f.ShowDialog()
  $f.Dispose()
}

$miStatus.Add_Click({ Show-StatusWindow })
$notify.Add_DoubleClick({ Show-StatusWindow })
$miOpen.Add_Click({ $u = Get-ServerUrl $script:last; if ($u) { Start-Process $u } })
$miDiag.Add_Click({ Start-Elevated '--status' })
$miRestart.Add_Click({ Start-Elevated '--restart' })
$miConsole.Add_Click({ Start-Elevated '--agent-console' })
$miHide.Add_Click({
  New-Item -Path $prefKey -Force | Out-Null
  Set-ItemProperty -LiteralPath $prefKey -Name TrayHidden -Value 1 -Type DWord
  $notify.Visible = $false
  [System.Windows.Forms.Application]::Exit()
})
$miClose.Add_Click({ $notify.Visible = $false; [System.Windows.Forms.Application]::Exit() })

$v = Update-Tray
if ($selfTest) {
  $rows = Show-StatusWindow
  [Console]::Out.WriteLine("TRAY-SELFTEST state=$($v.state) rows=$rows items=$($menu.Items.Count) open=$($miOpen.Enabled) text=$($v.text)")
  $notify.Dispose()
  exit 0
}
$notify.Visible = $true
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 10000
$timer.Add_Tick({ [void](Update-Tray) })
$timer.Start()
[System.Windows.Forms.Application]::Run()
$notify.Visible = $false
$notify.Dispose()
`;

// ── the setup window ─────────────────────────────────────────────────────────
const SETUP_SCRIPT = String.raw`
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()
$auto = $env:EXSIEM_UI_AUTOTEST -eq '1'
if (-not $auto) {
  # The console this executable was started in is the same text as the window,
  # and install.log keeps it; hide it so there is one window, not two.
  try {
    Add-Type -Namespace ExSIEMSetup -Name Win -MemberDefinition '[DllImport("kernel32.dll")] public static extern IntPtr GetConsoleWindow(); [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int n);'
    [void][ExSIEMSetup.Win]::ShowWindow([ExSIEMSetup.Win]::GetConsoleWindow(), 0)
  } catch { }
}
$out = [Console]::Out
$in = New-Object System.IO.StreamReader([Console]::OpenStandardInput())
function Send([string]$line) { $out.WriteLine($line); $out.Flush() }
function Say-Auto([string]$line) { if ($auto) { Send "GUI-$line" } }

$font = New-Object System.Drawing.Font('Segoe UI', 9)
$form = New-Object System.Windows.Forms.Form
$form.Text = 'ExSIEM Agent Setup'
$form.ClientSize = New-Object System.Drawing.Size(620, 500)
$form.StartPosition = 'CenterScreen'
$form.FormBorderStyle = 'FixedDialog'
$form.MaximizeBox = $false
$form.Font = $font

$band = New-Object System.Windows.Forms.Panel
$band.BackColor = [System.Drawing.Color]::FromArgb(15, 23, 42)
$band.Location = New-Object System.Drawing.Point(0, 0)
$band.Size = New-Object System.Drawing.Size(620, 70)
$title = New-Object System.Windows.Forms.Label
$title.Text = 'Install the ExSIEM endpoint agent'
$title.ForeColor = [System.Drawing.Color]::White
$title.Font = New-Object System.Drawing.Font('Segoe UI', 14, [System.Drawing.FontStyle]::Bold)
$title.Location = New-Object System.Drawing.Point(16, 10)
$title.Size = New-Object System.Drawing.Size(590, 28)
$sub = New-Object System.Windows.Forms.Label
$sub.Text = "Server  $env:EXSIEM_UI_SERVER     Agent  $env:EXSIEM_UI_VERSION"
$sub.ForeColor = [System.Drawing.Color]::FromArgb(203, 213, 225)
$sub.Location = New-Object System.Drawing.Point(18, 42)
$sub.Size = New-Object System.Drawing.Size(590, 20)
$band.Controls.AddRange(@($title, $sub))

$intro = New-Object System.Windows.Forms.Label
$intro.Text = 'This computer will send its security events to ExSIEM. Setup installs the agent in Program Files, runs it as a Windows scheduled task, and is not finished until ExSIEM confirms it is hearing from this computer.'
$intro.Location = New-Object System.Drawing.Point(16, 82)
$intro.Size = New-Object System.Drawing.Size(590, 36)

$tray = New-Object System.Windows.Forms.CheckBox
$tray.Text = 'Show the ExSIEM status icon in the notification area when people sign in'
$tray.Location = New-Object System.Drawing.Point(16, 122)
$tray.Size = New-Object System.Drawing.Size(590, 22)
$tray.Checked = $env:EXSIEM_UI_TRAY_DEFAULT -ne '0'

$log = New-Object System.Windows.Forms.TextBox
$log.Multiline = $true
$log.ReadOnly = $true
$log.ScrollBars = 'Vertical'
$log.BackColor = [System.Drawing.Color]::White
$log.Font = New-Object System.Drawing.Font('Consolas', 9)
$log.Location = New-Object System.Drawing.Point(16, 152)
$log.Size = New-Object System.Drawing.Size(588, 236)

$bar = New-Object System.Windows.Forms.ProgressBar
$bar.Location = New-Object System.Drawing.Point(16, 396)
$bar.Size = New-Object System.Drawing.Size(588, 10)
$bar.Maximum = 7
$bar.Value = 0

$verdict = New-Object System.Windows.Forms.Label
$verdict.Location = New-Object System.Drawing.Point(16, 412)
$verdict.Size = New-Object System.Drawing.Size(588, 40)
$verdict.Font = New-Object System.Drawing.Font('Segoe UI', 10, [System.Drawing.FontStyle]::Bold)
$verdict.Text = 'Ready to install.'

$btnInstall = New-Object System.Windows.Forms.Button
$btnInstall.Text = 'Install'
$btnInstall.Size = New-Object System.Drawing.Size(100, 28)
$btnInstall.Location = New-Object System.Drawing.Point(398, 460)
$btnCancel = New-Object System.Windows.Forms.Button
$btnCancel.Text = 'Cancel'
$btnCancel.Size = New-Object System.Drawing.Size(100, 28)
$btnCancel.Location = New-Object System.Drawing.Point(504, 460)
$btnOpen = New-Object System.Windows.Forms.Button
$btnOpen.Text = 'Open ExSIEM'
$btnOpen.Size = New-Object System.Drawing.Size(110, 28)
$btnOpen.Location = New-Object System.Drawing.Point(16, 460)
$btnOpen.Visible = $false
$btnLog = New-Object System.Windows.Forms.Button
$btnLog.Text = 'Open install log'
$btnLog.Size = New-Object System.Drawing.Size(120, 28)
$btnLog.Location = New-Object System.Drawing.Point(132, 460)
$btnLog.Visible = $false
$form.AcceptButton = $btnInstall
$form.Controls.AddRange(@($band, $intro, $tray, $log, $bar, $verdict, $btnInstall, $btnCancel, $btnOpen, $btnLog))

$script:state = 'ready'
$script:url = $null
$script:logPath = $null
$script:pending = $null

function Add-Line([string]$text) { $log.AppendText($text + [Environment]::NewLine) }

$btnInstall.Add_Click({
  if ($script:state -ne 'ready') { return }
  $script:state = 'running'
  $btnInstall.Enabled = $false
  $btnCancel.Enabled = $false
  $tray.Enabled = $false
  $verdict.Text = 'Installing...'
  $verdict.ForeColor = [System.Drawing.Color]::Black
  Say-Auto "TRAY $($tray.Checked)"
  $trayValue = 'false'
  if ($tray.Checked) { $trayValue = 'true' }
  Send ('START {"tray":' + $trayValue + '}')
  $script:pending = $in.ReadLineAsync()
  $timer.Start()
})
$btnCancel.Add_Click({
  if ($script:state -eq 'ready') { Send 'CANCEL' }
  $form.Close()
})
$btnOpen.Add_Click({ if ($script:url -match '^https?://[^\s"]+$') { Start-Process $script:url } })
$btnLog.Add_Click({ if ($script:logPath -and (Test-Path -LiteralPath $script:logPath)) { Start-Process notepad.exe -ArgumentList ('"' + $script:logPath + '"') } })
$form.Add_FormClosing({ param($s, $e) if ($script:state -eq 'running') { $e.Cancel = $true } })

function Finish($ok, [string]$text) {
  $script:state = 'done'
  $timer.Stop()
  $verdict.Text = $text
  if ($ok) { $verdict.ForeColor = [System.Drawing.Color]::FromArgb(22, 120, 60); $bar.Value = $bar.Maximum }
  else { $verdict.ForeColor = [System.Drawing.Color]::FromArgb(180, 30, 30) }
  $btnCancel.Text = 'Close'
  $btnCancel.Enabled = $true
  $form.AcceptButton = $btnCancel
  $btnOpen.Visible = [bool]($ok -and $script:url)
  $btnLog.Visible = [bool]$script:logPath
  Say-Auto "DONE ok=$ok verdict=$text"
  Say-Auto "SHOWN lines=$($log.Lines.Count) open=$($btnOpen.Visible) log=$($btnLog.Visible)"
  if ($auto) { $closer = New-Object System.Windows.Forms.Timer; $closer.Interval = 300; $closer.Add_Tick({ $form.Close() }); $closer.Start() }
}

$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 100
$timer.Add_Tick({
  while ($script:pending -and $script:pending.IsCompleted) {
    $line = $script:pending.Result
    if ($line -eq $null) { if ($script:state -eq 'running') { Finish $false 'Setup stopped before it finished. See the install log.' }; $script:pending = $null; return }
    try { $m = $line | ConvertFrom-Json } catch { $m = $null }
    if ($m) {
      if ($m.t -eq 'step') { Add-Line ''; Add-Line "[$($m.n)/$($m.of)] $($m.title)"; $verdict.Text = [string]$m.title; if ($m.n -le $bar.Maximum) { $bar.Value = [int]$m.n - 1 } }
      elseif ($m.t -eq 'line') { Add-Line ([string]$m.text) }
      elseif ($m.t -eq 'done') { $script:url = [string]$m.url; $script:logPath = [string]$m.log; Finish ([bool]$m.ok) ([string]$m.verdict); $script:pending = $null; return }
    }
    $script:pending = $in.ReadLineAsync()
  }
})

$form.Add_Shown({
  Say-Auto 'SHOWN-FORM'
  if ($auto) {
    $tray.Checked = $env:EXSIEM_UI_AUTOTEST_TRAY -ne '0'
    $btnInstall.PerformClick()
  }
})
[void]$form.ShowDialog()
if ($script:state -eq 'ready') { Send 'CANCEL' }
Send 'CLOSED'
`;

module.exports = {
  TRAY_EXE_NAME, TRAY_RUN_VALUE, RUN_KEY, ARP_KEY,
  withGuiSubsystem, peSubsystem,
  PS_TRAY_AUTOSTART_ON, PS_TRAY_AUTOSTART_OFF, PS_ARP_REGISTER, PS_ARP_REMOVE,
  PS_REMOVE_DIR_LATER, PS_STOP_AGENT, PS_RESTART_TASK, PS_START_TRAY_AS_USER,
  TRAY_SCRIPT, SETUP_SCRIPT,
};
