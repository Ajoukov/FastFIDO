param(
	[string]$SshKey,
	[string[]]$AllowWeb = @(),
	[string[]]$AllowPrf = @(),
	[switch]$DisableWeb,
	[ValidateScript({ $_ -eq 0 -or ($_ -ge 4 -and $_ -le 63) })]
	[int]$PinAutoSubmitLength = 0
)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principalCheck = [Security.Principal.WindowsPrincipal]::new($identity)
if (!$principalCheck.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
	throw 'Run this script as administrator under the same interactive user.'
}
$root = (Resolve-Path -LiteralPath $PSScriptRoot).Path
$programDirs = @($env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ }
function Test-ProgramFilesPath([string]$Path) {
	$full = [IO.Path]::GetFullPath($Path).TrimEnd('\') + '\'
	foreach ($dir in $programDirs) {
		$prefix = [IO.Path]::GetFullPath($dir).TrimEnd('\') + '\'
		if ($full.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
			return $true
		}
	}
	return $false
}
if (!(Test-ProgramFilesPath $root)) {
	throw 'Install FastFIDO in an administrator-owned Program Files directory first.'
}
$python = Join-Path $root '.venv\Scripts\python.exe'
$pythonw = Join-Path $root '.venv\Scripts\pythonw.exe'
$backend = Join-Path $root 'backend.py'
foreach ($path in @($python, $pythonw, $backend)) {
	if (!(Test-Path -LiteralPath $path -PathType Leaf)) {
		throw "Required file not found: $path"
	}
}
# Inspect the venv configuration before executing its Python interpreter.
$cfg = Join-Path $root '.venv\pyvenv.cfg'
$homeLine = @(Get-Content -LiteralPath $cfg | Where-Object { $_ -match '^home\s*=' })
if ($homeLine.Count -ne 1) {
	throw 'Could not identify the base Python directory in pyvenv.cfg.'
}
$pythonHome = ($homeLine[0] -split '=', 2)[1].Trim()
if (!(Test-ProgramFilesPath $pythonHome)) {
	throw "Base Python is outside Program Files: $pythonHome. Recreate .venv using a trusted system-wide Python installation."
}
# A venv in Program Files is not sufficient if its base Python is user-writable.
$prefixes = & $python -I -c 'import sys; print(sys.base_prefix); print(sys.base_exec_prefix)'
if ($LASTEXITCODE -ne 0 -or @($prefixes).Count -ne 2) {
	throw 'Could not identify the base Python installation.'
}
foreach ($prefix in $prefixes) {
	if (!(Test-ProgramFilesPath $prefix)) {
		throw "Base Python is outside Program Files: $prefix. Recreate .venv using a trusted system-wide Python installation."
	}
}
if ($DisableWeb -and (!$SshKey -or $AllowWeb.Count -or $AllowPrf.Count)) {
	throw 'SSH-only mode requires -SshKey and no web allowlists.'
}
if ($SshKey) {
	$SshKey = (Resolve-Path -LiteralPath $SshKey).Path
}
function Quote-TaskArg([string]$Text) {
	if ($Text -match '["\r\n]' -or $Text.EndsWith('\')) {
		throw 'Unsupported quote, line break, or trailing backslash in task argument.'
	}
	return '"' + $Text + '"'
}
$arguments = @('-I', (Quote-TaskArg $backend), '--log-file', (Quote-TaskArg (Join-Path $root 'fastfido.log')))
if ($SshKey) {
	$arguments += @('--ssh-key', (Quote-TaskArg $SshKey))
}
if ($DisableWeb) {
	$arguments += '--disable-web'
}
if ($PinAutoSubmitLength) {
	$arguments += @('--pin-auto-submit-length', [string]$PinAutoSubmitLength)
}
foreach ($pair in $AllowWeb) {
	$arguments += @('--allow-web', (Quote-TaskArg $pair))
}
foreach ($origin in $AllowPrf) {
	$arguments += @('--allow-prf', (Quote-TaskArg $origin))
}
$taskName = 'FastFIDO'
$existing = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
if ($existing -and $existing.State -eq 'Running') {
	throw 'Stop the existing FastFIDO task before updating it.'
}
$pipeName = 'FastFIDO.v1.' + $identity.User.Value
if (Get-ChildItem '\\.\pipe\' | Where-Object Name -eq $pipeName) {
	throw 'A FastFIDO backend is already running. Stop it before registering this task.'
}
$action = New-ScheduledTaskAction -Execute $pythonw -Argument ($arguments -join ' ') -WorkingDirectory $root
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $identity.User.Value
$principal = New-ScheduledTaskPrincipal -UserId $identity.User.Value -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'Interactive FastFIDO backend for the current user' -Force | Out-Null
Start-ScheduledTask -TaskName $taskName
Write-Host "Registered and requested startup of $taskName. Check the task state and fastfido.log."
