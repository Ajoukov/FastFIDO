param(
	[Parameter(Mandatory=$true)]
	[ValidatePattern('^[a-p]{32}$')]
	[string]$ExtensionId
)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$exe = Join-Path $root 'fastfido-native.exe'
if (!(Test-Path -LiteralPath $exe -PathType Leaf)) {
	throw "Build fastfido-native.exe first."
}
$origin = "chrome-extension://$ExtensionId/"
Set-Content -LiteralPath (Join-Path $root 'allowed-id.txt') -Value $origin -Encoding ASCII
$manifest = Join-Path $root 'native-host.json'
@{
	name = 'com.fastfido.local'
	description = 'FastFIDO local native messaging host'
	path = $exe
	type = 'stdio'
	allowed_origins = @($origin)
} | ConvertTo-Json | Set-Content -LiteralPath $manifest -Encoding ASCII
$key = 'HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.fastfido.local'
New-Item -Path $key -Force | Out-Null
Set-Item -Path $key -Value $manifest
Write-Host "Registered FastFIDO for extension $ExtensionId."
