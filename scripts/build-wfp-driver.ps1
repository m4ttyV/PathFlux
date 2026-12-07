# Build only. Does not install, load, sign, register a service, or change trust policy.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$project = Join-Path $root 'backends\wfp\driver\PathFlux.WfpDriver.vcxproj'
$kit = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10'
$version = '10.0.26100.0'
foreach ($relative in @("Include\$version\km\fwpsk.h", "Lib\$version\km\x64\fwpkclnt.lib")) {
    if (-not (Test-Path (Join-Path $kit $relative))) {
        throw "Required WDK x64 component missing: $relative. Install matching SDK/WDK and VS integration."
    }
}
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path $vswhere)) { throw 'vswhere not found' }
$msbuild = & $vswhere -latest -products '*' -requires Microsoft.Component.MSBuild Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -find 'MSBuild\**\Bin\MSBuild.exe' | Select-Object -First 1
if (-not $msbuild) { throw 'Visual Studio C++ MSBuild not found' }
$msbuild = $msbuild.Trim()
Write-Host "WDK $version / $msbuild"
& $msbuild $project /t:Rebuild /m /nologo /p:Configuration=Release /p:Platform=x64 /p:SignMode=Off /p:EnableInf2Cat=false
if ($LASTEXITCODE -ne 0) { throw "WDK build failed: $LASTEXITCODE" }
$binary = Join-Path $root 'backends\wfp\driver\out\Release\x64\PathFlux.WfpDriver.sys'
if (-not (Test-Path $binary)) { throw 'Expected .sys output missing' }
Get-FileHash -LiteralPath $binary -Algorithm SHA256 | Format-List
Write-Host 'Build-only unsigned experimental binary. Do not install.'
