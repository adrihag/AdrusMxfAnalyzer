# AdrusMxfAnalyzer - installation on a clean Windows machine (no administrator rights needed).
#   - checks / installs Python 3 and ffmpeg (winget, else direct download for ffmpeg)
#   - copies the tool to %LOCALAPPDATA%\AdrusMxfAnalyzer
#   - adds the right-click menu on .mxf files (HKCU, no admin)
# Usage:  powershell -ExecutionPolicy Bypass -File install.ps1 [-Uninstall] [-NoContextMenu]
param([switch]$Uninstall, [switch]$NoContextMenu)

$ErrorActionPreference = 'Stop'
$InstallDir = Join-Path $env:LOCALAPPDATA 'AdrusMxfAnalyzer'
$MenuKey    = 'HKCU:\Software\Classes\SystemFileAssociations\.mxf\shell'
$Verbs      = @('AdrusMxfAnalyzer', 'AdrusMxfAnalyzerQuick')

function Say($m, $c = 'Cyan') { Write-Host "[Adrus] $m" -ForegroundColor $c }

function Refresh-Path {
    $m = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $u = [Environment]::GetEnvironmentVariable('Path', 'User')
    $env:Path = "$m;$u"
}

if ($Uninstall) {
    foreach ($v in $Verbs) { Remove-Item (Join-Path $MenuKey $v) -Recurse -Force -ErrorAction SilentlyContinue }
    Remove-Item $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
    Say 'Uninstalled (context menu and folder removed). Python and ffmpeg are kept.' 'Green'
    return
}

# ---------------------------------------------------------------- Python
function Find-Python {
    # ignore the Microsoft Store "python.exe" alias (it opens the Store instead of running)
    $cands = @()
    $py = Get-Command py.exe -ErrorAction SilentlyContinue
    if ($py) {
        try { $p = & $py.Source -3 -c "import sys;print(sys.executable)" 2>$null; if ($p) { $cands += $p } } catch {}
    }
    $cmd = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source -notmatch 'WindowsApps') { $cands += $cmd.Source }
    $cands += Get-ChildItem "$env:LOCALAPPDATA\Programs\Python\Python3*\python.exe" -ErrorAction SilentlyContinue |
              Sort-Object FullName -Descending | ForEach-Object FullName
    $cands += Get-ChildItem "$env:ProgramFiles\Python3*\python.exe" -ErrorAction SilentlyContinue |
              Sort-Object FullName -Descending | ForEach-Object FullName
    foreach ($c in $cands) {
        if ($c -and (Test-Path $c)) {
            $v = & $c -c "import sys;print('%d.%d' % sys.version_info[:2])" 2>$null
            if ($v -and [version]$v -ge [version]'3.8') { return $c }
        }
    }
    return $null
}

# ---------------------------------------------------------------- ffmpeg
function Find-FfmpegDir {
    $f = Get-Command ffmpeg.exe -ErrorAction SilentlyContinue
    $p = Get-Command ffprobe.exe -ErrorAction SilentlyContinue
    if ($f -and $p -and ((Split-Path $f.Source) -eq (Split-Path $p.Source))) { return Split-Path $f.Source }
    $roots = @("$env:LOCALAPPDATA\Microsoft\WinGet\Packages", "$InstallDir\ffmpeg", "$env:ProgramFiles\ffmpeg")
    foreach ($r in $roots) {
        if (Test-Path $r) {
            $hit = Get-ChildItem $r -Recurse -Filter ffprobe.exe -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($hit -and (Test-Path (Join-Path $hit.DirectoryName 'ffmpeg.exe'))) { return $hit.DirectoryName }
        }
    }
    return $null
}

$hasWinget = [bool](Get-Command winget.exe -ErrorAction SilentlyContinue)
$wingetArgs = @('--exact', '--silent', '--accept-package-agreements', '--accept-source-agreements')

Say 'Looking for Python...'
$python = Find-Python
if (-not $python) {
    if (-not $hasWinget) {
        throw "Python 3.8+ was not found and winget is not available. Install Python from https://www.python.org/downloads/ (tick 'Add to PATH') then run this script again."
    }
    Say 'Python missing: installing via winget (Python.Python.3.12)...' 'Yellow'
    winget install --id Python.Python.3.12 --scope user @wingetArgs
    Refresh-Path
    $python = Find-Python
    if (-not $python) { throw "Python was installed but cannot be found: close and reopen PowerShell, then run this script again." }
}
Say "Python OK : $python" 'Green'

Say 'Looking for ffmpeg / ffprobe...'
$ffdir = Find-FfmpegDir
if (-not $ffdir -and $hasWinget) {
    Say 'ffmpeg missing: installing via winget (Gyan.FFmpeg)...' 'Yellow'
    winget install --id Gyan.FFmpeg @wingetArgs
    Refresh-Path
    $ffdir = Find-FfmpegDir
}
if (-not $ffdir) {
    Say 'ffmpeg still missing: direct download (gyan.dev, essentials build)...' 'Yellow'
    $zip = Join-Path $env:TEMP 'adrus_ffmpeg.zip'
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest 'https://www.gyan.dev/ffmpeg/builds/ffmpeg-release-essentials.zip' -OutFile $zip -UseBasicParsing
    New-Item -ItemType Directory -Force "$InstallDir\ffmpeg" | Out-Null
    Expand-Archive $zip "$InstallDir\ffmpeg" -Force
    Remove-Item $zip -Force
    $ffdir = Find-FfmpegDir
}
if (-not $ffdir) { throw "Could not install ffmpeg automatically. Install it manually (https://ffmpeg.org/download.html) then run this script again." }
Say "ffmpeg OK : $ffdir" 'Green'

# ---------------------------------------------------------------- copy the tool
Say "Installing into $InstallDir"
New-Item -ItemType Directory -Force $InstallDir | Out-Null
Copy-Item (Join-Path $PSScriptRoot 'AdrusMxfAnalyzer.py') $InstallDir -Force

# context menu launcher: absolute paths frozen at install time
$launcher = @"
@echo off
chcp 65001 >nul
set PYTHONUTF8=1
title AdrusMxfAnalyzer
echo.
echo  AdrusMxfAnalyzer - analyzing: %~nx1
echo  ------------------------------------------------------------
"$python" -I "$InstallDir\AdrusMxfAnalyzer.py" "%~1" -o "%~dp1." --tools-dir "$ffdir" --open %2
set RC=%ERRORLEVEL%
echo.
if %RC%==0 echo  Result: file is intact.
if %RC%==1 echo  Result: intact with reservations (see the report).
if %RC%==2 echo  Result: ANOMALIES detected (see the report).
echo  The HTML report is saved next to the MXF file.
echo.
pause
"@
Set-Content -Path (Join-Path $InstallDir 'analyze.cmd') -Value $launcher -Encoding ASCII

# ---------------------------------------------------------------- context menu
if (-not $NoContextMenu) {
    Say 'Adding to the .mxf context menu...'
    $items = @(
        @{ Key = 'AdrusMxfAnalyzer';      Label = 'Analyze with AdrusMxfAnalyzer';          Extra = '' },
        @{ Key = 'AdrusMxfAnalyzerQuick'; Label = 'AdrusMxfAnalyzer - quick analysis (no decoding)'; Extra = ' --no-decode' }
    )
    foreach ($it in $items) {
        $k = Join-Path $MenuKey $it.Key
        New-Item -Path $k -Force | Out-Null
        Set-ItemProperty -Path $k -Name '(default)' -Value $it.Label
        Set-ItemProperty -Path $k -Name 'Icon' -Value 'shell32.dll,-16739'
        New-Item -Path "$k\command" -Force | Out-Null
        Set-ItemProperty -Path "$k\command" -Name '(default)' -Value ('"{0}\analyze.cmd" "%1"{1}' -f $InstallDir, $it.Extra)
    }
    Say 'Right-click a .mxf -> "Analyze with AdrusMxfAnalyzer" (Windows 11: "Show more options" or Shift+right-click).' 'Green'
}

Say 'Installation complete.' 'Green'
