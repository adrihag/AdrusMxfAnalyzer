# AdrusMxfAnalyzer - installation sur une machine Windows vierge (sans droits administrateur).
#   - verifie / installe Python 3 et ffmpeg (winget, sinon telechargement direct pour ffmpeg)
#   - copie l'outil dans %LOCALAPPDATA%\AdrusMxfAnalyzer
#   - ajoute le clic droit sur les fichiers .mxf (HKCU, sans admin)
# Usage :  powershell -ExecutionPolicy Bypass -File install.ps1 [-Uninstall] [-NoContextMenu]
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
    Say 'Desinstalle (menu contextuel et dossier supprimes). Python et ffmpeg sont conserves.' 'Green'
    return
}

# ---------------------------------------------------------------- Python
function Find-Python {
    # ignore l'alias "python.exe" du Microsoft Store (il ouvre le Store au lieu de s'executer)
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

Say 'Recherche de Python...'
$python = Find-Python
if (-not $python) {
    if (-not $hasWinget) {
        throw "Python 3.8+ est introuvable et winget n'est pas disponible. Installez Python depuis https://www.python.org/downloads/ (cochez 'Add to PATH') puis relancez ce script."
    }
    Say 'Python absent : installation via winget (Python.Python.3.12)...' 'Yellow'
    winget install --id Python.Python.3.12 --scope user @wingetArgs
    Refresh-Path
    $python = Find-Python
    if (-not $python) { throw "Python a ete installe mais reste introuvable : fermez/rouvrez PowerShell et relancez ce script." }
}
Say "Python OK : $python" 'Green'

Say 'Recherche de ffmpeg / ffprobe...'
$ffdir = Find-FfmpegDir
if (-not $ffdir -and $hasWinget) {
    Say 'ffmpeg absent : installation via winget (Gyan.FFmpeg)...' 'Yellow'
    winget install --id Gyan.FFmpeg @wingetArgs
    Refresh-Path
    $ffdir = Find-FfmpegDir
}
if (-not $ffdir) {
    Say 'ffmpeg toujours absent : telechargement direct (gyan.dev, build essentials)...' 'Yellow'
    $zip = Join-Path $env:TEMP 'adrus_ffmpeg.zip'
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest 'https://www.gyan.dev/ffmpeg/builds/ffmpeg-release-essentials.zip' -OutFile $zip -UseBasicParsing
    New-Item -ItemType Directory -Force "$InstallDir\ffmpeg" | Out-Null
    Expand-Archive $zip "$InstallDir\ffmpeg" -Force
    Remove-Item $zip -Force
    $ffdir = Find-FfmpegDir
}
if (-not $ffdir) { throw "Impossible d'installer ffmpeg automatiquement. Installez-le a la main (https://ffmpeg.org/download.html) puis relancez." }
Say "ffmpeg OK : $ffdir" 'Green'

# ---------------------------------------------------------------- copie de l'outil
Say "Installation dans $InstallDir"
New-Item -ItemType Directory -Force $InstallDir | Out-Null
Copy-Item (Join-Path $PSScriptRoot 'AdrusMxfAnalyzer.py') $InstallDir -Force

# lanceur du menu contextuel : chemins absolus figes a l'installation
$launcher = @"
@echo off
chcp 65001 >nul
set PYTHONUTF8=1
title AdrusMxfAnalyzer
echo.
echo  AdrusMxfAnalyzer - analyse de : %~nx1
echo  ------------------------------------------------------------
"$python" -I "$InstallDir\AdrusMxfAnalyzer.py" "%~1" -o "%~dp1." --tools-dir "$ffdir" --open %2
set RC=%ERRORLEVEL%
echo.
if %RC%==0 echo  Resultat : fichier integre.
if %RC%==1 echo  Resultat : integre avec reserves (voir le rapport).
if %RC%==2 echo  Resultat : ANOMALIES detectees (voir le rapport).
echo  Le rapport HTML est enregistre a cote du fichier MXF.
echo.
pause
"@
Set-Content -Path (Join-Path $InstallDir 'analyze.cmd') -Value $launcher -Encoding ASCII

# ---------------------------------------------------------------- menu contextuel
if (-not $NoContextMenu) {
    Say 'Ajout au menu contextuel des fichiers .mxf...'
    $items = @(
        @{ Key = 'AdrusMxfAnalyzer';      Label = 'Analyser avec AdrusMxfAnalyzer';          Extra = '' },
        @{ Key = 'AdrusMxfAnalyzerQuick'; Label = 'AdrusMxfAnalyzer - analyse rapide (sans decodage)'; Extra = ' --no-decode' }
    )
    foreach ($it in $items) {
        $k = Join-Path $MenuKey $it.Key
        New-Item -Path $k -Force | Out-Null
        Set-ItemProperty -Path $k -Name '(default)' -Value $it.Label
        Set-ItemProperty -Path $k -Name 'Icon' -Value 'shell32.dll,-16739'
        New-Item -Path "$k\command" -Force | Out-Null
        Set-ItemProperty -Path "$k\command" -Name '(default)' -Value ('"{0}\analyze.cmd" "%1"{1}' -f $InstallDir, $it.Extra)
    }
    Say 'Clic droit sur un .mxf -> "Analyser avec AdrusMxfAnalyzer" (Windows 11 : "Afficher plus d''options" ou Maj+clic droit).' 'Green'
}

Say 'Installation terminee.' 'Green'
