# BloodMITM installer for Windows (x86_64).
# Usage:
#   irm https://raw.githubusercontent.com/doroved/bloodmitm/main/scripts/install.ps1 | iex
$ErrorActionPreference = "Stop"

$Repo = "doroved/bloodmitm"
$Asset = "BloodMITM-windows-x86_64.zip"
$BaseUrl = "https://github.com/$Repo/releases/latest/download"
$InstallDir = Join-Path $env:LOCALAPPDATA "Programs\BloodMITM"
$Tmp = Join-Path $env:TEMP ("bloodmitm-install-" + [System.Guid]::NewGuid().ToString("N"))

New-Item -ItemType Directory -Force -Path $Tmp | Out-Null
try {
    $ZipPath = Join-Path $Tmp $Asset
    Write-Host "Downloading $Asset from $Repo..."
    Invoke-WebRequest -Uri "$BaseUrl/$Asset" -OutFile $ZipPath

    try {
        $SumsPath = Join-Path $Tmp "SHA256SUMS.txt"
        Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath
        $Line = Select-String -Path $SumsPath -Pattern "  $Asset$" | Select-Object -First 1
        if ($Line) {
            $Expected = ($Line.Line -split "\s+")[0].ToLower()
            $Actual = (Get-FileHash $ZipPath -Algorithm SHA256).Hash.ToLower()
            if ($Actual -ne $Expected) {
                throw "SHA-256 mismatch! expected=$Expected actual=$Actual"
            }
            Write-Host "SHA-256 verified."
        }
    } catch {
        # Ignore if SHA256SUMS.txt is not attached to the release
    }

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    Expand-Archive -Path $ZipPath -DestinationPath $InstallDir -Force

    # Create Start Menu shortcut
    $ShortcutDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
    $ShortcutPath = Join-Path $ShortcutDir "BloodMITM.lnk"
    $ExePath = Join-Path $InstallDir "BloodMITM.exe"
    $WshShell = New-Object -ComObject WScript.Shell
    $Shortcut = $WshShell.CreateShortcut($ShortcutPath)
    $Shortcut.TargetPath = $ExePath
    $Shortcut.WorkingDirectory = $InstallDir
    $Shortcut.Save()

    Write-Host "Installed BloodMITM to $ExePath"
    Write-Host "Start Menu shortcut created: $ShortcutPath"
} finally {
    Remove-Item -Recurse -Force $Tmp -ErrorAction SilentlyContinue
}
