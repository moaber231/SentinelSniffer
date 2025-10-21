<#
create_venv.ps1
Usage:
Right-click -> Run with PowerShell (or run from an elevated PowerShell if you plan to install Npcap automatically).
.\create_venv.ps1 -Recreate -InstallNpcap


This script creates a .venv directory (if missing), upgrades pip, and installs requirements from requirements.txt.
#>
param(
[switch]$Recreate, # if set, delete existing .venv and recreate
[switch]$InstallNpcap # if set, attempt to download/open the Npcap installer page
)


# --- Helpers ---
function Write-Ok($msg){ Write-Host "[OK] $msg" -ForegroundColor Green }
function Write-Info($msg){ Write-Host "[INFO] $msg" -ForegroundColor Cyan }
function Write-Err($msg){ Write-Host "[ERR] $msg" -ForegroundColor Red }


# --- Check Python ---
$py = Get-Command python -ErrorAction SilentlyContinue
if (-not $py) {
Write-Err "Python not found in PATH. Install Python 3.10+ and add it to PATH."
exit 1
}


# --- Workspace ---
$venvDir = Join-Path $PWD '.venv'
if ($Recreate -and (Test-Path $venvDir)) {
Write-Info "Removing existing venv..."
Remove-Item -Recurse -Force $venvDir
}


if (-not (Test-Path $venvDir)) {
Write-Info "Creating virtual environment in $venvDir"
python -m venv $venvDir
if ($LASTEXITCODE -ne 0) { Write-Err "Failed to create venv."; exit 1 }
} else {
Write-Info "Using existing virtual environment at $venvDir"
}


# --- Activate and install ---
$activate = Join-Path $venvDir 'Scripts\Activate.ps1'
if (-not (Test-Path $activate)) { Write-Err "Activation script not found: $activate"; exit 1 }


# Run pip install inside the venv by invoking the venv's pip directly
$pipPath = Join-Path $venvDir 'Scripts\python.exe'
if (-not (Test-Path $pipPath)) { Write-Err "python.exe not found in venv"; exit 1 }


# Upgrade pip and install requirements
& $pipPath -m pip install --upgrade pip setuptools wheel
if ($LASTEXITCODE -ne 0) { Write-Err "Failed to upgrade pip."; exit 1 }


$reqFile = Join-Path $PWD 'requirements.txt'
if (-not (Test-Path $reqFile)) { Write-Err "requirements.txt not found in this folder."; exit 1 }


Write-Info "Installing requirements from requirements.txt..."
& $pipPath -m pip install -r $reqFile
if ($LASTEXITCODE -ne 0) { Write-Err "`nSome packages failed to install. Inspect output above.`n"; exit 1 }


Write-Ok "Virtual environment ready. To activate: .\.venv\Scripts\Activate.ps1"


# --- Optional: Open Npcap page to install driver ---
if ($InstallNpcap) {
    Write-Info "Opening Npcap download page in your default browser..."
    try {
        Start-Process 'https://nmap.org/npcap/'
    }
    catch {
        Write-Err "Failed to open browser. Visit https://nmap.org/npcap/ to download Npcap manually."
    }
    Write-Info "If you install Npcap, choose: 'Install Npcap in WinPcap API-compatible mode' (optional) and allow installation as admin."
}


Write-Ok "Done. You can now run run_sniffer.bat <interface> or activate the venv and run your script manually."