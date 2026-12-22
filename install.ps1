# Aurora PC agent install for Victor's Windows VPS. One paste in
# PowerShell as Administrator (after this folder is on GitHub):
#   irm https://raw.githubusercontent.com/syntax-services/aurora-pc/main/install.ps1 | iex
# Until then Muse can drop this folder on the VPS via file access and
# Victor runs:  powershell -ExecutionPolicy Bypass -File C:\aurora-pc\install.ps1
# It asks once for the Aurora relay bootstrap token (same token the phones
# enrolled with). Muse pastes codes; Victor types nothing else.
$ErrorActionPreference = "Stop"
$Root = "C:\aurora-pc"
New-Item -ItemType Directory -Force $Root | Out-Null

Write-Host "== Python + Tesseract (OCR) via winget =="
foreach ($id in @("Python.Python.3.12", "UB-Mannheim.TesseractOCR")) {
  winget install --id $id -e --silent --accept-source-agreements --accept-package-agreements
}
$env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" +
            [Environment]::GetEnvironmentVariable("Path","User")

if (-not (Test-Path "$Root\agent.py")) {
  Write-Host "agent.py not in $Root yet. Muse: copy aurora-pc folder here first."
  exit 1
}
if (-not (Test-Path "$Root\.venv\Scripts\python.exe")) {
  python -m venv "$Root\.venv" }
# pip cannot modify itself in the same command that installs packages
# (live error Dec 22); upgrade pip alone via python -m pip, then install.
& "$Root\.venv\Scripts\python.exe" -m pip install -U pip
& "$Root\.venv\Scripts\python.exe" -m pip install pillow uiautomation

# Enroll once (prompts for bootstrap token, stores device token locked down)
& "$Root\.venv\Scripts\python.exe" -c "import sys; sys.path.insert(0, r'$Root'); import agent; agent.enroll(__import__('os').environ.get('AURORA_BOOTSTRAP_TOKEN') or input('Paste Aurora relay bootstrap token: ').strip()); print('Enrolled as Aurora PC')"

Write-Host "== Auto-start at logon (needs the desktop session for screen/input) =="
$action = New-ScheduledTaskAction -Execute "$Root\.venv\Scripts\pythonw.exe" `
  -Argument "$Root\agent.py" -WorkingDirectory $Root
$trigger = New-ScheduledTaskTrigger -AtLogOn
$set = New-ScheduledTaskSettingsSet -RestartCount 999 `
  -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit 0
Register-ScheduledTask -TaskName "AuroraPC" -Action $action -Trigger $trigger `
  -Settings $set -Force | Out-Null
Start-ScheduledTask -TaskName "AuroraPC"

Write-Host "Aurora PC running. Stop: create $env:USERPROFILE\.aurora-pc\STOP or queue pc_stop."
Write-Host "Muse queues work to device 'Aurora PC' with force:true on the relay."

Write-Host "Sync: same Aurora as your phones. One brain, memory and corrections server-side in the shared relay; this PC is her hands, not a second assistant."
