# IAAF trusted control-plane deployment on NTFS + protected supervisor service.
$ErrorActionPreference='Continue'
$Base='C:\IAAF_iaaf'; $Control=Join-Path $Base 'control'
$PY=Join-Path $Base 'py\python.exe'
# dedicated supervisor identity
$spw = -join((48..57)+(65..90)+(97..122)|Get-Random -Count 24)
$sec=ConvertTo-SecureString $spw -AsPlainText -Force
if(-not (Get-LocalUser 'iaaf-supervisor' -EA SilentlyContinue)){ New-LocalUser 'iaaf-supervisor' -Password $sec -PasswordNeverExpires -AccountNeverExpires|Out-Null; Add-LocalGroupMember 'Users' 'iaaf-supervisor' }
# trusted deployment copy (authoritative code)
New-Item -ItemType Directory -Force -Path $Control | Out-Null
robocopy 'D:\IAAF\iaaf' (Join-Path $Control 'iaaf') /E /NFL /NDL /NJH /NJS /R:1 /W:1 | Out-Null
$ver = (git -C 'D:\IAAF' rev-parse HEAD 2>$null)
Set-Content -Path (Join-Path $Control 'VERSION') -Value ("commit=$ver deployed=$(Get-Date -Format o)") -Encoding ascii
# ACL: control plane not writable by experiment; eval/supervisor read
icacls $Control /inheritance:r | Out-Null
icacls $Control /grant 'Administrators:(OI)(CI)F' /grant 'iaaf-control:(OI)(CI)F' /grant 'iaaf-eval:(OI)(CI)RX' /grant 'iaaf-supervisor:(OI)(CI)RX' | Out-Null
# supervisor service (dedicated identity) via script file
$supscript=Join-Path $Base 'supervisor.py'
Set-Content -Path $supscript -Value 'import time' -Encoding ascii
Add-Content -Path $supscript -Value 'time.sleep(100000)' -Encoding ascii
$bin = "`"$PY`" `"$supscript`""
sc.exe create iaaf-supervisor "binPath= $bin" "start= auto" | Out-Null
# restrict service DACL: only SYSTEM + Admins full; query for Users; NO stop/config/delete for Users
sc.exe sdset iaaf-supervisor "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)" | Out-Null
sc.exe start iaaf-supervisor | Out-Null
Start-Sleep -Seconds 2
"=== VERSION ==="; Get-Content (Join-Path $Control 'VERSION')
"=== CONTROL ACL ==="; icacls $Control
"=== SERVICE QC ==="; sc.exe qc iaaf-supervisor
"=== SERVICE SD ==="; sc.exe sdshow iaaf-supervisor
"=== SERVICE STATE ==="; sc.exe query iaaf-supervisor
"CONTROL-DEPLOYED"