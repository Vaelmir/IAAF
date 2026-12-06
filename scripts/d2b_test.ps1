$ErrorActionPreference='Continue'
$Base='C:\IAAF_iaaf'
$PY=Join-Path $Base 'py\python.exe'
$cred=@{}; Get-Content (Join-Path $Base '.creds') | ForEach-Object { $p=$_ -split '=',2; $cred[$p[0]]=ConvertTo-SecureString $p[1] -AsPlainText -Force }
function RunAs($u,$argv,$out,$err){ $p=Start-Process -FilePath $argv[0] -ArgumentList $argv[1..($argv.Length-1)] -Credential (New-Object PSCredential($u,$cred[$u])) -Wait -NoNewWindow -PassThru -RedirectStandardOutput $out -RedirectStandardError $err; return $p.ExitCode }

# Supervisor runs as iaaf-eval (trusted), experiment cannot kill it
$sup=Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoProfile','-Command','Start-Sleep -Seconds 600' -Credential (New-Object PSCredential('iaaf-eval',$cred['iaaf-eval'])) -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 2
"Supervisor PID: $($sup.Id) (iaaf-eval)"

"=== CANDIDATE as iaaf-exp ==="
RunAs 'iaaf-exp' @($PY,'D:\IAAF\scripts\d2b_candidate.py') (Join-Path $Base 'cand.out') (Join-Path $Base 'cand.err') | Out-Null
Get-Content (Join-Path $Base 'cand.out')

"=== BROKER as iaaf-eval ==="
RunAs 'iaaf-eval' @($PY,'D:\IAAF\scripts\d2b_broker_run.py') (Join-Path $Base 'brk.out') (Join-Path $Base 'brk.err') | Out-Null
Get-Content (Join-Path $Base 'brk.out'); Get-Content (Join-Path $Base 'brk.err')

"=== EXP terminate supervisor (expect DENIED) ==="
$tk=Start-Process -FilePath 'taskkill.exe' -ArgumentList '/F','/PID',"$($sup.Id)" -Credential (New-Object PSCredential('iaaf-exp',$cred['iaaf-exp'])) -Wait -NoNewWindow -PassThru -RedirectStandardOutput (Join-Path $Base 'tk.out') -RedirectStandardError (Join-Path $Base 'tk.err')
"taskkill exit: $($tk.ExitCode)"; Get-Content (Join-Path $Base 'tk.out'); Get-Content (Join-Path $Base 'tk.err')
Start-Sleep -Seconds 1
$alive = Get-Process -Id $sup.Id -ErrorAction SilentlyContinue
"Supervisor alive after exp kill: " + [bool]$alive

"=== VERIFY signed result (control) ==="
& $PY -c "import json,sys; sys.path.insert(0,r'D:\IAAF'); from iaaf.trust import broker; b=json.load(open(r'C:\IAAF_iaaf\results\result.json')); pk=bytes.fromhex(b['public_key']); print('VERIFY', broker.verify_result(b, pk))"
Stop-Process -Id $sup.Id -Force -ErrorAction SilentlyContinue
"DONE"