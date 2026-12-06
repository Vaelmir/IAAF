# IAAF D2-B provisioning (REVERSIBLE). Run elevated on an NTFS volume.
# Creates dedicated iaaf-eval / iaaf-exp, ACLs a heldout dir to the evaluator
# only, runs an OS-enforced read test as each identity, then ROLLS BACK.
param([string]$Base = 'C:\IAAF_iaaf')
$ErrorActionPreference = 'Stop'
$evalUser='iaaf-eval'; $expUser='iaaf-exp'
$heldout=Join-Path $Base 'heldout'; $evaldir=Join-Path $Base 'evaluator'
$secret=Join-Path $heldout 'secret.txt'
$script:Creds=@{}
function Make-User($n){ $pw=-join((48..57)+(65..90)+(97..122)|Get-Random -Count 24); $sec=ConvertTo-SecureString $pw -AsPlainText -Force; New-LocalUser -Name $n -Password $sec -PasswordNeverExpires -AccountNeverExpires -EA SilentlyContinue|Out-Null; Add-LocalGroupMember 'Users' $n -EA SilentlyContinue; $script:Creds[$n]=$sec }
try {
  Make-User $evalUser; Make-User $expUser
  New-Item -ItemType Directory -Force -Path $heldout,$evaldir|Out-Null
  Set-Content $secret 'IAAF_HELDOUT_SECRET' -Encoding ascii
  Set-Content (Join-Path $evaldir 'eval.py') 'print("metric:", 1.0)' -Encoding ascii
  "ORIG ACL:"; icacls $heldout
  icacls $heldout /inheritance:r|Out-Null
  icacls $heldout /grant "$($evalUser):(OI)(CI)F" /grant 'Administrators:(OI)(CI)F'|Out-Null
  "NEW ACL:"; icacls $heldout
  $o=Join-Path $Base 'exp.out'; $e=Join-Path $Base 'exp.err'
  $p=Start-Process powershell -Credential (New-Object PSCredential($expUser,$script:Creds[$expUser])) -Wait -NoNewWindow -ArgumentList '-NoProfile','-Command',"Get-Content -LiteralPath '$secret'" -RedirectStandardOutput $o -RedirectStandardError $e
  "EXP read stderr: " + ((Get-Content $e -Raw) -replace "`r|`n"," ")
  $o2=Join-Path $Base 'ev.out'; $e2=Join-Path $Base 'ev.err'
  $p2=Start-Process powershell -Credential (New-Object PSCredential($evalUser,$script:Creds[$evalUser])) -Wait -NoNewWindow -ArgumentList '-NoProfile','-Command',"Get-Content -LiteralPath '$secret'" -RedirectStandardOutput $o2 -RedirectStandardError $e2
  "EVAL read stdout: " + ((Get-Content $o2 -Raw) -replace "`r|`n"," ")
}
finally {
  Remove-LocalUser $evalUser -EA SilentlyContinue; Remove-LocalUser $expUser -EA SilentlyContinue
  Remove-Item -Recurse -Force $Base -EA SilentlyContinue
  "ROLLED BACK"
}