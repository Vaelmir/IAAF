# IAAF D2-B rollback: remove dedicated identities + protected storage. Does not touch unrelated config.
$ErrorActionPreference='Continue'
$Base='C:\IAAF_iaaf'
foreach($u in @('iaaf-control','iaaf-eval','iaaf-exp')){ Remove-LocalUser -Name $u -ErrorAction SilentlyContinue }
Remove-Item -Recurse -Force $Base -ErrorAction SilentlyContinue
"ROLLED BACK: users removed, $Base removed"