# Supervisor startup diagnostics (Phase 3.11.7, Workstream A)

## sc qc iaaf-supervisor
- TYPE: 10 WIN32_OWN_PROCESS
- START_TYPE: 2 AUTO_START
- BINARY_PATH_NAME: C:\IAAF_iaaf\iaaf-supervisor.exe
- SERVICE_START_NAME: NT SERVICE\iaaf-supervisor

## sc query
- STATE: 1 STOPPED; WIN32_EXIT_CODE 0; CHECKPOINT 0; WAIT_HINT 0x7d0.

## SCM System log (Service Control Manager)
- Event 7000 (Error): "The iaaf-supervisor service failed to start due to the following error: The parameter is incorrect." (repeated, immediate — NOT a 1053 timeout).
- Event 7045: service installed, account NT SERVICE\iaaf-supervisor.

## Observations
- Failure is immediate (error 87 ERROR_INVALID_PARAMETER), not a start timeout → the SCM rejects process creation / the service main does not register correctly, before any long init.
- The compiled exe is a valid .NET ServiceBase host (runs/blocks when launched directly).
- No .NET Application event for the service (no CLR exception logged), pointing at SCM/process-creation or account/runtime activation rather than managed code.

## Next diagnostics (not yet done)
- Run the exe as the virtual account under a debugger / capture `%windir%\system32\config\systemprofile` access.
- Verify the virtual account can load the .NET Framework (C:\Windows\Microsoft.NET\Framework64\v4.0.30319) and the exe (ACL granted RX).
- Consider a native (C++) service host or pywin32 service to eliminate CLR activation as a variable.
- Do NOT switch permanently to LocalSystem.

## Status
Supervisor NOT operational. Process-object DACL untested. D2-B NOT established.