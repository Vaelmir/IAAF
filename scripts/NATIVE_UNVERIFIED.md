# D2-B native components — UNVERIFIED

`supervisor_service.cs` and `appcontainer_launcher.cs` are reference sources for the
remaining D2-B controls. They are **not compiled or tested** in this session and must
not be treated as operational. Do not claim D2-B until they are built, installed, and
pass the OS-enforced tests.

- `supervisor_service.cs`: proper ServiceBase host (StartServiceCtrlDispatcher),
  SERVICE_SID_TYPE_RESTRICTED, dedicated virtual SID `NT SERVICE\IAAFSupervisor`.
- `appcontainer_launcher.cs`: AppContainer profile + SECURITY_CAPABILITIES process
  creation, scoped to `C:\IAAF_iaaf\work` only (no D:, evaluator, heldout, signing, network).

Verified in-session (real ACLs): trusted `C:\IAAF_iaaf\control` is read-only to
`iaaf-control` (provider identity) — write DENIED; `iaaf-exp` cannot modify control;
service DACL denies `iaaf-exp` SERVICE_STOP/CHANGE/DELETE.