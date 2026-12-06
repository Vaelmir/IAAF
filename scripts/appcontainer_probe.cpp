// Minimal native AppContainer launcher (manual API decls for MinGW). Phase 3.11.8 C.
#include <windows.h>
#include <sddl.h>
#include <stdio.h>

#ifndef PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES
#define PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES 0x00020007
#endif

typedef struct _MY_SECURITY_CAPABILITIES {
  PSID AppContainerSid;
  struct _MY_SID_AND_ATTRIBUTES* Capabilities;
  DWORD Count;
} MY_SECURITY_CAPABILITIES;

typedef LONG (WINAPI *PFN_CreateAppContainerProfile)(PCWSTR, PCWSTR, PCWSTR,
                                                     void*, DWORD, PSID*);

int wmain(int argc, wchar_t** argv){
  PSID psid = nullptr;
  HMODULE mods[2] = { LoadLibraryW(L"kernel32.dll"), LoadLibraryW(L"kernelbase.dll") };
  const char* names[2] = { "CreateAppContainerProfileW", "CreateAppContainerProfile" };
  PFN_CreateAppContainerProfile fn = nullptr;
  for(int i=0;i<2 && !fn;i++) fn = (PFN_CreateAppContainerProfile)GetProcAddress(mods[i], names[0]);
  for(int i=0;i<2 && !fn;i++) fn = (PFN_CreateAppContainerProfile)GetProcAddress(mods[i], names[1]);
  if(!fn){ wprintf(L"CreateAppContainerProfile not found\n"); return 1; }
  DWORD r = fn(L"IAAFCandidate", L"IAAF", L"candidate", nullptr, 0, &psid);
  if(r){ wprintf(L"CreateAppContainerProfile err %lu\n", r); return 1; }
  wchar_t* sidStr = nullptr; ConvertSidToStringSidW(psid, &sidStr);
  wprintf(L"SID %s\n", sidStr);

  wchar_t grant[512]; _snwprintf(grant, 512,
    L"icacls C:\\IAAF_iaaf\\work /grant *%s:(OI)(CI)(F) /T", sidStr);
  _wsystem(grant);

  STARTUPINFOEXW si = {0}; si.StartupInfo.cb = sizeof(si);
  SIZE_T sz = 0; InitializeProcThreadAttributeList(nullptr, 1, 0, &sz);
  si.lpAttributeList = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, sz);
  InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &sz);
  MY_SECURITY_CAPABILITIES caps = {0}; caps.AppContainerSid = psid; caps.Count = 0;
  UpdateProcThreadAttribute(si.lpAttributeList, 0,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &caps, sizeof(caps), nullptr, nullptr);

  PROCESS_INFORMATION pi = {0};
  wchar_t cmd[] = L"cmd.exe /c C:\\IAAF_iaaf\\work\\probe.cmd";
  BOOL ok = CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE,
                           EXTENDED_STARTUPINFO_PRESENT, nullptr,
                           L"C:\\IAAF_iaaf\\work", &si.StartupInfo, &pi);
  if(!ok){ wprintf(L"CreateProcess err %lu\n", GetLastError()); return 2; }
  WaitForSingleObject(pi.hProcess, 15000);
  DWORD ec = 0; GetExitCodeProcess(pi.hProcess, &ec);
  wprintf(L"child exit %lu\n", ec);
  return 0;
}