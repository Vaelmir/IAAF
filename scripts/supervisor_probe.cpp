// Minimal native Windows service probe (no CLR). Phase 3.11.8 A.
#include <windows.h>
#include <stdio.h>

static const wchar_t* SVCNAME = L"IAAFSupervisorProbe";
static HANDLE g_stop = nullptr;

static void Log(const wchar_t* m){
  FILE* f = _wfopen(L"C:\\IAAF_iaaf\\probe.log", L"a, ccs=UTF-8");
  if(f){ fwprintf(f, L"%ls\n", m); fclose(f); }
}

static DWORD WINAPI Handler(DWORD code, DWORD ev, LPVOID ctx, LPVOID out){
  if(code == SERVICE_CONTROL_STOP || code == SERVICE_CONTROL_SHUTDOWN){
    SetEvent(g_stop);
  }
  return NO_ERROR;
}

static void WINAPI ServiceMain(DWORD argc, LPWSTR* argv){
  SERVICE_STATUS_HANDLE h = RegisterServiceCtrlHandlerExW(SVCNAME, Handler, nullptr);
  if(!h){ Log(L"RegisterServiceCtrlHandlerExW failed"); return; }
  SERVICE_STATUS st = {0};
  st.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
  st.dwCurrentState = SERVICE_START_PENDING;
  st.dwWaitHint = 2000;
  st.dwControlsAccepted = 0;
  if(!SetServiceStatus(h, &st)) Log(L"SetServiceStatus START_PENDING failed");
  Log(L"START_PENDING reported");
  g_stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  st.dwCurrentState = SERVICE_RUNNING;
  st.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
  if(!SetServiceStatus(h, &st)) Log(L"SetServiceStatus RUNNING failed");
  Log(L"RUNNING reported");
  WaitForSingleObject(g_stop, INFINITE);
  st.dwCurrentState = SERVICE_STOP_PENDING;
  SetServiceStatus(h, &st);
  Log(L"STOP_PENDING reported");
  st.dwCurrentState = SERVICE_STOPPED;
  SetServiceStatus(h, &st);
  Log(L"STOPPED reported");
}

int wmain(int argc, wchar_t** argv){
  SERVICE_TABLE_ENTRYW table[2];
  table[0].lpServiceName = (LPWSTR)SVCNAME;
  table[0].lpServiceProc = ServiceMain;
  table[1].lpServiceName = nullptr;
  table[1].lpServiceProc = nullptr;
  if(!StartServiceCtrlDispatcherW(table)){
    Log(L"StartServiceCtrlDispatcherW failed");
    return 1;
  }
  return 0;
}