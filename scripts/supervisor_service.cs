// UNVERIFIED reference: proper Windows service host for the IAAF supervisor.
// Compile with: Add-Type -TypeDefinition (this file) ; then install via sc.exe.
// Uses StartServiceCtrlDispatcher, SERVICE_SID_TYPE_RESTRICTED, dedicated virtual SID.
// NOT yet compiled/tested in-session. Do not treat as operational.
using System;
using System.ServiceProcess;
using System.Threading;
using System.Runtime.InteropServices;

namespace IAAF {
  public class SupervisorService : ServiceBase {
    public SupervisorService(){ ServiceName="IAAFSupervisor"; }
    static void Main(){
      ServiceBase.Run(new SupervisorService());
    }
    protected override void OnStart(string[] args){
      // enable restricted service SID
      IntPtr h=OpenSCManager(null,null,0x2);
      IntPtr s=OpenService(h,"IAAFSupervisor",0x2|0x8);
      ChangeServiceConfig2(s,2,ref sidType,0,null,0,0,null,null,null,null);
      CloseServiceHandle(s); CloseServiceHandle(h);
      Thread.Sleep(Timeout.Infinite); // supervisor loop placeholder
    }
    [StructLayout(LayoutKind.Sequential)] struct SERVICE_SID_INFO { public uint dwServiceSidType; }
    static uint sidType=1; // SERVICE_SID_TYPE_RESTRICTED
    [DllImport("advapi32.dll",SetLastError=true)] static extern IntPtr OpenSCManager(string a,string b,uint c);
    [DllImport("advapi32.dll",SetLastError=true)] static extern IntPtr OpenService(IntPtr h,string n,uint a);
    [DllImport("advapi32.dll",SetLastError=true)] static extern bool ChangeServiceConfig2(IntPtr s,uint lvl,ref SERVICE_SID_INFO info,uint a);
    [DllImport("advapi32.dll",SetLastError=true)] static extern bool CloseServiceHandle(IntPtr h);
  }
}