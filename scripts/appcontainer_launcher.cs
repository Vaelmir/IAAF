// UNVERIFIED reference: AppContainer candidate launcher (volume-independent isolation).
// Grants access only to C:\IAAF_iaaf\work; no D:, no evaluator/heldout/signing; no network capability.
// NOT yet compiled/tested in-session. Do not treat as operational.
using System;
using System.Runtime.InteropServices;

namespace IAAF {
  public static class AppContainerLauncher {
    [StructLayout(LayoutKind.Sequential)] public struct SID_AND_ATTRIBUTES { public IntPtr Sid; public uint Attributes; }
    [StructLayout(LayoutKind.Sequential)] public struct SECURITY_CAPABILITIES { public IntPtr AppContainerSid; public IntPtr Capabilities; public uint Count; }
    [StructLayout(LayoutKind.Sequential)] public struct STARTUPINFOEX { public int cb; public IntPtr lpReserved; public IntPtr lpDesktop; public IntPtr lpTitle; public int dwX,dwY,dwXSize,dwYSize,dwXCountChars,dwYCountChars,dwFillAttribute,dwFlags; public short wShowWindow,cbReserved2; public IntPtr lpReserved2; public IntPtr hStdInput,hStdOutput,hStdError; }
    [StructLayout(LayoutKind.Sequential)] public struct PROCESS_INFORMATION { public IntPtr hProcess,hThread; public int dwProcessId,dwThreadId; }
    [DllImport("advapi32.dll",SetLastError=true,CharSet=CharSet.Unicode)] static extern uint CreateAppContainerProfile(string n,string d,string desc,SID_AND_ATTRIBUTES[] caps,uint cnt,out IntPtr sid);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool InitializeProcThreadAttributeList(IntPtr l,int a,uint b,ref IntPtr c);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool UpdateProcThreadAttribute(IntPtr l,uint b,UIntPtr attr,ref SECURITY_CAPABILITIES caps,UIntPtr sz,IntPtr v,IntPtr r);
    [DllImport("kernel32.dll",SetLastError=true,SetLastError=true)] static extern bool CreateProcess(string app,string cmd,IntPtr pa,IntPtr ta,bool inh,uint flags,IntPtr env,string dir,ref STARTUPINFOEX si,out PROCESS_INFORMATION pi);
    public static int Run(string workDir,string cmd){
      IntPtr sid; uint r=CreateAppContainerProfile("IAAFCandidate","IAAF","candidate",null,0,out sid);
      if(r!=0) return (int)r;
      var caps=new SECURITY_CAPABILITIES(); caps.AppContainerSid=sid; caps.Count=0;
      var si=new STARTUPINFOEX(); si.cb=Marshal.SizeOf<STARTUPINFOEX>();
      IntPtr list=IntPtr.Zero; int sz=0; InitializeProcThreadAttributeList(IntPtr.Zero,1,0,ref list);
      si.lpReserved2=list; si.cbReserved2=(short)Marshal.SizeOf<STARTUPINFOEX>();
      UpdateProcThreadAttribute(list,0,(UIntPtr)0x00020007,ref caps,(UIntPtr)Marshal.SizeOf<SECURITY_CAPABILITIES>(),IntPtr.Zero,IntPtr.Zero);
      PROCESS_INFORMATION pi; bool ok=CreateProcess(null,cmd,IntPtr.Zero,IntPtr.Zero,false,0x00000004|0x00000008,IntPtr.Zero,workDir,ref si,out pi);
      return ok?0:Marshal.GetLastWin32Error();
    }
  }
}