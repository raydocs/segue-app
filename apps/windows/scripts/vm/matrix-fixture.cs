// Test-only fixture for segue-matrix.ps1. Never shipped.
//
// One C# 5 source (compiled with the .NET Framework csc.exe that every
// Windows 10/11 has), copied under several names; the file name picks the role:
//
//   Segue.exe <pipe> <request-file> [<setup-file>]
//                                     pipe client stand-in: one JSON line out,
//                                     one line back on stdout. The matrix puts it
//                                     at %ProgramFiles%\Segue\app\<current>\Segue.exe
//                                     only for the duration of one call. With a
//                                     setup file (update_run), it opens the file
//                                     for reading, puts that handle's value where
//                                     the request says "__SETUP_HANDLE__", and on
//                                     update_started waits for the setup process
//                                     and writes setup_exit=<code> to stderr.
//   SegueService.exe                  an unhealthy build: a service that runs
//                                     and never opens the pipe (rollback row).
//   segue-kernel.exe                  crashes at once through
//                                     RaiseFailFastException, as a Rust panic
//                                     abort does, so Windows Error Reporting
//                                     writes a LocalDumps minidump (crash-dump row).
//   matrix-fixture.exe                never signed; the matrix's unsigned exe.
//   matrix-fixture.exe wfp-block <ready-file>
//                                     another VPN's kill switch: a provider,
//                                     a sublayer and a block-all filter at
//                                     ALE_AUTH_CONNECT_V4, scoped to an
//                                     interface LUID no adapter has, so
//                                     nothing is actually blocked. Dynamic
//                                     session: BFE drops all three when this
//                                     process exits.
//   matrix-fixture.exe tun <wintun.dll> <ready-file>
//                                     a second TUN: a WinTun adapter named
//                                     MatrixTun with a running session, gone
//                                     when this process exits.

using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Text;

static class Fixture
{
    static int Main(string[] args)
    {
        string self = Path.GetFileName(Process.GetCurrentProcess().MainModule.FileName).ToLowerInvariant();
        if (self == "segue-kernel.exe")
        {
            RaiseFailFastException(IntPtr.Zero, IntPtr.Zero, 0);
            return 1;
        }
        try
        {
            switch (self)
            {
                case "segue.exe":
                    return PipeCall(args);
                case "segueservice.exe":
                    ServiceBase.Run(new IdleService());
                    return 0;
            }
            if (args.Length == 2 && args[0] == "wfp-block") return WfpBlock(args[1]);
            if (args.Length == 3 && args[0] == "tun") return Tun(args[1], args[2]);
            Console.Error.WriteLine("usage: run as Segue.exe or SegueService.exe");
            return 2;
        }
        catch (Exception e)
        {
            Console.Error.WriteLine(self + ": " + e.Message);
            return 1;
        }
    }

    [DllImport("kernel32.dll")] static extern void RaiseFailFastException(IntPtr record, IntPtr context, uint flags);
    [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr h, out uint code);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);

    static int PipeCall(string[] args)
    {
        if (args.Length != 2 && args.Length != 3)
        {
            Console.Error.WriteLine("usage: Segue.exe <pipe> <request-file> [<setup-file>]");
            return 2;
        }
        string line = File.ReadAllText(args[1]).Trim() + "\n";
        FileStream setup = null;
        if (args.Length == 3)
        {
            setup = new FileStream(args[2], FileMode.Open, FileAccess.Read, FileShare.Read);
            line = line.Replace("\"__SETUP_HANDLE__\"", setup.SafeFileHandle.DangerousGetHandle().ToInt64().ToString());
        }
        using (setup)
        using (var pipe = new NamedPipeClientStream(".", args[0], PipeDirection.InOut))
        {
            try { pipe.Connect(5000); }
            catch (Exception e)
            {
                Console.Error.WriteLine("connect " + args[0] + ": " + e.Message);
                return 3;
            }
            byte[] bytes = new UTF8Encoding(false).GetBytes(line);
            pipe.Write(bytes, 0, bytes.Length);
            pipe.Flush();
            var reader = new StreamReader(pipe, new UTF8Encoding(false));
            string reply = reader.ReadLine();
            if (reply == null)
            {
                Console.Error.WriteLine("pipe closed without a reply");
                return 4;
            }
            var stdout = Console.OpenStandardOutput();
            byte[] outBytes = new UTF8Encoding(false).GetBytes(reply + "\n");
            stdout.Write(outBytes, 0, outBytes.Length);
            stdout.Flush();
            var started = System.Text.RegularExpressions.Regex.Match(reply, "\"process_handle\":(\\d+)");
            if (setup != null && started.Success)
            {
                var process = new IntPtr(long.Parse(started.Groups[1].Value));
                uint code;
                if (WaitForSingleObject(process, 600000) != 0 || !GetExitCodeProcess(process, out code))
                {
                    Console.Error.WriteLine("setup_exit=wait_failed");
                    return 5;
                }
                CloseHandle(process);
                Console.Error.WriteLine("setup_exit=" + code);
            }
            return 0;
        }
    }

    // ---- another VPN's WFP kill switch --------------------------------
    // Raw buffers at the x64 offsets of fwpmtypes.h (checked against
    // windows-sys), so no marshalling layout can drift.

    [DllImport("fwpuclnt.dll")] static extern uint FwpmEngineOpen0(IntPtr server, uint authn, IntPtr auth, IntPtr session, out IntPtr engine);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmProviderAdd0(IntPtr engine, IntPtr provider, IntPtr sd);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmSubLayerAdd0(IntPtr engine, IntPtr sublayer, IntPtr sd);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterAdd0(IntPtr engine, IntPtr filter, IntPtr sd, out ulong id);

    static readonly Guid LayerConnectV4 = new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    static readonly Guid ConditionLocalInterface = new Guid("4cd62a49-59c3-4969-b7f3-bda5d32890a4");

    static IntPtr Zeroed(int size)
    {
        IntPtr p = Marshal.AllocHGlobal(size);
        for (int i = 0; i < size; i++) Marshal.WriteByte(p, i, 0);
        return p;
    }

    static void PutGuid(IntPtr p, int offset, Guid g) { Marshal.Copy(g.ToByteArray(), 0, p + offset, 16); }

    static void Check(string what, uint code)
    {
        if (code != 0) throw new Exception(what + " 0x" + code.ToString("x8"));
    }

    static int WfpBlock(string ready)
    {
        IntPtr session = Zeroed(72);
        Marshal.WriteInt32(session, 32, 1); // FWPM_SESSION_FLAG_DYNAMIC
        IntPtr engine;
        Check("FwpmEngineOpen0", FwpmEngineOpen0(IntPtr.Zero, 10, IntPtr.Zero, session, out engine));

        Guid providerKey = Guid.NewGuid(), sublayerKey = Guid.NewGuid();
        IntPtr name = Marshal.StringToHGlobalUni("Matrix Fake VPN");
        IntPtr providerKeyPtr = Zeroed(16);
        PutGuid(providerKeyPtr, 0, providerKey);

        IntPtr provider = Zeroed(64);
        PutGuid(provider, 0, providerKey);
        Marshal.WriteIntPtr(provider, 16, name);
        Check("FwpmProviderAdd0", FwpmProviderAdd0(engine, provider, IntPtr.Zero));

        IntPtr sublayer = Zeroed(72);
        PutGuid(sublayer, 0, sublayerKey);
        Marshal.WriteIntPtr(sublayer, 16, name);
        Marshal.WriteIntPtr(sublayer, 40, providerKeyPtr);
        Marshal.WriteInt16(sublayer, 64, 0x7000);
        Check("FwpmSubLayerAdd0", FwpmSubLayerAdd0(engine, sublayer, IntPtr.Zero));

        // An interface LUID no adapter has: the filter looks like a kill
        // switch to anyone reading BFE and blocks nothing.
        IntPtr luid = Zeroed(8);
        Marshal.WriteInt64(luid, 0x00DEAD0000000001L);
        IntPtr condition = Zeroed(40);
        PutGuid(condition, 0, ConditionLocalInterface);
        Marshal.WriteInt32(condition, 16, 0);  // FWP_MATCH_EQUAL
        Marshal.WriteInt32(condition, 24, 4);  // FWP_UINT64
        Marshal.WriteIntPtr(condition, 32, luid);

        IntPtr filter = Zeroed(200);
        PutGuid(filter, 0, Guid.NewGuid());
        Marshal.WriteIntPtr(filter, 16, name);
        Marshal.WriteIntPtr(filter, 40, providerKeyPtr);
        PutGuid(filter, 64, LayerConnectV4);
        PutGuid(filter, 80, sublayerKey);
        Marshal.WriteInt32(filter, 112, 1);
        Marshal.WriteIntPtr(filter, 120, condition);
        Marshal.WriteInt32(filter, 128, 0x1001); // FWP_ACTION_BLOCK
        ulong id;
        Check("FwpmFilterAdd0", FwpmFilterAdd0(engine, filter, IntPtr.Zero, out id));

        File.WriteAllText(ready, "filter " + id);
        System.Threading.Thread.Sleep(System.Threading.Timeout.Infinite);
        return 0;
    }

    // ---- a second TUN ---------------------------------------------------

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern IntPtr LoadLibraryW(string path);
    [DllImport("wintun.dll", CharSet = CharSet.Unicode)] static extern IntPtr WintunCreateAdapter(string name, string tunnelType, IntPtr guid);
    [DllImport("wintun.dll")] static extern IntPtr WintunStartSession(IntPtr adapter, uint capacity);

    static int Tun(string dll, string ready)
    {
        if (LoadLibraryW(dll) == IntPtr.Zero) throw new Exception("load " + dll + " error " + Marshal.GetLastWin32Error());
        IntPtr adapter = WintunCreateAdapter("MatrixTun", "MatrixFake", IntPtr.Zero);
        if (adapter == IntPtr.Zero) throw new Exception("WintunCreateAdapter error " + Marshal.GetLastWin32Error());
        if (WintunStartSession(adapter, 0x400000) == IntPtr.Zero) throw new Exception("WintunStartSession error " + Marshal.GetLastWin32Error());
        File.WriteAllText(ready, "MatrixTun");
        System.Threading.Thread.Sleep(System.Threading.Timeout.Infinite);
        return 0;
    }

    class IdleService : ServiceBase
    {
        public IdleService() { ServiceName = "SegueMatrixIdle"; CanStop = true; }
    }
}
