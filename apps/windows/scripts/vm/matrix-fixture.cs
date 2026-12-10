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
//   tono-service.exe / tono-release.exe
//                                     synthetic Tono services (idle under the SCM);
//                                     `tono-service.exe --emergency-disarm` removes
//                                     the synthetic Tono WFP and NRPT objects.
//   tono-service-uninstall.exe        removes those objects, stops and deletes
//                                     TonoService and TonoRelease, exits 0.
//   matrix-fixture.exe wfp-add|wfp-del|nrpt-add|nrpt-del
//                                     place or remove the synthetic Tono objects.
//
// Synthetic Tono objects use Tono's public keys only (provider GUID and NRPT key
// names, docs/design/windows.md section 9) and block nothing real: one filter on
// TEST-NET 192.0.2.77 and selective NRPT rules for `.tono-matrix.example`.

using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Text;
using Microsoft.Win32;

static class Fixture
{
    static readonly Guid TonoProvider = new Guid("2f7c9d41-8b3e-4a6c-9d52-1e7f0a4b6c8d");
    static readonly Guid TonoFilter = new Guid("2f7c9d50-8b3e-4a6c-9d52-1e7f0a4b6c8d");
    static readonly Guid LayerAleAuthConnectV4 = new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    static readonly Guid ConditionIpRemoteAddress = new Guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    const string NrptTable = @"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
    static readonly string[] NrptKeys = {
        "{a17e4c10-5b21-4e08-9c1a-198018000010}",
        "{a17e4c10-5b21-4e08-9c1a-198018000011}",
    };

    static int Main(string[] args)
    {
        string self = Path.GetFileName(Process.GetCurrentProcess().MainModule.FileName).ToLowerInvariant();
        try
        {
            switch (self)
            {
                case "segue.exe":
                    return PipeCall(args);
                case "segueservice.exe":
                case "tono-release.exe":
                    ServiceBase.Run(new IdleService());
                    return 0;
                case "tono-service.exe":
                    if (args.Length > 0 && args[0] == "--emergency-disarm")
                    {
                        WfpDel();
                        NrptDel();
                        Console.WriteLine("synthetic tono: emergency disarm finished");
                        return 0;
                    }
                    ServiceBase.Run(new IdleService());
                    return 0;
                case "tono-service-uninstall.exe":
                    WfpDel();
                    NrptDel();
                    RemoveService("TonoRelease");
                    RemoveService("TonoService");
                    Console.WriteLine("synthetic tono: service uninstall finished");
                    return 0;
            }
            string verb = args.Length > 0 ? args[0] : "";
            switch (verb)
            {
                case "wfp-add": WfpAdd(); return 0;
                case "wfp-del": WfpDel(); return 0;
                case "nrpt-add": NrptAdd(); return 0;
                case "nrpt-del": NrptDel(); return 0;
            }
            Console.Error.WriteLine("usage: matrix-fixture.exe wfp-add|wfp-del|nrpt-add|nrpt-del");
            return 2;
        }
        catch (Exception e)
        {
            Console.Error.WriteLine(self + ": " + e.Message);
            return 1;
        }
    }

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

    class IdleService : ServiceBase
    {
        public IdleService() { ServiceName = "SegueMatrixIdle"; CanStop = true; }
    }

    static void RemoveService(string name)
    {
        try
        {
            using (var sc = new ServiceController(name))
            {
                if (sc.Status != ServiceControllerStatus.Stopped)
                {
                    sc.Stop();
                    sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(20));
                }
            }
        }
        catch (InvalidOperationException) { return; }
        var p = Process.Start(new ProcessStartInfo("sc.exe", "delete " + name) { UseShellExecute = false, RedirectStandardOutput = true });
        p.StandardOutput.ReadToEnd();
        p.WaitForExit();
    }

    static void NrptAdd()
    {
        using (var table = Registry.LocalMachine.CreateSubKey(NrptTable))
        {
            foreach (string key in NrptKeys)
            {
                using (var rule = table.CreateSubKey(key))
                {
                    rule.SetValue("Name", new[] { ".tono-matrix.example" }, RegistryValueKind.MultiString);
                    rule.SetValue("Version", 2, RegistryValueKind.DWord);
                    rule.SetValue("ConfigOptions", 8, RegistryValueKind.DWord);
                    rule.SetValue("GenericDNSServers", "192.0.2.1", RegistryValueKind.String);
                    rule.SetValue("IPSECCARestriction", "", RegistryValueKind.String);
                }
            }
        }
    }

    static void NrptDel()
    {
        using (var table = Registry.LocalMachine.OpenSubKey(NrptTable, true))
        {
            if (table == null) return;
            foreach (string key in NrptKeys)
                table.DeleteSubKeyTree(key, false);
        }
    }

    // ---- WFP -------------------------------------------------------------

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct DisplayData { public string name; public string description; }

    [StructLayout(LayoutKind.Sequential)]
    struct ByteBlob { public uint size; public IntPtr data; }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct Provider
    {
        public Guid providerKey;
        public DisplayData displayData;
        public uint flags;
        public ByteBlob providerData;
        public string serviceName;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct Value0 { public uint type; public ulong value; }

    [StructLayout(LayoutKind.Sequential)]
    struct Condition0 { public Guid fieldKey; public uint matchType; public Value0 conditionValue; }

    [StructLayout(LayoutKind.Sequential)]
    struct Action0 { public uint type; public Guid filterType; }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct Filter0
    {
        public Guid filterKey;
        public DisplayData displayData;
        public uint flags;
        public IntPtr providerKey;
        public ByteBlob providerData;
        public Guid layerKey;
        public Guid subLayerKey;
        public Value0 weight;
        public uint numFilterConditions;
        public IntPtr filterCondition;
        public Action0 action;
        public ulong rawContext;
        public ulong rawContextHigh;
        public IntPtr reserved;
        public ulong filterId;
        public Value0 effectiveWeight;
    }

    [DllImport("fwpuclnt.dll")]
    static extern uint FwpmEngineOpen0(string serverName, uint authnService, IntPtr authIdentity, IntPtr session, out IntPtr engine);
    [DllImport("fwpuclnt.dll")]
    static extern uint FwpmEngineClose0(IntPtr engine);
    [DllImport("fwpuclnt.dll")]
    static extern uint FwpmProviderAdd0(IntPtr engine, ref Provider provider, IntPtr sd);
    [DllImport("fwpuclnt.dll")]
    static extern uint FwpmProviderDeleteByKey0(IntPtr engine, ref Guid key);
    [DllImport("fwpuclnt.dll")]
    static extern uint FwpmFilterAdd0(IntPtr engine, ref Filter0 filter, IntPtr sd, out ulong id);
    [DllImport("fwpuclnt.dll")]
    static extern uint FwpmFilterDeleteByKey0(IntPtr engine, ref Guid key);

    const uint AlreadyExists = 0x80320009;
    const uint FilterNotFound = 0x80320003;
    const uint ProviderNotFound = 0x80320005;

    static IntPtr OpenEngine()
    {
        IntPtr engine;
        Check(FwpmEngineOpen0(null, 10 /* RPC_C_AUTHN_WINNT */, IntPtr.Zero, IntPtr.Zero, out engine), "FwpmEngineOpen0");
        return engine;
    }

    static void Check(uint rc, string what)
    {
        if (rc != 0) throw new Exception(what + " failed: 0x" + rc.ToString("x8"));
    }

    static void WfpAdd()
    {
        IntPtr engine = OpenEngine();
        IntPtr providerKey = Marshal.AllocHGlobal(16);
        IntPtr condition = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Condition0)));
        try
        {
            var provider = new Provider
            {
                providerKey = TonoProvider,
                displayData = new DisplayData { name = "Tono (segue-matrix synthetic)", description = "test fixture" },
                flags = 1, // FWPM_PROVIDER_FLAG_PERSISTENT
            };
            uint rc = FwpmProviderAdd0(engine, ref provider, IntPtr.Zero);
            if (rc != 0 && rc != AlreadyExists) Check(rc, "FwpmProviderAdd0");

            Marshal.StructureToPtr(TonoProvider, providerKey, false);
            var cond = new Condition0
            {
                fieldKey = ConditionIpRemoteAddress,
                matchType = 0, // FWP_MATCH_EQUAL
                conditionValue = new Value0 { type = 3 /* FWP_UINT32 */, value = 0xC000024D /* 192.0.2.77 */ },
            };
            Marshal.StructureToPtr(cond, condition, false);
            var filter = new Filter0
            {
                filterKey = TonoFilter,
                displayData = new DisplayData { name = "Tono block (segue-matrix synthetic)", description = "192.0.2.77 only" },
                flags = 1, // FWPM_FILTER_FLAG_PERSISTENT
                providerKey = providerKey,
                layerKey = LayerAleAuthConnectV4,
                numFilterConditions = 1,
                filterCondition = condition,
                action = new Action0 { type = 0x1001 /* FWP_ACTION_BLOCK */ },
            };
            ulong id;
            rc = FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, out id);
            if (rc != 0 && rc != AlreadyExists) Check(rc, "FwpmFilterAdd0");
        }
        finally
        {
            Marshal.FreeHGlobal(condition);
            Marshal.FreeHGlobal(providerKey);
            FwpmEngineClose0(engine);
        }
    }

    static void WfpDel()
    {
        IntPtr engine = OpenEngine();
        try
        {
            Guid filter = TonoFilter;
            uint rc = FwpmFilterDeleteByKey0(engine, ref filter);
            if (rc != 0 && rc != FilterNotFound) Check(rc, "FwpmFilterDeleteByKey0");
            Guid provider = TonoProvider;
            rc = FwpmProviderDeleteByKey0(engine, ref provider);
            if (rc != 0 && rc != ProviderNotFound) Check(rc, "FwpmProviderDeleteByKey0");
        }
        finally
        {
            FwpmEngineClose0(engine);
        }
    }
}
