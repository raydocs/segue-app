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
//   matrix-fixture.exe                never signed; the matrix's unsigned exe.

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
            Console.Error.WriteLine("usage: run as Segue.exe or SegueService.exe");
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
}
