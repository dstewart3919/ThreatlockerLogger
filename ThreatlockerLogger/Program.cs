using System;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace ThreatlockerConsole
{
    internal static class Native
    {
        private const uint FILE_DEVICE_PHYSICAL_NETCARD = 0x17;
        private const uint FILE_ANY_ACCESS = 0;
        private const uint METHOD_BUFFERED = 0;

        private static uint CTL_CODE(uint dev, uint func, uint method, uint access)
            => (dev << 16) | (access << 14) | (func << 2) | method;

        private static readonly uint IOCTL_TL_SET_WHITELIST = CTL_CODE(FILE_DEVICE_PHYSICAL_NETCARD, 100, METHOD_BUFFERED, FILE_ANY_ACCESS);
        private static readonly uint IOCTL_TL_GET_DECISIONS = CTL_CODE(FILE_DEVICE_PHYSICAL_NETCARD, 101, METHOD_BUFFERED, FILE_ANY_ACCESS);

        [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tpl);

        [DllImport("kernel32", SetLastError = true)]
        private static extern bool DeviceIoControl(SafeFileHandle h, uint code,
            byte[] inBuf, int inLen, byte[] outBuf, int outLen, out int ret, IntPtr overlapped);

        [StructLayout(LayoutKind.Sequential, Pack = 1)]
        private struct TL_ENTRY_V4 { public uint DstIpV4; public ushort DstPort; public byte Proto; public byte Reserved; }

        [StructLayout(LayoutKind.Sequential, Pack = 1)]
        private struct TL_SET_WHITELIST { public uint Count; }

        [StructLayout(LayoutKind.Sequential, Pack = 1)]
        private struct TL_GET_DECISIONS { public uint MaxItems; public uint OutCount; }

        [StructLayout(LayoutKind.Sequential, Pack = 1)]
        private struct TL_DECISION_V4 { public uint DstIpV4; public ushort DstPort; public byte Proto; public byte Allow; }

        private static ushort Htons(ushort x) => (ushort)(((x & 0xff) << 8) | (x >> 8));

        public static bool SendWhitelist(SafeFileHandle h, string path)
        {
            if (!File.Exists(path))
            {
                Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] whitelist not found: {path}");
                return false;
            }

            var lines = File.ReadAllLines(path);
            var list = new System.Collections.Generic.List<TL_ENTRY_V4>();

            foreach (var raw in lines)
            {
                var line = raw.Trim();
                if (line.Length == 0 || line.StartsWith("#")) continue;

                var parts = line.Split(',');
                var hostPort = parts[0].Trim();
                byte proto = 0;
                if (parts.Length > 1)
                {
                    var p = parts[1].Trim().ToLowerInvariant();
                    if (p == "tcp") proto = 6;
                    else if (p == "udp") proto = 17;
                }

                var hp = hostPort.Split(':');
                if (hp.Length != 2) continue;

                if (!IPAddress.TryParse(hp[0], out var ipAddr)) continue;
                if (!ushort.TryParse(hp[1], out var port)) continue;

                var ipBytes = ipAddr.GetAddressBytes();
                if (ipBytes.Length != 4) continue;
                uint ipN = (uint)(ipBytes[0] << 24 | ipBytes[1] << 16 | ipBytes[2] << 8 | ipBytes[3]);

                list.Add(new TL_ENTRY_V4 { DstIpV4 = ipN, DstPort = Htons(port), Proto = proto });
            }

            int header = Marshal.SizeOf<TL_SET_WHITELIST>();
            int item = Marshal.SizeOf<TL_ENTRY_V4>();
            var buf = new byte[header + list.Count * item];
            Array.Copy(BitConverter.GetBytes((uint)list.Count), 0, buf, 0, 4);

            int off = header;
            foreach (var e in list)
            {
                var tmp = StructureToBytes(e);
                Buffer.BlockCopy(tmp, 0, buf, off, item);
                off += item;
            }

            if (!DeviceIoControl(h, IOCTL_TL_SET_WHITELIST, buf, buf.Length, null, 0, out _, IntPtr.Zero))
            {
                Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] SET_WHITELIST failed: {Marshal.GetLastWin32Error()}");
                return false;
            }

            Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] whitelist loaded: {list.Count} entries");
            return true;
        }

        public static void PollDecisions(SafeFileHandle h, int batch, int intervalMs, CancellationToken token)
        {
            int header = Marshal.SizeOf<TL_GET_DECISIONS>();
            int item = Marshal.SizeOf<TL_DECISION_V4>();
            var outBuf = new byte[header + batch * item];

            while (!token.IsCancellationRequested)
            {
                Array.Copy(BitConverter.GetBytes((uint)batch), 0, outBuf, 0, 4);

                if (DeviceIoControl(h, IOCTL_TL_GET_DECISIONS, outBuf, outBuf.Length, outBuf, outBuf.Length, out int ret, IntPtr.Zero))
                {
                    uint outCount = BitConverter.ToUInt32(outBuf, 4);
                    int pos = header;
                    for (int i = 0; i < outCount; i++)
                    {
                        var dec = BytesToStructure<TL_DECISION_V4>(outBuf, pos);
                        pos += item;

                        var ipBytes = BitConverter.GetBytes(dec.DstIpV4);
                        Array.Reverse(ipBytes);
                        var ip = new IPAddress(ipBytes);

                        string proto = dec.Proto == 6 ? "TCP" : dec.Proto == 17 ? "UDP" : dec.Proto.ToString();
                        Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] dst={ip}:{dec.DstPort} proto={proto} allow={(dec.Allow == 1 ? "true" : "false")}");
                    }
                }

                Thread.Sleep(intervalMs);
            }
        }

        public static SafeFileHandle OpenDevice()
        {
            return CreateFile(@"\\.\NDISLWF", 0xC0000000, 0, IntPtr.Zero, 3, 0, IntPtr.Zero);
        }

        // Helper: struct to byte[]
        private static byte[] StructureToBytes<T>(T str)
        {
            int size = Marshal.SizeOf<T>();
            var arr = new byte[size];
            IntPtr ptr = Marshal.AllocHGlobal(size);
            Marshal.StructureToPtr(str, ptr, false);
            Marshal.Copy(ptr, arr, 0, size);
            Marshal.FreeHGlobal(ptr);
            return arr;
        }

        // Helper: byte[] to struct
        private static T BytesToStructure<T>(byte[] arr, int offset)
        {
            int size = Marshal.SizeOf<T>();
            IntPtr ptr = Marshal.AllocHGlobal(size);
            Marshal.Copy(arr, offset, ptr, size);
            var str = Marshal.PtrToStructure<T>(ptr);
            Marshal.FreeHGlobal(ptr);
            return (T)str;
        }
    }

    internal class Program
    {
        static void Main(string[] args)
        {
            string wlPath = args.Length > 0 ? args[0] : "WhiteList.txt";
            int batch = 512;
            int pollMs = 150;

            Console.WriteLine("Threatlocker Console — press R to reload whitelist, Ctrl+C to exit.");
            var h = Native.OpenDevice();
            if (h.IsInvalid)
            {
                Console.WriteLine($"Open \\\\.\\NDISLWF failed: {Marshal.GetLastWin32Error()} (run as Administrator?)");
                return;
            }

            Native.SendWhitelist(h, wlPath);

            using var cts = new CancellationTokenSource();
            Console.CancelKeyPress += (s, e) => { e.Cancel = true; cts.Cancel(); };

            var keyThread = new Thread(() =>
            {
                while (!cts.IsCancellationRequested)
                {
                    if (Console.KeyAvailable)
                    {
                        var k = Console.ReadKey(true);
                        if (k.Key == ConsoleKey.R)
                            Native.SendWhitelist(h, wlPath);
                    }
                    Thread.Sleep(50);
                }
            });
            keyThread.IsBackground = true;
            keyThread.Start();

            Native.PollDecisions(h, batch, pollMs, cts.Token);
        }
    }
}
