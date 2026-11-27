using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Dirora.License;

/// <summary>What the app tells the shop about the machine: salted hashes of
/// hardware components (raw values never leave it) and whether it is virtual.</summary>
public sealed record HardwareInfo(IReadOnlyDictionary<string, string> Components, bool Virtual);

public static class Machine
{
    static readonly string[] VmMarkers = { "vmware", "virtualbox", "kvm", "qemu", "xen", "hyper-v", "virtual machine",
        "parallels", "bochs", "bhyve", "google compute engine", "amazon ec2", "openstack" };

    /// <summary>Salted SHA-256 of one hardware value.</summary>
    public static string HashComponent(string salt, string name, string value)
    {
        var v = value.Trim().ToLowerInvariant();
        var input = name == "" ? $"{salt}:{v}" : $"{salt}:{name}:{v}";
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(input))).ToLowerInvariant();
    }

    /// <summary>SHA-256 of the OS machine id salted with <paramref name="salt"/>: 64 hex characters.</summary>
    public static string Fingerprint(string salt) => HashComponent(salt, "", MachineId());

    static string Run(string file, string args)
    {
        try
        {
            var psi = new System.Diagnostics.ProcessStartInfo(file, args) { RedirectStandardOutput = true, RedirectStandardError = true };
            using var p = System.Diagnostics.Process.Start(psi)!;
            var s = p.StandardOutput.ReadToEnd();
            p.WaitForExit(10_000);
            return s;
        }
        catch (Exception) { return ""; }
    }

    static string MachineId()
    {
        if (OperatingSystem.IsWindows())
        {
            using var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography");
            if (k?.GetValue("MachineGuid") is string g) return g;
        }
        else if (OperatingSystem.IsMacOS())
        {
            var m = Regex.Match(Run("ioreg", "-rd1 -c IOPlatformExpertDevice"), "\"IOPlatformUUID\"\\s*=\\s*\"([^\"]+)\"");
            if (m.Success) return m.Groups[1].Value;
        }
        else
        {
            foreach (var f in new[] { "/etc/machine-id", "/var/lib/dbus/machine-id" })
                if (File.Exists(f) && File.ReadAllText(f).Trim() is { Length: > 0 } v) return v;
        }
        throw new InvalidOperationException("machine id not found");
    }

    public static bool LooksVirtual(string s)
    {
        var l = s.ToLowerInvariant();
        return VmMarkers.Any(l.Contains);
    }

    public static bool IsVirtual()
    {
        if (OperatingSystem.IsLinux())
        {
            foreach (var f in new[] { "/sys/class/dmi/id/product_name", "/sys/class/dmi/id/sys_vendor", "/sys/class/dmi/id/board_vendor" })
                try { if (File.Exists(f) && LooksVirtual(File.ReadAllText(f))) return true; } catch (IOException) { }
            if (File.Exists("/.dockerenv")) return true;
            try
            {
                var cg = File.ReadAllText("/proc/1/cgroup");
                if (new[] { "docker", "kubepods", "containerd", "lxc" }.Any(cg.Contains)) return true;
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
        else if (OperatingSystem.IsMacOS())
        {
            return Run("sysctl", "-n kern.hv_vmm_present").Trim() == "1";
        }
        else if (OperatingSystem.IsWindows())
        {
            using var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\BIOS");
            foreach (var v in new[] { "SystemProductName", "SystemManufacturer" })
                if (k?.GetValue(v) is string s && LooksVirtual(s)) return true;
        }
        return false;
    }

    static string PrimaryMac()
    {
        try
        {
            foreach (var n in NetworkInterface.GetAllNetworkInterfaces().OrderBy(n => n.Name, StringComparer.Ordinal))
            {
                if (n.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                var name = n.Name.ToLowerInvariant();
                if (name.StartsWith("docker") || name.StartsWith("veth") || name.StartsWith("br-") || name.StartsWith("virbr")) continue;
                var mac = n.GetPhysicalAddress().GetAddressBytes();
                if (mac.Length > 0 && mac.Any(b => b != 0)) return string.Join(":", mac.Select(b => b.ToString("x2")));
            }
        }
        catch (NetworkInformationException) { }
        return "";
    }

    static string CpuModel()
    {
        if (OperatingSystem.IsLinux() && File.Exists("/proc/cpuinfo"))
        {
            foreach (var l in File.ReadLines("/proc/cpuinfo"))
                if ((l.StartsWith("model name") || l.StartsWith("Hardware")) && l.IndexOf(':') > 0) return l[(l.IndexOf(':') + 1)..].Trim();
        }
        else if (OperatingSystem.IsMacOS()) return Run("sysctl", "-n machdep.cpu.brand_string").Trim();
        else if (OperatingSystem.IsWindows())
        {
            using var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\CentralProcessor\0");
            if (k?.GetValue("ProcessorNameString") is string s) return s.Trim();
        }
        return "";
    }

    /// <summary>Hashed components (machine_id, hostname, mac, cpu, os) and the VM flag.</summary>
    public static HardwareInfo Collect(string salt)
    {
        var comps = new Dictionary<string, string>();
        void Add(string name, string value) { if (!string.IsNullOrWhiteSpace(value)) comps[name] = HashComponent(salt, name, value); }
        try { Add("machine_id", MachineId()); } catch (InvalidOperationException) { }
        Add("hostname", Environment.MachineName);
        Add("mac", PrimaryMac());
        Add("cpu", $"{CpuModel()}|{Environment.ProcessorCount}");
        Add("os", $"{RuntimeInformation.OSDescription.Split(' ')[0].ToLowerInvariant()}|{RuntimeInformation.OSArchitecture.ToString().ToLowerInvariant()}");
        return new HardwareInfo(comps, IsVirtual());
    }

    public static string Platform() =>
        OperatingSystem.IsWindows() ? "windows" : OperatingSystem.IsMacOS() ? "macos" : OperatingSystem.IsLinux() ? "linux" :
        OperatingSystem.IsAndroid() ? "android" : OperatingSystem.IsIOS() ? "ios" : "any";

    public static string Arch() => RuntimeInformation.OSArchitecture switch
    {
        Architecture.X64 => "x64", Architecture.Arm64 => "arm64", Architecture.X86 => "x86", _ => "any",
    };
}
