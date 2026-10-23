using System.ComponentModel;
using System.Globalization;
using System.Management;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using FreeIpaNg.Agent.Core.Abstractions;
using Microsoft.Win32;
using static FreeIpaNg.Agent.Platform.Windows.Native.NativeMethods;

namespace FreeIpaNg.Agent.Platform.Windows;

/// <summary><see cref="ISystemInfo"/>: registry, netapi32, WMI and WTS (design §13.2).</summary>
public sealed class WindowsSystemInfo : ISystemInfo
{
    private const string CurrentVersionKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    private const string TcpipParametersKey = @"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";

    public SystemFacts GetFacts()
    {
        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var cv = hklm.OpenSubKey(CurrentVersionKey);
        var edition = cv?.GetValue("EditionID") as string ?? "Unknown";
        var installation = cv?.GetValue("InstallationType") as string ?? "Client";
        var product = cv?.GetValue("ProductName") as string ?? "Windows";
        var display = cv?.GetValue("DisplayVersion") as string ?? string.Empty;
        var major = Convert.ToInt32(cv?.GetValue("CurrentMajorVersionNumber") ?? 10, CultureInfo.InvariantCulture);
        var minor = Convert.ToInt32(cv?.GetValue("CurrentMinorVersionNumber") ?? 0, CultureInfo.InvariantCulture);
        var build = cv?.GetValue("CurrentBuildNumber") as string ?? "0";
        var ubr = Convert.ToInt32(cv?.GetValue("UBR") ?? 0, CultureInfo.InvariantCulture);
        if (int.TryParse(build, CultureInfo.InvariantCulture, out var b) && b >= 22000 && product.StartsWith("Windows 10", StringComparison.Ordinal))
        {
            // ProductName still says "Windows 10" on Windows 11.
            product = "Windows 11" + product["Windows 10".Length..];
        }

        using var tcpip = hklm.OpenSubKey(TcpipParametersKey);
        var suffix = tcpip?.GetValue("NV Domain") as string ?? GetName(COMPUTER_NAME_FORMAT.ComputerNamePhysicalDnsDomain);
        var host = tcpip?.GetValue("NV Hostname") as string ?? GetName(COMPUTER_NAME_FORMAT.ComputerNamePhysicalDnsHostname);

        return new SystemFacts
        {
            EditionId = edition,
            InstallationType = installation,
            OsVersion = string.IsNullOrEmpty(display) ? product : product + " " + display,
            OsBuild = string.Create(CultureInfo.InvariantCulture, $"{major}.{minor}.{build}.{ubr}"),
            Architecture = RuntimeInformation.OSArchitecture == Architecture.Arm64 ? "arm64" : "x64",
            NetBiosName = GetName(COMPUTER_NAME_FORMAT.ComputerNamePhysicalNetBIOS).ToUpperInvariant(),
            DnsHostName = host,
            PrimaryDnsSuffix = suffix,
            IsAdJoined = IsAdJoined(),
            IsEntraJoined = IsEntraJoined(),
            DeviceId = DeviceId(hklm),
            MacAddresses = MacAddresses(),
        };
    }

    public IReadOnlyList<string> GetIpAddresses()
        => NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .SelectMany(n => n.GetIPProperties().UnicastAddresses)
            .Select(a => a.Address)
            .Where(a => a.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6 && !a.IsIPv6LinkLocal)
            .Select(a => a.ToString())
            .Distinct(StringComparer.Ordinal)
            .ToList();

    public IReadOnlyList<string> GetLoggedOnUsers()
    {
        var users = new List<string>();
        if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out var info, out var count))
        {
            return users;
        }

        try
        {
            var size = Marshal.SizeOf<WTS_SESSION_INFOW>();
            for (var i = 0; i < count; i++)
            {
                var s = Marshal.PtrToStructure<WTS_SESSION_INFOW>(info + (i * size));
                if (s.State is not (WTSActive or WTSDisconnected))
                {
                    continue;
                }

                var user = Query(s.SessionId, WTSUserName);
                if (string.IsNullOrEmpty(user))
                {
                    continue;
                }

                var domain = Query(s.SessionId, WTSDomainName);
                users.Add(string.IsNullOrEmpty(domain) ? user : domain + "\\" + user);
            }
        }
        finally
        {
            WTSFreeMemory(info);
        }

        return users.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    public TimeSpan GetUptime() => TimeSpan.FromMilliseconds(Environment.TickCount64);

    public string GetBootId()
    {
        try
        {
            using var searcher = new ManagementObjectSearcher("SELECT LastBootUpTime FROM Win32_OperatingSystem");
            foreach (ManagementObject mo in searcher.Get())
            {
                using (mo)
                {
                    return (string)mo["LastBootUpTime"];
                }
            }
        }
        catch (ManagementException)
        {
            // Fall back to the tick-derived boot time.
        }

        var boot = DateTimeOffset.UtcNow - GetUptime();
        return boot.ToString("yyyyMMddHHmm", CultureInfo.InvariantCulture);
    }

    internal static string? Query(uint session, int infoClass)
    {
        if (!WTSQuerySessionInformation(IntPtr.Zero, session, infoClass, out var buf, out _))
        {
            return null;
        }

        try
        {
            return Marshal.PtrToStringUni(buf);
        }
        finally
        {
            WTSFreeMemory(buf);
        }
    }

    private static unsafe string GetName(COMPUTER_NAME_FORMAT format)
    {
        uint size = 0;
        _ = GetComputerNameEx(format, null, ref size);
        var buffer = new char[Math.Max(size, 1)];
        fixed (char* p = buffer)
        {
            if (!GetComputerNameEx(format, p, ref size))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "GetComputerNameEx failed");
            }
        }

        return new string(buffer, 0, (int)size);
    }

    private static bool IsAdJoined()
    {
        var status = NetGetJoinInformation(null, out var name, out var joinStatus);
        if (name != IntPtr.Zero)
        {
            _ = NetApiBufferFree(name);
        }

        return status == NERR_Success && joinStatus == NetSetupDomainName;
    }

    private static bool IsEntraJoined()
    {
        try
        {
            _ = NetGetAadJoinInformation(null, out var info);
            if (info != IntPtr.Zero)
            {
                NetFreeAadJoinInformation(info);
                return true;
            }

            return false;
        }
        catch (EntryPointNotFoundException)
        {
            return false;
        }
    }

    private static string DeviceId(RegistryKey hklm)
    {
        try
        {
            using var searcher = new ManagementObjectSearcher("SELECT UUID FROM Win32_ComputerSystemProduct");
            foreach (ManagementObject mo in searcher.Get())
            {
                using (mo)
                {
                    if (mo["UUID"] is string uuid && Guid.TryParse(uuid, out var g) && g != Guid.Empty
                        && !uuid.Trim('{', '}').Equals("FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF", StringComparison.OrdinalIgnoreCase))
                    {
                        return g.ToString("D", CultureInfo.InvariantCulture).ToUpperInvariant();
                    }
                }
            }
        }
        catch (ManagementException)
        {
            // MachineGuid below.
        }

        using var crypto = hklm.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography");
        var mg = crypto?.GetValue("MachineGuid") as string;
        return Guid.TryParse(mg, out var mguid) ? mguid.ToString("D", CultureInfo.InvariantCulture).ToUpperInvariant() : "UNKNOWN";
    }

    private static List<string> MacAddresses()
        => NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.NetworkInterfaceType is NetworkInterfaceType.Ethernet or NetworkInterfaceType.Wireless80211 or NetworkInterfaceType.GigabitEthernet)
            .Select(n => n.GetPhysicalAddress().GetAddressBytes())
            .Where(b => b.Length == 6)
            .Select(b => string.Join(':', b.Select(x => x.ToString("X2", CultureInfo.InvariantCulture))))
            .Distinct(StringComparer.Ordinal)
            .Take(16)
            .ToList();
}

/// <summary>Sets the primary DNS suffix (takes effect at the next boot).</summary>
public sealed class WindowsComputerIdentity : IComputerIdentity
{
    public void SetPrimaryDnsSuffix(string domain)
    {
        if (!SetComputerNameEx(COMPUTER_NAME_FORMAT.ComputerNamePhysicalDnsDomain, domain))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError(), "SetComputerNameEx(ComputerNamePhysicalDnsDomain) failed");
        }
    }
}

/// <summary><c>InitiateShutdownW</c> with reason <c>p:2:4</c> (planned, operating system, reconfiguration).</summary>
public sealed class WindowsReboot : IReboot
{
    public void RequestReboot(TimeSpan delay, string message)
    {
        EnableShutdownPrivilege();
        var status = InitiateShutdown(null, message, (uint)Math.Clamp(delay.TotalSeconds, 0, 600), SHUTDOWN_RESTART | SHUTDOWN_FORCE_OTHERS,
            SHTDN_REASON_FLAG_PLANNED | SHTDN_REASON_MAJOR_OPERATINGSYSTEM | SHTDN_REASON_MINOR_RECONFIG);
        if (status != 0)
        {
            throw new Win32Exception((int)status, "InitiateShutdown failed");
        }
    }

    private static void EnableShutdownPrivilege()
    {
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out var token))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError(), "OpenProcessToken failed");
        }

        try
        {
            if (!LookupPrivilegeValue(null, "SeShutdownPrivilege", out var luid))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "LookupPrivilegeValue failed");
            }

            var tp = new TOKEN_PRIVILEGES { PrivilegeCount = 1, Luid = luid, Attributes = SE_PRIVILEGE_ENABLED };
            if (!AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "AdjustTokenPrivileges failed");
            }
        }
        finally
        {
            _ = CloseHandle(token);
        }
    }
}

/// <summary>Resolves the account of a terminal-services session (session logon notifications).</summary>
public static class WindowsSessions
{
    /// <summary>The SID of the user logged on to <paramref name="sessionId"/>, or null.</summary>
    public static string? GetSessionUserSid(uint sessionId)
    {
        var user = WindowsSystemInfo.Query(sessionId, WTSUserName);
        if (string.IsNullOrEmpty(user))
        {
            return null;
        }

        var domain = WindowsSystemInfo.Query(sessionId, WTSDomainName);
        try
        {
            var account = new System.Security.Principal.NTAccount(string.IsNullOrEmpty(domain) ? Environment.MachineName : domain, user);
            return ((System.Security.Principal.SecurityIdentifier)account.Translate(typeof(System.Security.Principal.SecurityIdentifier))).Value;
        }
        catch (System.Security.Principal.IdentityNotMappedException)
        {
            return null;
        }
    }
}
