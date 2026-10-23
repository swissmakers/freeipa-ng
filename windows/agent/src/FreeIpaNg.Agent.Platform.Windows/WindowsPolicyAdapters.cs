using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.ServiceProcess;
using FreeIpaNg.Agent.Core.Abstractions;
using Microsoft.Win32;
using static FreeIpaNg.Agent.Platform.Windows.Native.NativeMethods;
using CoreServiceStartMode = FreeIpaNg.Agent.Core.Abstractions.ServiceStartMode;

namespace FreeIpaNg.Agent.Platform.Windows;

/// <summary>Windows Firewall through COM <c>HNetCfg.FwPolicy2</c> (<c>INetFwPolicy2</c>, late bound).</summary>
public sealed class WindowsFirewall : IFirewall
{
    private const int NetFwIpProtocolTcp = 6;
    private const int NetFwIpProtocolUdp = 17;
    private const int NetFwIpProtocolIcmpV4 = 1;
    private const int NetFwIpProtocolIcmpV6 = 58;
    private const int NetFwIpProtocolAny = 256;
    private const int NetFwRuleDirIn = 1;
    private const int NetFwRuleDirOut = 2;
    private const int NetFwActionBlock = 0;
    private const int NetFwActionAllow = 1;
    private const int ProfileDomain = 1;
    private const int ProfilePrivate = 2;
    private const int ProfilePublic = 4;

    private static dynamic Policy()
    {
        var type = Type.GetTypeFromProgID("HNetCfg.FwPolicy2", throwOnError: true)!;
        return Activator.CreateInstance(type)!;
    }

    public IReadOnlyList<FirewallRuleSpec> ListRules(string grouping)
    {
        var result = new List<FirewallRuleSpec>();
        var policy = Policy();
        foreach (var rule in policy.Rules)
        {
            if (!string.Equals((string?)rule.Grouping, grouping, StringComparison.Ordinal))
            {
                continue;
            }

            result.Add(new FirewallRuleSpec
            {
                Name = (string)rule.Name,
                Description = (string?)rule.Description,
                Direction = (int)rule.Direction == NetFwRuleDirOut ? "out" : "in",
                Action = (int)rule.Action == NetFwActionAllow ? "allow" : "block",
                Protocol = ProtocolName((int)rule.Protocol),
                Enabled = (bool)rule.Enabled,
            });
        }

        return result;
    }

    public void Upsert(FirewallRuleSpec rule, string grouping)
    {
        ArgumentNullException.ThrowIfNull(rule);
        var policy = Policy();
        Remove(rule.Name, grouping);
        var type = Type.GetTypeFromProgID("HNetCfg.FWRule", throwOnError: true)!;
        dynamic r = Activator.CreateInstance(type)!;
        r.Name = rule.Name;
        r.Description = rule.Description ?? string.Empty;
        r.Grouping = grouping;
        r.Protocol = ProtocolNumber(rule.Protocol);
        if (rule.Protocol is "tcp" or "udp")
        {
            if (rule.LocalPorts is not null)
            {
                r.LocalPorts = rule.LocalPorts;
            }

            if (rule.RemotePorts is not null)
            {
                r.RemotePorts = rule.RemotePorts;
            }
        }

        if (rule.LocalAddresses is not null)
        {
            r.LocalAddresses = rule.LocalAddresses;
        }

        if (rule.RemoteAddresses is not null)
        {
            r.RemoteAddresses = rule.RemoteAddresses;
        }

        if (rule.Program is not null)
        {
            r.ApplicationName = rule.Program;
        }

        if (rule.Service is not null)
        {
            r.serviceName = rule.Service;
        }

        r.Direction = rule.Direction == "out" ? NetFwRuleDirOut : NetFwRuleDirIn;
        r.Action = rule.Action == "allow" ? NetFwActionAllow : NetFwActionBlock;
        var profiles = 0;
        foreach (var p in rule.Profiles)
        {
            profiles |= p switch
            {
                "domain" => ProfileDomain,
                "private" => ProfilePrivate,
                "public" => ProfilePublic,
                _ => 0,
            };
        }

        r.Profiles = profiles == 0 ? ProfileDomain | ProfilePrivate | ProfilePublic : profiles;
        r.Enabled = rule.Enabled;
        policy.Rules.Add(r);
    }

    public void Remove(string ruleName, string grouping)
    {
        var policy = Policy();
        foreach (var rule in policy.Rules)
        {
            if (string.Equals((string?)rule.Name, ruleName, StringComparison.Ordinal)
                && string.Equals((string?)rule.Grouping, grouping, StringComparison.Ordinal))
            {
                policy.Rules.Remove(ruleName);
                return;
            }
        }
    }

    private static int ProtocolNumber(string p) => p switch
    {
        "tcp" => NetFwIpProtocolTcp,
        "udp" => NetFwIpProtocolUdp,
        "icmpv4" => NetFwIpProtocolIcmpV4,
        "icmpv6" => NetFwIpProtocolIcmpV6,
        _ => NetFwIpProtocolAny,
    };

    private static string ProtocolName(int p) => p switch
    {
        NetFwIpProtocolTcp => "tcp",
        NetFwIpProtocolUdp => "udp",
        NetFwIpProtocolIcmpV4 => "icmpv4",
        NetFwIpProtocolIcmpV6 => "icmpv6",
        _ => "any",
    };
}

/// <summary>Service start type and state through the SCM.</summary>
public sealed class ScmServiceControl : IServiceControl
{
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(60);

    public ServiceStatus? Query(string name)
    {
        using var sc = Find(name);
        if (sc is null)
        {
            return null;
        }

        var mode = sc.StartType switch
        {
            System.ServiceProcess.ServiceStartMode.Boot => CoreServiceStartMode.Boot,
            System.ServiceProcess.ServiceStartMode.System => CoreServiceStartMode.System,
            System.ServiceProcess.ServiceStartMode.Automatic => IsDelayed(name) ? CoreServiceStartMode.AutomaticDelayed : CoreServiceStartMode.Automatic,
            System.ServiceProcess.ServiceStartMode.Manual => CoreServiceStartMode.Manual,
            _ => CoreServiceStartMode.Disabled,
        };
        return new ServiceStatus(sc.ServiceName, mode, sc.Status == ServiceControllerStatus.Running);
    }

    public void SetStartMode(string name, CoreServiceStartMode mode)
    {
        var start = mode switch
        {
            CoreServiceStartMode.Automatic or CoreServiceStartMode.AutomaticDelayed => SERVICE_AUTO_START,
            CoreServiceStartMode.Manual => SERVICE_DEMAND_START,
            CoreServiceStartMode.Disabled => SERVICE_DISABLED,
            _ => throw new ArgumentOutOfRangeException(nameof(mode)),
        };
        var scm = OpenSCManager(null, null, SC_MANAGER_CONNECT);
        if (scm == IntPtr.Zero)
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError(), "OpenSCManager failed");
        }

        try
        {
            var svc = OpenService(scm, name, SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG);
            if (svc == IntPtr.Zero)
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "OpenService failed");
            }

            try
            {
                if (!ChangeServiceConfig(svc, SERVICE_NO_CHANGE, start, SERVICE_NO_CHANGE, null, null, IntPtr.Zero, null, null, null, null))
                {
                    throw new Win32Exception(Marshal.GetLastPInvokeError(), "ChangeServiceConfig failed");
                }

                if (start == SERVICE_AUTO_START)
                {
                    var info = new SERVICE_DELAYED_AUTO_START_INFO { fDelayedAutostart = mode == CoreServiceStartMode.AutomaticDelayed ? 1 : 0 };
                    if (!ChangeServiceConfig2(svc, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, ref info))
                    {
                        throw new Win32Exception(Marshal.GetLastPInvokeError(), "ChangeServiceConfig2 failed");
                    }
                }
            }
            finally
            {
                _ = CloseServiceHandle(svc);
            }
        }
        finally
        {
            _ = CloseServiceHandle(scm);
        }
    }

    public void StartService(string name)
    {
        using var sc = Find(name) ?? throw new InvalidOperationException("service not installed");
        if (sc.Status != ServiceControllerStatus.Running)
        {
            sc.Start();
            sc.WaitForStatus(ServiceControllerStatus.Running, Wait);
        }
    }

    public void StopService(string name)
    {
        using var sc = Find(name) ?? throw new InvalidOperationException("service not installed");
        if (sc.Status != ServiceControllerStatus.Stopped)
        {
            sc.Stop();
            sc.WaitForStatus(ServiceControllerStatus.Stopped, Wait);
        }
    }

    private static ServiceController? Find(string name)
        => ServiceController.GetServices().FirstOrDefault(s => string.Equals(s.ServiceName, name, StringComparison.OrdinalIgnoreCase));

    private static bool IsDelayed(string name)
    {
        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var k = hklm.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + name);
        return k?.GetValue("DelayedAutostart") is int v && v == 1;
    }
}

/// <summary>LocalMachine certificate stores.</summary>
public sealed class WindowsCertificateStore : ICertificateStore
{
    private static X509Store Open(string store, OpenFlags flags)
    {
        var s = new X509Store(store, StoreLocation.LocalMachine);
        s.Open(flags);
        return s;
    }

    public bool Contains(string store, string sha1Thumbprint)
    {
        using var s = Open(store, OpenFlags.ReadOnly);
        return s.Certificates.Find(X509FindType.FindByThumbprint, sha1Thumbprint, validOnly: false).Count > 0;
    }

    public void Add(string store, byte[] certificateDer)
    {
        using var s = Open(store, OpenFlags.ReadWrite);
        using var cert = X509CertificateLoader.LoadCertificate(certificateDer);
        s.Add(cert);
    }

    public void Remove(string store, string sha1Thumbprint)
    {
        using var s = Open(store, OpenFlags.ReadWrite);
        foreach (var c in s.Certificates.Find(X509FindType.FindByThumbprint, sha1Thumbprint, validOnly: false))
        {
            s.Remove(c);
            c.Dispose();
        }
    }
}

/// <summary>User-context drive mapping (<c>WNetAddConnection2W</c>; no credentials: Kerberos SSO).</summary>
public sealed class WindowsDriveMapper : IDriveMapper
{
    public void Map(string letter, string unc, bool persistent)
    {
        var pLocal = Marshal.StringToHGlobalUni(letter);
        var pRemote = Marshal.StringToHGlobalUni(unc);
        try
        {
            var nr = new NETRESOURCEW { dwType = RESOURCETYPE_DISK, lpLocalName = pLocal, lpRemoteName = pRemote };
            var status = WNetAddConnection2(ref nr, null, null, persistent ? CONNECT_UPDATE_PROFILE : 0);
            if (status is not 0 and not 85)
            {
                // 85 = ERROR_ALREADY_ASSIGNED: the letter is already mapped.
                throw new Win32Exception(status, "WNetAddConnection2 failed");
            }
        }
        finally
        {
            Marshal.FreeHGlobal(pLocal);
            Marshal.FreeHGlobal(pRemote);
        }
    }
}
