using System.Text;
using System.Text.Json;
using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Common;
using FreeIpaNg.Agent.Core.Realm;
using FreeIpaNg.Agent.Core.State;

namespace FreeIpaNg.Agent.Core.Tests.Fakes;

public sealed class FakeClock : IClock
{
    public DateTimeOffset UtcNow { get; set; } = new(2026, 10, 23, 10, 0, 0, TimeSpan.Zero);

    public void Advance(TimeSpan by) => UtcNow += by;
}

public sealed class FakeJitter : IJitter
{
    public double Value { get; set; } = 0.5;

    public double NextFraction() => Value;
}

public sealed class FakeDelay : IDelay
{
    public List<TimeSpan> Delays { get; } = [];

    public Task DelayAsync(TimeSpan delay, CancellationToken cancellationToken)
    {
        Delays.Add(delay);
        return Task.CompletedTask;
    }
}

/// <summary>Reversible "protection" that never leaves plaintext in the blob (XOR plus a marker).</summary>
public sealed class FakeSecretProtector : ISecretProtector
{
    private static readonly byte[] Marker = "FAKEDPAPI:"u8.ToArray();

    public byte[] Protect(ReadOnlySpan<byte> plaintext)
    {
        var result = new byte[Marker.Length + plaintext.Length];
        Marker.CopyTo(result, 0);
        for (var i = 0; i < plaintext.Length; i++)
        {
            result[Marker.Length + i] = (byte)(plaintext[i] ^ 0x5A);
        }

        return result;
    }

    public byte[] Unprotect(ReadOnlySpan<byte> blob)
    {
        if (!blob[..Marker.Length].SequenceEqual(Marker))
        {
            throw new System.Security.Cryptography.CryptographicException("not a fake DPAPI blob");
        }

        var result = new byte[blob.Length - Marker.Length];
        for (var i = 0; i < result.Length; i++)
        {
            result[i] = (byte)(blob[Marker.Length + i] ^ 0x5A);
        }

        return result;
    }
}

public sealed class InMemoryStateStore : IStateStore
{
    public Dictionary<string, string> Documents { get; } = new(StringComparer.Ordinal);

    public int Saves { get; private set; }

    public T? Load<T>(string name)
        where T : class
        => Documents.TryGetValue(name, out var json) ? JsonSerializer.Deserialize<T>(json, AgentJson.Options) : null;

    public void Save<T>(string name, T value)
        where T : class
    {
        Saves++;
        Documents[name] = JsonSerializer.Serialize(value, AgentJson.Options);
    }

    public void Delete(string name) => Documents.Remove(name);
}

public sealed class FakeEventSink : IEventSink
{
    public List<AgentEvent> Events { get; } = [];

    public void Write(AgentEvent agentEvent) => Events.Add(agentEvent);

    public bool Has(int id) => Events.Any(e => e.Id == id);

    public string AllText => string.Join("\n", Events.Select(e => e.Message));
}

public sealed class FakeProcessRunner : IProcessRunner
{
    public List<ProcessSpec> Calls { get; } = [];

    /// <summary>Handler by executable file name (lowercase, without directory).</summary>
    public Dictionary<string, Func<ProcessSpec, ProcessResult>> Handlers { get; } = new(StringComparer.OrdinalIgnoreCase);

    public Task<ProcessResult> RunAsync(ProcessSpec spec, CancellationToken cancellationToken)
    {
        Calls.Add(spec);
        var name = Path.GetFileName(spec.FileName.Replace('\\', '/'));
        return Task.FromResult(Handlers.TryGetValue(name, out var h) ? h(spec) : new ProcessResult(0, string.Empty, string.Empty));
    }
}

public sealed class FakeKsetup : IKsetup
{
    public string? DefaultRealm { get; set; }

    public Dictionary<string, (List<string> Kdc, List<string> Kpw, int Flags)> Realms { get; } = new(StringComparer.OrdinalIgnoreCase);

    public Dictionary<string, string> Mappings { get; } = new(StringComparer.OrdinalIgnoreCase);

    public Dictionary<string, string> HostToRealm { get; } = new(StringComparer.OrdinalIgnoreCase);

    public List<string> Log { get; } = [];

    public string? ComputerPassword { get; private set; }

    public IReadOnlyList<string>? Enctypes { get; private set; }

    public bool FailNext { get; set; }

    public bool MapAll { get; set; }

    public string Render()
    {
        var sb = new StringBuilder();
        if (DefaultRealm is not null)
        {
            sb.Append("default realm = ").Append(DefaultRealm).Append(" (external)\r\n");
        }

        foreach (var (name, r) in Realms)
        {
            sb.Append(name).Append(":\r\n");
            foreach (var k in r.Kdc)
            {
                sb.Append("\tkdc = ").Append(k).Append("\r\n");
            }

            foreach (var k in r.Kpw)
            {
                sb.Append("\tkpasswd = ").Append(k).Append("\r\n");
            }

            sb.Append("\tRealm Flags = 0x").Append(r.Flags.ToString("x", System.Globalization.CultureInfo.InvariantCulture)).Append(r.Flags == 2 ? " tcpsupported" : string.Empty).Append("\r\n");
            foreach (var (p, a) in Mappings)
            {
                sb.Append("\tMapping ").Append(p).Append(" to ").Append(a).Append(".\r\n");
            }

            if (MapAll)
            {
                sb.Append("\tMapping all users (*) to a local account by the same name (*).\r\n");
            }
        }

        foreach (var (h, r) in HostToRealm)
        {
            sb.Append("Mapping ").Append(h).Append(" to ").Append(r).Append(".\r\n");
        }

        return sb.ToString();
    }

    private void Maybe(string op)
    {
        Log.Add(op);
        if (FailNext)
        {
            FailNext = false;
            throw new ToolFailedException("ksetup", 1, "simulated failure");
        }
    }

    public Task<string> DumpStateAsync(CancellationToken cancellationToken) => Task.FromResult(Render());

    public Task SetRealmAsync(string realm, CancellationToken cancellationToken)
    {
        Maybe("setrealm " + realm);
        DefaultRealm = realm;
        if (!Realms.ContainsKey(realm))
        {
            Realms[realm] = ([], [], 0);
        }

        return Task.CompletedTask;
    }

    public Task AddKdcAsync(string realm, string kdc, CancellationToken cancellationToken)
    {
        Maybe("addkdc " + kdc);
        Realms[realm].Kdc.Add(kdc);
        return Task.CompletedTask;
    }

    public Task DelKdcAsync(string realm, string kdc, CancellationToken cancellationToken)
    {
        Maybe("delkdc " + kdc);
        Realms[realm].Kdc.Remove(kdc);
        return Task.CompletedTask;
    }

    public Task AddKpasswdAsync(string realm, string kpasswd, CancellationToken cancellationToken)
    {
        Maybe("addkpasswd " + kpasswd);
        Realms[realm].Kpw.Add(kpasswd);
        return Task.CompletedTask;
    }

    public Task DelKpasswdAsync(string realm, string kpasswd, CancellationToken cancellationToken)
    {
        Maybe("delkpasswd " + kpasswd);
        Realms[realm].Kpw.Remove(kpasswd);
        return Task.CompletedTask;
    }

    public Task SetComputerPasswordAsync(SecretString password, CancellationToken cancellationToken)
    {
        Maybe("setcomputerpassword ***");
        ComputerPassword = password.Reveal();
        return Task.CompletedTask;
    }

    public Task SetEncTypeAttrAsync(string realm, IReadOnlyList<string> enctypes, CancellationToken cancellationToken)
    {
        Maybe("setenctypeattr " + string.Join(' ', enctypes));
        Enctypes = enctypes;
        return Task.CompletedTask;
    }

    public Task SetRealmFlagsAsync(string realm, IReadOnlyList<string> flags, CancellationToken cancellationToken)
    {
        Maybe("setrealmflags " + string.Join(' ', flags));
        var r = Realms[realm];
        Realms[realm] = (r.Kdc, r.Kpw, flags.Contains("tcpsupported") ? 2 : 0);
        return Task.CompletedTask;
    }

    public Task AddHostToRealmMapAsync(string hostOrSuffix, string realm, CancellationToken cancellationToken)
    {
        Maybe("addhosttorealmmap " + hostOrSuffix);
        HostToRealm[hostOrSuffix] = realm;
        return Task.CompletedTask;
    }

    public Task DelHostToRealmMapAsync(string hostOrSuffix, string realm, CancellationToken cancellationToken)
    {
        Maybe("delhosttorealmmap " + hostOrSuffix);
        HostToRealm.Remove(hostOrSuffix);
        return Task.CompletedTask;
    }

    public Task MapUserAsync(string principal, string localAccount, CancellationToken cancellationToken)
    {
        Maybe($"mapuser {principal} {localAccount}");
        Mappings[principal] = localAccount;
        return Task.CompletedTask;
    }

    public Task UnmapUserAsync(string principal, CancellationToken cancellationToken)
    {
        Maybe("unmapuser " + principal);
        if (principal == "*")
        {
            MapAll = false;
        }

        Mappings.Remove(principal);
        return Task.CompletedTask;
    }

    public Task RemoveRealmAsync(string realm, CancellationToken cancellationToken)
    {
        Maybe("removerealm " + realm);
        Realms.Remove(realm);
        if (string.Equals(DefaultRealm, realm, StringComparison.OrdinalIgnoreCase))
        {
            DefaultRealm = null;
        }

        return Task.CompletedTask;
    }
}

public sealed class FakeSystemInfo : ISystemInfo
{
    public SystemFacts Facts { get; set; } = new()
    {
        EditionId = "Enterprise",
        InstallationType = "Client",
        OsVersion = "Windows 11 Enterprise 24H2",
        OsBuild = "10.0.26100.2314",
        Architecture = "x64",
        NetBiosName = "WS042",
        DnsHostName = "ws042",
        PrimaryDnsSuffix = "corp.example",
        IsAdJoined = false,
        IsEntraJoined = false,
        DeviceId = "4C4C4544-0042-3510-8051-B4C04F4D3233",
        MacAddresses = ["AA:BB:CC:DD:EE:FF"],
    };

    public string BootId { get; set; } = "boot-1";

    public SystemFacts GetFacts() => Facts;

    public IReadOnlyList<string> GetIpAddresses() => ["192.0.2.10", "2001:db8::10"];

    public IReadOnlyList<string> GetLoggedOnUsers() => ["WS042\\jdoe"];

    public TimeSpan GetUptime() => TimeSpan.FromHours(3);

    public string GetBootId() => BootId;
}

public sealed class FakeComputerIdentity : IComputerIdentity
{
    public string? Suffix { get; private set; }

    public void SetPrimaryDnsSuffix(string domain) => Suffix = domain;
}

public sealed class FakeReboot : IReboot
{
    public List<TimeSpan> Requests { get; } = [];

    public void RequestReboot(TimeSpan delay, string message) => Requests.Add(delay);
}

public sealed class FakeBootstrap : IBootstrapSource
{
    public BootstrapSettings? Settings { get; set; }

    public bool Deleted { get; private set; }

    public List<string> Pins { get; } = [];

    public BootstrapSettings? Read() => Deleted ? null : Settings;

    public void DeleteSecrets() => Deleted = true;

    public IReadOnlyList<string> GetPublisherPins() => Pins;
}

public sealed class FakeAgentLock : IAgentLock
{
    public bool Held { get; set; }

    public IDisposable? TryAcquire(TimeSpan timeout) => Held ? null : new Releaser();

    private sealed class Releaser : IDisposable
    {
        public void Dispose()
        {
        }
    }
}

public sealed class FakeAgentPaths : IAgentPaths
{
    public FakeAgentPaths()
    {
        DataDirectory = Path.Combine(Path.GetTempPath(), "fng-agent-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(DataDirectory);
    }

    public string DataDirectory { get; }

    public string SystemDirectory => @"C:\Windows\System32";

    public string AgentExecutable => @"C:\Program Files\FreeIPA-ng\Agent\fng-agent.exe";
}

public sealed class FakeDirectorySecurer : IDirectorySecurer
{
    public List<(string Path, string Sid)> Grants { get; } = [];

    public List<string> Secured { get; } = [];

    public void SecureDataDirectory(string path) => Secured.Add(path);

    public void GrantUserRead(string filePath, string sid) => Grants.Add((filePath, sid));
}

public sealed class FakeConsole : IAgentConsole
{
    public List<string> Out { get; } = [];

    public List<string> Err { get; } = [];

    public Queue<string> Secrets { get; } = new();

    public bool IsElevated { get; set; } = true;

    public void WriteLine(string text) => Out.Add(text);

    public void WriteError(string text) => Err.Add(text);

    public string? ReadLine(string prompt) => null;

    public SecretString? ReadSecret(string prompt) => Secrets.Count > 0 ? new SecretString(Secrets.Dequeue()) : null;
}
