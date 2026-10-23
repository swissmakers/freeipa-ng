using System.Globalization;
using System.Text.RegularExpressions;
using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Common;

namespace FreeIpaNg.Agent.Core.Realm;

/// <summary>Typed ksetup operations (design §13.5). All calls use argument lists; no shell.</summary>
public interface IKsetup
{
    Task<string> DumpStateAsync(CancellationToken cancellationToken);

    Task SetRealmAsync(string realm, CancellationToken cancellationToken);

    Task AddKdcAsync(string realm, string kdc, CancellationToken cancellationToken);

    Task DelKdcAsync(string realm, string kdc, CancellationToken cancellationToken);

    Task AddKpasswdAsync(string realm, string kpasswd, CancellationToken cancellationToken);

    Task DelKpasswdAsync(string realm, string kpasswd, CancellationToken cancellationToken);

    /// <summary><c>/setcomputerpassword</c>; the argument is redacted everywhere. <b>[VERIFY T-01]</b></summary>
    Task SetComputerPasswordAsync(SecretString password, CancellationToken cancellationToken);

    Task SetEncTypeAttrAsync(string realm, IReadOnlyList<string> enctypes, CancellationToken cancellationToken);

    Task SetRealmFlagsAsync(string realm, IReadOnlyList<string> flags, CancellationToken cancellationToken);

    Task AddHostToRealmMapAsync(string hostOrSuffix, string realm, CancellationToken cancellationToken);

    Task DelHostToRealmMapAsync(string hostOrSuffix, string realm, CancellationToken cancellationToken);

    Task MapUserAsync(string principal, string localAccount, CancellationToken cancellationToken);

    /// <summary><c>ksetup /mapuser &lt;principal&gt;</c> without an account removes the mapping. <b>[VERIFY T-15]</b></summary>
    Task UnmapUserAsync(string principal, CancellationToken cancellationToken);

    Task RemoveRealmAsync(string realm, CancellationToken cancellationToken);
}

/// <summary><see cref="IKsetup"/> over <c>%SystemRoot%\System32\ksetup.exe</c> through <see cref="IProcessRunner"/>.</summary>
public sealed class KsetupTool : IKsetup
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(60);
    private readonly IProcessRunner _runner;
    private readonly string _exe;

    public KsetupTool(IProcessRunner runner, string ksetupPath)
    {
        _runner = runner;
        _exe = ksetupPath;
    }

    public async Task<string> DumpStateAsync(CancellationToken cancellationToken)
        => (await RunAsync(["/dumpstate"], cancellationToken)).StdOut;

    public Task SetRealmAsync(string realm, CancellationToken cancellationToken)
        => RunAsync(["/setrealm", realm], cancellationToken);

    public Task AddKdcAsync(string realm, string kdc, CancellationToken cancellationToken)
        => RunAsync(["/addkdc", realm, kdc], cancellationToken);

    public Task DelKdcAsync(string realm, string kdc, CancellationToken cancellationToken)
        => RunAsync(["/delkdc", realm, kdc], cancellationToken);

    public Task AddKpasswdAsync(string realm, string kpasswd, CancellationToken cancellationToken)
        => RunAsync(["/addkpasswd", realm, kpasswd], cancellationToken);

    public Task DelKpasswdAsync(string realm, string kpasswd, CancellationToken cancellationToken)
        => RunAsync(["/delkpasswd", realm, kpasswd], cancellationToken);

    public Task SetComputerPasswordAsync(SecretString password, CancellationToken cancellationToken)
        => RunAsync(["/setcomputerpassword", ProcessArgument.Secret(password)], cancellationToken);

    public Task SetEncTypeAttrAsync(string realm, IReadOnlyList<string> enctypes, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(enctypes);
        var args = new List<ProcessArgument> { "/setenctypeattr", realm };
        args.AddRange(enctypes.Select(e => (ProcessArgument)KsetupEncTypeName(e)));
        return RunAsync(args, cancellationToken);
    }

    public Task SetRealmFlagsAsync(string realm, IReadOnlyList<string> flags, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(flags);
        var args = new List<ProcessArgument> { "/setrealmflags", realm };
        args.AddRange(flags.Select(f => (ProcessArgument)f));
        return RunAsync(args, cancellationToken);
    }

    public Task AddHostToRealmMapAsync(string hostOrSuffix, string realm, CancellationToken cancellationToken)
        => RunAsync(["/addhosttorealmmap", hostOrSuffix, realm], cancellationToken);

    public Task DelHostToRealmMapAsync(string hostOrSuffix, string realm, CancellationToken cancellationToken)
        => RunAsync(["/delhosttorealmmap", hostOrSuffix, realm], cancellationToken);

    public Task MapUserAsync(string principal, string localAccount, CancellationToken cancellationToken)
    {
        if (principal == "*" || localAccount == "*")
        {
            // DW-11: no wildcard mapping, ever.
            throw new ArgumentException("Wildcard ksetup mappings are forbidden (DW-11).", nameof(principal));
        }

        return RunAsync(["/mapuser", principal, localAccount], cancellationToken);
    }

    public Task UnmapUserAsync(string principal, CancellationToken cancellationToken)
        => RunAsync(["/mapuser", principal], cancellationToken);

    public Task RemoveRealmAsync(string realm, CancellationToken cancellationToken)
        => RunAsync(["/removerealm", realm], cancellationToken);

    /// <summary>Maps <c>aes256-cts-hmac-sha1-96</c> to ksetup's <c>AES256-CTS-HMAC-SHA1-96</c>; only AES-SHA1 is accepted.</summary>
    public static string KsetupEncTypeName(string enctype)
    {
        ArgumentNullException.ThrowIfNull(enctype);
        return enctype.ToLowerInvariant() switch
        {
            "aes256-cts-hmac-sha1-96" => "AES256-CTS-HMAC-SHA1-96",
            "aes128-cts-hmac-sha1-96" => "AES128-CTS-HMAC-SHA1-96",
            _ => throw new ArgumentException("Only AES-SHA1 enctypes are configured on Windows (DW-9).", nameof(enctype)),
        };
    }

    private async Task<ProcessResult> RunAsync(List<ProcessArgument> args, CancellationToken cancellationToken)
    {
        var spec = new ProcessSpec(_exe, args, Timeout);
        var result = await _runner.RunAsync(spec, cancellationToken);
        if (result.ExitCode != 0)
        {
            // stdout/stderr of ksetup never contain the password argument.
            throw new ToolFailedException("ksetup " + args[0].Value, result.ExitCode, result.StdErr + " " + result.StdOut);
        }

        return result;
    }
}

/// <summary>The parsed realm-member configuration (subset of <c>ksetup /dumpstate</c>).</summary>
public sealed record KsetupState
{
    public string? DefaultRealm { get; init; }

    public IReadOnlyDictionary<string, KsetupRealm> Realms { get; init; } = new Dictionary<string, KsetupRealm>(StringComparer.OrdinalIgnoreCase);

    /// <summary>Explicit principal → account mappings.</summary>
    public IReadOnlyDictionary<string, string> Mappings { get; init; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

    /// <summary>A <c>* *</c> (all users) mapping exists. DW-11 forbids it; the agent removes it.</summary>
    public bool MapAll { get; init; }

    /// <summary>Host or <c>.suffix</c> → realm.</summary>
    public IReadOnlyDictionary<string, string> HostToRealm { get; init; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

    public KsetupRealm? Realm(string name) => Realms.TryGetValue(name, out var r) ? r : null;
}

public sealed record KsetupRealm(string Name)
{
    public IReadOnlyList<string> Kdcs { get; init; } = [];

    public IReadOnlyList<string> Kpasswd { get; init; } = [];

    public int? RealmFlags { get; init; }
}

/// <summary>
/// Tolerant parser for <c>ksetup /dumpstate</c> output. The exact format is <b>[VERIFY T-01]</b>; the
/// fixtures in the tests are synthetic. Unknown lines are ignored, so a format change can only cause
/// redundant (idempotent) ksetup calls, never removals of entries that were not recognized.
/// </summary>
public static partial class KsetupDumpStateParser
{
    public static KsetupState Parse(string output)
    {
        ArgumentNullException.ThrowIfNull(output);
        string? defaultRealm = null;
        var realms = new Dictionary<string, (List<string> Kdc, List<string> Kpw, int? Flags)>(StringComparer.OrdinalIgnoreCase);
        var mappings = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var hostToRealm = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var mapAll = false;
        string? current = null;

        foreach (var raw in output.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            if (line.Trim().Length == 0)
            {
                continue;
            }

            Match m;
            if ((m = DefaultRealmRe().Match(line)).Success)
            {
                defaultRealm = m.Groups[1].Value.ToUpperInvariant();
                continue;
            }

            if ((m = RealmHeaderRe().Match(line)).Success)
            {
                current = m.Groups[1].Value.ToUpperInvariant();
                if (!realms.ContainsKey(current))
                {
                    realms[current] = ([], [], null);
                }

                continue;
            }

            if ((m = KdcRe().Match(line)).Success && current is not null)
            {
                realms[current].Kdc.Add(m.Groups[1].Value.ToLowerInvariant());
                continue;
            }

            if ((m = KpasswdRe().Match(line)).Success && current is not null)
            {
                realms[current].Kpw.Add(m.Groups[1].Value.ToLowerInvariant());
                continue;
            }

            if ((m = FlagsRe().Match(line)).Success && current is not null)
            {
                var r = realms[current];
                realms[current] = (r.Kdc, r.Kpw, int.Parse(m.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                continue;
            }

            if (MapAllRe().IsMatch(line))
            {
                mapAll = true;
                continue;
            }

            if ((m = MappingRe().Match(line)).Success)
            {
                var left = m.Groups[1].Value;
                var right = m.Groups[2].Value.TrimEnd('.');
                if (left.Contains('@', StringComparison.Ordinal))
                {
                    mappings[left] = right;
                }
                else
                {
                    // ".corp.example to CORP.EXAMPLE" (host-to-realm mapping).
                    hostToRealm[left.ToLowerInvariant()] = right.ToUpperInvariant();
                }
            }
        }

        return new KsetupState
        {
            DefaultRealm = defaultRealm,
            Realms = realms.ToDictionary(
                kv => kv.Key,
                kv => new KsetupRealm(kv.Key) { Kdcs = kv.Value.Kdc, Kpasswd = kv.Value.Kpw, RealmFlags = kv.Value.Flags },
                StringComparer.OrdinalIgnoreCase),
            Mappings = mappings,
            MapAll = mapAll,
            HostToRealm = hostToRealm,
        };
    }

    [GeneratedRegex(@"^\s*default realm\s*=\s*(\S+)", RegexOptions.IgnoreCase)]
    private static partial Regex DefaultRealmRe();

    [GeneratedRegex(@"^([A-Za-z0-9][A-Za-z0-9.\-]*):\s*$")]
    private static partial Regex RealmHeaderRe();

    [GeneratedRegex(@"^\s+kdc\s*=\s*(\S+)\s*$", RegexOptions.IgnoreCase)]
    private static partial Regex KdcRe();

    [GeneratedRegex(@"^\s+kpasswd\s*=\s*(\S+)\s*$", RegexOptions.IgnoreCase)]
    private static partial Regex KpasswdRe();

    [GeneratedRegex(@"^\s+Realm Flags\s*=\s*0x([0-9A-Fa-f]+)", RegexOptions.IgnoreCase)]
    private static partial Regex FlagsRe();

    [GeneratedRegex(@"Mapping all users \(\*\)", RegexOptions.IgnoreCase)]
    private static partial Regex MapAllRe();

    [GeneratedRegex(@"^\s*Mapping\s+(\S+)\s+to\s+(\S+?)\.?\s*$", RegexOptions.IgnoreCase)]
    private static partial Regex MappingRe();
}
