using System.Buffers;
using System.Text.Json;
using System.Text.RegularExpressions;
using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Protocol;
using FreeIpaNg.Agent.Core.State;

namespace FreeIpaNg.Agent.Core.UserLogon;

/// <summary><c>users\&lt;SID&gt;.json</c> files (design §13.11); each grants read to its SID.</summary>
public sealed partial class FileUserLogonDataStore : IUserLogonDataStore
{
    private readonly string _directory;
    private readonly IDirectorySecurer _securer;

    public FileUserLogonDataStore(string directory, IDirectorySecurer securer)
    {
        _directory = directory;
        _securer = securer;
    }

    public UserLogonData? Load(string sid)
    {
        var path = PathFor(sid);
        if (!File.Exists(path))
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize<UserLogonData>(File.ReadAllBytes(path), AgentJson.Options);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public void Save(string sid, UserLogonData data)
    {
        Directory.CreateDirectory(_directory);
        var path = PathFor(sid);
        var tmp = path + ".tmp";
        File.WriteAllBytes(tmp, JsonSerializer.SerializeToUtf8Bytes(data, AgentJson.Options));
        File.Move(tmp, path, overwrite: true);
        _securer.GrantUserRead(path, sid);
    }

    public void Delete(string sid)
    {
        var path = PathFor(sid);
        if (File.Exists(path))
        {
            File.Delete(path);
        }
    }

    public IReadOnlyList<string> ListSids()
        => Directory.Exists(_directory)
            ? Directory.GetFiles(_directory, "S-*.json").Select(Path.GetFileNameWithoutExtension).OfType<string>().Where(IsSid).ToList()
            : [];

    public static bool IsSid(string sid) => SidRe().IsMatch(sid);

    private string PathFor(string sid)
    {
        if (!IsSid(sid))
        {
            throw new ArgumentException("Invalid SID.", nameof(sid));
        }

        return Path.Combine(_directory, sid.ToUpperInvariant() + ".json");
    }

    [GeneratedRegex(@"^S-1-[0-9]+(-[0-9]+){1,14}$", RegexOptions.IgnoreCase)]
    private static partial Regex SidRe();
}

/// <summary>Writes the home drive, home directory and logon script of provisioned users (keeps drive maps).</summary>
public sealed class UserLogonDataWriter
{
    private readonly IUserLogonDataStore _store;

    public UserLogonDataWriter(IUserLogonDataStore store)
    {
        _store = store;
    }

    public void Write(AgentLedger ledger, AccountsSection accounts, IReadOnlyList<string> realmDomains)
    {
        ArgumentNullException.ThrowIfNull(ledger);
        ArgumentNullException.ThrowIfNull(accounts);
        ArgumentNullException.ThrowIfNull(realmDomains);
        var users = accounts.Users.ToDictionary(u => u.UniqueId, StringComparer.OrdinalIgnoreCase);
        var active = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var acct in ledger.Accounts.Values)
        {
            if (acct.Disabled || !users.TryGetValue(acct.UniqueId, out var u))
            {
                continue;
            }

            active.Add(acct.Sid);
            var data = _store.Load(acct.Sid) ?? new UserLogonData();
            var updated = data with
            {
                HomeDirectory = u.HomeDirectory,
                HomeDrive = u.HomeDrive,
                LogonScript = u.LogonScript,
                RealmDomains = realmDomains.ToList(),
            };
            _store.Save(acct.Sid, updated);
        }

        foreach (var sid in _store.ListSids())
        {
            if (!active.Contains(sid))
            {
                _store.Delete(sid);
            }
        }
    }
}

/// <summary>
/// <c>fng-agent user-logon</c> in the user's context (design §13.11): maps drives and the home drive, and runs
/// the logon script only when its UNC host is inside the realm domains.
/// </summary>
public sealed class UserLogonRunner
{
    private readonly IUserLogonDataStore _store;
    private readonly ICurrentUser _user;
    private readonly IDriveMapper _drives;
    private readonly IProcessRunner _runner;
    private readonly string _systemDirectory;

    public UserLogonRunner(IUserLogonDataStore store, ICurrentUser user, IDriveMapper drives, IProcessRunner runner, string systemDirectory)
    {
        _store = store;
        _user = user;
        _drives = drives;
        _runner = runner;
        _systemDirectory = systemDirectory;
    }

    public async Task<int> RunAsync(CancellationToken cancellationToken)
    {
        var data = _store.Load(_user.Sid);
        if (data is null)
        {
            return 0;
        }

        var errors = 0;
        foreach (var map in data.DriveMaps)
        {
            errors += TryMap(map.Letter, map.Unc, map.Persistent);
        }

        if (!string.IsNullOrEmpty(data.HomeDrive) && !string.IsNullOrEmpty(data.HomeDirectory) && IsUnc(data.HomeDirectory))
        {
            errors += TryMap(data.HomeDrive, data.HomeDirectory, persistent: false);
        }

        if (!string.IsNullOrEmpty(data.LogonScript))
        {
            var spec = BuildScriptSpec(data.LogonScript, data.RealmDomains, _systemDirectory);
            if (spec is not null)
            {
                var result = await _runner.RunAsync(spec, cancellationToken);
                errors += result.ExitCode == 0 ? 0 : 1;
            }
        }

        return errors == 0 ? 0 : 1;
    }

    private int TryMap(string letter, string unc, bool persistent)
    {
        try
        {
            _drives.Map(letter, unc, persistent);
            return 0;
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or IOException)
        {
            return 1;
        }
    }

    public static bool IsUnc(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        return path.StartsWith(@"\\", StringComparison.Ordinal) && path.Length > 2 && path.IndexOf('\\', 2) > 2;
    }

    /// <summary>The UNC host of <paramref name="path"/>, lowercase.</summary>
    public static string? UncHost(string path)
    {
        if (!IsUnc(path))
        {
            return null;
        }

        var end = path.IndexOf('\\', 2);
        return path[2..end].ToLowerInvariant();
    }

    public static bool IsHostInDomains(string host, IReadOnlyList<string> domains)
    {
        ArgumentNullException.ThrowIfNull(host);
        ArgumentNullException.ThrowIfNull(domains);
        return domains.Any(d => host.EndsWith("." + d, StringComparison.OrdinalIgnoreCase) || string.Equals(host, d, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// <c>.ps1</c> → <c>powershell.exe -NoProfile -NonInteractive -ExecutionPolicy AllSigned -File</c>;
    /// <c>.cmd</c>/<c>.bat</c> → <c>cmd.exe /d /c</c>; anything else, or a host outside the realm domains, is refused.
    /// </summary>
    public static ProcessSpec? BuildScriptSpec(string script, IReadOnlyList<string> realmDomains, string systemDirectory)
    {
        ArgumentNullException.ThrowIfNull(script);
        var host = UncHost(script);
        if (host is null || !IsHostInDomains(host, realmDomains) || script.Contains('"', StringComparison.Ordinal))
        {
            return null;
        }

        var ext = Path.GetExtension(script).ToLowerInvariant();
        var timeout = TimeSpan.FromMinutes(10);
        return ext switch
        {
            ".ps1" => new ProcessSpec(Path.Combine(systemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
                ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "AllSigned", "-File", script], timeout),

            // cmd.exe re-parses the command line after /c (even inside quotes), so a path with & | < > ^ % ! ( )
            // would run additional commands; such paths are refused.
            ".cmd" or ".bat" when script.AsSpan().IndexOfAny(CmdMetacharacters) < 0
                => new ProcessSpec(Path.Combine(systemDirectory, "cmd.exe"), ["/d", "/c", script], timeout),
            _ => null,
        };
    }

    private static readonly SearchValues<char> CmdMetacharacters = SearchValues.Create("&|<>^%!()\r\n");
}
