using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Common;
using FreeIpaNg.Agent.Core.Realm;

namespace FreeIpaNg.Agent.Platform.Windows.Tests;

/// <summary>Runs only on Windows; skipped elsewhere (the Linux container only compiles this project).</summary>
public sealed class WindowsFactAttribute : FactAttribute
{
    public WindowsFactAttribute()
    {
        if (!OperatingSystem.IsWindows())
        {
            Skip = "Windows only";
        }
    }
}

/// <summary>Destructive lab test: Windows, elevated, and <c>FNG_LAB_DESTRUCTIVE=1</c> (disposable VM only).</summary>
public sealed class LabFactAttribute : FactAttribute
{
    public LabFactAttribute()
    {
        if (!OperatingSystem.IsWindows())
        {
            Skip = "Windows only";
        }
        else if (Environment.GetEnvironmentVariable("FNG_LAB_DESTRUCTIVE") != "1")
        {
            Skip = "set FNG_LAB_DESTRUCTIVE=1 on a disposable lab VM";
        }
        else if (!new WindowsConsole().IsElevated)
        {
            Skip = "requires elevation";
        }
    }
}

public class ReadOnlyAdapterTests
{
    [WindowsFact]
    public void Dpapi_round_trip_with_entropy()
    {
        var p = new DpapiSecretProtector();
        using var secret = new SecretString("machine-password-sample");
        var blob = p.ProtectToBase64(secret);
        Assert.DoesNotContain("machine-password-sample", blob, StringComparison.Ordinal);
        using var back = p.UnprotectFromBase64(blob);
        Assert.Equal("machine-password-sample", back.Reveal());
    }

    /// <summary>
    /// Regression: the elevated CLI (an administrator) and the service (LocalSystem) share state.json, so the
    /// blobs must not be bound to one user profile. A LocalMachine blob decrypts for any local identity.
    /// </summary>
    [WindowsFact]
    public void Dpapi_blobs_are_not_bound_to_the_calling_user()
    {
        Assert.Equal(System.Security.Cryptography.DataProtectionScope.LocalMachine, DpapiSecretProtector.Scope);
        var blob = new DpapiSecretProtector().Protect("shared-secret"u8);
        var plain = System.Security.Cryptography.ProtectedData.Unprotect(blob, "FreeIPA-ng-Agent-v1"u8.ToArray(),
            System.Security.Cryptography.DataProtectionScope.LocalMachine);
        Assert.Equal("shared-secret"u8.ToArray(), plain);
    }

    [WindowsFact]
    public async Task Global_lock_is_exclusive_and_survives_async_hops()
    {
        var l = new GlobalMutexLock();
        var first = l.TryAcquire(TimeSpan.FromSeconds(5));
        Assert.NotNull(first);
        await Task.Yield();
        var second = await Task.Run(() => l.TryAcquire(TimeSpan.FromMilliseconds(200)));
        Assert.Null(second);
        await Task.Run(() => first!.Dispose());
        using var third = l.TryAcquire(TimeSpan.FromSeconds(5));
        Assert.NotNull(third);
    }

    [WindowsFact]
    public async Task Process_runner_uses_argument_lists()
    {
        var r = await new WindowsProcessRunner().RunAsync(
            new ProcessSpec(Path.Combine(Environment.SystemDirectory, "cmd.exe"), ["/d", "/c", "echo", "a b"], TimeSpan.FromSeconds(30)),
            CancellationToken.None);
        Assert.Equal(0, r.ExitCode);
        Assert.Contains("a b", r.StdOut, StringComparison.Ordinal);
    }

    [WindowsFact]
    public void System_facts_are_plausible()
    {
        var facts = new WindowsSystemInfo().GetFacts();
        Assert.False(string.IsNullOrEmpty(facts.NetBiosName));
        Assert.Matches(@"^10\.0\.\d+\.\d+$", facts.OsBuild);
        Assert.Contains(facts.Architecture, new[] { "x64", "arm64" });
        Assert.Matches("^[0-9A-F-]{36}$|^UNKNOWN$", facts.DeviceId);
        Assert.NotEmpty(new WindowsSystemInfo().GetBootId());
    }

    [WindowsFact]
    public void Live_registry_reads_hklm()
    {
        var reg = new WindowsLiveRegistry();
        var v = reg.Read(null, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuildNumber");
        Assert.NotNull(v);
        Assert.Equal(RegValueKind.Sz, v!.Kind);
    }

    [WindowsFact]
    public void Local_accounts_and_groups_enumerate()
    {
        var admin = new NetApiLocalAccounts().GetBuiltinAdministrator();
        Assert.EndsWith("-500", admin.Sid, StringComparison.Ordinal);
        var users = new NetApiLocalGroups().FindBySid(WellKnownSids.Users);
        Assert.NotNull(users);
    }

    /// <summary>T-01: the real <c>ksetup /dumpstate</c> output parses (read-only).</summary>
    [WindowsFact]
    public async Task Ksetup_dumpstate_parses_on_this_machine()
    {
        var ks = new KsetupTool(new WindowsProcessRunner(), Path.Combine(Environment.SystemDirectory, "ksetup.exe"));
        var text = await ks.DumpStateAsync(CancellationToken.None);
        var state = KsetupDumpStateParser.Parse(text);
        Assert.NotNull(state);
    }
}

public class DestructiveLabTests
{
    /// <summary>T-12: write, read back, save and revert one value in the local GPO.</summary>
    [LabFact]
    public void Lgpo_round_trip()
    {
        var store = new LgpoRegistryPolicyStore();
        const string key = @"SOFTWARE\Policies\FreeIPA-ng-LabTest";
        using (var s = store.OpenMachine())
        {
            s.SetValue(key, "Probe", RegistryValue.DWord(42));
            s.Save();
        }

        using (var s = store.OpenMachine())
        {
            Assert.Equal(RegistryValue.DWord(42), s.GetValue(key, "Probe"));
            s.DeleteValue(key, "Probe");
            s.DeleteKeyIfEmpty(key);
            s.Save();
        }
    }

    /// <summary>T-15 (part): create, rename, disable and delete a managed local account.</summary>
    [LabFact]
    public void Local_account_lifecycle()
    {
        var accounts = new NetApiLocalAccounts();
        using var pw = PasswordGenerator.LocalAccountPassword();
        var sid = accounts.Create("fnglabtest", "Lab Test", "fng:managed:lab", pw);
        try
        {
            accounts.Rename(sid, "fnglabtest2");
            accounts.SetDisabled(sid, true);
            Assert.True(accounts.FindBySid(sid)!.Disabled);
            new NetApiLocalGroups().AddMember(WellKnownSids.Users, sid);
            Assert.Contains(sid, new NetApiLocalGroups().GetMemberSids(WellKnownSids.Users));
        }
        finally
        {
            accounts.Delete(sid);
        }
    }
}
