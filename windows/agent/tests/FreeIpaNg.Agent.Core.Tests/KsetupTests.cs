using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Common;
using FreeIpaNg.Agent.Core.Protocol;
using FreeIpaNg.Agent.Core.Realm;
using FreeIpaNg.Agent.Core.Tests.Fakes;

namespace FreeIpaNg.Agent.Core.Tests;

public class KsetupTests
{
    private static string Fixture(string name) => File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Fixtures", name));

    [Fact]
    public void Parses_a_configured_realm_member()
    {
        var s = KsetupDumpStateParser.Parse(Fixture("ksetup-dumpstate-joined.txt"));
        Assert.Equal("CORP.EXAMPLE", s.DefaultRealm);
        var r = s.Realm("CORP.EXAMPLE")!;
        Assert.Equal(["ipa1.corp.example", "ipa2.corp.example"], r.Kdcs);
        Assert.Equal(["ipa1.corp.example"], r.Kpasswd);
        Assert.Equal(2, r.RealmFlags);
        Assert.Equal("jdoe", s.Mappings["jdoe@CORP.EXAMPLE"]);
        Assert.Equal("CORP.EXAMPLE", s.HostToRealm[".corp.example"]);
        Assert.False(s.MapAll);
    }

    [Fact]
    public void Parses_an_unconfigured_workgroup_machine()
    {
        var s = KsetupDumpStateParser.Parse(Fixture("ksetup-dumpstate-empty.txt"));
        Assert.Empty(s.Realms);
        Assert.Equal(KsetupOpKind.SetRealm, RealmPlanner.Plan(Spec(), s)[0].Kind);
    }

    [Fact]
    public void Detects_a_wildcard_mapping()
    {
        var s = KsetupDumpStateParser.Parse(Fixture("ksetup-dumpstate-mapall.txt"));
        Assert.True(s.MapAll);
        var ops = RealmPlanner.Plan(Spec(), s);
        Assert.Contains(ops, o => o.Kind == KsetupOpKind.RemoveMapAll);
    }

    private static RealmSpec Spec(params string[] kdcs)
        => new("CORP.EXAMPLE", kdcs.Length > 0 ? kdcs : ["ipa1.corp.example", "ipa2.corp.example"], ["ipa1.corp.example"],
            ["aes256-cts-hmac-sha1-96", "aes128-cts-hmac-sha1-96"], ["tcpsupported"], ["corp.example"]);

    [Fact]
    public void Plan_from_scratch()
    {
        var ops = RealmPlanner.Plan(Spec(), KsetupDumpStateParser.Parse(string.Empty));
        Assert.Equal(KsetupOpKind.SetRealm, ops[0].Kind);
        Assert.Equal(["ipa1.corp.example", "ipa2.corp.example"], ops.Where(o => o.Kind == KsetupOpKind.AddKdc).Select(o => o.Value));
        Assert.Contains(ops, o => o.Kind == KsetupOpKind.AddKpasswd && o.Value == "ipa1.corp.example");
        Assert.Contains(ops, o => o.Kind == KsetupOpKind.SetRealmFlags);
        Assert.Contains(ops, o => o.Kind == KsetupOpKind.AddHostToRealmMap && o.Value == ".corp.example");
    }

    [Fact]
    public void Plan_is_a_no_op_when_converged_apart_from_enctypes()
    {
        var ops = RealmPlanner.Plan(Spec(), KsetupDumpStateParser.Parse(Fixture("ksetup-dumpstate-joined.txt")));
        Assert.Equal([KsetupOpKind.SetEncTypeAttr], ops.Select(o => o.Kind));
    }

    [Fact]
    public void Plan_rebuilds_kdc_order_and_removes_stale_host_maps()
    {
        var current = KsetupDumpStateParser.Parse(Fixture("ksetup-dumpstate-joined.txt").Replace("Mapping .corp.example to CORP.EXAMPLE.", "Mapping .old.example to CORP.EXAMPLE.", StringComparison.Ordinal));
        var ops = RealmPlanner.Plan(Spec("ipa2.corp.example", "ipa3.corp.example"), current);
        Assert.Equal(["ipa1.corp.example", "ipa2.corp.example"], ops.Where(o => o.Kind == KsetupOpKind.DelKdc).Select(o => o.Value));
        Assert.Equal(["ipa2.corp.example", "ipa3.corp.example"], ops.Where(o => o.Kind == KsetupOpKind.AddKdc).Select(o => o.Value));
        Assert.Contains(ops, o => o.Kind == KsetupOpKind.DelHostToRealmMap && o.Value == ".old.example");
        Assert.Contains(ops, o => o.Kind == KsetupOpKind.AddHostToRealmMap && o.Value == ".corp.example");
    }

    [Fact]
    public void Realm_spec_never_sets_delegate_or_rc4_flags()
    {
        var realm = new RealmSection { Realm = "corp.example", Domain = "corp.example", RealmFlags = ["tcpsupported", "delegate", "rc4", "ncsupported"] };
        var spec = RealmSpec.From(realm);
        Assert.Equal(["tcpsupported"], spec.RealmFlags);
        Assert.Equal("CORP.EXAMPLE", spec.Realm);
        Assert.Equal(0x2, spec.FlagsValue());
    }

    [Fact]
    public async Task Tool_builds_argument_lists_and_redacts_the_password()
    {
        var runner = new FakeProcessRunner();
        var ks = new KsetupTool(runner, @"C:\Windows\System32\ksetup.exe");
        await ks.SetRealmAsync("CORP.EXAMPLE", CancellationToken.None);
        await ks.AddKdcAsync("CORP.EXAMPLE", "ipa1.corp.example", CancellationToken.None);
        await ks.SetEncTypeAttrAsync("CORP.EXAMPLE", ["aes256-cts-hmac-sha1-96", "aes128-cts-hmac-sha1-96"], CancellationToken.None);
        using var pw = new SecretString("S3cret-machine-pw");
        await ks.SetComputerPasswordAsync(pw, CancellationToken.None);
        await ks.MapUserAsync("jdoe@CORP.EXAMPLE", "jdoe", CancellationToken.None);
        await ks.UnmapUserAsync("jdoe@CORP.EXAMPLE", CancellationToken.None);
        await ks.AddHostToRealmMapAsync(".corp.example", "CORP.EXAMPLE", CancellationToken.None);
        await ks.RemoveRealmAsync("CORP.EXAMPLE", CancellationToken.None);

        Assert.Equal(["/setrealm", "CORP.EXAMPLE"], runner.Calls[0].Arguments.Select(a => a.Value));
        Assert.Equal(["/addkdc", "CORP.EXAMPLE", "ipa1.corp.example"], runner.Calls[1].Arguments.Select(a => a.Value));
        Assert.Equal(["/setenctypeattr", "CORP.EXAMPLE", "AES256-CTS-HMAC-SHA1-96", "AES128-CTS-HMAC-SHA1-96"], runner.Calls[2].Arguments.Select(a => a.Value));
        Assert.True(runner.Calls[3].Arguments[1].IsSecret);
        Assert.DoesNotContain("S3cret", runner.Calls[3].ToRedactedCommandLine(), StringComparison.Ordinal);
        Assert.Equal(["/mapuser", "jdoe@CORP.EXAMPLE", "jdoe"], runner.Calls[4].Arguments.Select(a => a.Value));
        Assert.Equal(["/mapuser", "jdoe@CORP.EXAMPLE"], runner.Calls[5].Arguments.Select(a => a.Value));
        Assert.Equal(["/addhosttorealmmap", ".corp.example", "CORP.EXAMPLE"], runner.Calls[6].Arguments.Select(a => a.Value));
        Assert.Equal(["/removerealm", "CORP.EXAMPLE"], runner.Calls[7].Arguments.Select(a => a.Value));
        Assert.All(runner.Calls, c => Assert.Equal(@"C:\Windows\System32\ksetup.exe", c.FileName));
    }

    [Fact]
    public async Task Wildcard_mapping_and_non_aes_enctypes_are_refused()
    {
        var ks = new KsetupTool(new FakeProcessRunner(), "ksetup.exe");
        await Assert.ThrowsAsync<ArgumentException>(() => ks.MapUserAsync("*", "*", CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(() => ks.SetEncTypeAttrAsync("R", ["rc4-hmac"], CancellationToken.None));
    }

    [Fact]
    public async Task Non_zero_exit_code_throws_without_the_secret()
    {
        var runner = new FakeProcessRunner();
        runner.Handlers["ksetup.exe"] = _ => new ProcessResult(1, "Failed", "error 0x5");
        var ks = new KsetupTool(runner, "ksetup.exe");
        using var pw = new SecretString("S3cret-machine-pw");
        var ex = await Assert.ThrowsAsync<ToolFailedException>(() => ks.SetComputerPasswordAsync(pw, CancellationToken.None));
        Assert.DoesNotContain("S3cret", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Configurator_applies_and_removes()
    {
        var ks = new FakeKsetup();
        var cfg = new RealmConfigurator(ks);
        var realm = new RealmSection
        {
            Realm = "CORP.EXAMPLE",
            Domain = "corp.example",
            RealmDomains = ["corp.example"],
            Kdcs = ["ipa1.corp.example"],
            Kpasswd = ["ipa1.corp.example"],
        };
        using var pw = new SecretString("pw");
        await cfg.ApplyAsync(realm, pw, CancellationToken.None);
        Assert.True(await cfg.IsRealmConfiguredAsync("CORP.EXAMPLE", CancellationToken.None));
        Assert.Equal("pw", ks.ComputerPassword);
        var second = await cfg.ApplyAsync(realm, null, CancellationToken.None);
        Assert.Equal([KsetupOpKind.SetEncTypeAttr], second.Select(o => o.Kind));
        ks.Mappings["jdoe@CORP.EXAMPLE"] = "jdoe";
        await cfg.RemoveAsync("CORP.EXAMPLE", ["jdoe@CORP.EXAMPLE"], CancellationToken.None);
        Assert.Empty(ks.Mappings);
        Assert.Empty(ks.HostToRealm);
        Assert.False(await cfg.IsRealmConfiguredAsync("CORP.EXAMPLE", CancellationToken.None));
    }
}
