using System.Text.Json.Nodes;
using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Events;
using FreeIpaNg.Agent.Core.Policy;
using FreeIpaNg.Agent.Core.Policy.Modules;
using FreeIpaNg.Agent.Core.Protocol;
using FreeIpaNg.Agent.Core.State;
using FreeIpaNg.Agent.Core.Tests.Fakes;

namespace FreeIpaNg.Agent.Core.Tests;

internal static class Items
{
    public static JsonObject Reg(string key, string name, string action, string? vtype = null, JsonNode? data = null, string scope = "machine", string id = "i1")
    {
        var o = new JsonObject { ["id"] = id, ["type"] = "registry", ["scope"] = scope, ["key"] = key, ["name"] = name, ["action"] = action, ["origin"] = "manual" };
        if (vtype is not null)
        {
            o["vtype"] = vtype;
            o["data"] = data;
        }

        return o;
    }

    public static string RegKey(JsonObject item)
    {
        var action = (string)item["action"]!;
        var name = action switch
        {
            "delete_all_values" => "*values",
            "delete_key" or "create_key" => "*key",
            _ => ((string?)item["name"] ?? string.Empty).ToLowerInvariant(),
        };
        return $"reg|{(string)item["scope"]!}|{((string)item["key"]!).ToLowerInvariant()}|{name}";
    }

    public static PolicyEntry Entry(JsonObject item, string? key = null, string policy = "p1")
        => new(key ?? RegKey(item), policy, item) { Revision = 3 };

    public static PolicySection Section(params PolicyEntry[] machine)
        => new() { Digest = "sha256:" + new string('1', 64), Machine = machine };
}

public class PolicyValidatorTests
{
    [Theory]
    [InlineData("script", "not supported in freeipa-ng 5.0")]
    [InlineData("csp", "not supported in freeipa-ng 5.0")]
    [InlineData("browser-sso", "was not expanded")]
    [InlineData("frobnicate", "unknown item type")]
    public void Rejects_reserved_preset_and_unknown_types(string type, string error)
    {
        var item = new JsonObject { ["type"] = type };
        Assert.False(PolicyItemValidator.TryValidate("x|y", item, out _, out var e));
        Assert.Contains(error, e, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(@"SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Parameters")]
    [InlineData(@"SOFTWARE\FreeIPA-ng\Agent")]
    [InlineData(@"SYSTEM\CurrentControlSet\Services\fng-agent\Parameters")]
    [InlineData(@"SAM\SAM\Domains")]
    [InlineData(@"SECURITY\Policy")]
    [InlineData(@"SYSTEM\ControlSet001\Control\Lsa\Kerberos\Parameters")]
    [InlineData(@"system\controlset002\services\FNG-AGENT")]
    [InlineData(@"HKLM\SYSTEM\ControlSet001\Control\Lsa\Kerberos\Domains")]
    public void Hard_blocklist_is_enforced_locally(string key)
    {
        var item = Items.Reg(key, "x", "set", "REG_DWORD", 1);
        Assert.False(PolicyItemValidator.TryValidate(Items.RegKey(item), item, out _, out var e));
        Assert.Contains("blocklist", e, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(@"SYSTEM\ControlSet001\Control\Lsa\MSV1_0")]
    [InlineData(@"SYSTEM\ControlSetX01\Control\Lsa\Kerberos")]
    [InlineData(@"SOFTWARE\FreeIPA-ngX")]
    public void Blocklist_is_prefix_exact(string key)
        => Assert.False(PolicyItemValidator.IsBlockedRegistryKey(key));

    [Fact]
    public void Key_prefix_must_match_the_type()
    {
        var item = Items.Reg(@"SOFTWARE\Policies\X", "y", "set", "REG_DWORD", 1);
        Assert.False(PolicyItemValidator.TryValidate("fw|x", item, out _, out var e));
        Assert.Contains("precedence key", e, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("REG_DWORD", "4294967296")]
    [InlineData("REG_DWORD", "-1")]
    [InlineData("REG_QWORD", "18446744073709551616")]
    [InlineData("REG_SZ", "1")]
    [InlineData("REG_BINARY", "\"!!notbase64\"")]
    [InlineData("REG_NONE", "\"\"")]
    public void Registry_data_must_match_vtype(string vtype, string dataJson)
    {
        var item = Items.Reg(@"SOFTWARE\Policies\X", "y", "set", vtype, JsonNode.Parse(dataJson));
        Assert.False(PolicyItemValidator.TryValidate(Items.RegKey(item), item, out _, out _));
    }

    [Fact]
    public void Registry_values_parse()
    {
        Assert.Equal(RegistryValue.QWord(18446744073709551615), RegistryItem.ParseValue(Items.Reg("K", "n", "set", "REG_QWORD", JsonNode.Parse("18446744073709551615"))));
        Assert.Equal(RegistryValue.DWord(4294967295), RegistryItem.ParseValue(Items.Reg("K", "n", "set", "REG_DWORD", JsonNode.Parse("4294967295"))));
        Assert.Equal(RegistryValue.MultiSz(["a", "b"]), RegistryItem.ParseValue(Items.Reg("K", "n", "set", "REG_MULTI_SZ", new JsonArray("a", "b"))));
        Assert.Equal(RegistryValue.Binary([1, 2]), RegistryItem.ParseValue(Items.Reg("K", "n", "set", "REG_BINARY", "AQI=")));
    }

    [Fact]
    public void Special_names_are_not_allowed_in_items()
    {
        var item = Items.Reg(@"SOFTWARE\Policies\X", "**del.y", "set", "REG_SZ", "x");
        Assert.False(PolicyItemValidator.TryValidate(Items.RegKey(item), item, out _, out _));
    }

    [Fact]
    public void Scope_rules()
    {
        var fw = new JsonObject { ["type"] = "firewall", ["scope"] = "user", ["name"] = "x", ["direction"] = "in", ["action"] = "allow", ["protocol"] = "tcp" };
        Assert.False(PolicyItemValidator.TryValidate("fw|x", fw, out _, out var e1));
        Assert.Contains("machine-only", e1, StringComparison.Ordinal);
        var dm = new JsonObject { ["type"] = "drive-map", ["scope"] = "machine", ["letter"] = "H:", ["unc"] = @"\\files.corp.example\home" };
        Assert.False(PolicyItemValidator.TryValidate("drv|H:", dm, out _, out _));
    }

    [Theory]
    [InlineData("C:", false)]
    [InlineData("D:", true)]
    [InlineData("Z:", true)]
    [InlineData("AA", false)]
    public void Drive_letters(string letter, bool ok)
    {
        var dm = new JsonObject { ["type"] = "drive-map", ["scope"] = "user", ["letter"] = letter, ["unc"] = @"\\files.corp.example\share\dir" };
        Assert.Equal(ok, PolicyItemValidator.TryValidate("drv|" + letter, dm, out _, out _));
    }

    [Fact]
    public void Firewall_ports_only_for_tcp_udp_and_blocked_services()
    {
        var fw = new JsonObject { ["type"] = "firewall", ["name"] = "x", ["direction"] = "in", ["action"] = "allow", ["protocol"] = "icmpv4", ["local_ports"] = "80" };
        Assert.False(PolicyItemValidator.TryValidate("fw|x", fw, out _, out _));
        var svc = new JsonObject { ["type"] = "service", ["name"] = "fng-agent", ["start"] = "disabled" };
        Assert.False(PolicyItemValidator.TryValidate("svc|fng-agent", svc, out _, out var e));
        Assert.Contains("blocklist", e, StringComparison.Ordinal);
    }

    [Fact]
    public void Certificate_items_require_ca_for_root_and_matching_digest()
    {
        var ca = TestPki.CreateCa("Root X");
        var leaf = TestPki.CreateLeaf(ca, "srv.corp.example");
        var sha = Transport.CaBundle.Sha256(ca);
        var good = new JsonObject { ["type"] = "certificate-trust", ["store"] = "Root", ["pem"] = TestPki.Pem(ca) };
        Assert.True(PolicyItemValidator.TryValidate("crt|Root|" + sha, good, out _, out var e0), e0);
        Assert.False(PolicyItemValidator.TryValidate("crt|Root|" + new string('0', 64), good, out _, out _));
        var notCa = new JsonObject { ["type"] = "certificate-trust", ["store"] = "Root", ["pem"] = TestPki.Pem(leaf) };
        Assert.False(PolicyItemValidator.TryValidate("crt|Root|" + Transport.CaBundle.Sha256(leaf), notCa, out _, out var e));
        Assert.Contains("CA:TRUE", e, StringComparison.Ordinal);
    }

    [Fact]
    public void Secedit_and_audit_rules()
    {
        var clear = new JsonObject { ["type"] = "secedit", ["section"] = "System Access", ["name"] = "ClearTextPassword", ["value"] = "1" };
        Assert.False(PolicyItemValidator.TryValidate("sec|System Access|cleartextpassword", clear, out _, out _));
        var regv = new JsonObject { ["type"] = "secedit", ["section"] = "Registry Values", ["name"] = @"MACHINE\SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\X", ["value"] = "4,1" };
        Assert.False(PolicyItemValidator.TryValidate("sec|Registry Values|x", regv, out _, out _));
        var audit = new JsonObject { ["type"] = "audit", ["subcategory"] = "{0CCE9250-69AE-11D9-BED3-505054503030}", ["setting"] = "success" };
        Assert.False(PolicyItemValidator.TryValidate("aud|x", audit, out _, out _));
        audit["subcategory"] = "{0CCE9215-69AE-11D9-BED3-505054503030}";
        Assert.True(PolicyItemValidator.TryValidate("aud|{0cce9215-69ae-11d9-bed3-505054503030}", audit, out _, out _));
    }

    [Fact]
    public void Item_digest_ignores_id_origin_comment()
    {
        var a = Items.Reg(@"SOFTWARE\Policies\X", "y", "set", "REG_DWORD", 1, id: "a");
        var b = Items.Reg(@"SOFTWARE\Policies\X", "y", "set", "REG_DWORD", 1, id: "b");
        b["comment"] = "different";
        b["origin"] = "bundle:Machine/Registry.pol";
        Assert.Equal(PolicyItemValidator.ItemDigest(a), PolicyItemValidator.ItemDigest(b));
        b["data"] = 2;
        Assert.NotEqual(PolicyItemValidator.ItemDigest(a), PolicyItemValidator.ItemDigest(b));
    }
}

public class PolicyEngineTests
{
    private static (AgentHarness H, PolicyEngine Engine, AgentLedger Ledger) Setup()
    {
        var h = new AgentHarness();
        return (h, h.Policy, new AgentLedger());
    }

    private static Dictionary<string, string> NoUsers => new();

    [Fact]
    public async Task Apply_is_idempotent_and_reverts_removed_items()
    {
        var (h, engine, ledger) = Setup();
        using var _ = h;
        var item = Items.Reg(@"SOFTWARE\Policies\Microsoft\Edge", "AuthServerAllowlist", "set", "REG_SZ", "*.corp.example");
        var r1 = await engine.ApplyAsync(Items.Section(Items.Entry(item)), ledger, NoUsers, _ => false, CancellationToken.None);
        Assert.Equal(1, r1.Applied);
        Assert.Equal(RegistryValue.Sz("*.corp.example"), h.Lgpo.Get(@"SOFTWARE\Policies\Microsoft\Edge", "AuthServerAllowlist"));
        Assert.Equal(1, h.Lgpo.Saves);
        var entry = ledger.Policy.Machine.Values.Single();
        Assert.Equal("registry", entry.Module);
        Assert.Equal("p1", entry.Policy);
        Assert.Equal(3, entry.Revision);

        var r2 = await engine.ApplyAsync(Items.Section(Items.Entry(item)), ledger, NoUsers, _ => false, CancellationToken.None);
        Assert.Equal(0, r2.Applied);
        Assert.Equal(1, h.Lgpo.Saves);

        var r3 = await engine.ApplyAsync(Items.Section(), ledger, NoUsers, _ => false, CancellationToken.None);
        Assert.Equal(1, r3.Reverted);
        Assert.Null(h.Lgpo.Get(@"SOFTWARE\Policies\Microsoft\Edge", "AuthServerAllowlist"));
        Assert.Empty(ledger.Policy.Machine);
        Assert.True(h.Sink.Has(EventIds.PolicyItemReverted));
    }

    [Fact]
    public async Task Changed_item_keeps_the_original_snapshot()
    {
        var (h, engine, ledger) = Setup();
        using var _ = h;
        var key = @"SOFTWARE\Policies\Vendor";
        h.Lgpo.OpenMachine().SetValue(key, "Mode", RegistryValue.DWord(9)); // pre-existing local GPO value
        var v1 = Items.Reg(key, "Mode", "set", "REG_DWORD", 1);
        await engine.ApplyAsync(Items.Section(Items.Entry(v1)), ledger, NoUsers, _ => false, CancellationToken.None);
        var v2 = Items.Reg(key, "Mode", "set", "REG_DWORD", 2);
        await engine.ApplyAsync(Items.Section(Items.Entry(v2)), ledger, NoUsers, _ => false, CancellationToken.None);
        Assert.Equal(RegistryValue.DWord(2), h.Lgpo.Get(key, "Mode"));
        await engine.ApplyAsync(Items.Section(), ledger, NoUsers, _ => false, CancellationToken.None);
        Assert.Equal(RegistryValue.DWord(9), h.Lgpo.Get(key, "Mode"));
    }

    [Fact]
    public async Task Delete_actions_use_registry_pol_special_names()
    {
        var (h, engine, ledger) = Setup();
        using var _ = h;
        var k = @"SOFTWARE\Policies\Vendor\Sub";
        var del = Items.Reg(k, "A", "delete", id: "d1");
        var delvals = Items.Reg(k, string.Empty, "delete_all_values", id: "d2");
        var delkey1 = Items.Reg(k + @"\Old1", string.Empty, "delete_key", id: "d3");
        var delkey2 = Items.Reg(k + @"\Old2", string.Empty, "delete_key", id: "d4");
        var soft = Items.Reg(k, "B", "set_if_absent", "REG_SZ", "x", id: "d5");
        var create = Items.Reg(k + @"\New", string.Empty, "create_key", id: "d6");
        await engine.ApplyAsync(Items.Section(Items.Entry(del), Items.Entry(delvals), Items.Entry(delkey1), Items.Entry(delkey2), Items.Entry(soft), Items.Entry(create)),
            ledger, NoUsers, _ => false, CancellationToken.None);
        Assert.Equal(PolNames.Marker, h.Lgpo.Get(k, "**del.A"));
        Assert.Equal(PolNames.Marker, h.Lgpo.Get(k, "**delvals."));
        Assert.Equal(RegistryValue.Sz("Old1;Old2;"), h.Lgpo.Get(k, "**DeleteKeys"));
        Assert.Equal(RegistryValue.Sz("x"), h.Lgpo.Get(k, "**soft.B"));
        Assert.Contains(k + @"\New", h.Lgpo.Keys);
        Assert.Equal(1, h.Lgpo.Saves);

        // Reverting one delete_key keeps the other token.
        await engine.ApplyAsync(Items.Section(Items.Entry(del), Items.Entry(delvals), Items.Entry(delkey2), Items.Entry(soft), Items.Entry(create)),
            ledger, NoUsers, _ => false, CancellationToken.None);
        Assert.Equal(RegistryValue.Sz("Old2;"), h.Lgpo.Get(k, "**DeleteKeys"));
        await engine.RevertAllAsync(ledger, _ => false, CancellationToken.None);
        Assert.Empty(h.Lgpo.Values);
    }

    [Fact]
    public async Task Non_policy_keys_restore_the_tattooed_live_value()
    {
        var (h, engine, ledger) = Setup();
        using var _ = h;
        var key = @"SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0";
        h.Registry.Write(null, key, "RestrictSendingNTLMTraffic", RegistryValue.DWord(0));
        var item = Items.Reg(key, "RestrictSendingNTLMTraffic", "set", "REG_DWORD", 2);
        await engine.ApplyAsync(Items.Section(Items.Entry(item)), ledger, NoUsers, _ => false, CancellationToken.None);
        h.Registry.Write(null, key, "RestrictSendingNTLMTraffic", RegistryValue.DWord(2)); // the registry CSE tattoos it
        await engine.ApplyAsync(Items.Section(), ledger, NoUsers, _ => false, CancellationToken.None);
        Assert.Equal(RegistryValue.DWord(0), h.Registry.Read(null, key, "RestrictSendingNTLMTraffic"));
    }

    [Fact]
    public async Task One_failed_item_does_not_abort_others_and_is_retried()
    {
        var (h, engine, ledger) = Setup();
        using var _ = h;
        var good = Items.Reg(@"SOFTWARE\Policies\A", "x", "set", "REG_DWORD", 1);
        var badSvc = new JsonObject { ["id"] = "s1", ["type"] = "service", ["name"] = "NoSuchService", ["start"] = "disabled" };
        var fw = new JsonObject { ["id"] = "f1", ["type"] = "firewall", ["name"] = "Allow WinRM", ["direction"] = "in", ["action"] = "allow", ["protocol"] = "tcp", ["local_ports"] = "5985-5986" };
        var section = Items.Section(Items.Entry(good), new PolicyEntry("svc|nosuchservice", "p1", badSvc), new PolicyEntry("fw|allow winrm", "p1", fw));
        var r = await engine.ApplyAsync(section, ledger, NoUsers, _ => false, CancellationToken.None);
        Assert.Equal(2, r.Applied);
        Assert.Single(r.Failures);
        Assert.Equal("svc|nosuchservice", r.Failures[0].Key);
        Assert.Equal("s1", r.Failures[0].Id);
        Assert.True(h.Firewall.Rules.ContainsKey("FNG Allow WinRM"));
        Assert.True(h.Sink.Has(EventIds.PolicyItemFailed));

        h.Services.Services["NoSuchService"] = new ServiceStatus("NoSuchService", ServiceStartMode.Manual, false);
        var r2 = await engine.ApplyAsync(section, ledger, NoUsers, _ => false, CancellationToken.None);
        Assert.Equal(1, r2.Applied);
        Assert.Empty(r2.Failures);
        Assert.Equal(ServiceStartMode.Disabled, h.Services.Services["NoSuchService"].StartMode);
    }

    [Fact]
    public async Task Invalid_item_for_a_ledger_key_is_not_reverted()
    {
        var (h, engine, ledger) = Setup();
        using var _ = h;
        var item = Items.Reg(@"SOFTWARE\Policies\A", "x", "set", "REG_DWORD", 1);
        await engine.ApplyAsync(Items.Section(Items.Entry(item)), ledger, NoUsers, _ => false, CancellationToken.None);
        var broken = Items.Reg(@"SOFTWARE\Policies\A", "x", "set", "REG_DWORD", "not-a-number");
        var r = await engine.ApplyAsync(Items.Section(Items.Entry(broken, Items.RegKey(item))), ledger, NoUsers, _ => false, CancellationToken.None);
        Assert.Single(r.Failures);
        Assert.Equal(0, r.Reverted);
        Assert.Equal(RegistryValue.DWord(1), h.Lgpo.Get(@"SOFTWARE\Policies\A", "x"));
    }

    [Fact]
    public async Task Lgpo_save_failure_fails_the_batch_but_keeps_snapshots()
    {
        var (h, engine, ledger) = Setup();
        using var _ = h;
        h.Lgpo.FailSave = true;
        var item = Items.Reg(@"SOFTWARE\Policies\A", "x", "set", "REG_DWORD", 1);
        var r = await engine.ApplyAsync(Items.Section(Items.Entry(item)), ledger, NoUsers, _ => false, CancellationToken.None);
        Assert.Single(r.Failures);
        Assert.Equal(LedgerStatus.Failed, ledger.Policy.Machine.Single().Value.Status);
        Assert.NotNull(ledger.Policy.Machine.Single().Value.Previous);
        h.Lgpo.FailSave = false;
        var r2 = await engine.ApplyAsync(Items.Section(Items.Entry(item)), ledger, NoUsers, _ => false, CancellationToken.None);
        Assert.Equal(1, r2.Applied);
    }

    [Fact]
    public async Task User_registry_is_deferred_until_the_hive_is_loaded_and_drive_maps_are_written()
    {
        var (h, engine, ledger) = Setup();
        using var _ = h;
        const string sid = FakeLocalAccounts.MachineSid + "-1001";
        var reg = Items.Reg(@"Software\Policies\Microsoft\Windows\Control Panel\Desktop", "ScreenSaveActive", "set", "REG_SZ", "1", scope: "user", id: "u1");
        var drv = new JsonObject { ["id"] = "m1", ["type"] = "drive-map", ["scope"] = "user", ["letter"] = "S:", ["unc"] = @"\\files.corp.example\shared", ["persistent"] = true };
        var section = new PolicySection
        {
            Digest = "sha256:" + new string('2', 64),
            UserSets = new Dictionary<string, IReadOnlyList<PolicyEntry>>
            {
                ["sha256:set1"] = [Items.Entry(reg), new PolicyEntry("drv|S:", "p1", drv)],
            },
            UserMap = new Dictionary<string, string> { ["jdoe"] = "sha256:set1" },
        };
        var users = new Dictionary<string, string> { ["jdoe"] = sid };
        var r = await engine.ApplyAsync(section, ledger, users, _ => false, CancellationToken.None);
        Assert.Equal(1, r.Applied);
        Assert.Equal(1, r.Deferred);
        Assert.Equal("S:", h.LogonData.Data[sid].DriveMaps.Single().Letter);
        Assert.Null(h.Registry.Read(sid, @"Software\Policies\Microsoft\Windows\Control Panel\Desktop", "ScreenSaveActive"));

        h.Registry.LoadedHives.Add(sid);
        var r2 = await engine.ApplyUserAsync(section, ledger, "jdoe", sid, CancellationToken.None);
        Assert.Equal(1, r2.Applied);
        Assert.Equal(RegistryValue.Sz("1"), h.Registry.Read(sid, @"Software\Policies\Microsoft\Windows\Control Panel\Desktop", "ScreenSaveActive"));

        // The user is deprovisioned: user registry reverted (hive loaded), drive map removed.
        var r3 = await engine.ApplyAsync(section, ledger, new Dictionary<string, string>(), s => h.Registry.IsHiveLoaded(s), CancellationToken.None);
        Assert.Equal(2, r3.Reverted);
        Assert.Null(h.Registry.Read(sid, @"Software\Policies\Microsoft\Windows\Control Panel\Desktop", "ScreenSaveActive"));
        Assert.Empty(h.LogonData.Data[sid].DriveMaps);
        Assert.False(ledger.Policy.Users.ContainsKey(sid));
    }

    [Fact]
    public async Task Firewall_cleanup_removes_orphaned_rules_in_the_group_only()
    {
        var (h, engine, ledger) = Setup();
        using var _ = h;
        h.Firewall.Upsert(new FirewallRuleSpec { Name = "FNG Stale", Direction = "in", Action = "allow", Protocol = "any" }, FirewallModule.Grouping);
        h.Firewall.Upsert(new FirewallRuleSpec { Name = "Admin rule", Direction = "in", Action = "allow", Protocol = "any" }, "Other");
        var fw = new JsonObject { ["id"] = "f1", ["type"] = "firewall", ["name"] = "Keep", ["direction"] = "in", ["action"] = "block", ["protocol"] = "udp", ["remote_addresses"] = "LocalSubnet,10.0.0.0/8" };
        await engine.ApplyAsync(Items.Section(new PolicyEntry("fw|keep", "p1", fw)), ledger, NoUsers, _ => false, CancellationToken.None);
        Assert.True(h.Firewall.Rules.ContainsKey("FNG Keep"));
        Assert.False(h.Firewall.Rules.ContainsKey("FNG Stale"));
        Assert.True(h.Firewall.Rules.ContainsKey("Admin rule"));
        Assert.Equal("LocalSubnet,10.0.0.0/8", h.Firewall.Rules["FNG Keep"].RemoteAddresses);
    }

    [Fact]
    public async Task Secedit_items_snapshot_and_revert_absent_rights()
    {
        var (h, engine, ledger) = Setup();
        using var _ = h;
        h.Secedit.Current[("System Access", "MinimumPasswordLength")] = "8";
        var minLen = new JsonObject { ["id"] = "s1", ["type"] = "secedit", ["section"] = "System Access", ["name"] = "MinimumPasswordLength", ["value"] = "14" };
        var right = new JsonObject { ["id"] = "s2", ["type"] = "secedit", ["section"] = "Privilege Rights", ["name"] = "SeRemoteInteractiveLogonRight", ["value"] = "*S-1-5-32-544,*S-1-5-32-555" };
        var section = Items.Section(new PolicyEntry("sec|System Access|minimumpasswordlength", "p", minLen), new PolicyEntry("sec|Privilege Rights|seremoteinteractivelogonright", "p", right));
        await engine.ApplyAsync(section, ledger, NoUsers, _ => false, CancellationToken.None);
        Assert.Equal("14", h.Secedit.Current[("System Access", "MinimumPasswordLength")]);
        Assert.Single(h.Secedit.Configured);
        Assert.StartsWith("[Unicode]", h.Secedit.Configured[0], StringComparison.Ordinal);
        Assert.Contains("signature=\"$CHICAGO$\"", h.Secedit.Configured[0], StringComparison.Ordinal);

        await engine.ApplyAsync(Items.Section(), ledger, NoUsers, _ => false, CancellationToken.None);
        Assert.Equal("8", h.Secedit.Current[("System Access", "MinimumPasswordLength")]);
        Assert.False(h.Secedit.Current.ContainsKey(("Privilege Rights", "SeRemoteInteractiveLogonRight")));
        Assert.Contains("SeRemoteInteractiveLogonRight = \r\n", h.Secedit.Configured[^1], StringComparison.Ordinal);
    }

    [Fact]
    public async Task Audit_items_restore_the_full_list_and_revert()
    {
        var (h, engine, ledger) = Setup();
        using var _ = h;
        var logon = new JsonObject { ["id"] = "a1", ["type"] = "audit", ["subcategory"] = "{0CCE9215-69AE-11D9-BED3-505054503030}", ["name"] = "Logon", ["setting"] = "success_and_failure" };
        var newSub = new JsonObject { ["id"] = "a2", ["type"] = "audit", ["subcategory"] = "{0CCE9217-69AE-11D9-BED3-505054503030}", ["name"] = "Account Lockout", ["setting"] = "failure" };
        var section = Items.Section(new PolicyEntry("aud|{0cce9215-69ae-11d9-bed3-505054503030}", "p", logon), new PolicyEntry("aud|{0cce9217-69ae-11d9-bed3-505054503030}", "p", newSub));
        await engine.ApplyAsync(section, ledger, NoUsers, _ => false, CancellationToken.None);
        Assert.Equal("3", h.Audit.Rows.Single(r => r.Subcategory == "Logon").SettingValue);
        Assert.Equal("Success and Failure", h.Audit.Rows.Single(r => r.Subcategory == "Logon").InclusionSetting);
        Assert.Equal("2", h.Audit.Rows.Single(r => r.Subcategory == "Account Lockout").SettingValue);
        Assert.Contains(h.Audit.Rows, r => r.Subcategory == "Option:CrashOnAuditFail");
        Assert.True(File.Exists(Path.Combine(h.Paths.DataDirectory, "backups", "auditpol-original.csv")));

        await engine.ApplyAsync(Items.Section(), ledger, NoUsers, _ => false, CancellationToken.None);
        Assert.Equal("1", h.Audit.Rows.Single(r => r.Subcategory == "Logon").SettingValue);
        Assert.Equal("0", h.Audit.Rows.Single(r => r.Subcategory == "Account Lockout").SettingValue);
    }

    [Fact]
    public async Task Service_and_certificate_items_revert_to_previous()
    {
        var (h, engine, ledger) = Setup();
        using var _ = h;
        var ca = TestPki.CreateCa("Corp Root");
        var svc = new JsonObject { ["id"] = "s", ["type"] = "service", ["name"] = "WinRM", ["start"] = "automatic_delayed", ["state"] = "running" };
        var crt = new JsonObject { ["id"] = "c", ["type"] = "certificate-trust", ["store"] = "Root", ["pem"] = TestPki.Pem(ca) };
        var section = Items.Section(new PolicyEntry("svc|winrm", "p", svc), new PolicyEntry("crt|Root|" + Transport.CaBundle.Sha256(ca), "p", crt));
        await engine.ApplyAsync(section, ledger, NoUsers, _ => false, CancellationToken.None);
        Assert.Equal(ServiceStartMode.AutomaticDelayed, h.Services.Services["WinRM"].StartMode);
        Assert.True(h.Services.Services["WinRM"].Running);
        Assert.Contains(("Root", ca.Thumbprint), h.Certificates.Certs);

        await engine.ApplyAsync(Items.Section(), ledger, NoUsers, _ => false, CancellationToken.None);
        Assert.Equal(ServiceStartMode.Manual, h.Services.Services["WinRM"].StartMode);
        Assert.False(h.Services.Services["WinRM"].Running);
        Assert.Empty(h.Certificates.Certs);
    }

    [Fact]
    public async Task Machine_item_in_user_set_is_rejected()
    {
        var (h, engine, ledger) = Setup();
        using var _ = h;
        var item = Items.Reg(@"SOFTWARE\Policies\A", "x", "set", "REG_DWORD", 1);
        var section = new PolicySection
        {
            Digest = "sha256:" + new string('3', 64),
            UserSets = new Dictionary<string, IReadOnlyList<PolicyEntry>> { ["d"] = [Items.Entry(item)] },
            UserMap = new Dictionary<string, string> { ["jdoe"] = "d" },
        };
        var r = await engine.ApplyAsync(section, ledger, new Dictionary<string, string> { ["jdoe"] = "S-1-5-21-1-2-3-1001" }, _ => true, CancellationToken.None);
        Assert.Contains(r.Failures, f => f.Error.Contains("machine item in a user set", StringComparison.Ordinal));
    }
}

public class InfAndCsvTests
{
    [Fact]
    public void Inf_round_trip_and_case_insensitive_lookup()
    {
        var text = "[Unicode]\r\nUnicode=yes\r\n; comment\r\n[System Access]\r\nMinimumPasswordLength = 8\r\n[Privilege Rights]\r\nSeDenyNetworkLogonRight =\r\n";
        var doc = InfDocument.Parse(text);
        Assert.Equal("8", doc.Get("system access", "minimumpasswordlength"));
        Assert.Equal(string.Empty, doc.Get("Privilege Rights", "SeDenyNetworkLogonRight"));
        doc.Set("System Access", "MinimumPasswordLength", "14");
        var again = InfDocument.Parse(doc.Write());
        Assert.Equal("14", again.Get("System Access", "MinimumPasswordLength"));
        Assert.Throws<FormatException>(() => InfDocument.Parse("Name = 1\r\n"));
    }

    [Fact]
    public void TextFiles_decode_by_bom()
    {
        Assert.Equal("[Unicode]", TextFiles.Decode(TextFiles.EncodeUtf16LeBom("[Unicode]")));
        Assert.Equal("x", TextFiles.Decode(TextFiles.EncodeUtf8Bom("x")));
        Assert.Throws<FormatException>(() => TextFiles.Decode([0xFE, 0xFF, 0, 0x41]));
    }

    [Fact]
    public void Audit_csv_round_trip_with_quoting()
    {
        var rows = new[]
        {
            new AuditCsvRow("WS042", "System", "Logon, \"special\"", "{0CCE9215-69AE-11D9-BED3-505054503030}", "Success", string.Empty, "1"),
        };
        var text = AuditCsv.Write(rows);
        Assert.StartsWith(AuditCsv.Header + "\r\n", text, StringComparison.Ordinal);
        Assert.Equal(rows, AuditCsv.Parse(text));
        Assert.Throws<FormatException>(() => AuditCsv.Parse("A,B\r\n"));
        Assert.Throws<FormatException>(() => AuditCsv.Parse(AuditCsv.Header + "\r\n\"unterminated"));
    }
}
