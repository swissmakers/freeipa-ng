using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Accounts;
using FreeIpaNg.Agent.Core.Protocol;
using FreeIpaNg.Agent.Core.State;
using FreeIpaNg.Agent.Core.Tests.Fakes;

namespace FreeIpaNg.Agent.Core.Tests;

public class LocalNameTests
{
    [Theory]
    [InlineData("jdoe", true)]
    [InlineData("j.doe", true)]
    [InlineData("12345678901234567890", true)]
    [InlineData("123456789012345678901", false)]
    [InlineData("john@doe", false)]
    [InlineData("a/b", false)]
    [InlineData("ends.", false)]
    [InlineData(". .", false)]
    [InlineData("", false)]
    [InlineData("tab\tname", false)]
    public void User_name_rules(string name, bool ok) => Assert.Equal(ok, LocalNameValidator.IsValidUserName(name));

    [Theory]
    [InlineData("Administrator")]
    [InlineData("GUEST")]
    [InlineData("krbtgt")]
    [InlineData("Remote Desktop Users")]
    [InlineData("fngadmin")]
    public void Reserved_names(string name) => Assert.True(LocalNameValidator.IsReserved(name, "fngadmin"));

    [Fact]
    public void Derivation_matches_the_design_rule()
    {
        Assert.Equal("jdoe", LocalNameValidator.Derive("jdoe", "u-1", null));
        var d = LocalNameValidator.Derive("administrator", "8a3e2c10-1d6f-11f1-9c2b-525400a1b2c3", null);
        Assert.Matches("^administrator-[a-z2-7]{6}$", d);
        var longName = LocalNameValidator.Derive("averyveryverylonguidname", "u-2", null);
        Assert.Equal(20, longName.Length);
        Assert.StartsWith("averyveryvery-", longName, StringComparison.Ordinal);
        Assert.StartsWith("john_doe", LocalNameValidator.Derive("john@doe", "x", null), StringComparison.Ordinal);
        Assert.Equal("mfrgg", LocalNameValidator.Base32Lower("abc"u8));
    }
}

public class AccountSyncPlannerTests
{
    private static ProvisionedUser U(string uid, string id, string? local = null, bool disabled = false)
        => new() { Uid = uid, LocalName = local ?? uid, Principal = uid + "@CORP.EXAMPLE", FullName = uid.ToUpperInvariant(), UniqueId = id, Disabled = disabled };

    private static AccountSyncInput Input(IReadOnlyList<ProvisionedUser> desired, FakeLocalAccounts local, Dictionary<string, ManagedAccount>? ledger = null, int grace = 30, DateTimeOffset? now = null)
        => new()
        {
            Desired = desired,
            GraceDays = grace,
            LocalAccounts = local.List(),
            LocalGroups = new FakeLocalGroups().List(),
            Ledger = ledger ?? new Dictionary<string, ManagedAccount>(),
            LapsAccountName = "fngadmin",
            Now = now ?? new DateTimeOffset(2026, 10, 23, 0, 0, 0, TimeSpan.Zero),
        };

    [Fact]
    public void New_user_is_created_and_mapped()
    {
        var ops = AccountSyncPlanner.Plan(Input([U("jdoe", "u1")], new FakeLocalAccounts()));
        Assert.Equal([AccountOpKind.Create, AccountOpKind.Map], ops.Select(o => o.Kind));
        Assert.Equal("jdoe@CORP.EXAMPLE", ops[1].Principal);
    }

    [Fact]
    public void Unmanaged_account_with_the_same_name_is_a_conflict()
    {
        var local = new FakeLocalAccounts();
        local.Add("jdoe", "S-1-5-21-9-9-9-1500", null, "local user", false);
        var ops = AccountSyncPlanner.Plan(Input([U("jdoe", "u1")], local));
        Assert.Single(ops);
        Assert.Equal(AccountOpKind.Conflict, ops[0].Kind);
    }

    [Fact]
    public void Marked_account_is_adopted()
    {
        var local = new FakeLocalAccounts();
        local.Add("jdoe", "S-1-5-21-9-9-9-1500", "JDOE", "fng:managed:u1", true);
        var ops = AccountSyncPlanner.Plan(Input([U("jdoe", "u1")], local));
        Assert.Equal([AccountOpKind.Adopt, AccountOpKind.Enable, AccountOpKind.Map], ops.Select(o => o.Kind));
    }

    [Fact]
    public void Reserved_or_invalid_names_never_land_in_builtin_accounts()
    {
        var ops = AccountSyncPlanner.Plan(Input([U("administrator", "u1"), U("fngadmin", "u2")], new FakeLocalAccounts()));
        Assert.All(ops, o => Assert.Equal(AccountOpKind.Conflict, o.Kind));
    }

    [Fact]
    public void Group_name_collision_is_a_conflict()
    {
        var ops = AccountSyncPlanner.Plan(Input([U("users", "u1", "Users")], new FakeLocalAccounts()));
        Assert.Equal(AccountOpKind.Conflict, ops.Single().Kind);
    }

    [Fact]
    public void Rename_keeps_sid_and_remaps()
    {
        var local = new FakeLocalAccounts();
        local.Add("jdoe", "S-1-5-21-9-9-9-1500", "JDOE", "fng:managed:u1", false);
        var ledger = new Dictionary<string, ManagedAccount>
        {
            ["u1"] = new() { UniqueId = "u1", Uid = "jdoe", LocalName = "jdoe", Sid = "S-1-5-21-9-9-9-1500", MappedPrincipal = "jdoe@CORP.EXAMPLE", MappedName = "jdoe" },
        };
        var ops = AccountSyncPlanner.Plan(Input([U("john", "u1")], local, ledger));
        Assert.Equal([AccountOpKind.Unmap, AccountOpKind.Rename, AccountOpKind.Map, AccountOpKind.SetFullName], ops.Select(o => o.Kind));
        Assert.Equal("john", ops[1].NewName);
        Assert.Equal("S-1-5-21-9-9-9-1500", ops[1].Sid);
    }

    [Fact]
    public void Steady_state_is_a_no_op()
    {
        var local = new FakeLocalAccounts();
        local.Add("jdoe", "S-1-5-21-9-9-9-1500", "JDOE", "fng:managed:u1", false);
        var ledger = new Dictionary<string, ManagedAccount>
        {
            ["u1"] = new() { UniqueId = "u1", Uid = "jdoe", LocalName = "jdoe", Sid = "S-1-5-21-9-9-9-1500", MappedPrincipal = "jdoe@CORP.EXAMPLE", MappedName = "jdoe" },
        };
        Assert.Empty(AccountSyncPlanner.Plan(Input([U("jdoe", "u1")], local, ledger)));
    }

    [Fact]
    public void Removed_or_disabled_users_are_disabled_unmapped_and_deleted_after_grace()
    {
        var local = new FakeLocalAccounts();
        local.Add("jdoe", "S-1-5-21-9-9-9-1500", "JDOE", "fng:managed:u1", false);
        local.Add("old", "S-1-5-21-9-9-9-1501", "OLD", "fng:managed:u2", true);
        var now = new DateTimeOffset(2026, 10, 23, 0, 0, 0, TimeSpan.Zero);
        var ledger = new Dictionary<string, ManagedAccount>
        {
            ["u1"] = new() { UniqueId = "u1", Uid = "jdoe", LocalName = "jdoe", Sid = "S-1-5-21-9-9-9-1500", MappedPrincipal = "jdoe@CORP.EXAMPLE", MappedName = "jdoe" },
            ["u2"] = new() { UniqueId = "u2", Uid = "old", LocalName = "old", Sid = "S-1-5-21-9-9-9-1501", Disabled = true, DisabledAt = now.AddDays(-31) },
        };
        var ops = AccountSyncPlanner.Plan(Input([U("jdoe", "u1", disabled: true)], local, ledger, 30, now));
        Assert.Contains(ops, o => o.Kind == AccountOpKind.Unmap && o.Uid == "jdoe");
        Assert.Contains(ops, o => o.Kind == AccountOpKind.Disable && o.Uid == "jdoe");
        Assert.DoesNotContain(ops, o => o.Kind == AccountOpKind.Delete && o.Uid == "jdoe");
        Assert.Contains(ops, o => o.Kind == AccountOpKind.Delete && o.Uid == "old");

        // grace_days = 0 means never delete.
        var keep = AccountSyncPlanner.Plan(Input([], local, ledger, 0, now));
        Assert.DoesNotContain(keep, o => o.Kind == AccountOpKind.Delete);
    }

    [Fact]
    public void Vanished_account_is_forgotten_and_recreated()
    {
        var ledger = new Dictionary<string, ManagedAccount>
        {
            ["u1"] = new() { UniqueId = "u1", Uid = "jdoe", LocalName = "jdoe", Sid = "S-1-5-21-9-9-9-1999", MappedPrincipal = "jdoe@CORP.EXAMPLE" },
        };
        var ops = AccountSyncPlanner.Plan(Input([U("jdoe", "u1")], new FakeLocalAccounts(), ledger));
        Assert.Equal([AccountOpKind.Forget, AccountOpKind.Create, AccountOpKind.Map], ops.Select(o => o.Kind));
    }

    [Fact]
    public void Unmanaged_accounts_are_never_touched()
    {
        var local = new FakeLocalAccounts();
        local.Add("localadmin", "S-1-5-21-9-9-9-1600", null, "IT", false);
        var ops = AccountSyncPlanner.Plan(Input([], local));
        Assert.Empty(ops);
    }

    [Fact]
    public void Duplicate_local_names_conflict()
    {
        var ops = AccountSyncPlanner.Plan(Input([U("a", "u1", "same"), U("b", "u2", "same")], new FakeLocalAccounts()));
        Assert.Equal(1, ops.Count(o => o.Kind == AccountOpKind.Conflict));
    }
}

public class GroupSyncPlannerTests
{
    private static GroupSyncInput Input(FakeLocalGroups groups, IReadOnlyList<LocalGroupDirective> d, Dictionary<string, string> uidToSid, Dictionary<string, ManagedGroup>? ledger = null)
        => new()
        {
            Directives = d,
            EnabledUidToSid = uidToSid,
            LocalGroups = groups.List(),
            Ledger = ledger ?? new Dictionary<string, ManagedGroup>(StringComparer.OrdinalIgnoreCase),
            GetMembers = groups.GetMemberSids,
            Rid500Sid = FakeLocalAccounts.MachineSid + "-500",
            LapsAccountSid = "S-1-5-21-9-9-9-1700",
        };

    [Fact]
    public void Builtin_allow_list()
    {
        Assert.True(GroupSyncPlanner.IsAllowedBuiltinSid("S-1-5-32-555"));
        Assert.True(GroupSyncPlanner.IsAllowedBuiltinSid("S-1-5-32-544"));
        Assert.False(GroupSyncPlanner.IsAllowedBuiltinSid("S-1-5-32-548")); // Account Operators
        Assert.False(GroupSyncPlanner.IsAllowedBuiltinSid("S-1-5-21-1-2-3-512"));
    }

    [Fact]
    public void Merges_maps_and_adds_members_and_implicit_users()
    {
        var g = new FakeLocalGroups();
        var d = new[]
        {
            new LocalGroupDirective { Map = "a", Sid = "S-1-5-32-555", Members = ["jdoe"] },
            new LocalGroupDirective { Map = "b", Sid = "S-1-5-32-555", Members = ["asmith"], Authoritative = true },
        };
        var targets = GroupSyncPlanner.Merge(Input(g, d, new() { ["jdoe"] = "S-1", ["asmith"] = "S-2" })).Targets;
        var rdp = targets.Single(t => t.Sid == "S-1-5-32-555");
        Assert.True(rdp.Authoritative);
        Assert.Equal(2, rdp.MemberSids.Count);
        Assert.Contains(targets, t => t.Key == GroupSyncPlanner.UsersKey && t.MemberSids.Count == 2);
    }

    [Fact]
    public void Authoritative_removes_unlisted_but_keeps_protected_members()
    {
        var g = new FakeLocalGroups();
        g.Members[WellKnownSids.Administrators].UnionWith([WellKnownSids.LocalSystem, "S-1-5-21-9-9-9-1700", "S-1-5-21-9-9-9-1234", "S-1-5-32-547"]);
        var d = new[] { new LocalGroupDirective { Map = "admins", Sid = WellKnownSids.Administrators, Authoritative = true, Members = ["jdoe"] } };
        var ops = GroupSyncPlanner.Plan(Input(g, d, new() { ["jdoe"] = "S-1-5-21-9-9-9-1001" }));
        Assert.Contains(ops, o => o.Kind == GroupOpKind.AddMember && o.MemberSid == "S-1-5-21-9-9-9-1001" && o.GroupSid == WellKnownSids.Administrators);
        var removed = ops.Where(o => o.Kind == GroupOpKind.RemoveMember && o.GroupSid == WellKnownSids.Administrators).Select(o => o.MemberSid).ToList();
        Assert.Equal(["S-1-5-21-9-9-9-1234"], removed);
    }

    [Fact]
    public void Authoritative_users_group_is_refused()
    {
        var g = new FakeLocalGroups();
        var d = new[] { new LocalGroupDirective { Map = "users", Sid = WellKnownSids.Users, Authoritative = true } };
        var ops = GroupSyncPlanner.Plan(Input(g, d, new()));
        Assert.Contains(ops, o => o.Kind == GroupOpKind.Conflict && o.Reason!.Contains("545", StringComparison.Ordinal));
        Assert.DoesNotContain(ops, o => o.Kind == GroupOpKind.RemoveMember && o.GroupSid == WellKnownSids.Users);
    }

    [Fact]
    public void Non_authoritative_removes_only_members_it_added()
    {
        var g = new FakeLocalGroups();
        g.Members["S-1-5-32-555"].UnionWith(["S-manual", "S-added"]);
        var ledger = new Dictionary<string, ManagedGroup>(StringComparer.OrdinalIgnoreCase)
        {
            ["sid:S-1-5-32-555"] = new() { Key = "sid:S-1-5-32-555", Sid = "S-1-5-32-555", Name = "Remote Desktop Users", AddedMembers = ["S-added"] },
        };
        var d = new[] { new LocalGroupDirective { Map = "rdp", Sid = "S-1-5-32-555", Members = [] } };
        var ops = GroupSyncPlanner.Plan(Input(g, d, new(), ledger));
        Assert.Equal(["S-added"], ops.Where(o => o.Kind == GroupOpKind.RemoveMember).Select(o => o.MemberSid));
    }

    [Fact]
    public void Custom_group_is_created_and_deleted_when_no_longer_mapped()
    {
        var g = new FakeLocalGroups();
        var d = new[] { new LocalGroupDirective { Map = "devs", Name = "Developers", Members = ["jdoe"] } };
        var ledger = new AgentLedger();
        var exec = new GroupSyncExecutor(g, new Events.AgentEventWriter(new FakeEventSink()));
        exec.Execute(GroupSyncPlanner.Plan(Input(g, d, new() { ["jdoe"] = "S-1-5-21-9-9-9-1001" }, ledger.Groups)), ledger);
        var dev = g.FindByName("Developers")!;
        Assert.Equal("fng:managed", dev.Comment);
        Assert.Contains("S-1-5-21-9-9-9-1001", g.Members[dev.Sid]);

        exec.Execute(GroupSyncPlanner.Plan(Input(g, [], new(), ledger.Groups)), ledger);
        Assert.Null(g.FindByName("Developers"));
    }

    [Fact]
    public void Unmanaged_custom_group_with_the_same_name_is_a_conflict()
    {
        var g = new FakeLocalGroups();
        g.Add("Developers", "S-1-5-21-9-9-9-3000", "made by hand");
        var d = new[] { new LocalGroupDirective { Map = "devs", Name = "Developers", Members = [] } };
        var ops = GroupSyncPlanner.Plan(Input(g, d, new()));
        Assert.Contains(ops, o => o.Kind == GroupOpKind.Conflict);
    }

    [Fact]
    public void Disallowed_sid_and_invalid_name_are_conflicts()
    {
        var g = new FakeLocalGroups();
        var d = new[]
        {
            new LocalGroupDirective { Map = "x", Sid = "S-1-5-32-548" },
            new LocalGroupDirective { Map = "y", Name = "bad/name" },
            new LocalGroupDirective { Map = "z", Sid = "S-1-5-32-555", Name = "both" },
        };
        Assert.Equal(3, GroupSyncPlanner.Plan(Input(g, d, new())).Count(o => o.Kind == GroupOpKind.Conflict));
    }
}
