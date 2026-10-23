using System.Security.Cryptography;
using System.Text.Json.Nodes;
using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Cli;
using FreeIpaNg.Agent.Core.Events;
using FreeIpaNg.Agent.Core.Protocol;
using FreeIpaNg.Agent.Core.State;
using FreeIpaNg.Agent.Core.Tests.Fakes;
using FreeIpaNg.Agent.Core.Tools;
using FreeIpaNg.Agent.Core.Unjoin;
using FreeIpaNg.Agent.Core.Update;
using FreeIpaNg.Agent.Core.UserLogon;

namespace FreeIpaNg.Agent.Core.Tests;

public class UpdateManagerTests
{
    private static readonly byte[] Msi = "fake msi bytes"u8.ToArray();
    private static readonly string MsiSha = Convert.ToHexStringLower(SHA256.HashData(Msi));

    private static (AgentHarness H, AgentState S) Setup(string url = "https://repo.corp.example/fng-agent-1.0.3-{arch}.msi")
    {
        var h = new AgentHarness();
        h.Http.Downloads[url.Replace("{arch}", "x64", StringComparison.Ordinal)] = Msi;
        h.Bootstrap.Pins.Add(new string('a', 64));
        return (h, new AgentState());
    }

    private static AgentDirective Offer(string version = "1.0.3", string? sha = null, string url = "https://repo.corp.example/fng-agent-1.0.3-{arch}.msi")
        => new() { Update = new AgentUpdateOffer(version, url, sha ?? "x64:" + MsiSha + ",arm64:" + new string('b', 64)) };

    [Fact]
    public async Task Verified_update_is_started()
    {
        var (h, s) = Setup();
        using var _ = h;
        var r = await h.Updates.EvaluateAsync(s, Offer(), "x64", ["corp.example"], CancellationToken.None);
        Assert.Equal(UpdateOutcome.Started, r);
        Assert.Single(h.Msi.Started);
        Assert.Equal("1.0.3", s.Update.LastStartedVersion);
        Assert.True(h.Sink.Has(EventIds.UpdateAvailable));
        Assert.True(h.Sink.Has(EventIds.UpdateInstalled));

        // Not started twice within six hours.
        Assert.Equal(UpdateOutcome.None, await h.Updates.EvaluateAsync(s, Offer(), "x64", ["corp.example"], CancellationToken.None));
    }

    [Theory]
    [InlineData("1.0.0")]
    [InlineData("0.9.9")]
    [InlineData("garbage")]
    public async Task Same_or_older_versions_are_refused(string version)
    {
        var (h, s) = Setup();
        using var _ = h;
        Assert.Equal(UpdateOutcome.NotNewer, await h.Updates.EvaluateAsync(s, Offer(version), "x64", ["corp.example"], CancellationToken.None));
        Assert.Empty(h.Msi.Started);
    }

    [Fact]
    public async Task Sha_mismatch_is_rejected_and_remembered()
    {
        var (h, s) = Setup();
        using var _ = h;
        var r = await h.Updates.EvaluateAsync(s, Offer(sha: new string('c', 64)), "x64", ["corp.example"], CancellationToken.None);
        Assert.Equal(UpdateOutcome.Rejected, r);
        Assert.Equal("1.0.3", s.Update.RejectedVersion);
        Assert.True(h.Sink.Has(EventIds.UpdateVerificationFailed));
        Assert.Equal(UpdateOutcome.None, await h.Updates.EvaluateAsync(s, Offer(), "x64", ["corp.example"], CancellationToken.None));
    }

    [Fact]
    public async Task Invalid_signature_or_unpinned_signer_is_rejected()
    {
        var (h, s) = Setup();
        using var _ = h;
        h.Signature.Result = new CodeSignatureResult(false, null, null, "TRUST_E_NOSIGNATURE");
        Assert.Equal(UpdateOutcome.Rejected, await h.Updates.EvaluateAsync(s, Offer(), "x64", [], CancellationToken.None));

        var (h2, s2) = Setup();
        using var __ = h2;
        h2.Signature.Result = new CodeSignatureResult(true, new string('f', 64), "CN=evil", null);
        Assert.Equal(UpdateOutcome.Rejected, await h2.Updates.EvaluateAsync(s2, Offer(), "x64", [], CancellationToken.None));
        Assert.Contains("pinned publisher", s2.Update.RejectedReason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task No_local_pin_means_no_update()
    {
        var (h, s) = Setup();
        using var _ = h;
        h.Bootstrap.Pins.Clear();
        Assert.Equal(UpdateOutcome.Rejected, await h.Updates.EvaluateAsync(s, Offer(), "x64", [], CancellationToken.None));
    }

    [Fact]
    public void Url_and_digest_rules()
    {
        Assert.NotNull(UpdateManager.Verify(new AgentUpdateOffer("1.0.3", "http://repo/x.msi", MsiSha), "x64", out _, out _));
        Assert.Null(UpdateManager.Verify(new AgentUpdateOffer("1.0.3", "https://repo/x-{arch}.msi", MsiSha), "arm64", out var url, out var sha));
        Assert.Equal("https://repo/x-arm64.msi", url!.ToString());
        Assert.Equal(MsiSha, sha);
        Assert.Null(UpdateManager.SelectSha256("x64:" + MsiSha, "arm64"));
        Assert.Equal(MsiSha, UpdateManager.SelectSha256("arm64:" + new string('1', 64) + " x64:" + MsiSha, "x64"));
    }
}

public class UnjoinTests
{
    [Fact]
    public async Task Unjoin_reverts_everything_reports_and_wipes_secrets()
    {
        using var h = new AgentHarness();
        await h.EnrollToOperationalAsync();
        h.Server.Accounts["users"] = new JsonArray(new JsonObject
        {
            ["uid"] = "jdoe", ["local_name"] = "jdoe", ["principal"] = "jdoe@CORP.EXAMPLE", ["cn"] = "J", ["ipauniqueid"] = "u1", ["disabled"] = false,
        });
        h.Server.Policy["machine"] = new JsonArray(new JsonObject
        {
            ["key"] = "fw|allow rdp",
            ["policy"] = "p",
            ["item"] = new JsonObject { ["id"] = "f", ["type"] = "firewall", ["name"] = "Allow RDP", ["direction"] = "in", ["action"] = "allow", ["protocol"] = "tcp", ["local_ports"] = "3389" },
        });
        await h.Checkin.RunAsync(new Checkin.CheckinOptions(), CancellationToken.None);
        await h.Runtime.EnsureLogonTaskAsync(CancellationToken.None);
        Assert.True(h.Firewall.Rules.ContainsKey("FNG Allow RDP"));
        Assert.True(h.Tasks.Tasks.ContainsKey(LogonTask.TaskPath));

        var code = await h.Cli.RunAsync(CliParser.Parse(["unjoin", "--uninstall"]), CancellationToken.None);
        Assert.Equal(0, code);
        Assert.Empty(h.Firewall.Rules);
        Assert.Null(h.Ksetup.DefaultRealm);
        Assert.Empty(h.Ksetup.Mappings);
        Assert.Null(h.Accounts.FindByName("jdoe"));
        Assert.False(h.Tasks.Tasks.ContainsKey(LogonTask.TaskPath));
        Assert.Equal("unjoined", (string?)h.Server.CheckinRequests[^1]["state"]);
        var s = h.Store.LoadState();
        Assert.Null(s.MachinePassword);
        Assert.Equal(EnrollmentState.Unjoined, s.Enrollment.State);
        Assert.True(h.Sink.Has(EventIds.Unjoined));
    }

    [Fact]
    public async Task Keep_accounts_disables_instead_of_deleting()
    {
        using var h = new AgentHarness();
        await h.EnrollToOperationalAsync();
        h.Server.Accounts["users"] = new JsonArray(new JsonObject
        {
            ["uid"] = "jdoe", ["local_name"] = "jdoe", ["principal"] = "jdoe@CORP.EXAMPLE", ["cn"] = "J", ["ipauniqueid"] = "u1", ["disabled"] = false,
        });
        await h.Checkin.RunAsync(new Checkin.CheckinOptions(), CancellationToken.None);
        await h.Unjoin.RunAsync(new UnjoinOptions { Uninstall = true, KeepAccounts = true }, CancellationToken.None);
        Assert.True(h.Accounts.FindByName("jdoe")!.Disabled);
    }
}

public class CliTests
{
    [Fact]
    public void Parser_accepts_documented_verbs_and_options()
    {
        Assert.Equal("service", CliParser.Parse([]).Verb);
        var e = CliParser.Parse(["enroll", "--server", "https://ipa1.corp.example", "--token-file=C:\\t.jws", "--reboot", "auto", "--ca-sha256", "ab"]);
        Assert.Equal("C:\\t.jws", e.Value("token-file"));
        Assert.Equal("auto", e.Value("reboot"));
        Assert.True(CliParser.Parse(["unjoin", "--keep-accounts", "--quiet"]).Flag("quiet"));
        Assert.True(CliParser.Parse(["status", "--json"]).Flag("json"));
        Assert.Equal("help", CliParser.Parse(["--help"]).Verb);
    }

    [Theory]
    [InlineData("frobnicate")]
    [InlineData("enroll", "--token", "a", "--otp")]
    [InlineData("enroll", "--reboot", "later")]
    [InlineData("enroll", "--rejoin", "--otp")]
    [InlineData("status", "--verbose")]
    [InlineData("unjoin", "--quiet", "--quiet")]
    [InlineData("enroll", "--server")]
    [InlineData("checkin", "extra")]
    public void Parser_rejects_bad_command_lines(params string[] args) => Assert.Throws<CliUsageException>(() => CliParser.Parse(args));

    [Fact]
    public void Elevation_rules()
    {
        Assert.False(CliParser.RequiresElevation("status"));
        Assert.False(CliParser.RequiresElevation("version"));
        Assert.False(CliParser.RequiresElevation("user-logon"));
        Assert.True(CliParser.RequiresElevation("enroll"));
        Assert.True(CliParser.RequiresElevation("diag"));
    }

    [Fact]
    public async Task Non_elevated_admin_verbs_are_refused()
    {
        using var h = new AgentHarness();
        h.Console.IsElevated = false;
        Assert.Equal(5, await h.Cli.RunAsync(CliParser.Parse(["checkin"]), CancellationToken.None));
        Assert.Equal(0, await h.Cli.RunAsync(CliParser.Parse(["version"]), CancellationToken.None));
        Assert.Equal("1.0.0", h.Console.Out[^1]);
    }

    /// <summary>
    /// Regression (DPAPI LocalMachine scope): an elevated verb may write state.json before the service ever
    /// started, so it secures the data directory first; unprivileged verbs never touch the ACL.
    /// </summary>
    [Fact]
    public async Task Elevated_verbs_secure_the_data_directory_first()
    {
        using var h = new AgentHarness();
        h.Console.IsElevated = false;
        Assert.Equal(5, await h.Cli.RunAsync(CliParser.Parse(["checkin"]), CancellationToken.None));
        await h.Cli.RunAsync(CliParser.Parse(["status"]), CancellationToken.None);
        Assert.Empty(h.Securer.Secured);
        h.Console.IsElevated = true;
        await h.Cli.RunAsync(CliParser.Parse(["checkin"]), CancellationToken.None);
        Assert.Equal([h.Paths.DataDirectory], h.Securer.Secured);
    }

    [Fact]
    public async Task Otp_enrollment_prompts_and_status_shows_no_secrets()
    {
        using var h = new AgentHarness();
        h.Server.Otps[AgentHarness.Fqdn] = "otp-9876";
        h.Console.Secrets.Enqueue("otp-9876");
        var code = await h.Cli.RunAsync(CliParser.Parse(["enroll", "--server", "ipa1.corp.example", "--otp", "--ca-sha256", h.Server.CaPin]), CancellationToken.None);
        Assert.Equal(0, code);
        Assert.Contains(h.Console.Out, l => l.Contains("RebootPending", StringComparison.Ordinal));

        await h.Cli.RunAsync(CliParser.Parse(["status", "--json"]), CancellationToken.None);
        var status = h.Console.Out[^1];
        Assert.Contains("\"fqdn\": \"ws042.corp.example\"", status, StringComparison.Ordinal);
        Assert.DoesNotContain(h.CurrentMachinePassword(), status, StringComparison.Ordinal);
        Assert.DoesNotContain("otp-9876", status, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Token_enrollment_takes_the_server_from_the_token()
    {
        using var h = new AgentHarness();
        var token = TestTokens.Make("ipa1.corp.example", "*", ["corp.example"], h.Server.CaPin);
        h.Server.Tokens[token] = (1, "ipa1.corp.example");
        var code = await h.Cli.RunAsync(CliParser.Parse(["enroll", "--token", token]), CancellationToken.None);
        Assert.Equal(0, code);
        Assert.Equal(EnrollmentState.RebootPending, h.Store.LoadState().Enrollment.State);
    }

    [Fact]
    public async Task Diag_writes_a_redacted_bundle()
    {
        using var h = new AgentHarness();
        await h.EnrollToOperationalAsync();
        Assert.Equal(0, await h.Cli.RunAsync(CliParser.Parse(["diag"]), CancellationToken.None));
        var zipPath = Directory.GetFiles(Path.Combine(h.Paths.DataDirectory, "diag"), "*.zip").Single();
        using var zip = System.IO.Compression.ZipFile.OpenRead(zipPath);
        Assert.Contains(zip.Entries, e => e.Name == "state-redacted.json");
        foreach (var entry in zip.Entries)
        {
            using var r = new StreamReader(entry.Open());
            var text = r.ReadToEnd();
            Assert.DoesNotContain(h.CurrentMachinePassword(), text, StringComparison.Ordinal);
            Assert.DoesNotContain(h.Store.LoadState().MachinePassword!, text, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Checkin_verb_requires_enrollment()
    {
        using var h = new AgentHarness();
        Assert.Equal(3, await h.Cli.RunAsync(CliParser.Parse(["checkin"]), CancellationToken.None));
    }
}

public class UserLogonTests
{
    [Fact]
    public void Script_rules()
    {
        string[] domains = ["corp.example"];
        var ps = UserLogonRunner.BuildScriptSpec(@"\\files.corp.example\netlogon\logon.ps1", domains, @"C:\Windows\System32")!;
        Assert.EndsWith("powershell.exe", ps.FileName, StringComparison.Ordinal);
        Assert.Equal(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "AllSigned", "-File", @"\\files.corp.example\netlogon\logon.ps1"], ps.Arguments.Select(a => a.Value));
        var cmd = UserLogonRunner.BuildScriptSpec(@"\\corp.example\netlogon\logon.cmd", domains, @"C:\Windows\System32")!;
        Assert.Equal(["/d", "/c", @"\\corp.example\netlogon\logon.cmd"], cmd.Arguments.Select(a => a.Value));
        Assert.Null(UserLogonRunner.BuildScriptSpec(@"\\evil.example\share\x.ps1", domains, "C:"));
        Assert.Null(UserLogonRunner.BuildScriptSpec(@"\\files.corp.example.evil.example\s\x.ps1", domains, "C:"));
        Assert.Null(UserLogonRunner.BuildScriptSpec(@"C:\local\x.ps1", domains, "C:"));
        Assert.Null(UserLogonRunner.BuildScriptSpec(@"\\files.corp.example\s\x.exe", domains, "C:"));
    }

    /// <summary>Regression: cmd.exe re-parses <c>/c</c>, so <c>&amp;</c> in the path ran a second command.</summary>
    [Theory]
    [InlineData(@"\\files.corp.example\netlogon\x.cmd&calc.exe&.cmd")]
    [InlineData(@"\\files.corp.example\netlogon\a|b.bat")]
    [InlineData(@"\\files.corp.example\netlogon\%COMSPEC%.cmd")]
    [InlineData(@"\\files.corp.example\netlogon\x^y.cmd")]
    [InlineData(@"\\files.corp.example\net(logon)\x.cmd")]
    public void Cmd_scripts_with_metacharacters_are_refused(string script)
        => Assert.Null(UserLogonRunner.BuildScriptSpec(script, ["corp.example"], @"C:\Windows\System32"));

    [Fact]
    public void Cmd_scripts_with_spaces_still_run()
        => Assert.NotNull(UserLogonRunner.BuildScriptSpec(@"\\files.corp.example\netlogon\Logon Script.cmd", ["corp.example"], @"C:\Windows\System32"));

    [Fact]
    public async Task Runner_maps_drives_and_home_and_runs_script()
    {
        var store = new FakeUserLogonDataStore();
        var user = new FakeCurrentUser();
        store.Save(user.Sid, new UserLogonData
        {
            DriveMaps = [new DriveMapEntry("S:", @"\\files.corp.example\shared", null, true)],
            HomeDirectory = @"\\files.corp.example\home\jdoe",
            HomeDrive = "H:",
            LogonScript = @"\\files.corp.example\netlogon\logon.cmd",
            RealmDomains = ["corp.example"],
        });
        var drives = new FakeDriveMapper();
        var runner = new FakeProcessRunner();
        var code = await new UserLogonRunner(store, user, drives, runner, @"C:\Windows\System32").RunAsync(CancellationToken.None);
        Assert.Equal(0, code);
        Assert.Equal(["S:", "H:"], drives.Maps.Select(m => m.Letter));
        Assert.Single(runner.Calls);
    }

    [Fact]
    public async Task Runner_without_data_exits_immediately()
    {
        var code = await new UserLogonRunner(new FakeUserLogonDataStore(), new FakeCurrentUser(), new FakeDriveMapper(), new FakeProcessRunner(), "C:").RunAsync(CancellationToken.None);
        Assert.Equal(0, code);
    }

    [Fact]
    public void File_store_grants_read_to_the_user()
    {
        var dir = Path.Combine(Path.GetTempPath(), "fng-users-" + Guid.NewGuid().ToString("N"));
        try
        {
            var securer = new FakeDirectorySecurer();
            var store = new FileUserLogonDataStore(dir, securer);
            const string sid = "S-1-5-21-1-2-3-1001";
            store.Save(sid, new UserLogonData { HomeDrive = "H:" });
            Assert.Equal("H:", store.Load(sid)!.HomeDrive);
            Assert.Equal([sid], store.ListSids());
            Assert.Equal(sid, securer.Grants.Single().Sid);
            Assert.Throws<ArgumentException>(() => store.Save("..\\evil", new UserLogonData()));
            store.Delete(sid);
            Assert.Null(store.Load(sid));
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }
}

public class ToolArgumentTests
{
    [Fact]
    public async Task Secedit_configure_uses_a_fresh_database_and_utf16_inf()
    {
        var dir = Path.Combine(Path.GetTempPath(), "fng-secedit-" + Guid.NewGuid().ToString("N"));
        try
        {
            var runner = new FakeProcessRunner();
            var tool = new SeceditTool(runner, @"C:\Windows\System32\secedit.exe", dir);
            Directory.CreateDirectory(dir);
            File.WriteAllText(tool.DatabasePath, "stale");
            await tool.ConfigureAsync("[Unicode]\r\nUnicode=yes\r\n", CancellationToken.None);
            Assert.False(File.Exists(tool.DatabasePath));
            var args = runner.Calls.Single().Arguments.Select(a => a.Value).ToList();
            Assert.Equal(["/configure", "/db", tool.DatabasePath, "/cfg", Path.Combine(dir, "apply.inf"), "/areas", "SECURITYPOLICY", "USER_RIGHTS", "/quiet", "/log", Path.Combine(dir, "apply.log")], args);
            var bytes = File.ReadAllBytes(Path.Combine(dir, "apply.inf"));
            Assert.Equal(0xFF, bytes[0]);
            Assert.Equal(0xFE, bytes[1]);

            runner.Handlers["secedit.exe"] = spec =>
            {
                File.WriteAllBytes(spec.Arguments[2].Value, Policy.TextFiles.EncodeUtf16LeBom("[System Access]\r\nMinimumPasswordLength = 8\r\n"));
                return new ProcessResult(0, string.Empty, string.Empty);
            };
            var exported = await tool.ExportAsync(CancellationToken.None);
            Assert.Contains("MinimumPasswordLength = 8", exported, StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Fact]
    public async Task Auditpol_restores_in_the_backup_encoding()
    {
        var dir = Path.Combine(Path.GetTempPath(), "fng-audit-" + Guid.NewGuid().ToString("N"));
        try
        {
            var runner = new FakeProcessRunner();
            runner.Handlers["auditpol.exe"] = spec =>
            {
                if (spec.Arguments[0].Value == "/backup")
                {
                    File.WriteAllBytes(spec.Arguments[1].Value["/file:".Length..], Policy.TextFiles.EncodeUtf16LeBom(Policy.AuditCsv.Header + "\r\n"));
                }

                return new ProcessResult(0, string.Empty, string.Empty);
            };
            var tool = new AuditpolTool(runner, @"C:\Windows\System32\auditpol.exe", dir);
            var text = await tool.BackupAsync(CancellationToken.None);
            Assert.StartsWith("Machine Name", text, StringComparison.Ordinal);
            await tool.RestoreAsync(text, CancellationToken.None);
            var restore = runner.Calls[^1];
            Assert.Equal("/restore", restore.Arguments[0].Value);
            var written = File.ReadAllBytes(restore.Arguments[1].Value["/file:".Length..]);
            Assert.Equal(0xFF, written[0]);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Fact]
    public void Logon_task_xml_and_msiexec_arguments()
    {
        var xml = LogonTask.BuildXml(@"C:\Program Files\FreeIPA-ng\Agent\fng-agent.exe");
        var doc = System.Xml.Linq.XDocument.Parse(xml);
        var ns = doc.Root!.Name.Namespace;
        Assert.Equal("S-1-5-32-545", doc.Descendants(ns + "GroupId").Single().Value);
        Assert.Equal("LeastPrivilege", doc.Descendants(ns + "RunLevel").Single().Value);
        Assert.Equal("\"C:\\Program Files\\FreeIPA-ng\\Agent\\fng-agent.exe\"", doc.Descendants(ns + "Command").Single().Value);
        Assert.Equal("user-logon", doc.Descendants(ns + "Arguments").Single().Value);
        Assert.Single(doc.Descendants(ns + "LogonTrigger"));

        var spec = MsiexecTool.BuildSpec(@"C:\Windows\System32\msiexec.exe", @"C:\ProgramData\FreeIPA-ng\Agent\updates\a.msi", @"C:\x.log");
        Assert.True(spec.Detached);
        Assert.Equal(["/i", @"C:\ProgramData\FreeIPA-ng\Agent\updates\a.msi", "/qn", "/norestart", "/l*v", @"C:\x.log"], spec.Arguments.Select(a => a.Value));
    }

    [Fact]
    public async Task Schtasks_create_and_delete()
    {
        var dir = Path.Combine(Path.GetTempPath(), "fng-task-" + Guid.NewGuid().ToString("N"));
        try
        {
            var runner = new FakeProcessRunner();
            var tool = new SchtasksTool(runner, @"C:\Windows\System32\schtasks.exe", dir);
            await tool.CreateOrReplaceAsync(LogonTask.TaskPath, "<Task/>", CancellationToken.None);
            Assert.Equal(["/Create", "/TN", @"\FreeIPA-ng\UserLogon", "/XML", Path.Combine(dir, "logon-task.xml"), "/F"], runner.Calls[0].Arguments.Select(a => a.Value));
            await tool.DeleteAsync(LogonTask.TaskPath, CancellationToken.None);
            Assert.Equal(["/Delete", "/TN", @"\FreeIPA-ng\UserLogon", "/F"], runner.Calls[1].Arguments.Select(a => a.Value));
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }
}

public class RuntimeTests
{
    [Fact]
    public async Task Interval_is_jittered_within_ten_percent()
    {
        using var h = new AgentHarness();
        await h.EnrollToOperationalAsync();
        h.Jitter.Value = 0;
        Assert.Equal(TimeSpan.FromSeconds(810), h.Runtime.Interval(h.Store.LoadState()));
        h.Jitter.Value = 1;
        Assert.Equal(TimeSpan.FromSeconds(990), h.Runtime.Interval(h.Store.LoadState()));
    }

    [Fact]
    public async Task Held_lock_defers_the_cycle()
    {
        using var h = new AgentHarness();
        h.Lock.Held = true;
        Assert.Equal(TimeSpan.FromMinutes(1), await h.Runtime.RunCycleAsync(Runtime.CycleKind.Scheduled, CancellationToken.None));
    }

    [Fact]
    public async Task Logon_applies_user_policy_from_cache()
    {
        using var h = new AgentHarness();
        await h.EnrollToOperationalAsync();
        h.Server.Accounts["users"] = new JsonArray(new JsonObject
        {
            ["uid"] = "jdoe", ["local_name"] = "jdoe", ["principal"] = "jdoe@CORP.EXAMPLE", ["cn"] = "J", ["ipauniqueid"] = "u1", ["disabled"] = false,
        });
        var item = new JsonObject { ["id"] = "u", ["type"] = "registry", ["scope"] = "user", ["key"] = @"Software\Policies\X", ["name"] = "Y", ["action"] = "set", ["vtype"] = "REG_DWORD", ["data"] = 1 };
        h.Server.Policy["user_sets"] = new JsonObject { ["sha256:s"] = new JsonArray(new JsonObject { ["key"] = @"reg|user|software\policies\x|y", ["policy"] = "p", ["item"] = item }) };
        h.Server.Policy["user_map"] = new JsonObject { ["jdoe"] = "sha256:s" };
        await h.Checkin.RunAsync(new Checkin.CheckinOptions(), CancellationToken.None);
        var sid = h.Accounts.FindByName("jdoe")!.Sid;
        Assert.Null(h.Registry.Read(sid, @"Software\Policies\X", "Y"));
        h.Registry.LoadedHives.Add(sid);
        await h.Runtime.OnUserLogonAsync(sid, CancellationToken.None);
        Assert.Equal(RegistryValue.DWord(1), h.Registry.Read(sid, @"Software\Policies\X", "Y"));
    }
}
