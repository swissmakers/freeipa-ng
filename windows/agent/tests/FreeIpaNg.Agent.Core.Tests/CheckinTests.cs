using System.Text.Json.Nodes;
using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Checkin;
using FreeIpaNg.Agent.Core.Common;
using FreeIpaNg.Agent.Core.Events;
using FreeIpaNg.Agent.Core.State;
using FreeIpaNg.Agent.Core.Tests.Fakes;

namespace FreeIpaNg.Agent.Core.Tests;

public class CheckinTests
{
    private static JsonObject User(string uid, string uniqueId, string? localName = null, bool disabled = false)
        => new()
        {
            ["uid"] = uid,
            ["local_name"] = localName ?? uid,
            ["principal"] = uid + "@CORP.EXAMPLE",
            ["cn"] = uid.ToUpperInvariant(),
            ["ipauniqueid"] = uniqueId,
            ["disabled"] = disabled,
            ["home_dir"] = @"\\files.corp.example\home\" + uid,
            ["home_drive"] = "H:",
            ["logon_script"] = null,
            ["profile_path"] = null,
        };

    [Fact]
    public async Task Request_carries_version_report_and_have_digests()
    {
        using var h = new AgentHarness();
        await h.EnrollToOperationalAsync();
        var r = await h.Checkin.RunAsync(new CheckinOptions(), CancellationToken.None);
        Assert.Equal(CheckinStatus.Completed, r.Status);
        var req = h.Server.CheckinRequests[^1];
        Assert.Equal("1.0.0", (string?)req["agent_version"]);
        Assert.Equal("x64", (string?)req["arch"]);
        Assert.Equal("operational", (string?)req["state"]);
        var report = (JsonObject)req["report"]!;
        Assert.Equal(10800, (long)report["uptime_s"]!);
        Assert.NotNull(report["applied"]);
        Assert.NotNull(report["machine_password_last_set"]);
        var have = (JsonObject)req["have"]!;
        Assert.NotNull(have["realm"]);
        Assert.NotNull(have["policy"]);

        // The JSON-RPC envelope: Referer and Negotiate on every call; API version 2.258.
        var http = h.Http.Requests.Last(q => q.Uri.AbsolutePath == "/ipa/json");
        Assert.Equal($"https://{http.Uri.Host}/ipa", http.Headers["Referer"]);
        Assert.StartsWith("Negotiate ", http.Headers["Authorization"], StringComparison.Ordinal);
        Assert.Equal("application/json", http.ContentType);
    }

    [Fact]
    public async Task Unchanged_sections_are_not_reapplied()
    {
        using var h = new AgentHarness();
        await h.EnrollToOperationalAsync();
        var kdcOps = h.Ksetup.Log.Count;
        var r = await h.Checkin.RunAsync(new CheckinOptions(), CancellationToken.None);
        Assert.Equal(CheckinStatus.Completed, r.Status);
        Assert.True(r.Response!.Realm.Unchanged);
        Assert.True(r.Response.Policy.Unchanged);
        Assert.Equal(kdcOps, h.Ksetup.Log.Count);
    }

    [Fact]
    public async Task Accounts_are_provisioned_mapped_and_grouped()
    {
        using var h = new AgentHarness();
        await h.EnrollToOperationalAsync();
        h.Server.Accounts["users"] = new JsonArray(User("jdoe", "u-1"), User("averyveryverylonguid", "u-2", "averyveryver-abcdef"));
        h.Server.LocalGroups["groups"] = new JsonArray(new JsonObject
        {
            ["map"] = "rdp-users",
            ["sid"] = "S-1-5-32-555",
            ["name"] = null,
            ["authoritative"] = false,
            ["members"] = new JsonArray("jdoe"),
        });
        var r = await h.Checkin.RunAsync(new CheckinOptions(), CancellationToken.None);
        Assert.Equal(CheckinStatus.Completed, r.Status);

        var jdoe = h.Accounts.FindByName("jdoe")!;
        Assert.Equal("fng:managed:u-1", jdoe.Comment);
        Assert.Equal("jdoe", h.Ksetup.Mappings["jdoe@CORP.EXAMPLE"]);
        Assert.Equal("averyveryver-abcdef", h.Ksetup.Mappings["averyveryverylonguid@CORP.EXAMPLE"]);
        Assert.Contains(jdoe.Sid, h.Groups.Members["S-1-5-32-555"]);
        Assert.Contains(jdoe.Sid, h.Groups.Members[WellKnownSids.Users]);
        Assert.Equal("H:", h.LogonData.Data[jdoe.Sid].HomeDrive);
        Assert.True(h.Sink.Has(EventIds.AccountCreated));

        // The user leaves P(H): disabled at once, unmapped, removed from managed groups.
        h.Server.Accounts["users"] = new JsonArray(User("averyveryverylonguid", "u-2", "averyveryver-abcdef"));
        h.Server.LocalGroups["groups"] = new JsonArray();
        await h.Checkin.RunAsync(new CheckinOptions(), CancellationToken.None);
        Assert.True(h.Accounts.FindByName("jdoe")!.Disabled);
        Assert.False(h.Ksetup.Mappings.ContainsKey("jdoe@CORP.EXAMPLE"));
        Assert.DoesNotContain(jdoe.Sid, h.Groups.Members["S-1-5-32-555"]);
        Assert.DoesNotContain(jdoe.Sid, h.Groups.Members[WellKnownSids.Users]);
        Assert.False(h.LogonData.Data.ContainsKey(jdoe.Sid));

        // After the grace period the account is deleted (profile kept).
        h.Clock.Advance(TimeSpan.FromDays(31));
        h.Server.Accounts["grace_days"] = 30;
        h.Server.Accounts["users"] = new JsonArray(User("averyveryverylonguid", "u-2", "averyveryver-abcdef"), User("x", "u-3"));
        await h.Checkin.RunAsync(new CheckinOptions(), CancellationToken.None);
        Assert.Null(h.Accounts.FindByName("jdoe"));
        Assert.True(h.Sink.Has(EventIds.AccountDeleted));
    }

    [Fact]
    public async Task Failures_prevent_sending_the_digest_and_are_reported()
    {
        using var h = new AgentHarness();
        await h.EnrollToOperationalAsync();
        h.Accounts.Add("jdoe", FakeLocalAccounts.MachineSid + "-1900", null, "someone else's account", false);
        h.Server.Accounts["users"] = new JsonArray(User("jdoe", "u-1"));
        await h.Checkin.RunAsync(new CheckinOptions(), CancellationToken.None);
        var s = h.Store.LoadState();
        Assert.Null(s.Digests.Accounts);
        Assert.Contains(s.LastApply.Failures, f => f.Key == "acct|jdoe");
        Assert.True(h.Sink.Has(EventIds.AccountNameConflict));

        await h.Checkin.RunAsync(new CheckinOptions(), CancellationToken.None);
        var req = h.Server.CheckinRequests[^1];
        Assert.Null(req["have"]!["accounts"]);
        Assert.Contains(((JsonArray)req["report"]!["applied"]!["failures"]!).OfType<JsonObject>(), f => (string?)f["key"] == "acct|jdoe");
    }

    [Fact]
    public async Task Laps_two_phase_escrow_then_apply_then_report()
    {
        using var h = new AgentHarness();
        using var escrow = new TestEscrowKey();
        await h.EnrollToOperationalAsync();
        h.Server.LapsConfig = new JsonObject
        {
            ["enabled"] = true,
            ["account"] = null,
            ["max_age_days"] = 30,
            ["rotate_now"] = false,
            ["escrow_kid"] = escrow.Kid,
            ["escrow_key"] = escrow.PublicJwk.DeepClone(),
        };
        var before = h.Accounts.Passwords.GetValueOrDefault(FakeLocalAccounts.MachineSid + "-500");

        // Cycle: directive arrives → follow-up check-in sends the envelope → ack → local set.
        var r = await h.Checkin.RunAsync(new CheckinOptions(), CancellationToken.None);
        Assert.Equal(CheckinStatus.Completed, r.Status);
        Assert.Single(h.Server.LapsEnvelopes);
        var (header, plain) = TestJweDecryptor.Decrypt(h.Server.LapsEnvelopes[0], escrow.Key);
        Assert.Equal("laps", (string?)header["fng"]!["typ"]);
        Assert.Equal(AgentHarness.Fqdn, (string?)header["fng"]!["host"]);
        Assert.Equal(h.Server.HostUniqueId, (string?)header["fng"]!["huid"]);
        Assert.Equal("Administrator", (string?)header["fng"]!["acct"]);
        Assert.Equal(1, (long)header["fng"]!["seq"]!);
        var password = (string)JsonNode.Parse(plain)!["password"]!;
        Assert.Equal(password, h.Accounts.Passwords[FakeLocalAccounts.MachineSid + "-500"]);
        Assert.NotEqual(before, password);

        var s = h.Store.LoadState();
        Assert.Equal(1, s.Laps.AppliedSeq);
        Assert.Null(s.Laps.Pending);
        Assert.True(h.Sink.Has(EventIds.LapsRotated));
        Assert.DoesNotContain(h.StateStore.Documents.Values, d => d.Contains(password, StringComparison.Ordinal));
        Assert.DoesNotContain(password, h.Sink.AllText, StringComparison.Ordinal);

        // Next check-in reports applied_seq; no new rotation while not due.
        await h.Checkin.RunAsync(new CheckinOptions(), CancellationToken.None);
        Assert.Equal(1, h.Server.LapsAppliedSeqReported);
        Assert.Single(h.Server.LapsEnvelopes);

        // rotate_now (honoured only once the server has seen applied_seq) rotates again with seq 2.
        h.Server.LapsConfig["rotate_now"] = true;
        await h.Checkin.RunAsync(new CheckinOptions(), CancellationToken.None);
        Assert.Equal(2, h.Server.LapsEnvelopes.Count);
        Assert.Equal(2, h.Store.LoadState().Laps.AppliedSeq);
    }

    [Fact]
    public async Task Laps_pending_is_resent_until_acknowledged_and_never_applied_before()
    {
        using var h = new AgentHarness();
        using var escrow = new TestEscrowKey();
        await h.EnrollToOperationalAsync();
        h.Server.LapsConfig = new JsonObject { ["enabled"] = true, ["escrow_kid"] = escrow.Kid, ["escrow_key"] = escrow.PublicJwk.DeepClone(), ["max_age_days"] = 30 };
        await h.Checkin.RunAsync(new CheckinOptions { SkipRotation = true }, CancellationToken.None);
        var applied = h.Store.LoadState().Laps.AppliedSeq;
        Assert.Equal(1, applied);

        // Simulate "pending, not acked" after a crash: the same envelope is sent again (idempotent).
        var s = h.Store.LoadState();
        using (var pw = PasswordGenerator.LapsPassword())
        {
            s.Laps.Pending = new LapsPending
            {
                Seq = 5,
                Password = h.Protector.ProtectToBase64(pw),
                Envelope = Crypto.JweEncryptor.Encrypt(Crypto.EcPublicJwk.Parse(escrow.PublicJwk), escrow.Kid,
                    Crypto.EscrowHeaders.Laps(AgentHarness.Fqdn, h.Server.HostUniqueId, h.Clock.UtcNow, "Administrator", 5),
                    new JsonObject { ["acct"] = "Administrator", ["password"] = pw.Reveal() }),
                Account = "Administrator",
                Kid = escrow.Kid,
                Ts = h.Clock.UtcNow,
            };
        }

        var envelope = s.Laps.Pending.Envelope;
        h.Store.SaveState(s);
        await h.Checkin.RunAsync(new CheckinOptions { SkipRotation = true }, CancellationToken.None);
        Assert.Equal(envelope, (string?)h.Server.CheckinRequests.First(q => q["laps_envelope"] is not null && (string?)q["laps_envelope"] == envelope)["laps_envelope"]);
        Assert.Equal(5, h.Store.LoadState().Laps.AppliedSeq);
    }

    [Fact]
    public async Task Rejected_envelope_is_dropped_and_checkin_still_completes()
    {
        using var h = new AgentHarness();
        using var escrow = new TestEscrowKey();
        await h.EnrollToOperationalAsync();
        h.Server.LapsConfig = new JsonObject { ["enabled"] = true, ["escrow_kid"] = escrow.Kid, ["escrow_key"] = escrow.PublicJwk.DeepClone() };
        await h.Checkin.RunAsync(new CheckinOptions(), CancellationToken.None); // directive arrives, follow-up sends envelope
        h.Server.RejectNextEnvelope = true;
        var s = h.Store.LoadState();
        s.Laps.RotateRequested = true;
        h.Store.SaveState(s);
        var r = await h.Checkin.RunAsync(new CheckinOptions(), CancellationToken.None);
        Assert.Equal(CheckinStatus.Completed, r.Status);
        Assert.True(h.Sink.Has(EventIds.LapsEscrowFailed));
    }

    [Fact]
    public async Task Laps_set_failure_keeps_pending_for_retry()
    {
        using var h = new AgentHarness();
        using var escrow = new TestEscrowKey();
        await h.EnrollToOperationalAsync();
        h.Accounts.FailSetPassword = true;
        h.Server.LapsConfig = new JsonObject { ["enabled"] = true, ["escrow_kid"] = escrow.Kid, ["escrow_key"] = escrow.PublicJwk.DeepClone() };
        await h.Checkin.RunAsync(new CheckinOptions(), CancellationToken.None);
        var s = h.Store.LoadState();
        Assert.NotNull(s.Laps.Pending);
        Assert.True(s.Laps.Pending!.Acked);
        Assert.Equal(0, s.Laps.AppliedSeq);
        h.Accounts.FailSetPassword = false;
        await h.Checkin.RunAsync(new CheckinOptions(), CancellationToken.None);
        Assert.Equal(1, h.Store.LoadState().Laps.AppliedSeq);
        Assert.Single(h.Server.LapsEnvelopes);
    }

    [Fact]
    public async Task Named_laps_account_is_created_in_administrators()
    {
        using var h = new AgentHarness();
        using var escrow = new TestEscrowKey();
        await h.EnrollToOperationalAsync();
        h.Server.LapsConfig = new JsonObject { ["enabled"] = true, ["account"] = "fngadmin", ["escrow_kid"] = escrow.Kid, ["escrow_key"] = escrow.PublicJwk.DeepClone() };
        await h.Checkin.RunAsync(new CheckinOptions(), CancellationToken.None);
        var acct = h.Accounts.FindByName("fngadmin")!;
        Assert.Equal("fng:laps", acct.Comment);
        Assert.Contains(acct.Sid, h.Groups.Members[WellKnownSids.Administrators]);
        Assert.Equal(1, h.Store.LoadState().Laps.AppliedSeq);
    }

    [Fact]
    public async Task BitLocker_protectors_are_escrowed_once_per_kid()
    {
        using var h = new AgentHarness();
        using var escrow = new TestEscrowKey();
        await h.EnrollToOperationalAsync();
        h.BitLocker.Protectors.Add((@"\\?\Volume{5d1c8e9a-0b6f-4e27-9f31-2a4c6b8d0e1f}\", "C:", "{0e2d4c6b-8a9f-4b1d-a3c5-e7f90b1d3f5a}",
            "123456-234567-345678-456789-567890-678901-789012-890123"));
        h.Server.BitLockerConfig = new JsonObject { ["escrow"] = true, ["escrow_kid"] = escrow.Kid, ["escrow_key"] = escrow.PublicJwk.DeepClone() };
        await h.Checkin.RunAsync(new CheckinOptions(), CancellationToken.None); // receives directive
        await h.Checkin.RunAsync(new CheckinOptions(), CancellationToken.None); // sends envelope
        Assert.Single(h.Server.BitLockerEnvelopes);
        var (header, plain) = TestJweDecryptor.Decrypt(h.Server.BitLockerEnvelopes[0].Envelope, escrow.Key);
        Assert.Equal("{0E2D4C6B-8A9F-4B1D-A3C5-E7F90B1D3F5A}", (string?)header["fng"]!["pid"]);
        Assert.Equal("{5D1C8E9A-0B6F-4E27-9F31-2A4C6B8D0E1F}", (string?)header["fng"]!["vol"]);
        Assert.Contains("123456-234567", plain, StringComparison.Ordinal);
        Assert.DoesNotContain("123456-234567", h.Sink.AllText, StringComparison.Ordinal);

        var sent = h.Server.CheckinRequests.Count(q => q["bitlocker_envelopes"] is not null);
        await h.Checkin.RunAsync(new CheckinOptions(), CancellationToken.None);
        Assert.Equal(sent, h.Server.CheckinRequests.Count(q => q["bitlocker_envelopes"] is not null));
        Assert.True(h.Sink.Has(EventIds.BitLockerEscrowed));
    }

    [Fact]
    public async Task Server_failover_uses_the_next_server()
    {
        using var h = new AgentHarness();
        await h.EnrollToOperationalAsync();
        var last = h.Store.LoadState().LastCheckinServer!;
        h.Http.DownHosts.Add(last);
        var r = await h.Checkin.RunAsync(new CheckinOptions { SkipRotation = true }, CancellationToken.None);
        Assert.Equal(CheckinStatus.Completed, r.Status);
        Assert.NotEqual(last, r.Server);
        Assert.Equal(Auth.ServerSelection.MaxAttemptsPerServer - 1, h.Delay.Delays.Count);
    }

    [Fact]
    public async Task All_servers_down_reports_unreachable()
    {
        using var h = new AgentHarness();
        await h.EnrollToOperationalAsync();
        h.Http.DownHosts.UnionWith(h.Server.Servers);
        var r = await h.Checkin.RunAsync(new CheckinOptions { SkipRotation = true }, CancellationToken.None);
        Assert.Equal(CheckinStatus.ServerUnreachable, r.Status);
        Assert.True(h.Sink.Has(EventIds.ServerUnreachable));
    }

    [Fact]
    public async Task Revoked_keys_report_authentication_failure()
    {
        using var h = new AgentHarness();
        await h.EnrollToOperationalAsync();
        h.HostAuth.Invalidate();
        h.Kdc.Passwords["host/" + AgentHarness.Fqdn + "@CORP.EXAMPLE"] = "disabled";
        var r = await h.Checkin.RunAsync(new CheckinOptions { SkipRotation = true }, CancellationToken.None);
        Assert.Equal(CheckinStatus.AuthenticationFailed, r.Status);
        Assert.True(h.Sink.Has(EventIds.AuthenticationFailed));
    }

    [Fact]
    public async Task Clock_skew_raises_event_and_resyncs_when_ntp_is_configured()
    {
        using var h = new AgentHarness();
        await h.EnrollToOperationalAsync();
        var s = h.Store.LoadState();
        s.Realm!["ntp"] = new JsonArray("ntp1.corp.example");
        h.Store.SaveState(s);
        h.Server.ServerTime = h.Clock.UtcNow.AddMinutes(10);
        await h.Checkin.RunAsync(new CheckinOptions { SkipRotation = true }, CancellationToken.None);
        Assert.True(h.Sink.Has(EventIds.ClockSkew));
        Assert.Contains(h.Processes.Calls, c => c.FileName.EndsWith("w32tm.exe", StringComparison.Ordinal) && c.Arguments[0].Value == "/resync");
    }

    [Fact]
    public async Task Actions_resync_rotate_and_unjoin_are_handled_and_reported()
    {
        using var h = new AgentHarness();
        await h.EnrollToOperationalAsync();
        h.Server.Actions.Add("resync");
        h.Clock.Advance(TimeSpan.FromHours(1));
        await h.Checkin.RunAsync(new CheckinOptions(), CancellationToken.None);
        var follow = h.Server.CheckinRequests[^1];
        Assert.Empty((JsonObject)follow["have"]!);
        Assert.Contains("resync", ((JsonArray)follow["report"]!["applied"]!["actions"]!).Select(a => (string?)a));
        Assert.Empty(h.Server.Actions);

        h.Server.Actions.Add("rotate-password");
        var pw = h.CurrentMachinePassword();
        await h.Checkin.RunAsync(new CheckinOptions(), CancellationToken.None);
        Assert.NotEqual(pw, h.CurrentMachinePassword());

        h.Server.Actions.Add("unjoin");
        var delay = await h.Runtime.RunCycleAsync(Runtime.CycleKind.Scheduled, CancellationToken.None);
        Assert.Equal(EnrollmentState.Unjoined, h.Store.LoadState().Enrollment.State);
        Assert.True(delay > TimeSpan.Zero);
    }

    [Fact]
    public async Task Server_without_the_win_api_is_skipped()
    {
        using var h = new AgentHarness();
        await h.EnrollToOperationalAsync();
        var last = h.Store.LoadState().LastCheckinServer!;
        var inner = h.Http.Handler!;
        h.Http.Handler = r => r.Uri.Host == last && r.Uri.AbsolutePath == "/ipa/json"
            ? Http.Json(new JsonObject { ["error"] = new JsonObject { ["code"] = 905, ["name"] = "CommandError", ["message"] = "unknown command 'wincheckin'" } })
            : inner(r);
        var r = await h.Checkin.RunAsync(new CheckinOptions { SkipRotation = true }, CancellationToken.None);
        Assert.Equal(CheckinStatus.Completed, r.Status);
        Assert.NotEqual(last, r.Server);
    }

    [Fact]
    public async Task Malformed_response_keeps_the_applied_state()
    {
        using var h = new AgentHarness();
        await h.EnrollToOperationalAsync();
        var before = h.Store.LoadState().Digests.Policy;
        var inner = h.Http.Handler!;
        h.Http.Handler = r =>
        {
            var resp = inner(r);
            if (r.Uri.AbsolutePath != "/ipa/json")
            {
                return resp;
            }

            var env = JsonAccess.ParseObject(resp.Body);
            env["result"]!["result"]!["realm"] = new JsonObject { ["realm"] = "EVIL.EXAMPLE", ["domain"] = "evil.example", ["digest"] = "sha256:x" };
            return Http.Json(env);
        };
        var r = await h.Checkin.RunAsync(new CheckinOptions { SkipRotation = true, ForceResync = true }, CancellationToken.None);
        Assert.Equal(CheckinStatus.Failed, r.Status);
        Assert.Equal(before, h.Store.LoadState().Digests.Policy);
        Assert.Equal("CORP.EXAMPLE", h.Ksetup.DefaultRealm);
    }

    [Fact]
    public void Report_is_bounded_to_32_KiB()
    {
        var state = new AgentState();
        for (var i = 0; i < 100; i++)
        {
            state.LastApply.Failures.Add(new ApplyFailure("reg|machine|" + new string('k', 500), "id" + i, new string('e', 600)));
        }

        var report = CheckinReport.Build(state, new AgentLedger(), new FakeSystemInfo(), new FakeClock());
        Assert.True(CanonicalJson.Serialize(report).Length <= CheckinService.MaxReportBytes);
        Assert.True(((JsonArray)report["applied"]!["failures"]!).Count > 0);
    }

    [Fact]
    public void Trust_anchor_update_keeps_the_pinned_ca()
    {
        var ca1 = TestPki.CreateCa("CA 1");
        var ca2 = TestPki.CreateCa("CA 2");
        var leaf = TestPki.CreateLeaf(ca1, "ipa1.corp.example");
        var state = new AgentState { CaBundlePem = TestPki.Pem(ca1) };
        CheckinService.UpdateTrustAnchors(state, TestPki.Pem(ca2, leaf));
        var anchors = Transport.CaBundle.ParsePem(state.CaBundlePem!);
        Assert.Equal(2, anchors.Count);
        Assert.Contains(anchors, a => a.Subject == "CN=CA 1");
        Assert.DoesNotContain(anchors, a => a.Subject == "CN=ipa1.corp.example");
    }
}
