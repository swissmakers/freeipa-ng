using System.Text.Json.Nodes;
using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Common;
using FreeIpaNg.Agent.Core.Enrollment;
using FreeIpaNg.Agent.Core.Events;
using FreeIpaNg.Agent.Core.State;
using FreeIpaNg.Agent.Core.Tests.Fakes;

namespace FreeIpaNg.Agent.Core.Tests;

public class EnrollmentStateMachineTests
{
    [Fact]
    public async Task Token_enrollment_runs_to_reboot_pending_then_operational()
    {
        using var h = new AgentHarness();
        var r = await h.EnrollWithTokenAsync();
        Assert.Equal(EnrollmentState.RebootPending, r.State);
        Assert.True(r.Waiting);

        var s = h.Store.LoadState();
        Assert.Equal(AgentHarness.Fqdn, s.Identity!.Fqdn);
        Assert.Equal("CORP.EXAMPLE", s.Identity.Realm);
        Assert.Equal(h.Server.HostUniqueId, s.Identity.HostUniqueId);
        Assert.Null(s.Enrollment.Credential);
        Assert.NotNull(s.MachinePassword);
        Assert.StartsWith("RkFLRURQQVBJ", s.MachinePassword, StringComparison.Ordinal); // "FAKEDPAPI" marker: never plaintext
        Assert.Equal(120, h.CurrentMachinePassword().Length);

        // Realm configured through ksetup, including the computer password, no wildcard mapping.
        Assert.Equal("CORP.EXAMPLE", h.Ksetup.DefaultRealm);
        Assert.Equal(["ipa1.corp.example", "ipa2.corp.example"], h.Ksetup.Realms["CORP.EXAMPLE"].Kdc);
        Assert.Equal(h.CurrentMachinePassword(), h.Ksetup.ComputerPassword);
        Assert.Contains(".corp.example", h.Ksetup.HostToRealm.Keys);
        Assert.DoesNotContain(h.Ksetup.Log, l => l.Contains("mapuser * ", StringComparison.Ordinal));
        Assert.Equal(["AES256-CTS-HMAC-SHA1-96", "AES128-CTS-HMAC-SHA1-96"], h.Ksetup.Enctypes!.Select(Realm.KsetupTool.KsetupEncTypeName));

        // First sync ran as "enrolling".
        Assert.Equal("enrolling", (string?)h.Server.CheckinRequests[^1]["state"]);
        Assert.True(h.Sink.Has(EventIds.Joined));
        Assert.True(h.Sink.Has(EventIds.RebootRequired));
        Assert.Empty(h.Reboot.Requests); // defer

        // Still waiting while the boot id is unchanged.
        Assert.Equal(EnrollmentState.RebootPending, (await h.Enrollment.RunAsync(null, CancellationToken.None)).State);

        h.System.BootId = "boot-2";
        var v = await h.Enrollment.RunAsync(null, CancellationToken.None);
        Assert.Equal(EnrollmentState.Operational, v.State);
        Assert.Equal("operational", (string?)h.Server.CheckinRequests[^1]["state"]);
        Assert.True(h.Sink.Has(EventIds.Operational));
        Assert.DoesNotContain(h.Sink.Events, e => e.Message.Contains(h.CurrentMachinePassword(), StringComparison.Ordinal));
    }

    [Fact]
    public async Task Pin_mismatch_fails_in_trust()
    {
        using var h = new AgentHarness();
        var token = TestTokens.Make("ipa1.corp.example", "*", ["corp.example"], new string('0', 64));
        h.Server.Tokens[token] = (1, "ipa1.corp.example");
        using var req = new EnrollmentRequest { Server = "ipa1.corp.example", Kind = CredentialKind.Token, Credential = new SecretString(token) };
        h.Enrollment.Begin(req);
        var r = await h.Enrollment.RunAsync(req, CancellationToken.None);
        Assert.Equal(EnrollmentState.Failed, r.State);
        var s = h.Store.LoadState();
        Assert.Equal(EnrollmentState.Trust, s.Enrollment.FailedStep);
        Assert.Equal("ca-pin-mismatch", s.Enrollment.FailedCode);
        Assert.True(h.Sink.Has(EventIds.CaPinMismatch));
        Assert.Equal(0, h.Server.JoinCalls);
    }

    [Fact]
    public async Task Explicit_pin_and_token_pin_must_agree()
    {
        using var h = new AgentHarness();
        var token = TestTokens.Make("ipa1.corp.example", "*", ["corp.example"], h.Server.CaPin);
        using var req = new EnrollmentRequest
        {
            Server = "ipa1.corp.example",
            Kind = CredentialKind.Token,
            Credential = new SecretString(token),
            CaPin = new string('1', 64),
        };
        h.Enrollment.Begin(req);
        var r = await h.Enrollment.RunAsync(req, CancellationToken.None);
        Assert.Equal(EnrollmentState.Failed, r.State);
        Assert.Equal("ca-pin", h.Store.LoadState().Enrollment.FailedCode);
    }

    [Theory]
    [InlineData("Core", false, false, "WS042", "ws042", "home-edition")]
    [InlineData("Enterprise", true, false, "WS042", "ws042", "ad-joined")]
    [InlineData("Enterprise", false, true, "WS042", "ws042", "entra-joined")]
    [InlineData("Enterprise", false, false, "WS042X", "ws042", "netbios-mismatch")]
    public async Task Prechecks_refuse_unsupported_machines(string edition, bool ad, bool entra, string netbios, string host, string code)
    {
        using var h = new AgentHarness();
        h.System.Facts = h.System.Facts with { EditionId = edition, IsAdJoined = ad, IsEntraJoined = entra, NetBiosName = netbios, DnsHostName = host };
        var r = await h.EnrollWithTokenAsync();
        Assert.Equal(EnrollmentState.Failed, r.State);
        Assert.Equal(code, h.Store.LoadState().Enrollment.FailedCode);
        Assert.True(h.Sink.Has(EventIds.PreCheckFailed));
    }

    [Fact]
    public async Task Clock_skew_over_120s_fails()
    {
        using var h = new AgentHarness();
        h.Http.Unvalidated = uri => new Transport.HttpResponseData(200,
            new Dictionary<string, string> { ["Date"] = h.Clock.UtcNow.AddMinutes(5).ToString("r", System.Globalization.CultureInfo.InvariantCulture) },
            System.Text.Encoding.UTF8.GetBytes(TestPki.Pem(h.Server.Ca)));
        var r = await h.EnrollWithTokenAsync();
        Assert.Equal(EnrollmentState.Failed, r.State);
        Assert.Equal("clock-skew", h.Store.LoadState().Enrollment.FailedCode);
    }

    [Fact]
    public async Task Wrong_server_redirects_to_token_home()
    {
        using var h = new AgentHarness();
        var token = TestTokens.Make("ipa2.corp.example", "*", ["corp.example"], h.Server.CaPin);
        h.Server.Tokens[token] = (1, "ipa2.corp.example");
        using var req = new EnrollmentRequest { Server = "ipa1.corp.example", Kind = CredentialKind.Token, Credential = new SecretString(token) };
        h.Enrollment.Begin(req);
        var r = await h.Enrollment.RunAsync(req, CancellationToken.None);
        Assert.Equal(EnrollmentState.RebootPending, r.State);
        Assert.True(h.Sink.Has(EventIds.TokenRedirected));
        Assert.Equal("ipa2.corp.example", h.Store.LoadState().Identity!.EnrollmentServer);
    }

    [Fact]
    public async Task Consumed_token_fails_with_credential_consumed()
    {
        using var h = new AgentHarness();
        var token = TestTokens.Make("ipa1.corp.example", "*", ["corp.example"], h.Server.CaPin);
        h.Server.Tokens[token] = (0, "ipa1.corp.example");
        using var req = new EnrollmentRequest { Server = "ipa1.corp.example", Kind = CredentialKind.Token, Credential = new SecretString(token) };
        h.Enrollment.Begin(req);
        var r = await h.Enrollment.RunAsync(req, CancellationToken.None);
        Assert.Equal(EnrollmentState.Failed, r.State);
        var s = h.Store.LoadState();
        Assert.Equal("credential-consumed", s.Enrollment.FailedCode);
        Assert.Null(s.MachinePassword);
    }

    [Fact]
    public async Task Lost_join_response_recovers_by_probing_the_persisted_password()
    {
        using var h = new AgentHarness();
        h.Server.LoseNextJoinResponse = true;
        var token = TestTokens.Make("ipa1.corp.example", "*", ["corp.example"], h.Server.CaPin);
        h.Server.Tokens[token] = (1, "ipa1.corp.example");
        using var req = new EnrollmentRequest { Server = "ipa1.corp.example", Kind = CredentialKind.Token, Credential = new SecretString(token) };
        h.Enrollment.Begin(req);
        var r = await h.Enrollment.RunAsync(req, CancellationToken.None);
        Assert.Equal(EnrollmentState.Joining, r.State);
        Assert.True(r.Waiting);
        var pw = h.CurrentMachinePassword();

        // Next attempt: the AS probe with the persisted password succeeds; the realm comes from wincheckin.
        h.Clock.Advance(TimeSpan.FromHours(1));
        var r2 = await h.Enrollment.RunAsync(req, CancellationToken.None);
        Assert.Equal(EnrollmentState.RebootPending, r2.State);
        Assert.Equal(1, h.Server.JoinCalls);
        Assert.Equal(pw, h.CurrentMachinePassword());
        Assert.NotNull(h.Store.LoadState().Realm);
    }

    [Fact]
    public async Task Otp_enrollment_rejoins_when_the_probe_fails_and_the_otp_is_reusable()
    {
        using var h = new AgentHarness();
        h.Server.Otps[AgentHarness.Fqdn] = "otp-123456";
        using var req = new EnrollmentRequest
        {
            Server = "ipa1.corp.example",
            Kind = CredentialKind.Otp,
            Credential = new SecretString("otp-123456"),
            CaPin = h.Server.CaPin,
        };
        h.Enrollment.Begin(req);

        // Simulate a crash right after the password was persisted and the request was sent but not processed.
        var s = h.Store.LoadState();
        s.Enrollment.State = EnrollmentState.Joining;
        s.Enrollment.JoinAttempted = true;
        s.Enrollment.Fqdn = AgentHarness.Fqdn;
        s.Enrollment.NetBiosName = "WS042";
        s.Enrollment.Domain = "corp.example";
        s.Enrollment.RealmHint = "CORP.EXAMPLE";
        s.CaBundlePem = TestPki.Pem(h.Server.Ca);
        using (var pw = PasswordGenerator.MachinePassword())
        {
            s.MachinePassword = h.Protector.ProtectToBase64(pw);
        }

        h.Store.SaveState(s);
        var r = await h.Enrollment.RunAsync(req, CancellationToken.None);
        Assert.Equal(EnrollmentState.RebootPending, r.State);
        Assert.Equal(1, h.Server.JoinCalls);
    }

    [Fact]
    public async Task Admin_enrollment_uses_the_admin_ticket_on_ipa_json()
    {
        using var h = new AgentHarness();
        h.Kdc.Passwords["admin@CORP.EXAMPLE"] = "admin-password";
        using var req = new EnrollmentRequest
        {
            Server = "ipa1.corp.example",
            Kind = CredentialKind.Admin,
            AdminPrincipal = "admin@CORP.EXAMPLE",
            AdminPassword = new SecretString("admin-password"),
            CaPin = h.Server.CaPin,
        };
        h.Enrollment.Begin(req);
        var r = await h.Enrollment.RunAsync(req, CancellationToken.None);
        Assert.Equal(EnrollmentState.RebootPending, r.State);
        Assert.Contains(h.Http.Requests, q => q.Uri.AbsolutePath == "/ipa/json" && q.Headers["Authorization"].StartsWith("Negotiate ", StringComparison.Ordinal));
        Assert.Equal("admin", h.Store.LoadState().Identity!.EnrolledVia);
        Assert.DoesNotContain(h.StateStore.Documents.Values, d => d.Contains("admin-password", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Server_generated_password_is_stored_protected()
    {
        using var h = new AgentHarness();
        var token = TestTokens.Make("ipa1.corp.example", AgentHarness.Fqdn, [], h.Server.CaPin);
        h.Server.Tokens[token] = (1, "ipa1.corp.example");
        using var req = new EnrollmentRequest
        {
            Server = "ipa1.corp.example",
            Kind = CredentialKind.Token,
            Credential = new SecretString(token),
            ServerGeneratedPassword = true,
        };
        h.Enrollment.Begin(req);
        var r = await h.Enrollment.RunAsync(req, CancellationToken.None);
        Assert.Equal(EnrollmentState.RebootPending, r.State);
        Assert.Equal(new string('G', 120), h.CurrentMachinePassword());
        Assert.DoesNotContain(h.StateStore.Documents.Values, d => d.Contains(new string('G', 120), StringComparison.Ordinal));
        Assert.Null(JsonAccess.OptString(h.Store.LoadState().Realm!, "machine_password"));
    }

    [Fact]
    public async Task Exact_subject_token_refuses_another_fqdn()
    {
        using var h = new AgentHarness();
        var token = TestTokens.Make("ipa1.corp.example", "other.corp.example", [], h.Server.CaPin);
        using var req = new EnrollmentRequest { Server = "ipa1.corp.example", Kind = CredentialKind.Token, Credential = new SecretString(token) };
        h.Enrollment.Begin(req);
        var r = await h.Enrollment.RunAsync(req, CancellationToken.None);
        Assert.Equal(EnrollmentState.Failed, r.State);
        Assert.Equal("token-subject", h.Store.LoadState().Enrollment.FailedCode);
    }

    [Fact]
    public async Task Suffix_change_sets_identity_and_reboot()
    {
        using var h = new AgentHarness();
        h.System.Facts = h.System.Facts with { PrimaryDnsSuffix = string.Empty };
        var r = await h.EnrollWithTokenAsync();
        Assert.Equal(EnrollmentState.RebootPending, r.State);
        Assert.Equal("corp.example", h.Identity.Suffix);
        Assert.True(h.Store.LoadState().Enrollment.RebootRequired);
    }

    [Fact]
    public async Task Auto_reboot_policy_requests_a_reboot_with_warning()
    {
        using var h = new AgentHarness();
        var token = TestTokens.Make("ipa1.corp.example", "*", ["corp.example"], h.Server.CaPin);
        h.Server.Tokens[token] = (1, "ipa1.corp.example");
        using var req = new EnrollmentRequest { Server = "ipa1.corp.example", Kind = CredentialKind.Token, Credential = new SecretString(token), Reboot = RebootPolicy.Auto };
        h.Enrollment.Begin(req);
        await h.Enrollment.RunAsync(req, CancellationToken.None);
        Assert.Equal([TimeSpan.FromMinutes(10)], h.Reboot.Requests);
    }

    [Fact]
    public async Task Definitive_auth_failure_after_reboot_rolls_back()
    {
        using var h = new AgentHarness();
        await h.EnrollWithTokenAsync();
        h.Kdc.Passwords["host/" + AgentHarness.Fqdn + "@CORP.EXAMPLE"] = "server-side-rekeyed";
        h.System.BootId = "boot-2";
        var r = await h.Enrollment.RunAsync(null, CancellationToken.None);
        Assert.Equal(EnrollmentState.New, r.State);
        Assert.True(h.Sink.Has(EventIds.RolledBack));
        Assert.Null(h.Ksetup.DefaultRealm);
        Assert.Null(h.Store.LoadState().MachinePassword);
    }

    [Fact]
    public async Task Bootstrap_values_are_moved_into_protected_state_and_deleted()
    {
        using var h = new AgentHarness();
        var token = TestTokens.Make("ipa1.corp.example", "*", ["corp.example"], h.Server.CaPin);
        h.Server.Tokens[token] = (1, "ipa1.corp.example");
        h.Bootstrap.Settings = new BootstrapSettings { EnrollUrl = "https://ipa1.corp.example", EnrollToken = new SecretString(token), RebootPolicy = "defer" };
        var delay = await h.Runtime.RunCycleAsync(Runtime.CycleKind.Scheduled, CancellationToken.None);
        Assert.True(h.Bootstrap.Deleted);
        Assert.Equal(EnrollmentState.RebootPending, h.Store.LoadState().Enrollment.State);
        Assert.True(delay > TimeSpan.Zero);
        Assert.DoesNotContain(h.StateStore.Documents.Values, d => d.Contains(token, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Begin_refuses_when_already_enrolled()
    {
        using var h = new AgentHarness();
        await h.EnrollToOperationalAsync();
        using var req = new EnrollmentRequest { Server = "ipa1.corp.example", Kind = CredentialKind.Otp, Credential = new SecretString("x") };
        Assert.Throws<InvalidOperationException>(() => h.Enrollment.Begin(req));
    }

    [Fact]
    public void Server_url_normalization()
    {
        Assert.Equal("ipa1.corp.example", PreChecks.NormalizeServer("https://IPA1.corp.example/ipa"));
        Assert.Equal("ipa1.corp.example", PreChecks.NormalizeServer("ipa1.corp.example"));
        Assert.Throws<ArgumentException>(() => PreChecks.NormalizeServer("http://ipa1.corp.example"));
        Assert.Throws<ArgumentException>(() => PreChecks.NormalizeServer("https://ipa1.corp.example:8443"));
        Assert.Throws<ArgumentException>(() => PreChecks.NormalizeServer("bad host"));
    }

    [Theory]
    [InlineData("WS042", true)]
    [InlineData("A", true)]
    [InlineData("123", false)]
    [InlineData("-WS", false)]
    [InlineData("WS-", false)]
    [InlineData("ABCDEFGHIJKLMNOP", false)]
    [InlineData("ws042", false)]
    public void NetBios_rule(string name, bool valid) => Assert.Equal(valid, PreChecks.IsValidNetBiosName(name));

    [Fact]
    public void Token_claims_and_domain_resolution()
    {
        var t = TestTokens.Make("ipa1.corp.example", "*", ["corp.example", "lab.example"], new string('a', 64));
        var c = Protocol.EnrollmentTokenClaims.Decode(t);
        Assert.Equal("ipa1.corp.example", c.Server);
        Assert.Null(c.ResolveDomain(null));
        Assert.Equal("lab.example", c.ResolveDomain("lab.example"));
        Assert.True(c.AllowsFqdn("ws1.lab.example"));
        Assert.False(c.AllowsFqdn("a.ws1.lab.example"));
        Assert.False(c.AllowsFqdn("ws1.evil.example"));
        Assert.Throws<FormatException>(() => Protocol.EnrollmentTokenClaims.Decode("abc.def"));
        var bad = Base64Url.Encode("{\"alg\":\"none\",\"typ\":\"fng-enroll+jwt\"}"u8) + "." + t.Split('.')[1] + ".x";
        Assert.Throws<FormatException>(() => Protocol.EnrollmentTokenClaims.Decode(bad));
    }

    [Fact]
    public async Task Failed_enrollment_resumes_from_the_recorded_step_via_cli()
    {
        using var h = new AgentHarness();
        h.Ksetup.FailNext = false;
        var r = await h.EnrollWithTokenAsync();
        Assert.Equal(EnrollmentState.RebootPending, r.State);

        // Force a failure in RealmConfig and resume with "fng-agent enroll" (no credential needed after Joined).
        var s = h.Store.LoadState();
        s.Enrollment.State = EnrollmentState.Failed;
        s.Enrollment.FailedStep = EnrollmentState.RealmConfig;
        s.Enrollment.FailedCode = "ksetup";
        h.Store.SaveState(s);
        var code = await h.Cli.RunAsync(Cli.CliParser.Parse(["enroll"]), CancellationToken.None);
        Assert.Equal(0, code);
        Assert.Equal(EnrollmentState.RebootPending, h.Store.LoadState().Enrollment.State);
    }

    [Fact]
    public void Realm_section_refuses_non_aes_sha1_enctypes()
    {
        var o = new JsonObject
        {
            ["realm"] = "CORP.EXAMPLE",
            ["domain"] = "corp.example",
            ["enctypes"] = new JsonArray("rc4-hmac"),
        };
        Assert.Throws<ProtocolException>(() => Protocol.RealmSection.Parse(o));
    }
}
