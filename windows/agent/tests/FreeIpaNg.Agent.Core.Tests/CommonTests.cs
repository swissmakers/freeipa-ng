using System.Text.Json;
using System.Text.Json.Nodes;
using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Cli;
using FreeIpaNg.Agent.Core.Common;
using FreeIpaNg.Agent.Core.Events;
using FreeIpaNg.Agent.Core.State;
using FreeIpaNg.Agent.Core.Tests.Fakes;

namespace FreeIpaNg.Agent.Core.Tests;

public class SecretAndRedactionTests
{
    [Fact]
    public void SecretString_redacts_and_refuses_serialization()
    {
        using var s = new SecretString("hunter2-hunter2");
        Assert.Equal("***", s.ToString());
        Assert.Equal("***", $"{s}");
        Assert.Throws<NotSupportedException>(() => JsonSerializer.Serialize(s));
        Assert.Throws<NotSupportedException>(() => JsonSerializer.Serialize(new { Password = s }));
        Assert.Equal("hunter2-hunter2", s.Reveal());
    }

    [Fact]
    public void SecretString_dispose_zeroes_and_blocks_access()
    {
        var s = new SecretString("abc");
        s.Dispose();
        Assert.Throws<ObjectDisposedException>(() => s.Reveal());
        s.Dispose();
    }

    [Fact]
    public void SecretString_equality_is_by_value()
    {
        using var a = new SecretString("x1");
        using var b = new SecretString("x1");
        using var c = new SecretString("x2");
        Assert.True(a.Equals(b));
        Assert.False(a.Equals(c));
    }

    [Fact]
    public void Process_arguments_are_redacted()
    {
        using var pw = new SecretString("TopSecret");
        var spec = new ProcessSpec(@"C:\Windows\System32\ksetup.exe", ["/setcomputerpassword", ProcessArgument.Secret(pw)], TimeSpan.FromSeconds(1));
        Assert.Equal(@"C:\Windows\System32\ksetup.exe /setcomputerpassword ***", spec.ToRedactedCommandLine());
        Assert.DoesNotContain("TopSecret", spec.Arguments[1].ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("token eyJhbGciOiJFUzI1NiIsInR5cCI6ImZuZyJ9.eyJzcnYiOiJ4In0.c2ln done", "token *** done")]
    [InlineData("recovery 123456-234567-345678-456789-567890-678901-789012-890123", "recovery ***")]
    [InlineData("ksetup /setcomputerpassword abcdef", "ksetup /setcomputerpassword ***")]
    [InlineData("{\"password\":\"x1y2\"}", "{\"password\":\"***\"}")]
    [InlineData("Authorization: Negotiate YIIBhgYGKwYBBQUCoIIBejCC", "Authorization: Negotiate ***")]
    public void Redactor_scrubs_secret_shapes(string input, string expected) => Assert.Equal(expected, Redactor.Scrub(input));

    [Fact]
    public void Redactor_keeps_digests_and_identifiers()
    {
        var digest = "sha256:" + new string('a', 64);
        Assert.Equal($"policy applied digest={digest}", Redactor.Scrub($"policy applied digest={digest}"));
        Assert.Equal("joined fqdn=ws042.corp.example kvno=2", Redactor.Scrub("joined fqdn=ws042.corp.example kvno=2"));
    }

    [Fact]
    public void Event_writer_applies_redaction()
    {
        var sink = new FakeEventSink();
        new AgentEventWriter(sink).Info(EventIds.Joined, "machine_password=" + new string('Q', 120));
        Assert.DoesNotContain(new string('Q', 120), sink.AllText, StringComparison.Ordinal);
    }

    [Fact]
    public void Redacted_state_has_no_secret_fields()
    {
        var protector = new FakeSecretProtector();
        using var pw = new SecretString("machine-pw");
        var state = new AgentState
        {
            MachinePassword = protector.ProtectToBase64(pw),
            Rotation = new RotationRecord { Phase = RotationPhase.Pending, PendingPassword = protector.ProtectToBase64(pw) },
            Enrollment = new EnrollmentRecord { Credential = protector.ProtectToBase64(pw) },
            Laps = new LapsRecord { Pending = new LapsPending { Password = "blob", Envelope = "eyJ...", Account = "a", Kid = "k" } },
        };
        var json = CliApp.RedactState(state).ToJsonString();
        Assert.DoesNotContain(state.MachinePassword, json, StringComparison.Ordinal);
        Assert.DoesNotContain("blob", json, StringComparison.Ordinal);
        Assert.DoesNotContain("eyJ...", json, StringComparison.Ordinal);
        Assert.Contains("\"machine_password\":\"***\"", json, StringComparison.Ordinal);
    }
}

public class PasswordGeneratorTests
{
    [Fact]
    public void Machine_password_is_120_alphanumerics()
    {
        using var p = PasswordGenerator.MachinePassword();
        Assert.Equal(120, p.Length);
        Assert.All(p.Reveal(), c => Assert.True(char.IsAsciiLetterOrDigit(c)));
        Assert.True(PasswordGenerator.IsValidMachinePassword(p.AsSpan()));
    }

    [Fact]
    public void Laps_password_meets_the_rules()
    {
        for (var i = 0; i < 200; i++)
        {
            using var p = PasswordGenerator.LapsPassword();
            var s = p.Reveal();
            Assert.Equal(24, s.Length);
            Assert.All(s, c => Assert.Contains(c, PasswordGenerator.LapsAlphabet));
            Assert.Contains(s, char.IsAsciiLetterUpper);
            Assert.Contains(s, char.IsAsciiLetterLower);
            Assert.Contains(s, char.IsAsciiDigit);
            Assert.DoesNotContain(s, c => c is 'I' or 'O' or 'l' or '0' or '1');
        }
    }

    [Fact]
    public void Passwords_are_not_repeated()
    {
        var set = new HashSet<string>();
        for (var i = 0; i < 100; i++)
        {
            using var p = PasswordGenerator.MachinePassword();
            Assert.True(set.Add(p.Reveal()));
        }
    }

    [Theory]
    [InlineData(63, false)]
    [InlineData(64, true)]
    [InlineData(256, true)]
    [InlineData(257, false)]
    public void Machine_password_length_rule(int len, bool ok) => Assert.Equal(ok, PasswordGenerator.IsValidMachinePassword(new string('a', len)));
}

public class StateStoreTests
{
    [Fact]
    public void Save_is_atomic_and_keeps_a_backup()
    {
        var dir = Path.Combine(Path.GetTempPath(), "fng-store-" + Guid.NewGuid().ToString("N"));
        try
        {
            var store = new FileStateStore(dir);
            store.Save("state", new AgentState { LastCheckinServer = "a" });
            store.Save("state", new AgentState { LastCheckinServer = "b" });
            Assert.True(File.Exists(Path.Combine(dir, "state.json")));
            Assert.True(File.Exists(Path.Combine(dir, "state.json.bak")));
            Assert.False(File.Exists(Path.Combine(dir, "state.json.tmp")));
            Assert.Equal("b", store.Load<AgentState>("state")!.LastCheckinServer);

            // A corrupt document falls back to the backup.
            File.WriteAllText(Path.Combine(dir, "state.json"), "{ not json");
            Assert.Equal("a", store.Load<AgentState>("state")!.LastCheckinServer);

            Assert.Throws<ArgumentException>(() => store.Save("../evil", new AgentState()));
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Fact]
    public void Enums_are_strings_and_schema_is_written()
    {
        var mem = new InMemoryStateStore();
        new AgentStore(mem).SaveState(new AgentState { Enrollment = new EnrollmentRecord { State = EnrollmentState.RebootPending } });
        var json = mem.Documents["state"];
        Assert.Contains("\"state\": \"reboot_pending\"", json, StringComparison.Ordinal);
        Assert.Contains("\"schema\": 1", json, StringComparison.Ordinal);
    }

    [Fact]
    public void Newer_schema_is_refused()
    {
        var mem = new InMemoryStateStore();
        mem.Documents["state"] = "{\"schema\": 2}";
        Assert.Throws<StateCorruptException>(() => new AgentStore(mem).LoadState());
    }

    [Fact]
    public void Ledger_dictionaries_stay_case_insensitive_after_round_trip()
    {
        var mem = new InMemoryStateStore();
        var store = new AgentStore(mem);
        var ledger = new AgentLedger();
        ledger.Policy.Users["S-1-5-21-1-2-3-1001"] = new Dictionary<string, PolicyLedgerEntry>();
        store.SaveLedger(ledger);
        var loaded = store.LoadLedger();
        Assert.True(loaded.Policy.Users.ContainsKey("s-1-5-21-1-2-3-1001"));
    }
}

public class SemVerAndEncodingTests
{
    [Theory]
    [InlineData("1.0.0", "1.0.1", -1)]
    [InlineData("1.10.0", "1.9.9", 1)]
    [InlineData("1.0.0-rc.1", "1.0.0", -1)]
    [InlineData("1.0.0-rc.2", "1.0.0-rc.10", -1)]
    [InlineData("v2.0.0+build5", "2.0.0", 0)]
    public void SemVer_ordering(string a, string b, int sign) => Assert.Equal(sign, Math.Sign(SemVer.Parse(a).CompareTo(SemVer.Parse(b))));

    [Theory]
    [InlineData("1.0")]
    [InlineData("a.b.c")]
    [InlineData("1.0.0-")]
    public void SemVer_rejects(string v) => Assert.False(SemVer.TryParse(v, out _));

    [Fact]
    public void Base64Url_round_trip_and_strictness()
    {
        var data = new byte[] { 0xfb, 0xff, 0xfe, 0x00 };
        var s = Base64Url.Encode(data);
        Assert.DoesNotContain('=', s);
        Assert.Equal(data, Base64Url.Decode(s));
        Assert.Throws<FormatException>(() => Base64Url.Decode("ab=="));
        Assert.Throws<FormatException>(() => Base64Url.Decode("a+b/"));
    }

    [Theory]
    [InlineData("sha256:ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789", true)]
    [InlineData("ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89", true)]
    [InlineData("abc", false)]
    [InlineData(null, false)]
    public void Fingerprint_normalization(string? pin, bool ok) => Assert.Equal(ok, Fingerprint.NormalizeSha256(pin) is not null);

    [Fact]
    public void Rfc3339_utc()
    {
        Assert.Equal("2026-10-23T10:00:00Z", Rfc3339.Format(new DateTimeOffset(2026, 10, 23, 12, 0, 0, TimeSpan.FromHours(2))));
        Assert.Equal(new DateTimeOffset(2026, 10, 23, 10, 0, 0, TimeSpan.Zero), Rfc3339.Parse("2026-10-23T10:00:00Z"));
    }

    [Fact]
    public void JsonAccess_is_strict()
    {
        var o = JsonAccess.ParseObject("{\"a\":\"x\",\"b\":1,\"c\":[\"y\"],\"d\":null}");
        Assert.Equal("x", JsonAccess.RequireString(o, "a"));
        Assert.Throws<ProtocolException>(() => JsonAccess.RequireString(o, "b"));
        Assert.Equal(1, JsonAccess.OptInt(o, "b"));
        Assert.Null(JsonAccess.OptString(o, "d"));
        Assert.Equal(["y"], JsonAccess.StringList(o, "c"));
        Assert.Throws<ProtocolException>(() => JsonAccess.ParseObject("[1]"));
        Assert.Throws<ProtocolException>(() => JsonAccess.ParseObject("{bad"));
        _ = JsonNode.Parse("{}");
    }
}
