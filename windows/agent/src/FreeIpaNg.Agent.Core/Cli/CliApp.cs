using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Common;
using FreeIpaNg.Agent.Core.Enrollment;
using FreeIpaNg.Agent.Core.Realm;
using FreeIpaNg.Agent.Core.Runtime;
using FreeIpaNg.Agent.Core.State;
using FreeIpaNg.Agent.Core.Unjoin;
using FreeIpaNg.Agent.Core.UserLogon;

namespace FreeIpaNg.Agent.Core.Cli;

/// <summary>The CLI verbs (design §13.17). The <c>service</c> verb is handled by the host.</summary>
public sealed class CliApp
{
    private readonly IAgentConsole _console;
    private readonly AgentStore _store;
    private readonly Func<AgentRuntime> _runtime;
    private readonly Func<EnrollmentStateMachine> _enrollment;
    private readonly Func<UnjoinService> _unjoin;
    private readonly Func<UserLogonRunner> _userLogon;
    private readonly IAgentLock _lock;
    private readonly IKsetup _ksetup;
    private readonly ISystemInfo _system;
    private readonly IAgentPaths _paths;
    private readonly IClock _clock;
    private readonly AgentVersionInfo _version;
    private readonly IDirectorySecurer _securer;

    public CliApp(IAgentConsole console, AgentStore store, Func<AgentRuntime> runtime, Func<EnrollmentStateMachine> enrollment,
        Func<UnjoinService> unjoin, Func<UserLogonRunner> userLogon, IAgentLock agentLock, IKsetup ksetup, ISystemInfo system,
        IAgentPaths paths, IClock clock, AgentVersionInfo version, IDirectorySecurer securer)
    {
        _console = console;
        _store = store;
        _runtime = runtime;
        _enrollment = enrollment;
        _unjoin = unjoin;
        _userLogon = userLogon;
        _lock = agentLock;
        _ksetup = ksetup;
        _system = system;
        _paths = paths;
        _clock = clock;
        _version = version;
        _securer = securer;
    }

    public async Task<int> RunAsync(CliCommand command, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(command);
        if (CliParser.RequiresElevation(command.Verb))
        {
            if (!_console.IsElevated)
            {
                _console.WriteError($"'{command.Verb}' requires an elevated (administrator) prompt.");
                return 5;
            }

            // The CLI may write state.json (DPAPI LocalMachine blobs) before the service ever ran: the data
            // directory must have its SYSTEM/Administrators-only ACL first (design §13.3), not the
            // Users-readable ACL inherited from %ProgramData%.
            _securer.SecureDataDirectory(_paths.DataDirectory);
        }

        switch (command.Verb)
        {
            case "help":
                _console.WriteLine(CliParser.Usage);
                return 0;
            case "version":
                _console.WriteLine(_version.Version);
                return 0;
            case "status":
                return Status(command.Flag("json"));
            case "enroll":
                return await EnrollAsync(command, cancellationToken);
            case "checkin":
                return await CycleAsync(CycleKind.CheckinNow, cancellationToken);
            case "rotate-machine-password":
                return await CycleAsync(CycleKind.RotateMachinePassword, cancellationToken);
            case "rotate-laps":
                return await CycleAsync(CycleKind.RotateLaps, cancellationToken);
            case "escrow-bitlocker":
                return await CycleAsync(CycleKind.EscrowBitLocker, cancellationToken);
            case "apply-policy":
                return await CycleAsync(CycleKind.ApplyPolicy, cancellationToken);
            case "unjoin":
                return await UnjoinAsync(command, cancellationToken);
            case "diag":
                return await DiagAsync(cancellationToken);
            case "user-logon":
                return await _userLogon().RunAsync(cancellationToken);
            default:
                _console.WriteError(CliParser.Usage);
                return 2;
        }
    }

    private async Task<int> CycleAsync(CycleKind kind, CancellationToken ct)
    {
        var state = _store.LoadState();
        if (!state.IsJoined)
        {
            _console.WriteError("the host is not enrolled");
            return 3;
        }

        await _runtime().RunCycleAsync(kind, ct);
        var after = _store.LoadState();
        _console.WriteLine($"check-in: {(after.LastCheckin is { } t ? Common.Rfc3339.Format(t) : "never")} server={after.LastCheckinServer ?? "-"} failures={after.LastApply.Failures.Count}");
        return after.LastApply.Failures.Count == 0 ? 0 : 1;
    }

    private async Task<int> EnrollAsync(CliCommand c, CancellationToken ct)
    {
        using var handle = _lock.TryAcquire(AgentRuntime.LockTimeout);
        if (handle is null)
        {
            _console.WriteError("another fng-agent operation is running");
            return 4;
        }

        var server = c.Value("server");
        SecretString? credential = null;
        SecretString? adminPassword = null;
        CredentialKind kind;
        if (c.Value("token") is { } token)
        {
            kind = CredentialKind.Token;
            credential = new SecretString(token.Trim());
        }
        else if (c.Value("token-file") is { } file)
        {
            kind = CredentialKind.Token;
            credential = new SecretString(File.ReadAllText(file, Encoding.UTF8).Trim());
        }
        else if (c.Flag("otp"))
        {
            kind = CredentialKind.Otp;
            credential = _console.ReadSecret("One-time password: ");
            if (credential is null || credential.IsEmpty)
            {
                _console.WriteError("no OTP entered");
                return 2;
            }
        }
        else if (c.Value("admin") is { } admin)
        {
            kind = CredentialKind.Admin;
            adminPassword = _console.ReadSecret($"Password for {admin}: ");
            if (adminPassword is null || adminPassword.IsEmpty)
            {
                _console.WriteError("no password entered");
                return 2;
            }
        }
        else
        {
            // Resume a failed or interrupted enrollment from its recorded step.
            var state = _store.LoadState();
            if (state.Enrollment.State == EnrollmentState.Failed && state.Enrollment.Server is not null)
            {
                state.Enrollment.State = state.Enrollment.FailedStep ?? EnrollmentState.PreChecks;
                state.Enrollment.FailedStep = null;
                state.Enrollment.FailedCode = null;
                _store.SaveState(state);
                return Report(await _enrollment().RunAsync(null, ct));
            }

            _console.WriteError("give one of --token, --token-file, --otp, --admin");
            return 2;
        }

        if (server is null && kind == CredentialKind.Token)
        {
            server = Protocol.EnrollmentTokenClaims.Decode(credential!.Reveal()).Server;
        }

        if (server is null)
        {
            credential?.Dispose();
            adminPassword?.Dispose();
            _console.WriteError("--server is required");
            return 2;
        }

        using var request = new EnrollmentRequest
        {
            Server = server,
            Kind = kind,
            Credential = credential,
            CaPin = c.Value("ca-sha256"),
            Domain = c.Value("domain"),
            Reboot = EnrollmentStateMachine.ParseReboot(c.Value("reboot")),
            ServerGeneratedPassword = c.Flag("server-generated-password"),
            AdminPrincipal = c.Value("admin"),
            AdminPassword = adminPassword,
            Rejoin = c.Flag("rejoin"),
        };
        var sm = _enrollment();
        try
        {
            sm.Begin(request);
        }
        catch (InvalidOperationException ex)
        {
            _console.WriteError(ex.Message);
            return 3;
        }

        return Report(await sm.RunAsync(request, ct));
    }

    private int Report(EnrollmentStepResult r)
    {
        _console.WriteLine($"enrollment state: {r.State}{(r.Message is null ? string.Empty : " (" + r.Message + ")")}");
        return r.State switch
        {
            EnrollmentState.Failed => 1,
            _ => 0,
        };
    }

    private async Task<int> UnjoinAsync(CliCommand c, CancellationToken ct)
    {
        using var handle = _lock.TryAcquire(AgentRuntime.LockTimeout);
        if (handle is null)
        {
            _console.WriteError("another fng-agent operation is running");
            return 4;
        }

        var state = _store.LoadState();
        if (state.Enrollment.State is EnrollmentState.New or EnrollmentState.Unjoined && state.Identity is null)
        {
            if (!c.Flag("quiet"))
            {
                _console.WriteLine("the host is not enrolled");
            }

            return 0;
        }

        var r = await _unjoin().RunAsync(new UnjoinOptions { KeepAccounts = c.Flag("keep-accounts"), Uninstall = c.Flag("uninstall") }, ct);
        if (!c.Flag("quiet"))
        {
            _console.WriteLine($"unjoined (failures: {r.Failures}); reboot recommended");
        }

        return r.Failures == 0 ? 0 : 1;
    }

    /// <summary>The status document (no secrets).</summary>
    public JsonObject StatusDocument()
    {
        var s = _store.LoadState();
        return new JsonObject
        {
            ["version"] = _version.Version,
            ["state"] = s.Enrollment.State.ToString(),
            ["failed_step"] = s.Enrollment.FailedStep?.ToString(),
            ["failed_code"] = s.Enrollment.FailedCode,
            ["fqdn"] = s.Identity?.Fqdn ?? s.Enrollment.Fqdn,
            ["realm"] = s.Identity?.Realm,
            ["enrollment_server"] = s.Identity?.EnrollmentServer ?? s.Enrollment.Server,
            ["last_checkin"] = s.LastCheckin is { } lc ? Common.Rfc3339.Format(lc) : null,
            ["last_checkin_server"] = s.LastCheckinServer,
            ["machine_password_last_set"] = s.MachinePasswordLastSet is { } ls ? Common.Rfc3339.Format(ls) : null,
            ["rotation"] = s.Rotation.Phase.ToString(),
            ["laps_applied_seq"] = s.Laps.AppliedSeq,
            ["laps_pending"] = s.Laps.Pending is not null,
            ["policy_digest"] = s.LastApply.PolicyDigest,
            ["failures"] = s.LastApply.Failures.Count,
        };
    }

    private int Status(bool json)
    {
        var doc = StatusDocument();
        if (json)
        {
            _console.WriteLine(doc.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
            return 0;
        }

        foreach (var kv in doc)
        {
            _console.WriteLine($"{kv.Key,-26} {kv.Value?.ToString() ?? "-"}");
        }

        return 0;
    }

    /// <summary>A redacted copy of <c>state.json</c>: every DPAPI field and envelope is removed.</summary>
    public static JsonObject RedactState(AgentState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        var node = JsonSerializer.SerializeToNode(state, AgentJson.Options) as JsonObject ?? [];
        Scrub(node, ["machine_password", "pending_password", "credential", "password", "envelope"]);
        return node;
    }

    private static void Scrub(JsonNode? node, string[] names)
    {
        switch (node)
        {
            case JsonObject o:
                foreach (var key in o.Select(kv => kv.Key).ToList())
                {
                    if (names.Contains(key, StringComparer.Ordinal))
                    {
                        o[key] = o[key] is null ? null : Events.Redactor.Mask;
                    }
                    else
                    {
                        Scrub(o[key], names);
                    }
                }

                break;
            case JsonArray a:
                foreach (var item in a)
                {
                    Scrub(item, names);
                }

                break;
            default:
                break;
        }
    }

    private async Task<int> DiagAsync(CancellationToken ct)
    {
        Directory.CreateDirectory(_paths.DiagDirectory);
        var file = Path.Combine(_paths.DiagDirectory, "fng-diag-" + _clock.UtcNow.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture) + ".zip");
        string dump;
        try
        {
            dump = await _ksetup.DumpStateAsync(ct);
        }
        catch (ToolFailedException ex)
        {
            dump = "ksetup failed: " + ex.Message;
        }

        var ledger = _store.LoadLedger();
        await using (var fs = new FileStream(file, FileMode.CreateNew, FileAccess.Write))
        using (var zip = new ZipArchive(fs, ZipArchiveMode.Create))
        {
            Add(zip, "version.txt", _version.Version);
            Add(zip, "status.json", StatusDocument().ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
            Add(zip, "state-redacted.json", RedactState(_store.LoadState()).ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
            Add(zip, "ledger.json", JsonSerializer.Serialize(ledger, AgentJson.Options));
            Add(zip, "ksetup-dumpstate.txt", Events.Redactor.Scrub(dump));
            Add(zip, "system.json", JsonSerializer.Serialize(_system.GetFacts(), AgentJson.Options));
        }

        _console.WriteLine("diagnostic bundle: " + file);
        return 0;
    }

    private static void Add(ZipArchive zip, string name, string content)
    {
        var entry = zip.CreateEntry(name, CompressionLevel.Optimal);
        using var w = new StreamWriter(entry.Open(), new UTF8Encoding(false));
        w.Write(content);
    }
}
