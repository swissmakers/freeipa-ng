using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Auth;
using FreeIpaNg.Agent.Core.Checkin;
using FreeIpaNg.Agent.Core.Common;
using FreeIpaNg.Agent.Core.Events;
using FreeIpaNg.Agent.Core.Protocol;
using FreeIpaNg.Agent.Core.Realm;
using FreeIpaNg.Agent.Core.State;
using FreeIpaNg.Agent.Core.Transport;
using FreeIpaNg.Agent.Core.Unjoin;

namespace FreeIpaNg.Agent.Core.Enrollment;

/// <summary>An enrollment request from the CLI or the MSI bootstrap.</summary>
public sealed class EnrollmentRequest : IDisposable
{
    public required string Server { get; init; }

    public required CredentialKind Kind { get; init; }

    /// <summary>OTP or enrollment token (persisted only as DPAPI until joined).</summary>
    public SecretString? Credential { get; init; }

    public string? CaPin { get; init; }

    public string? Domain { get; init; }

    public RebootPolicy Reboot { get; init; } = RebootPolicy.Defer;

    public bool ServerGeneratedPassword { get; init; }

    /// <summary>Admin path: <c>admin@REALM</c>.</summary>
    public string? AdminPrincipal { get; init; }

    /// <summary>Admin path: the admin's password, kept in memory only.</summary>
    public SecretString? AdminPassword { get; init; }

    public bool Rejoin { get; init; }

    public void Dispose()
    {
        Credential?.Dispose();
        AdminPassword?.Dispose();
    }
}

public sealed record EnrollmentStepResult(EnrollmentState State, bool Waiting, string? Message);

public sealed record EnrollmentDependencies
{
    public required AgentStore Store { get; init; }

    public required ISecretProtector Protector { get; init; }

    public required ISystemInfo System { get; init; }

    public required IComputerIdentity ComputerIdentity { get; init; }

    public required IHttpTransport Http { get; init; }

    public required WinJoinClient WinJoin { get; init; }

    public required IKerberosClient Kerberos { get; init; }

    public required RealmConfigurator Realm { get; init; }

    public required CheckinService Checkin { get; init; }

    public required IReboot Reboot { get; init; }

    public required IBootstrapSource Bootstrap { get; init; }

    public required UnjoinService Unjoin { get; init; }

    public required AgentEventWriter Events { get; init; }

    public required IClock Clock { get; init; }

    public required IJitter Jitter { get; init; }

    public required AgentVersionInfo Version { get; init; }
}

/// <summary>
/// The persisted enrollment state machine (design §13.4). Every step is idempotent; on restart the machine
/// resumes from the recorded state. Secrets live only as DPAPI blobs in <c>state.json</c>.
/// </summary>
public sealed class EnrollmentStateMachine
{
    public static readonly TimeSpan VerifyWindow = TimeSpan.FromHours(24);
    private const int MaxSteps = 32;

    private readonly EnrollmentDependencies _d;

    public EnrollmentStateMachine(EnrollmentDependencies dependencies)
    {
        _d = dependencies;
    }

    /// <summary>Records a new enrollment request (state <c>New</c> → <c>PreChecks</c>), or resumes a failed one.</summary>
    public void Begin(EnrollmentRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var state = _d.Store.LoadState();
        if (state.Enrollment.State is EnrollmentState.Operational or EnrollmentState.RebootPending or EnrollmentState.Verifying
            or EnrollmentState.FirstSync or EnrollmentState.RealmConfig or EnrollmentState.Joined)
        {
            throw new InvalidOperationException($"the host is already enrolled (state {state.Enrollment.State}); unjoin first");
        }

        var resumeFrom = state.Enrollment.State == EnrollmentState.Failed ? state.Enrollment.FailedStep : null;
        var e = new EnrollmentRecord
        {
            State = EnrollmentState.New,
            Server = PreChecks.NormalizeServer(request.Server),
            CredentialKind = request.Kind,
            Credential = request.Credential is null ? null : _d.Protector.ProtectToBase64(request.Credential),
            CredentialReusable = request.Kind is CredentialKind.Otp or CredentialKind.Token,
            CaPin = request.CaPin,
            Domain = request.Domain?.ToLowerInvariant(),
            RebootPolicy = request.Reboot.ToString().ToLowerInvariant(),
            ServerGeneratedPassword = request.ServerGeneratedPassword,
            AdminPrincipal = request.AdminPrincipal,
            Rejoin = request.Rejoin,
            StartedAt = _d.Clock.UtcNow,
        };

        if (request.Kind == CredentialKind.Token && request.Credential is not null)
        {
            var claims = EnrollmentTokenClaims.Decode(request.Credential.Reveal());
            e.RealmHint = claims.Realm;
        }
        else if (request.AdminPrincipal is { } ap && ap.Contains('@', StringComparison.Ordinal))
        {
            e.RealmHint = ap[(ap.IndexOf('@', StringComparison.Ordinal) + 1)..].ToUpperInvariant();
        }

        // A Failed run that had joined already keeps its password and resumes at the recorded step.
        if (resumeFrom is { } step && step >= EnrollmentState.Joining && state.MachinePassword is not null)
        {
            e.State = step;
            e.JoinAttempted = true;
            e.Fqdn = state.Enrollment.Fqdn;
            e.NetBiosName = state.Enrollment.NetBiosName;
            e.RealmHint ??= state.Enrollment.RealmHint;
            e.Domain ??= state.Enrollment.Domain;
        }
        else
        {
            state.MachinePassword = null;
        }

        state.Enrollment = e;
        _d.Store.SaveState(state);
        _d.Events.Info(EventIds.EnrollmentStarted, $"enrollment started server={e.Server} kind={e.CredentialKind.ToString().ToLowerInvariant()}");
    }

    /// <summary>Reads the MSI bootstrap key, moves the secret into DPAPI state and deletes it from the registry.</summary>
    public bool BeginFromBootstrap()
    {
        using var b = _d.Bootstrap.Read();
        if (b is null || !b.HasCredential || string.IsNullOrEmpty(b.EnrollUrl))
        {
            return false;
        }

        SecretString? token = b.EnrollToken?.Clone();
        if (token is null && !string.IsNullOrEmpty(b.EnrollTokenFile) && File.Exists(b.EnrollTokenFile))
        {
            var bytes = File.ReadAllBytes(b.EnrollTokenFile);
            try
            {
                token = new SecretString(Encoding.UTF8.GetString(bytes).Trim());
            }
            finally
            {
                Array.Clear(bytes);
            }
        }

        var kind = token is not null ? CredentialKind.Token : CredentialKind.Otp;
        using var request = new EnrollmentRequest
        {
            Server = b.EnrollUrl,
            Kind = kind,
            Credential = token ?? b.EnrollOtp?.Clone(),
            CaPin = b.CaSha256,
            Domain = b.Domain,
            Reboot = ParseReboot(b.RebootPolicy),
        };
        Begin(request);
        _d.Bootstrap.DeleteSecrets();
        if (!string.IsNullOrEmpty(b.EnrollTokenFile))
        {
            TryDelete(b.EnrollTokenFile);
        }

        return true;
    }

    public static RebootPolicy ParseReboot(string? value) => value?.Trim().ToLowerInvariant() switch
    {
        null or "" or "defer" => RebootPolicy.Defer,
        "auto" => RebootPolicy.Auto,
        "now" => RebootPolicy.Now,
        _ => throw new ArgumentException("REBOOT_POLICY must be defer, auto or now.", nameof(value)),
    };

    /// <summary>Runs steps until the machine is operational, waiting, or failed.</summary>
    public async Task<EnrollmentStepResult> RunAsync(EnrollmentRequest? interactive, CancellationToken cancellationToken)
    {
        EnrollmentStepResult result = new(_d.Store.LoadState().Enrollment.State, false, null);
        for (var i = 0; i < MaxSteps; i++)
        {
            var state = _d.Store.LoadState();
            if (state.Enrollment.NextAttemptAt is { } next && next > _d.Clock.UtcNow)
            {
                return new EnrollmentStepResult(state.Enrollment.State, true, "waiting for the next attempt");
            }

            var before = state.Enrollment.State;
            result = await StepAsync(state, interactive, cancellationToken);
            if (result.Waiting || result.State is EnrollmentState.Operational or EnrollmentState.Failed or EnrollmentState.Unjoined
                || (result.State == before && before == EnrollmentState.New))
            {
                return result;
            }
        }

        return result;
    }

    private async Task<EnrollmentStepResult> StepAsync(AgentState state, EnrollmentRequest? interactive, CancellationToken ct)
    {
        var e = state.Enrollment;
        try
        {
            switch (e.State)
            {
                case EnrollmentState.New:
                    if (e.Server is null)
                    {
                        return new EnrollmentStepResult(EnrollmentState.New, true, "not enrolled");
                    }

                    return Move(state, EnrollmentState.PreChecks);
                case EnrollmentState.PreChecks:
                    return DoPreChecks(state);
                case EnrollmentState.Trust:
                    return await DoTrustAsync(state, ct);
                case EnrollmentState.Identity:
                    return DoIdentity(state);
                case EnrollmentState.Joining:
                    return await DoJoiningAsync(state, interactive, ct);
                case EnrollmentState.Joined:
                    return await DoJoinedAsync(state, ct);
                case EnrollmentState.RealmConfig:
                    return await DoRealmConfigAsync(state, ct);
                case EnrollmentState.FirstSync:
                    return await DoFirstSyncAsync(state, ct);
                case EnrollmentState.RebootPending:
                    return DoRebootPending(state);
                case EnrollmentState.Verifying:
                    return await DoVerifyingAsync(state, ct);
                case EnrollmentState.RollingBack:
                    return await DoRollbackAsync(state, ct);
                default:
                    return new EnrollmentStepResult(e.State, true, null);
            }
        }
        catch (Exception ex) when (ServerSelection.IsTransient(ex))
        {
            return Retry(state, ex.GetType().Name);
        }
    }

    private EnrollmentStepResult DoPreChecks(AgentState state)
    {
        var e = state.Enrollment;
        var facts = _d.System.GetFacts();
        EnrollmentTokenClaims? claims = null;
        if (e.CredentialKind == CredentialKind.Token && e.Credential is not null)
        {
            using var token = _d.Protector.UnprotectFromBase64(e.Credential);
            claims = EnrollmentTokenClaims.Decode(token.Reveal());
            if (claims.Expires is { } exp && exp < _d.Clock.UtcNow - TimeSpan.FromSeconds(120))
            {
                return Fail(state, EnrollmentState.PreChecks, "token-expired", "the enrollment token has expired");
            }
        }

        var domain = e.Domain ?? claims?.ResolveDomain(facts.PrimaryDnsSuffix)
            ?? (string.IsNullOrEmpty(facts.PrimaryDnsSuffix) ? null : facts.PrimaryDnsSuffix.ToLowerInvariant());
        var check = PreChecks.Check(facts, domain);
        if (!check.Ok)
        {
            _d.Events.Error(EventIds.PreCheckFailed, $"pre-check failed: {check.Code}: {check.Message}");
            return Fail(state, EnrollmentState.PreChecks, check.Code!, check.Message!);
        }

        var fqdn = facts.DnsHostName.Split('.')[0].ToLowerInvariant() + "." + domain;
        if (claims is not null && !claims.AllowsFqdn(fqdn))
        {
            return Fail(state, EnrollmentState.PreChecks, "token-subject", $"the token does not allow {fqdn}");
        }

        var pin = TrustBootstrap.SelectPin(e.CaPin, claims?.CaPin, out var pinError);
        if (pin is null)
        {
            _d.Events.Error(EventIds.PreCheckFailed, "pre-check failed: " + pinError);
            return Fail(state, EnrollmentState.PreChecks, "ca-pin", pinError!);
        }

        e.CaPin = pin;
        e.Domain = domain;
        e.Fqdn = fqdn;
        e.NetBiosName = facts.NetBiosName;
        e.RealmHint ??= claims?.Realm ?? domain!.ToUpperInvariant();
        return Move(state, EnrollmentState.Trust);
    }

    private async Task<EnrollmentStepResult> DoTrustAsync(AgentState state, CancellationToken ct)
    {
        var e = state.Enrollment;
        var trust = await TrustBootstrap.RunAsync(_d.Http, e.Server!, e.CaPin!, ct);
        var clock = PreChecks.CheckClock(_d.Clock.UtcNow, trust.ServerDate);
        if (!clock.Ok)
        {
            _d.Events.Error(EventIds.PreCheckFailed, $"pre-check failed: {clock.Code}: {clock.Message}");
            return Fail(state, EnrollmentState.Trust, clock.Code!, clock.Message!);
        }

        if (!trust.Ok)
        {
            if (trust.Code == "ca-pin-mismatch")
            {
                _d.Events.Error(EventIds.CaPinMismatch, $"CA pin mismatch for {e.Server}");
            }

            return Fail(state, EnrollmentState.Trust, trust.Code!, "trust bootstrap failed");
        }

        state.CaBundlePem = trust.PinnedPem;
        _d.Events.Info(EventIds.TrustBootstrapped, $"trust bootstrapped server={e.Server} pin=ok");
        _d.Http.ResetSession();
        return Move(state, EnrollmentState.Identity);
    }

    private EnrollmentStepResult DoIdentity(AgentState state)
    {
        var e = state.Enrollment;
        var facts = _d.System.GetFacts();
        if (!string.Equals(facts.PrimaryDnsSuffix, e.Domain, StringComparison.OrdinalIgnoreCase))
        {
            _d.ComputerIdentity.SetPrimaryDnsSuffix(e.Domain!);
            e.RebootRequired = true;
        }

        return Move(state, EnrollmentState.Joining);
    }

    private async Task<EnrollmentStepResult> DoJoiningAsync(AgentState state, EnrollmentRequest? interactive, CancellationToken ct)
    {
        var e = state.Enrollment;
        var principal = "host/" + e.Fqdn;
        if (e.JoinAttempted && state.MachinePassword is not null)
        {
            using var pw = _d.Protector.UnprotectFromBase64(state.MachinePassword);
            var probe = await _d.Kerberos.ProbeAsync(new KerberosLogin(principal, e.RealmHint!, pw, [e.Server!]), ct);
            if (probe == ProbeOutcome.Success)
            {
                // The join completed before the crash; the realm data comes from wincheckin.
                state.Identity = new HostIdentity
                {
                    Fqdn = e.Fqdn!,
                    NetBiosName = e.NetBiosName!,
                    Realm = e.RealmHint!,
                    Domain = e.Domain!,
                    HostPrincipal = principal + "@" + e.RealmHint,
                    EnrollmentServer = e.Server,
                    EnrolledVia = e.CredentialKind.ToString().ToLowerInvariant(),
                    DeviceId = _d.System.GetFacts().DeviceId,
                };
                state.MachinePasswordLastSet ??= _d.Clock.UtcNow;
                return Move(state, EnrollmentState.Joined);
            }

            if (probe == ProbeOutcome.Inconclusive)
            {
                return Retry(state, "probe inconclusive");
            }

            if (!e.CredentialReusable && e.CredentialKind != CredentialKind.Admin)
            {
                return Fail(state, EnrollmentState.Joining, "credential-consumed", "credential consumed; issue a new token/OTP");
            }
        }

        if (e.ServerGeneratedPassword)
        {
            state.MachinePassword = null;
        }
        else if (state.MachinePassword is null)
        {
            using var generated = PasswordGenerator.MachinePassword();
            state.MachinePassword = _d.Protector.ProtectToBase64(generated);
        }

        e.JoinAttempted = true;
        _d.Store.SaveState(state);

        var facts = _d.System.GetFacts();
        using var machinePassword = state.MachinePassword is null ? null : _d.Protector.UnprotectFromBase64(state.MachinePassword);
        var p = new WinJoinParams
        {
            Fqdn = e.Fqdn!,
            NetBiosName = e.NetBiosName,
            DeviceId = facts.DeviceId,
            OsVersion = facts.OsVersion,
            OsBuild = facts.OsBuild,
            Edition = facts.EditionId,
            Arch = facts.Architecture,
            AgentVersion = _d.Version.Version,
            MacAddresses = facts.MacAddresses,
            MachinePassword = machinePassword,
        };

        JsonObject result;
        for (var redirects = 0; ; redirects++)
        {
            try
            {
                result = await CallWinJoinAsync(state, p, interactive, ct);
                break;
            }
            catch (WinJoinException ex) when (ex.ErrorName == WinJoinException.TokenWrongServer && ex.HomeServer is not null && redirects < 3)
            {
                _d.Events.Info(EventIds.TokenRedirected, $"enrollment token redirected to its home server {ex.HomeServer}");
                e.Server = PreChecks.NormalizeServer(ex.HomeServer);
                _d.Store.SaveState(state);
            }
            catch (WinJoinException ex) when (!ex.IsTransient)
            {
                var code = ex.CredentialConsumed ? "credential-consumed" : ex.ErrorName;
                var message = ex.CredentialConsumed ? "credential consumed; issue a new token/OTP" : ex.Message;
                e.JoinAttempted = false;
                state.MachinePassword = null;
                return Fail(state, EnrollmentState.Joining, code, message);
            }
        }

        return CompleteJoin(state, result);
    }

    private async Task<JsonObject> CallWinJoinAsync(AgentState state, WinJoinParams p, EnrollmentRequest? interactive, CancellationToken ct)
    {
        var e = state.Enrollment;
        if (e.CredentialKind == CredentialKind.Admin)
        {
            var adminPassword = interactive?.AdminPassword
                ?? throw new WinJoinException(WinJoinException.InvalidCredentials, "admin enrollment requires an interactive fng-agent enroll --admin", null);
            var principal = e.AdminPrincipal ?? throw new InvalidOperationException("admin principal missing");
            var name = principal.Contains('@', StringComparison.Ordinal) ? principal[..principal.IndexOf('@', StringComparison.Ordinal)] : principal;
            using var auth = new LoginNegotiateAuthenticator(_d.Kerberos, new KerberosLogin(name, e.RealmHint!, adminPassword, [e.Server!]));
            return await _d.WinJoin.JoinAsAdminAsync(e.Server!, p, e.Rejoin, auth, ct);
        }

        using var credential = _d.Protector.UnprotectFromBase64(e.Credential ?? throw new InvalidOperationException("enrollment credential missing"));
        var kind = e.CredentialKind == CredentialKind.Token ? WinJoinCredentialKind.Token : WinJoinCredentialKind.Otp;
        return await _d.WinJoin.JoinWithSessionAsync(e.Server!, kind, credential, p, ct);
    }

    private EnrollmentStepResult CompleteJoin(AgentState state, JsonObject result)
    {
        var e = state.Enrollment;
        var realm = RealmSection.Parse(result);
        var serverPassword = JsonAccess.OptString(result, "machine_password");
        if (serverPassword is not null)
        {
            if (!PasswordGenerator.IsValidMachinePassword(serverPassword))
            {
                throw new ProtocolException("server-generated machine password is malformed");
            }

            using var s = new SecretString(serverPassword);
            state.MachinePassword = _d.Protector.ProtectToBase64(s);
        }

        if (state.MachinePassword is null)
        {
            throw new ProtocolException("no machine password after winjoin");
        }

        var fqdn = (JsonAccess.OptString(result, "fqdn") ?? e.Fqdn!).ToLowerInvariant();
        if (!string.Equals(fqdn, e.Fqdn, StringComparison.Ordinal))
        {
            throw new ProtocolException("winjoin returned a different FQDN");
        }

        state.Identity = new HostIdentity
        {
            Fqdn = fqdn,
            NetBiosName = JsonAccess.OptString(result, "netbios_name") ?? e.NetBiosName!,
            Realm = realm.Realm,
            Domain = realm.Domain,
            HostPrincipal = JsonAccess.OptString(result, "host_principal") ?? $"host/{fqdn}@{realm.Realm}",
            HostUniqueId = realm.HostUniqueId,
            Kvno = (int?)JsonAccess.OptInt(result, "kvno"),
            Enctypes = JsonAccess.StringList(result, "enctypes").ToList(),
            DeviceId = _d.System.GetFacts().DeviceId,
            EnrolledVia = JsonAccess.OptString(result, "enrolled_via") ?? e.CredentialKind.ToString().ToLowerInvariant(),
            EnrollmentServer = e.Server,
        };

        var stored = (JsonObject)result.DeepClone();
        stored.Remove("machine_password");
        stored.Remove("kvno");
        stored.Remove("enrolled_via");
        state.Realm = stored;
        state.MachinePasswordLastSet = Rfc3339.TryParse(JsonAccess.OptString(result, "machine_password_last_set"), out var ls) ? ls : _d.Clock.UtcNow;
        _d.Events.Info(EventIds.Joined, string.Create(CultureInfo.InvariantCulture,
            $"joined fqdn={fqdn} realm={realm.Realm} kvno={state.Identity.Kvno?.ToString(CultureInfo.InvariantCulture) ?? "?"}"));
        return Move(state, EnrollmentState.Joined);
    }

    private async Task<EnrollmentStepResult> DoJoinedAsync(AgentState state, CancellationToken ct)
    {
        var e = state.Enrollment;
        if (state.Realm is null)
        {
            _d.Store.SaveState(state);
            var r = await _d.Checkin.RunAsync(new CheckinOptions
            {
                ReportedState = "enrolling",
                ReportOnly = true,
                Server = e.Server,
                SkipRotation = true,
                SkipUpdate = true,
                ForceResync = true,
            }, ct);
            if (r.Status != CheckinStatus.Completed || r.Response?.RawRealm is null)
            {
                return r.Status == CheckinStatus.AuthenticationFailed
                    ? Fail(LoadAfterExternal(), EnrollmentState.Joined, "authentication", "the machine password is not accepted")
                    : Retry(LoadAfterExternal(), "realm data not yet available");
            }

            state = LoadAfterExternal();
            state.Realm = r.Response.RawRealm;
            var realm = r.Response.Realm.Value!;
            state.Identity!.Realm = realm.Realm;
            state.Identity.Domain = realm.Domain;
            state.Identity.HostUniqueId ??= realm.HostUniqueId;
            CheckinService.UpdateTrustAnchors(state, realm.CaChainPem);
        }

        // The credential is no longer needed.
        state.Enrollment.Credential = null;
        return Move(state, EnrollmentState.RealmConfig);
    }

    private async Task<EnrollmentStepResult> DoRealmConfigAsync(AgentState state, CancellationToken ct)
    {
        var realm = RealmSection.Parse(state.Realm ?? throw new InvalidOperationException("realm data missing"));
        using var pw = _d.Protector.UnprotectFromBase64(state.MachinePassword!);
        try
        {
            await _d.Realm.ApplyAsync(realm, pw, ct);
        }
        catch (ToolFailedException ex)
        {
            return Fail(state, EnrollmentState.RealmConfig, "ksetup", ex.Message);
        }

        state.Digests.Realm = realm.Digest;
        _d.Events.Info(EventIds.RealmConfigured, $"realm configured realm={realm.Realm} kdcs={string.Join(',', RealmSpec.From(realm).Kdcs)}");
        return Move(state, EnrollmentState.FirstSync);
    }

    private async Task<EnrollmentStepResult> DoFirstSyncAsync(AgentState state, CancellationToken ct)
    {
        _d.Store.SaveState(state);
        var r = await _d.Checkin.RunAsync(new CheckinOptions
        {
            ReportedState = "enrolling",
            ForceResync = true,
            Server = state.Enrollment.Server,
            SkipUpdate = true,
            SkipRotation = true,
        }, ct);
        state = LoadAfterExternal();
        return r.Status switch
        {
            CheckinStatus.Completed => Move(state, EnrollmentState.RebootPending),
            CheckinStatus.AuthenticationFailed => Move(state, EnrollmentState.RollingBack),
            _ => Retry(state, "first check-in did not complete"),
        };
    }

    private EnrollmentStepResult DoRebootPending(AgentState state)
    {
        var e = state.Enrollment;
        var boot = _d.System.GetBootId();
        if (e.RebootBootId is null)
        {
            e.RebootBootId = boot;
            _d.Events.Warn(EventIds.RebootRequired, $"reboot required to complete the realm join (policy {e.RebootPolicy})");
            var policy = ParseReboot(e.RebootPolicy);
            if (policy == RebootPolicy.Auto)
            {
                _d.Reboot.RequestReboot(TimeSpan.FromMinutes(10), "FreeIPA-ng: restart to complete the Kerberos realm join");
            }
            else if (policy == RebootPolicy.Now)
            {
                _d.Reboot.RequestReboot(TimeSpan.Zero, "FreeIPA-ng: restart to complete the Kerberos realm join");
            }

            _d.Store.SaveState(state);
            return new EnrollmentStepResult(EnrollmentState.RebootPending, true, "reboot required");
        }

        if (string.Equals(boot, e.RebootBootId, StringComparison.Ordinal))
        {
            return new EnrollmentStepResult(EnrollmentState.RebootPending, true, "reboot required");
        }

        e.VerifyingSince = _d.Clock.UtcNow;
        return Move(state, EnrollmentState.Verifying);
    }

    private async Task<EnrollmentStepResult> DoVerifyingAsync(AgentState state, CancellationToken ct)
    {
        var e = state.Enrollment;
        e.VerifyingSince ??= _d.Clock.UtcNow;
        var identity = state.Identity!;
        using (var pw = _d.Protector.UnprotectFromBase64(state.MachinePassword!))
        {
            var probe = await _d.Kerberos.ProbeAsync(new KerberosLogin("host/" + identity.Fqdn, identity.Realm, pw,
                HostNegotiateAuthenticator.KdcsFor(state, null)), ct);
            if (probe == ProbeOutcome.AuthFailed)
            {
                return Move(state, EnrollmentState.RollingBack);
            }

            if (probe == ProbeOutcome.Inconclusive)
            {
                return VerifyRetry(state, "KDC unreachable");
            }
        }

        if (!await _d.Realm.IsRealmConfiguredAsync(identity.Realm, ct))
        {
            return Fail(state, EnrollmentState.Verifying, "realm-not-configured", "ksetup does not show the realm after reboot");
        }

        _d.Store.SaveState(state);
        var r = await _d.Checkin.RunAsync(new CheckinOptions { ReportedState = "operational" }, ct);
        state = LoadAfterExternal();
        switch (r.Status)
        {
            case CheckinStatus.Completed:
                _d.Events.Info(EventIds.Operational, $"enrollment verified; host {identity.Fqdn} is operational");
                state.Enrollment.NextAttemptAt = null;
                state.Enrollment.Attempts = 0;
                return Move(state, EnrollmentState.Operational);
            case CheckinStatus.AuthenticationFailed:
                return Move(state, EnrollmentState.RollingBack);
            default:
                return VerifyRetry(state, "check-in did not complete");
        }
    }

    private async Task<EnrollmentStepResult> DoRollbackAsync(AgentState state, CancellationToken ct)
    {
        _d.Store.SaveState(state);
        await _d.Unjoin.RunAsync(new UnjoinOptions { RollbackOnly = true, ReportToServer = false }, ct);
        var fresh = _d.Store.LoadState();
        fresh.Enrollment = new EnrollmentRecord { State = EnrollmentState.New };
        _d.Store.SaveState(fresh);
        _d.Events.Warn(EventIds.RolledBack, "enrollment rolled back; the host can be enrolled again");
        return new EnrollmentStepResult(EnrollmentState.New, true, "rolled back");
    }

    private EnrollmentStepResult VerifyRetry(AgentState state, string reason)
    {
        if (state.Enrollment.VerifyingSince is { } since && _d.Clock.UtcNow - since > VerifyWindow)
        {
            return Fail(state, EnrollmentState.Verifying, "verify-timeout", "verification did not succeed within 24 hours: " + reason);
        }

        return Retry(state, reason);
    }

    private AgentState LoadAfterExternal() => _d.Store.LoadState();

    private EnrollmentStepResult Move(AgentState state, EnrollmentState next)
    {
        state.Enrollment.State = next;
        state.Enrollment.NextAttemptAt = null;
        state.Enrollment.Attempts = 0;
        _d.Store.SaveState(state);
        return new EnrollmentStepResult(next, false, null);
    }

    private EnrollmentStepResult Retry(AgentState state, string reason)
    {
        var e = state.Enrollment;
        e.Attempts++;
        var delay = ServerSelection.Backoff(e.Attempts, 0.5 + (_d.Jitter.NextFraction() / 2), TimeSpan.FromSeconds(15), TimeSpan.FromMinutes(15));
        e.NextAttemptAt = _d.Clock.UtcNow + delay;
        _d.Store.SaveState(state);
        return new EnrollmentStepResult(e.State, true, $"retrying: {reason}");
    }

    private EnrollmentStepResult Fail(AgentState state, EnrollmentState step, string code, string message)
    {
        var e = state.Enrollment;
        e.FailedStep = step;
        e.FailedCode = code;
        e.State = EnrollmentState.Failed;
        e.NextAttemptAt = null;
        _d.Store.SaveState(state);
        _d.Events.Error(EventIds.EnrollmentFailed, $"enrollment failed step={step} code={code}: {message}");
        return new EnrollmentStepResult(EnrollmentState.Failed, false, $"{code}: {message}");
    }

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (IOException)
        {
            // The token file is single-use; a leftover copy is useless once consumed.
        }
        catch (UnauthorizedAccessException)
        {
            // Same as above.
        }
    }
}
