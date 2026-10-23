using System.Text.Json.Nodes;
using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Accounts;
using FreeIpaNg.Agent.Core.Auth;
using FreeIpaNg.Agent.Core.Common;
using FreeIpaNg.Agent.Core.Escrow;
using FreeIpaNg.Agent.Core.Events;
using FreeIpaNg.Agent.Core.Policy;
using FreeIpaNg.Agent.Core.Protocol;
using FreeIpaNg.Agent.Core.Realm;
using FreeIpaNg.Agent.Core.Rotation;
using FreeIpaNg.Agent.Core.State;
using FreeIpaNg.Agent.Core.Transport;
using FreeIpaNg.Agent.Core.Update;
using FreeIpaNg.Agent.Core.UserLogon;

namespace FreeIpaNg.Agent.Core.Checkin;

/// <summary>What a work cycle should do in addition to the regular check-in.</summary>
public sealed record CheckinOptions
{
    /// <summary><c>enrolling</c>, <c>operational</c>, <c>degraded</c> or <c>unjoined</c>.</summary>
    public string ReportedState { get; init; } = "operational";

    public bool ForceResync { get; init; }

    public bool ForceMachinePasswordRotation { get; init; }

    public bool ForceLapsRotation { get; init; }

    /// <summary>Only report (unjoin): no local changes.</summary>
    public bool ReportOnly { get; init; }

    /// <summary>Explicit server (first sync after join); otherwise the selection order of §13.12.</summary>
    public string? Server { get; init; }

    public bool SkipRotation { get; init; }

    public bool SkipUpdate { get; init; }
}

public enum CheckinStatus
{
    NotJoined,
    Completed,
    ServerUnreachable,
    AuthenticationFailed,
    Failed,
}

public sealed record CheckinResult(CheckinStatus Status, string? Server, bool UnjoinRequested, int Changes)
{
    public CheckinResponse? Response { get; init; }
}

/// <summary>The services the check-in cycle drives (constructed by DI).</summary>
public sealed record CheckinDependencies
{
    public required AgentStore Store { get; init; }

    public required ISystemInfo System { get; init; }

    public required JsonRpcClient Rpc { get; init; }

    public required IHttpTransport Http { get; init; }

    public required HostNegotiateAuthenticator HostAuth { get; init; }

    public required IKsetup Ksetup { get; init; }

    public required ILocalAccounts Accounts { get; init; }

    public required ILocalGroups Groups { get; init; }

    public required IUserHiveWriter UserHives { get; init; }

    public required PolicyEngine Policy { get; init; }

    public required LapsManager Laps { get; init; }

    public required BitLockerEscrow BitLocker { get; init; }

    public required MachinePasswordRotator Rotator { get; init; }

    public required UpdateManager Updates { get; init; }

    public required UserLogonDataWriter LogonData { get; init; }

    public required IProcessRunner Processes { get; init; }

    public required IAgentPaths Paths { get; init; }

    public required AgentEventWriter Events { get; init; }

    public required IClock Clock { get; init; }

    public required IJitter Jitter { get; init; }

    public required IDelay Delay { get; init; }

    public required AgentVersionInfo Version { get; init; }
}

/// <summary>
/// The check-in loop (design §13.7): TGT → <c>wincheckin</c> with the <c>have</c> digests → apply realm, accounts,
/// groups, policy, LAPS, BitLocker, actions, update — in this order. Results go into the next report.
/// </summary>
public sealed class CheckinService
{
    public const int MaxReportBytes = 32 * 1024;
    public static readonly TimeSpan SkewThreshold = TimeSpan.FromSeconds(300);

    private readonly CheckinDependencies _d;

    public CheckinService(CheckinDependencies dependencies)
    {
        _d = dependencies;
    }

    public async Task<CheckinResult> RunAsync(CheckinOptions options, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(options);
        var state = _d.Store.LoadState();
        if (state.Identity is null || state.MachinePassword is null)
        {
            return new CheckinResult(CheckinStatus.NotJoined, null, false, 0);
        }

        _d.Http.ResetSession();
        _followUpWanted = false;
        if (!options.ReportOnly && !options.SkipRotation)
        {
            await _d.Rotator.RecoverAsync(cancellationToken);
        }

        var result = await CycleAsync(options, followUp: false, cancellationToken);
        if (result.Status == CheckinStatus.Completed && !options.ReportOnly && NeedsFollowUp())
        {
            var follow = await CycleAsync(options with { ForceResync = false }, followUp: true, cancellationToken);
            result = result with { Changes = result.Changes + follow.Changes, UnjoinRequested = result.UnjoinRequested || follow.UnjoinRequested };
        }

        return result;
    }

    private bool _followUpWanted;

    private bool NeedsFollowUp()
    {
        var w = _followUpWanted;
        _followUpWanted = false;
        return w;
    }

    private async Task<CheckinResult> CycleAsync(CheckinOptions options, bool followUp, CancellationToken ct)
    {
        var state = _d.Store.LoadState();
        var ledger = _d.Store.LoadLedger();
        var cache = _d.Store.LoadCache();
        var identity = state.Identity!;

        string? lapsEnvelope = null;
        IReadOnlyList<(string Pid, string Envelope)> blEnvelopes = [];
        if (!options.ReportOnly)
        {
            try
            {
                lapsEnvelope = _d.Laps.PrepareEnvelope(state, state.LapsDirective is null ? null : LapsDirective.Parse(state.LapsDirective),
                    ledger, options.ForceLapsRotation && !followUp);
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.Security.Cryptography.CryptographicException
                or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
            {
                _d.Events.Warn(EventIds.LapsEscrowFailed, "LAPS envelope could not be prepared: " + ex.Message);
            }

            blEnvelopes = _d.BitLocker.PrepareEnvelopes(state, state.BitLockerDirective is null ? null : BitLockerDirective.Parse(state.BitLockerDirective));

            // The pending LAPS secret is persisted before it is sent (§10.3 step 2).
            _d.Store.SaveState(state);
            _d.Store.SaveLedger(ledger);
        }

        var servers = ServerSelection.Order(options.Server ?? state.LastCheckinServer ?? identity.EnrollmentServer,
            RealmServers(state), identity.Fqdn);
        JsonObject? output = null;
        string? usedServer = null;
        var sendLaps = lapsEnvelope;
        var sendBl = blEnvelopes;
        Exception? last = null;
        foreach (var server in servers)
        {
            for (var attempt = 0; attempt < ServerSelection.MaxAttemptsPerServer && output is null; attempt++)
            {
                try
                {
                    var request = BuildRequest(state, ledger, options, sendLaps, sendBl.Select(b => b.Envelope).ToList());
                    output = await _d.Rpc.CallAsync(server, "wincheckin/1", [], request, _d.HostAuth, ct);
                    usedServer = server;
                }
                catch (IpaRpcException ex) when (ex.ErrorName == "ValidationError" && IsEnvelopeError(ex) && (sendLaps is not null || sendBl.Count > 0))
                {
                    // A rejected envelope must not block the check-in: drop it and retry without envelopes.
                    if (sendLaps is not null)
                    {
                        _d.Laps.DropPending(state, ex.ServerMessage);
                        _d.Store.SaveState(state);
                    }

                    if (sendBl.Count > 0)
                    {
                        _d.Events.Warn(EventIds.BitLockerEscrowFailed, "BitLocker envelopes rejected: " + ex.ServerMessage);
                    }

                    sendLaps = null;
                    sendBl = [];
                }
                catch (KerberosAuthenticationException ex) when (ex.IsDefinitiveAuthFailure)
                {
                    _d.Events.Error(EventIds.AuthenticationFailed, $"check-in authentication failed for {identity.Fqdn} (keys revoked?)");
                    return new CheckinResult(CheckinStatus.AuthenticationFailed, server, false, 0);
                }
                catch (Exception ex) when (ServerSelection.IsTransient(ex))
                {
                    last = ex;
                    if (attempt + 1 < ServerSelection.MaxAttemptsPerServer)
                    {
                        await _d.Delay.DelayAsync(ServerSelection.Backoff(attempt, _d.Jitter.NextFraction(), TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(30)), ct);
                    }
                }
                catch (HttpStatusException ex) when (ex.IsAuthenticationFailure)
                {
                    _d.Events.Error(EventIds.AuthenticationFailed, $"check-in rejected with HTTP 401 by {server}");
                    last = ex;
                    break;
                }
                catch (IpaRpcException ex) when (ex.ErrorName is "CommandError" or "VersionError")
                {
                    // Not a freeipa-ng server with the win* API (e.g. 4.x): try the next server.
                    _d.Events.Warn(EventIds.ServerUnreachable, $"{server} does not serve wincheckin ({ex.ErrorName})");
                    last = ex;
                    break;
                }
                catch (IpaRpcException ex)
                {
                    var id = ex.ErrorName is "ACIError" or "NotFound" ? EventIds.AuthenticationFailed : EventIds.InternalError;
                    _d.Events.Error(id, $"check-in refused by {server}: {ex.ErrorName}");
                    return new CheckinResult(CheckinStatus.Failed, server, false, 0);
                }
                catch (HttpStatusException ex)
                {
                    _d.Events.Warn(EventIds.ServerUnreachable, $"check-in to {server} failed with HTTP {ex.StatusCode}");
                    last = ex;
                    break;
                }
                catch (ProtocolException ex)
                {
                    _d.Events.Error(EventIds.InternalError, $"malformed check-in response from {server}: {ex.Message}");
                    last = ex;
                    break;
                }
            }

            if (output is not null)
            {
                break;
            }
        }

        if (output is null)
        {
            _d.Events.Warn(EventIds.ServerUnreachable, $"no IPA server reachable for check-in ({last?.GetType().Name ?? "none"})");
            return new CheckinResult(CheckinStatus.ServerUnreachable, null, false, 0);
        }

        CheckinResponse response;
        int changes;
        bool unjoin;
        bool forceRotate;
        try
        {
            response = CheckinResponse.Parse(output);
            if (options.ReportOnly)
            {
                return new CheckinResult(CheckinStatus.Completed, usedServer, false, 0) { Response = response };
            }

            (changes, unjoin, forceRotate) = await ApplyAsync(state, ledger, cache, response, usedServer!, options, sendBl.Select(b => b.Pid).ToList(), ct);
        }
        catch (ProtocolException ex)
        {
            // The last applied state stays in force (design §13.7 offline rule).
            _d.Events.Error(EventIds.InternalError, $"check-in response from {usedServer} rejected: {ex.Message}");
            return new CheckinResult(CheckinStatus.Failed, usedServer, false, 0);
        }

        if (!options.SkipRotation)
        {
            state = _d.Store.LoadState();
            var rotation = await _d.Rotator.RotateIfDueAsync(response.MachinePassword, forceRotate || (options.ForceMachinePasswordRotation && !followUp), usedServer!, ct);
            if (rotation is RotationOutcome.Rotated or RotationOutcome.Recovered)
            {
                changes++;
            }
        }

        if (!options.SkipUpdate && !followUp)
        {
            state = _d.Store.LoadState();
            try
            {
                var facts = _d.System.GetFacts();
                await _d.Updates.EvaluateAsync(state, response.Agent, facts.Architecture, RealmDomains(state), ct);
                _d.Store.SaveState(state);
            }
            catch (Exception ex) when (ex is TransportException or IOException or UnauthorizedAccessException or InvalidOperationException)
            {
                _d.Events.Warn(EventIds.UpdateVerificationFailed, "agent update failed: " + ex.Message);
            }
        }

        if (changes > 0)
        {
            _d.Events.Info(EventIds.CheckinCompleted, $"check-in completed with changes server={usedServer} changes={changes}");
        }

        return new CheckinResult(CheckinStatus.Completed, usedServer, unjoin, changes) { Response = response };
    }

    private static bool IsEnvelopeError(IpaRpcException ex)
    {
        var name = ex.ErrorData is null ? null : JsonAccess.OptString(ex.ErrorData, "name");
        return name is "laps_envelope" or "bitlocker_envelopes";
    }

    /// <summary>Builds the <c>wincheckin</c> options (design §7.6.1).</summary>
    public JsonObject BuildRequest(AgentState state, AgentLedger ledger, CheckinOptions options, string? lapsEnvelope, IReadOnlyList<string> bitlockerEnvelopes)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(ledger);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(bitlockerEnvelopes);
        var facts = _d.System.GetFacts();
        var request = new JsonObject
        {
            ["agent_version"] = _d.Version.Version,
            ["os_version"] = facts.OsVersion,
            ["os_build"] = facts.OsBuild,
            ["edition"] = facts.EditionId,
            ["arch"] = facts.Architecture,
            ["state"] = options.ReportedState,
            ["report"] = CheckinReport.Build(state, ledger, _d.System, _d.Clock),
        };

        var have = new JsonObject();
        if (!options.ForceResync && !state.ResyncRequested)
        {
            AddIf(have, "accounts", state.Digests.Accounts);
            AddIf(have, "local_groups", state.Digests.LocalGroups);
            AddIf(have, "policy", state.Digests.Policy);
            AddIf(have, "realm", state.Digests.Realm);
        }

        request["have"] = have;
        if (lapsEnvelope is not null)
        {
            request["laps_envelope"] = lapsEnvelope;
        }

        if (bitlockerEnvelopes.Count > 0)
        {
            request["bitlocker_envelopes"] = JsonAccess.ToJsonArray(bitlockerEnvelopes.Take(BitLockerEscrow.MaxEnvelopes));
        }

        return request;
    }

    private static void AddIf(JsonObject o, string name, string? value)
    {
        if (value is not null)
        {
            o[name] = value;
        }
    }

    private async Task<(int Changes, bool Unjoin, bool ForceRotate)> ApplyAsync(AgentState state, AgentLedger ledger, SectionCache cache,
        CheckinResponse response, string server, CheckinOptions options, IReadOnlyList<string> sentBitLocker, CancellationToken ct)
    {
        var now = _d.Clock.UtcNow;
        var changes = 0;
        var failures = new List<ApplyFailure>();
        var errors = new List<string>();
        var forced = options.ForceResync || state.ResyncRequested;
        state.ResyncRequested = false;
        state.LastCheckin = now;
        state.LastCheckinServer = server;

        if (response.ServerTime is { } st && (st - now).Duration() > SkewThreshold)
        {
            _d.Events.Warn(EventIds.ClockSkew, $"clock skew {(int)(st - now).TotalSeconds}s against {server}");
            await ResyncTimeAsync(state, ct);
        }

        // 1. realm
        if (response.Realm.Value is { } realm)
        {
            if (!string.Equals(realm.Realm, state.Identity!.Realm, StringComparison.OrdinalIgnoreCase))
            {
                throw new ProtocolException("realm section names a different realm");
            }

            state.Realm = response.RawRealm;
            state.Identity.HostUniqueId ??= realm.HostUniqueId;
            UpdateTrustAnchors(state, realm.CaChainPem);
            try
            {
                var current = KsetupDumpStateParser.Parse(await _d.Ksetup.DumpStateAsync(ct));
                var ops = RealmPlanner.Plan(RealmSpec.From(realm), current);
                await RealmPlanner.ExecuteAsync(_d.Ksetup, ops, ct);
                changes += ops.Count(o => o.Kind != KsetupOpKind.SetEncTypeAttr);
                state.Digests.Realm = realm.Digest ?? response.Realm.Digest;
            }
            catch (ToolFailedException ex)
            {
                state.Digests.Realm = null;
                failures.Add(new ApplyFailure("realm|ksetup", "realm", ex.Message));
            }
        }

        var realmDomains = RealmDomains(state);
        var lapsName = state.LapsDirective is null ? null : JsonAccess.OptString(state.LapsDirective, "account");

        // 2. accounts
        var accountsChanged = false;
        AccountsSection? accounts = null;
        if (response.Accounts.Value is { } a)
        {
            accounts = a;
            cache.Accounts = response.RawAccounts;
        }
        else if (forced && cache.Accounts is not null)
        {
            accounts = AccountsSection.Parse(cache.Accounts);
        }

        if (accounts is not null)
        {
            if (accounts.Truncated)
            {
                _d.Events.Warn(EventIds.ProvisioningTruncated, $"account provisioning truncated at {accounts.Users.Count} users");
            }

            var ops = AccountSyncPlanner.Plan(new AccountSyncInput
            {
                Desired = accounts.Users,
                GraceDays = accounts.GraceDays,
                LocalAccounts = _d.Accounts.List(),
                LocalGroups = _d.Groups.List(),
                Ledger = ledger.Accounts,
                LapsAccountName = lapsName,
                Now = now,
            });
            var exec = new AccountSyncExecutor(_d.Accounts, _d.Groups, _d.Ksetup, _d.Events, _d.Clock);
            var outcome = await exec.ExecuteAsync(ops, ledger, accounts.Users, ct);
            failures.AddRange(outcome.Failures);
            changes += outcome.Changes;
            accountsChanged = outcome.Changes > 0;
            state.Digests.Accounts = outcome.Failures.Count == 0 ? accounts.Digest : null;
            state.LastApply.AccountsDigest = accounts.Digest;
            _d.LogonData.Write(ledger, accounts, realmDomains);
            _d.Store.SaveLedger(ledger);
        }

        var uidToSid = ledger.Accounts.Values.Where(x => !x.Disabled).ToDictionary(x => x.Uid, x => x.Sid, StringComparer.Ordinal);

        // 3. groups (re-applied from cache when account SIDs changed)
        LocalGroupsSection? groups = response.LocalGroups.Value;
        if (groups is not null)
        {
            cache.LocalGroups = response.RawLocalGroups;
        }
        else if ((forced || accountsChanged) && cache.LocalGroups is not null)
        {
            groups = LocalGroupsSection.Parse(cache.LocalGroups);
        }

        if (groups is not null || accountsChanged)
        {
            var lapsSid = lapsName is null ? null : _d.Accounts.FindByName(lapsName)?.Sid;
            var ops = GroupSyncPlanner.Plan(new GroupSyncInput
            {
                Directives = groups?.Groups ?? [],
                EnabledUidToSid = uidToSid,
                LocalGroups = _d.Groups.List(),
                Ledger = ledger.Groups,
                GetMembers = _d.Groups.GetMemberSids,
                Rid500Sid = SafeRid500(),
                LapsAccountSid = lapsSid,
            });
            var outcome = new GroupSyncExecutor(_d.Groups, _d.Events).Execute(ops, ledger);
            failures.AddRange(outcome.Failures);
            changes += outcome.Changes;
            if (groups is not null)
            {
                state.Digests.LocalGroups = outcome.Failures.Count == 0 ? groups.Digest : null;
                state.LastApply.GroupsDigest = groups.Digest;
            }

            _d.Store.SaveLedger(ledger);
        }

        // 4. policy
        PolicySection? policy = response.Policy.Value;
        if (policy is not null)
        {
            cache.Policy = response.RawPolicy;
        }
        else if ((forced || accountsChanged) && cache.Policy is not null)
        {
            policy = PolicySection.Parse(cache.Policy);
        }

        if (policy is not null)
        {
            var r = await _d.Policy.ApplyAsync(policy, ledger, uidToSid, _d.UserHives.IsHiveLoaded, ct);
            failures.AddRange(r.Failures);
            changes += r.Applied + r.Reverted;
            state.Digests.Policy = r.HasFailures ? null : policy.Digest;
            state.LastApply.PolicyDigest = policy.Digest;
            _d.Store.SaveLedger(ledger);
        }

        _d.Store.SaveCache(cache);

        // 5. LAPS
        if (response.RawLaps is not null)
        {
            var laps = response.Laps;
            state.LapsDirective = JsonAccess.Clone(response.RawLaps);
            if (_d.Laps.ProcessAck(state, laps, ledger))
            {
                changes++;
            }

            // A new rotation became due under the new directive (e.g. first run, rotate_now): send it now.
            if (state.Laps.Pending is null && laps.Enabled && _d.Laps.IsDue(state, laps, state.Laps.RotateRequested))
            {
                _followUpWanted = true;
            }
        }

        // 6. BitLocker
        _d.BitLocker.Confirm(sentBitLocker, response.BitLocker);
        state.BitLockerDirective = JsonAccess.Clone(response.RawBitLocker);

        // 7. actions
        var unjoin = false;
        var forceRotate = false;
        var completed = new List<string>();
        foreach (var action in response.Actions)
        {
            switch (action)
            {
                case "resync":
                    state.ResyncRequested = true;
                    _followUpWanted = true;
                    completed.Add(action);
                    break;
                case "rotate-password":
                    forceRotate = true;
                    completed.Add(action);
                    break;
                case "rotate-laps":
                    state.Laps.RotateRequested = true;
                    _followUpWanted = true;
                    completed.Add(action);
                    break;
                case "unjoin":
                    unjoin = true;
                    break;
                default:
                    errors.Add("unknown server action " + action);
                    break;
            }
        }

        state.CompletedActions = completed;
        state.LastApply.Failures = failures.Take(100).ToList();
        state.LastApply.Errors = errors.Take(20).ToList();
        state.LastApply.AppliedAt = now;
        _d.Store.SaveState(state);
        _d.Store.SaveLedger(ledger);
        return (changes, unjoin, forceRotate);
    }

    private string? SafeRid500()
    {
        try
        {
            return _d.Accounts.GetBuiltinAdministrator().Sid;
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    /// <summary>
    /// Extends the trust anchors with the realm CA chain received over a pinned TLS connection. The originally
    /// pinned certificate is always kept (no lock-out on a bad update).
    /// </summary>
    public static void UpdateTrustAnchors(AgentState state, string? caChainPem)
    {
        ArgumentNullException.ThrowIfNull(state);
        if (string.IsNullOrEmpty(caChainPem))
        {
            return;
        }

        try
        {
            var received = CaBundle.ParsePem(caChainPem).Where(CaBundle.IsCa).ToList();
            var existing = state.CaBundlePem is null ? [] : CaBundle.ParsePem(state.CaBundlePem).ToList();
            var all = existing.Concat(received)
                .GroupBy(CaBundle.Sha256, StringComparer.Ordinal)
                .Select(g => g.First())
                .ToList();
            state.CaBundlePem = CaBundle.ToPem(all);
        }
        catch (FormatException)
        {
            // Keep the existing anchors.
        }
    }

    private async Task ResyncTimeAsync(AgentState state, CancellationToken ct)
    {
        if (state.Realm is null || JsonAccess.StringList(state.Realm, "ntp").Count == 0)
        {
            return;
        }

        try
        {
            await _d.Processes.RunAsync(new ProcessSpec(_d.Paths.Tool("w32tm.exe"), ["/resync"], TimeSpan.FromSeconds(60)), ct);
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or IOException)
        {
            _d.Events.Warn(EventIds.ClockSkew, "w32tm /resync failed: " + ex.GetType().Name);
        }
    }

    public static IReadOnlyList<string> RealmServers(AgentState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        return state.Realm is null ? [] : JsonAccess.StringList(state.Realm, "servers");
    }

    public static IReadOnlyList<string> RealmDomains(AgentState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        if (state.Realm is null)
        {
            return state.Identity is null ? [] : [state.Identity.Domain];
        }

        var d = JsonAccess.StringList(state.Realm, "realm_domains").Select(x => x.ToLowerInvariant()).ToList();
        if (d.Count == 0 && JsonAccess.OptString(state.Realm, "domain") is { } dom)
        {
            d.Add(dom.ToLowerInvariant());
        }

        return d;
    }
}

/// <summary>The <c>report</c> object of <c>wincheckin</c> (design §7.6.1), bounded to 32 KiB.</summary>
public static class CheckinReport
{
    public static JsonObject Build(AgentState state, AgentLedger ledger, ISystemInfo system, IClock clock)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(ledger);
        ArgumentNullException.ThrowIfNull(system);
        ArgumentNullException.ThrowIfNull(clock);
        var applied = new JsonObject
        {
            ["policy_digest"] = state.LastApply.PolicyDigest,
            ["accounts_digest"] = state.LastApply.AccountsDigest,
            ["groups_digest"] = state.LastApply.GroupsDigest,
            ["applied_at"] = state.LastApply.AppliedAt is { } at ? Rfc3339.Format(at) : null,
            ["failures"] = Failures(state.LastApply.Failures, 100),
            ["actions"] = JsonAccess.ToJsonArray(state.CompletedActions),
        };
        var report = new JsonObject
        {
            ["uptime_s"] = (long)system.GetUptime().TotalSeconds,
            ["ip_addresses"] = JsonAccess.ToJsonArray(system.GetIpAddresses().Take(32)),
            ["logged_on_users"] = JsonAccess.ToJsonArray(system.GetLoggedOnUsers().Take(64)),
            ["applied"] = applied,
            ["laps"] = new JsonObject { ["applied_seq"] = state.Laps.AppliedSeq },
            ["machine_password_last_set"] = state.MachinePasswordLastSet is { } ls ? Rfc3339.Format(ls) : null,
            ["errors"] = JsonAccess.ToJsonArray(state.LastApply.Errors.Take(20).Select(e => Truncate(e, 512))),
        };

        // Keep the canonical size within 32 KiB by shedding failures first.
        var limit = 100;
        while (CanonicalJson.Serialize(report).Length > CheckinService.MaxReportBytes && limit > 0)
        {
            limit /= 2;
            applied["failures"] = Failures(state.LastApply.Failures, limit);
        }

        return report;
    }

    private static JsonArray Failures(IEnumerable<ApplyFailure> failures, int limit)
    {
        var arr = new JsonArray();
        foreach (var f in failures.Take(limit))
        {
            arr.Add(new JsonObject
            {
                ["key"] = Truncate(f.Key, 512),
                ["id"] = Truncate(f.Id, 64),
                ["error"] = Truncate(Redactor.Scrub(f.Error), 512),
            });
        }

        return arr;
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..max];
}
