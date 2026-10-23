using System.Text.Json.Nodes;
using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Auth;
using FreeIpaNg.Agent.Core.Common;
using FreeIpaNg.Agent.Core.Events;
using FreeIpaNg.Agent.Core.Protocol;
using FreeIpaNg.Agent.Core.Realm;
using FreeIpaNg.Agent.Core.State;
using FreeIpaNg.Agent.Core.Transport;

namespace FreeIpaNg.Agent.Core.Rotation;

public enum RotationOutcome
{
    NotDue,
    Rotated,
    InProgress,
    Recovered,
    Aborted,
    Broken,
}

/// <summary>
/// Crash-safe machine password rotation (design §13.6). Persisted phases: <c>Idle</c>,
/// <c>Pending{pw_new, S, started}</c>, <c>ServerDone{kvno}</c>, <c>LocalDone</c>; <c>Broken</c> needs re-enrollment.
/// The server keeps no old keys (DW-10); recovery probes the KDC on S with both passwords.
/// </summary>
public sealed class MachinePasswordRotator
{
    private readonly AgentStore _store;
    private readonly ISecretProtector _protector;
    private readonly IKerberosClient _kerberos;
    private readonly JsonRpcClient _rpc;
    private readonly IKsetup _ksetup;
    private readonly IClock _clock;
    private readonly IJitter _jitter;
    private readonly AgentEventWriter _events;
    private readonly HostNegotiateAuthenticator _hostAuth;

    public MachinePasswordRotator(AgentStore store, ISecretProtector protector, IKerberosClient kerberos, JsonRpcClient rpc, IKsetup ksetup,
        IClock clock, IJitter jitter, AgentEventWriter events, HostNegotiateAuthenticator hostAuth)
    {
        _store = store;
        _protector = protector;
        _kerberos = kerberos;
        _rpc = rpc;
        _ksetup = ksetup;
        _clock = clock;
        _jitter = jitter;
        _events = events;
        _hostAuth = hostAuth;
    }

    /// <summary>True when a rotation is due: age ≥ max age minus up to 10 % jitter, or forced.</summary>
    public bool IsDue(AgentState state, MachinePasswordDirective directive, bool forced)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(directive);
        if (forced || directive.RotateNow)
        {
            return true;
        }

        if (state.MachinePasswordLastSet is not { } last)
        {
            return true;
        }

        state.Rotation.JitterFraction ??= _jitter.NextFraction();
        var maxAge = TimeSpan.FromDays(directive.MaxAgeDays);
        var due = last + maxAge - TimeSpan.FromTicks((long)(maxAge.Ticks * 0.1 * state.Rotation.JitterFraction.Value));
        return _clock.UtcNow >= due;
    }

    /// <summary>Resolves a non-idle phase left by a crash or an ambiguous failure. Call before any check-in.</summary>
    public async Task<RotationOutcome> RecoverAsync(CancellationToken cancellationToken)
    {
        var state = _store.LoadState();
        return state.Rotation.Phase switch
        {
            RotationPhase.Idle => RotationOutcome.NotDue,
            RotationPhase.Broken => RotationOutcome.Broken,
            _ => await ContinueAsync(state, recovering: true, cancellationToken),
        };
    }

    /// <summary>Starts a rotation if due (or forced) against <paramref name="server"/>, and drives it to completion.</summary>
    public async Task<RotationOutcome> RotateIfDueAsync(MachinePasswordDirective directive, bool forced, string server, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(directive);
        var state = _store.LoadState();
        if (state.Rotation.Phase != RotationPhase.Idle)
        {
            return await ContinueAsync(state, recovering: true, cancellationToken);
        }

        if (!state.IsJoined || !IsDue(state, directive, forced))
        {
            _store.SaveState(state);
            return RotationOutcome.NotDue;
        }

        using (var pwNew = PasswordGenerator.MachinePassword())
        {
            state.Rotation = new RotationRecord
            {
                Phase = RotationPhase.Pending,
                PendingPassword = _protector.ProtectToBase64(pwNew),
                Server = server,
                Started = _clock.UtcNow,
            };
        }

        _store.SaveState(state);

        // A TGT obtained before an ambiguous rotation is never reused (§13.6 rule 5).
        _hostAuth.Invalidate();
        return await ContinueAsync(state, recovering: false, cancellationToken);
    }

    private async Task<RotationOutcome> ContinueAsync(AgentState state, bool recovering, CancellationToken ct)
    {
        var r = state.Rotation;
        var server = r.Server ?? throw new InvalidOperationException("rotation without a pinned server");
        var identity = state.Identity ?? throw new InvalidOperationException("rotation without identity");
        var principal = "host/" + identity.Fqdn;
        var kdcs = new[] { server };
        var outcome = RotationOutcome.InProgress;

        if (r.Phase == RotationPhase.Pending)
        {
            if (recovering)
            {
                var probe = await ProbeBothAsync(state, principal, identity.Realm, kdcs, ct);
                switch (probe)
                {
                    case PendingProbe.NewWorks:
                        r.Phase = RotationPhase.ServerDone;
                        _store.SaveState(state);
                        _events.Info(EventIds.MachinePasswordRecovered, $"pending machine password rotation recovered: server has the new key (server={server})");
                        outcome = RotationOutcome.Recovered;
                        break;
                    case PendingProbe.CurrentWorks:
                        state.Rotation = new RotationRecord();
                        _store.SaveState(state);
                        _events.Info(EventIds.MachinePasswordRecovered, $"pending machine password rotation dropped: server unchanged (server={server})");
                        return RotationOutcome.Aborted;
                    case PendingProbe.BothFail:
                        r.Phase = RotationPhase.Broken;
                        _store.SaveState(state);
                        _events.Error(EventIds.NeedsReenrollment,
                            "machine password rotation broken: neither password is accepted; re-enroll with winhost-mod --random and fng-agent enroll --otp");
                        return RotationOutcome.Broken;
                    default:
                        return RotationOutcome.InProgress;
                }
            }
            else
            {
                var call = await CallServerAsync(state, principal, identity.Realm, server, ct);
                if (call == ServerCall.Definitive)
                {
                    state.Rotation = new RotationRecord();
                    _store.SaveState(state);
                    return RotationOutcome.Aborted;
                }

                if (call == ServerCall.Ambiguous)
                {
                    r.Attempts++;
                    _store.SaveState(state);
                    return RotationOutcome.InProgress;
                }
            }
        }

        if (r.Phase == RotationPhase.ServerDone)
        {
            using var pwNew = _protector.UnprotectFromBase64(r.PendingPassword!);
            try
            {
                await _ksetup.SetComputerPasswordAsync(pwNew, ct);
            }
            catch (ToolFailedException ex)
            {
                _events.Warn(EventIds.MachinePasswordRotationFailed, "ksetup /setcomputerpassword failed during rotation: " + ex.Message);
                return RotationOutcome.InProgress;
            }

            r.Phase = RotationPhase.LocalDone;
            _store.SaveState(state);
        }

        if (r.Phase == RotationPhase.LocalDone)
        {
            using var pwNew = _protector.UnprotectFromBase64(r.PendingPassword!);
            var verify = await _kerberos.ProbeAsync(new KerberosLogin(principal, identity.Realm, pwNew, kdcs), ct);
            if (verify == ProbeOutcome.Inconclusive)
            {
                return RotationOutcome.InProgress;
            }

            if (verify == ProbeOutcome.AuthFailed)
            {
                r.Phase = RotationPhase.Broken;
                _store.SaveState(state);
                _events.Error(EventIds.NeedsReenrollment, "new machine password rejected after rotation; re-enrollment required");
                return RotationOutcome.Broken;
            }

            var kvno = r.Kvno;
            state.MachinePassword = r.PendingPassword;
            state.MachinePasswordLastSet = _clock.UtcNow;
            if (kvno is not null)
            {
                identity.Kvno = kvno;
            }

            state.Rotation = new RotationRecord();
            _store.SaveState(state);
            _hostAuth.Invalidate();
            _events.Info(EventIds.MachinePasswordRotated, $"machine password rotated kvno={kvno?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "?"} server={server}");
            return outcome == RotationOutcome.Recovered ? RotationOutcome.Recovered : RotationOutcome.Rotated;
        }

        return outcome;
    }

    private enum PendingProbe
    {
        NewWorks,
        CurrentWorks,
        BothFail,
        Unknown,
    }

    private enum ServerCall
    {
        Done,
        Ambiguous,
        Definitive,
    }

    private async Task<PendingProbe> ProbeBothAsync(AgentState state, string principal, string realm, IReadOnlyList<string> kdcs, CancellationToken ct)
    {
        using var pwNew = _protector.UnprotectFromBase64(state.Rotation.PendingPassword!);
        var n = await _kerberos.ProbeAsync(new KerberosLogin(principal, realm, pwNew, kdcs), ct);
        if (n == ProbeOutcome.Success)
        {
            return PendingProbe.NewWorks;
        }

        using var pwCur = _protector.UnprotectFromBase64(state.MachinePassword!);
        var c = await _kerberos.ProbeAsync(new KerberosLogin(principal, realm, pwCur, kdcs), ct);
        if (c == ProbeOutcome.Success)
        {
            return PendingProbe.CurrentWorks;
        }

        return n == ProbeOutcome.AuthFailed && c == ProbeOutcome.AuthFailed ? PendingProbe.BothFail : PendingProbe.Unknown;
    }

    private async Task<ServerCall> CallServerAsync(AgentState state, string principal, string realm, string server, CancellationToken ct)
    {
        using var pwCur = _protector.UnprotectFromBase64(state.MachinePassword!);
        using var pwNew = _protector.UnprotectFromBase64(state.Rotation.PendingPassword!);
        using var auth = new LoginNegotiateAuthenticator(_kerberos, new KerberosLogin(principal, realm, pwCur, [server]));
        try
        {
            var output = await _rpc.CallAsync(server, "winhost_rotate_password/1", [],
                new JsonObject { ["machine_password"] = pwNew.Reveal() }, auth, ct);
            var result = JsonRpcClient.UnwrapResult(output);
            state.Rotation.Kvno = (int?)JsonAccess.OptInt(result, "kvno");
            state.Rotation.Phase = RotationPhase.ServerDone;
            _store.SaveState(state);
            return ServerCall.Done;
        }
        catch (IpaRpcException ex) when (ex.ErrorName == "ValidationError")
        {
            // The 10-minute guard (§7.4) may mean an earlier attempt succeeded: resolve by probing.
            _events.Warn(EventIds.MachinePasswordRotationFailed, "rotation refused by the server guard; probing");
            return ServerCall.Ambiguous;
        }
        catch (IpaRpcException ex)
        {
            _events.Warn(EventIds.MachinePasswordRotationFailed, $"rotation refused: {ex.ErrorName}");
            return ServerCall.Definitive;
        }
        catch (KerberosAuthenticationException ex) when (ex.IsDefinitiveAuthFailure)
        {
            _events.Error(EventIds.AuthenticationFailed, "current machine password rejected before rotation");
            return ServerCall.Definitive;
        }
        catch (Exception ex) when (ex is TransportException or HttpStatusException or KerberosAuthenticationException or ProtocolException)
        {
            _events.Warn(EventIds.MachinePasswordRotationFailed, $"rotation outcome unknown ({ex.GetType().Name}); will probe");
            return ServerCall.Ambiguous;
        }
    }
}
