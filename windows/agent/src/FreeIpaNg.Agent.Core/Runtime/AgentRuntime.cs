using System.Security.Cryptography.X509Certificates;
using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Checkin;
using FreeIpaNg.Agent.Core.Common;
using FreeIpaNg.Agent.Core.Enrollment;
using FreeIpaNg.Agent.Core.Events;
using FreeIpaNg.Agent.Core.Policy;
using FreeIpaNg.Agent.Core.Protocol;
using FreeIpaNg.Agent.Core.State;
using FreeIpaNg.Agent.Core.Tools;
using FreeIpaNg.Agent.Core.Transport;
using FreeIpaNg.Agent.Core.Unjoin;

namespace FreeIpaNg.Agent.Core.Runtime;

/// <summary>Trust anchors read from <c>state.json</c> (the pinned IPA CA and later realm CA certificates).</summary>
public sealed class StateTrustAnchorSource : ITrustAnchorSource
{
    private readonly AgentStore _store;
    private string? _pem;
    private IReadOnlyList<X509Certificate2> _certs = [];

    public StateTrustAnchorSource(AgentStore store)
    {
        _store = store;
    }

    public IReadOnlyList<X509Certificate2> GetIpaCaCertificates()
    {
        var pem = _store.LoadState().CaBundlePem;
        if (pem is null)
        {
            return [];
        }

        if (!string.Equals(pem, _pem, StringComparison.Ordinal))
        {
            _certs = CaBundle.ParsePem(pem);
            _pem = pem;
        }

        return _certs;
    }
}

public enum CycleKind
{
    Scheduled,
    CheckinNow,
    RotateMachinePassword,
    RotateLaps,
    EscrowBitLocker,
    ApplyPolicy,
}

/// <summary>
/// One work cycle under the machine-wide lock (design §13.3, §13.7): drives enrollment until operational, then
/// the check-in loop. Returns the delay until the next cycle.
/// </summary>
public sealed class AgentRuntime
{
    public static readonly TimeSpan LockTimeout = TimeSpan.FromMinutes(10);

    private readonly AgentStore _store;
    private readonly EnrollmentStateMachine _enrollment;
    private readonly CheckinService _checkin;
    private readonly UnjoinService _unjoin;
    private readonly PolicyEngine _policy;
    private readonly IAgentLock _lock;
    private readonly IScheduledTasks _tasks;
    private readonly IAgentPaths _paths;
    private readonly AgentEventWriter _events;
    private readonly IClock _clock;
    private readonly IJitter _jitter;

    public AgentRuntime(AgentStore store, EnrollmentStateMachine enrollment, CheckinService checkin, UnjoinService unjoin, PolicyEngine policy,
        IAgentLock agentLock, IScheduledTasks tasks, IAgentPaths paths, AgentEventWriter events, IClock clock, IJitter jitter)
    {
        _store = store;
        _enrollment = enrollment;
        _checkin = checkin;
        _unjoin = unjoin;
        _policy = policy;
        _lock = agentLock;
        _tasks = tasks;
        _paths = paths;
        _events = events;
        _clock = clock;
        _jitter = jitter;
    }

    public async Task<TimeSpan> RunCycleAsync(CycleKind kind, CancellationToken cancellationToken)
    {
        using var handle = _lock.TryAcquire(LockTimeout);
        if (handle is null)
        {
            return TimeSpan.FromMinutes(1);
        }

        var state = _store.LoadState();
        if (state.Enrollment.State == EnrollmentState.New && state.Enrollment.Server is null)
        {
            if (!_enrollment.BeginFromBootstrap())
            {
                return TimeSpan.FromMinutes(15);
            }

            state = _store.LoadState();
        }

        if (state.Enrollment.State is EnrollmentState.Failed or EnrollmentState.Unjoined)
        {
            return TimeSpan.FromHours(1);
        }

        if (state.Enrollment.State != EnrollmentState.Operational)
        {
            var r = await _enrollment.RunAsync(null, cancellationToken);
            if (r.State == EnrollmentState.RebootPending)
            {
                // Keep accounts and policy fresh while the reboot is deferred.
                await _checkin.RunAsync(new CheckinOptions { ReportedState = "enrolling", SkipRotation = true, SkipUpdate = true }, cancellationToken);
                return Interval(_store.LoadState());
            }

            if (r.State != EnrollmentState.Operational)
            {
                var next = _store.LoadState().Enrollment.NextAttemptAt;
                return next is { } n && n > _clock.UtcNow ? n - _clock.UtcNow : TimeSpan.FromMinutes(5);
            }

            await EnsureLogonTaskAsync(cancellationToken);
            return Interval(_store.LoadState());
        }

        await EnsureLogonTaskAsync(cancellationToken);
        var options = kind switch
        {
            CycleKind.RotateMachinePassword => new CheckinOptions { ForceMachinePasswordRotation = true },
            CycleKind.RotateLaps => new CheckinOptions { ForceLapsRotation = true },
            CycleKind.ApplyPolicy => new CheckinOptions { ForceResync = true, SkipUpdate = true },
            _ => new CheckinOptions(),
        };
        var result = await _checkin.RunAsync(options, cancellationToken);
        if (result.UnjoinRequested)
        {
            await _unjoin.RunAsync(new UnjoinOptions(), cancellationToken);
            return TimeSpan.FromHours(1);
        }

        return result.Status == CheckinStatus.ServerUnreachable ? TimeSpan.FromMinutes(5) : Interval(_store.LoadState());
    }

    /// <summary>The check-in interval ± 10 % (design §13.7).</summary>
    public TimeSpan Interval(AgentState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        var seconds = state.Realm is null ? 900 : (int)(JsonAccess.OptInt(state.Realm, "checkin_interval") ?? 900);
        seconds = Math.Clamp(seconds, 300, 86400);
        var factor = 0.9 + (0.2 * _jitter.NextFraction());
        return TimeSpan.FromSeconds(seconds * factor);
    }

    /// <summary>Applies one user's registry policy at session logon (hive loaded now).</summary>
    public async Task OnUserLogonAsync(string sid, CancellationToken cancellationToken)
    {
        using var handle = _lock.TryAcquire(TimeSpan.FromMinutes(2));
        if (handle is null)
        {
            return;
        }

        var ledger = _store.LoadLedger();
        var account = ledger.Accounts.Values.FirstOrDefault(a => !a.Disabled && string.Equals(a.Sid, sid, StringComparison.OrdinalIgnoreCase));
        var cache = _store.LoadCache();
        if (account is null || cache.Policy is null)
        {
            return;
        }

        var result = await _policy.ApplyUserAsync(PolicySection.Parse(cache.Policy), ledger, account.Uid, sid, cancellationToken);
        _store.SaveLedger(ledger);
        if (result.HasFailures)
        {
            var state = _store.LoadState();
            state.Digests.Policy = null;
            _store.SaveState(state);
        }
    }

    public async Task EnsureLogonTaskAsync(CancellationToken cancellationToken)
    {
        var ledger = _store.LoadLedger();
        if (ledger.LogonTaskInstalled)
        {
            return;
        }

        try
        {
            await _tasks.CreateOrReplaceAsync(LogonTask.TaskPath, LogonTask.BuildXml(_paths.AgentExecutable), cancellationToken);
            ledger.LogonTaskInstalled = true;
            _store.SaveLedger(ledger);
        }
        catch (ToolFailedException ex)
        {
            _events.Warn(EventIds.InternalError, "the user logon task could not be created: " + ex.Message);
        }
    }
}
