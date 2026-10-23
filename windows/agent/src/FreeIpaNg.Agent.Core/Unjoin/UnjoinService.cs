using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Checkin;
using FreeIpaNg.Agent.Core.Events;
using FreeIpaNg.Agent.Core.Policy;
using FreeIpaNg.Agent.Core.Policy.Modules;
using FreeIpaNg.Agent.Core.Realm;
using FreeIpaNg.Agent.Core.State;
using FreeIpaNg.Agent.Core.Tools;

namespace FreeIpaNg.Agent.Core.Unjoin;

public sealed record UnjoinOptions
{
    public bool KeepAccounts { get; init; }

    /// <summary>MSI uninstall: managed accounts are deleted unless <see cref="KeepAccounts"/>.</summary>
    public bool Uninstall { get; init; }

    /// <summary>Report <c>state=unjoined</c> while the credentials still work.</summary>
    public bool ReportToServer { get; init; } = true;

    /// <summary>Enrollment rollback (design §13.4 <c>RollingBack</c>): same local steps, no server report.</summary>
    public bool RollbackOnly { get; init; }
}

public sealed record UnjoinResult(int Failures);

/// <summary>Unjoin (design §13.18): revert the ledger, remove the realm, disable or delete managed accounts, remove the logon task, report, wipe secrets.</summary>
public sealed class UnjoinService
{
    private readonly AgentStore _store;
    private readonly PolicyEngine _policy;
    private readonly IFirewall _firewall;
    private readonly RealmConfigurator _realm;
    private readonly ILocalAccounts _accounts;
    private readonly ILocalGroups _groups;
    private readonly IScheduledTasks _tasks;
    private readonly IUserLogonDataStore _logonData;
    private readonly IUserHiveWriter _hives;
    private readonly Func<CheckinService> _checkin;
    private readonly AgentEventWriter _events;

    public UnjoinService(AgentStore store, PolicyEngine policy, IFirewall firewall, RealmConfigurator realm, ILocalAccounts accounts,
        ILocalGroups groups, IScheduledTasks tasks, IUserLogonDataStore logonData, IUserHiveWriter hives, Func<CheckinService> checkin,
        AgentEventWriter events)
    {
        _store = store;
        _policy = policy;
        _firewall = firewall;
        _realm = realm;
        _accounts = accounts;
        _groups = groups;
        _tasks = tasks;
        _logonData = logonData;
        _hives = hives;
        _checkin = checkin;
        _events = events;
    }

    public async Task<UnjoinResult> RunAsync(UnjoinOptions options, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(options);
        var failures = 0;
        var state = _store.LoadState();
        var ledger = _store.LoadLedger();

        // 1. Revert the whole ledger and remove the firewall group.
        var revert = await _policy.RevertAllAsync(ledger, _hives.IsHiveLoaded, cancellationToken);
        failures += revert.Failures.Count;
        failures += Try(() =>
        {
            foreach (var rule in _firewall.ListRules(FirewallModule.Grouping))
            {
                _firewall.Remove(rule.Name, FirewallModule.Grouping);
            }
        });

        // 2. ksetup: mappings, host-to-realm maps and the realm.
        if (state.Identity is not null)
        {
            var mapped = ledger.Accounts.Values.Select(a => a.MappedPrincipal).OfType<string>().ToList();
            try
            {
                await _realm.RemoveAsync(state.Identity.Realm, mapped, cancellationToken);
            }
            catch (ToolFailedException)
            {
                failures++;
            }

            foreach (var a in ledger.Accounts.Values)
            {
                a.MappedPrincipal = null;
                a.MappedName = null;
            }
        }

        // 3. Managed accounts and the members the agent added.
        var delete = options.Uninstall && !options.KeepAccounts;
        foreach (var a in ledger.Accounts.Values.ToList())
        {
            failures += Try(() =>
            {
                if (_accounts.FindBySid(a.Sid) is null)
                {
                    return;
                }

                if (delete)
                {
                    _accounts.Delete(a.Sid);
                    ledger.Accounts.Remove(a.UniqueId);
                }
                else
                {
                    _accounts.SetDisabled(a.Sid, true);
                    a.Disabled = true;
                }
            });
        }

        foreach (var g in ledger.Groups.Values.ToList())
        {
            failures += Try(() =>
            {
                if (_groups.FindBySid(g.Sid) is null)
                {
                    ledger.Groups.Remove(g.Key);
                    return;
                }

                foreach (var m in g.AddedMembers.ToList())
                {
                    if (_groups.GetMemberSids(g.Sid).Contains(m, StringComparer.OrdinalIgnoreCase))
                    {
                        _groups.RemoveMember(g.Sid, m);
                    }
                }

                if (g.CreatedByAgent && _groups.GetMemberSids(g.Sid).Count == 0)
                {
                    _groups.Delete(g.Sid);
                }

                ledger.Groups.Remove(g.Key);
            });
        }

        // 4. Logon task and per-user files.
        try
        {
            await _tasks.DeleteAsync(LogonTask.TaskPath, cancellationToken);
        }
        catch (ToolFailedException)
        {
            // Not installed.
        }

        foreach (var sid in _logonData.ListSids())
        {
            failures += Try(() => _logonData.Delete(sid));
        }

        _store.SaveLedger(ledger);

        // 5. Report while the credentials still work.
        if (options.ReportToServer && !options.RollbackOnly && state.MachinePassword is not null)
        {
            try
            {
                await _checkin().RunAsync(new CheckinOptions { ReportedState = "unjoined", ReportOnly = true, SkipRotation = true, SkipUpdate = true }, cancellationToken);
            }
            catch (Exception ex) when (ex is Transport.TransportException or Protocol.IpaRpcException or KerberosAuthenticationException)
            {
                failures++;
            }
        }

        // 6. Wipe the secrets. The Event Log is kept.
        state = _store.LoadState();
        state.MachinePassword = null;
        state.Rotation = new RotationRecord();
        state.Laps.Pending = null;
        state.Enrollment = new EnrollmentRecord { State = options.RollbackOnly ? EnrollmentState.New : EnrollmentState.Unjoined };
        state.Digests = new SectionDigests();
        _store.SaveState(state);
        _store.SaveCache(new SectionCache());
        if (!options.RollbackOnly)
        {
            _events.Warn(EventIds.Unjoined, $"host unjoined (failures={failures}); a reboot is recommended; run winhost-disable or winhost-del on the server");
        }

        return new UnjoinResult(failures);
    }

    private static int Try(Action action)
    {
        try
        {
            action();
            return 0;
        }
        catch (Exception ex) when (ex is InvalidOperationException or UnauthorizedAccessException or System.ComponentModel.Win32Exception or IOException)
        {
            return 1;
        }
    }
}
