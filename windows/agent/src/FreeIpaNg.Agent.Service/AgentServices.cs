using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Auth;
using FreeIpaNg.Agent.Core.Checkin;
using FreeIpaNg.Agent.Core.Cli;
using FreeIpaNg.Agent.Core.Enrollment;
using FreeIpaNg.Agent.Core.Escrow;
using FreeIpaNg.Agent.Core.Events;
using FreeIpaNg.Agent.Core.Policy;
using FreeIpaNg.Agent.Core.Policy.Modules;
using FreeIpaNg.Agent.Core.Protocol;
using FreeIpaNg.Agent.Core.Realm;
using FreeIpaNg.Agent.Core.Rotation;
using FreeIpaNg.Agent.Core.Runtime;
using FreeIpaNg.Agent.Core.State;
using FreeIpaNg.Agent.Core.Tools;
using FreeIpaNg.Agent.Core.Transport;
using FreeIpaNg.Agent.Core.Unjoin;
using FreeIpaNg.Agent.Core.Update;
using FreeIpaNg.Agent.Core.UserLogon;
using FreeIpaNg.Agent.Kerberos;
using FreeIpaNg.Agent.Platform.Windows;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace FreeIpaNg.Agent.Service;

/// <summary>DI composition: Windows adapters for every Core interface, then the Core services (design §13.2).</summary>
internal static class AgentServices
{
    public static IServiceCollection AddFngAgent(this IServiceCollection s)
    {
        // Platform adapters.
        s.AddSingleton<IClock, SystemClock>();
        s.AddSingleton<IJitter, CryptoJitter>();
        s.AddSingleton<IDelay, TaskDelay>();
        s.AddSingleton<IAgentPaths, WindowsAgentPaths>();
        s.AddSingleton<ISecretProtector, DpapiSecretProtector>();
        s.AddSingleton<IDirectorySecurer, WindowsDirectorySecurer>();
        s.AddSingleton<IStateStore>(sp => new FileStateStore(sp.GetRequiredService<IAgentPaths>().DataDirectory));
        s.AddSingleton<AgentStore>();
        s.AddSingleton<IProcessRunner, WindowsProcessRunner>();
        s.AddSingleton<IKsetup>(sp => new KsetupTool(sp.GetRequiredService<IProcessRunner>(), sp.GetRequiredService<IAgentPaths>().Tool("ksetup.exe")));
        s.AddSingleton<ISystemInfo, WindowsSystemInfo>();
        s.AddSingleton<IComputerIdentity, WindowsComputerIdentity>();
        s.AddSingleton<IReboot, WindowsReboot>();
        s.AddSingleton<IBootstrapSource, RegistryBootstrapSource>();
        s.AddSingleton<ILocalAccounts, NetApiLocalAccounts>();
        s.AddSingleton<ILocalGroups, NetApiLocalGroups>();
        s.AddSingleton<IRegistryPolicyStore, LgpoRegistryPolicyStore>();
        s.AddSingleton<WindowsLiveRegistry>();
        s.AddSingleton<IMachineRegistry>(sp => sp.GetRequiredService<WindowsLiveRegistry>());
        s.AddSingleton<IUserHiveWriter>(sp => sp.GetRequiredService<WindowsLiveRegistry>());
        s.AddSingleton<ISecurityTemplate>(sp =>
        {
            var p = sp.GetRequiredService<IAgentPaths>();
            return new SeceditTool(sp.GetRequiredService<IProcessRunner>(), p.Tool("secedit.exe"), p.SeceditDirectory);
        });
        s.AddSingleton<IAuditPolicy>(sp =>
        {
            var p = sp.GetRequiredService<IAgentPaths>();
            return new AuditpolTool(sp.GetRequiredService<IProcessRunner>(), p.Tool("auditpol.exe"), p.BackupsDirectory);
        });
        s.AddSingleton<IFirewall, WindowsFirewall>();
        s.AddSingleton<IServiceControl, ScmServiceControl>();
        s.AddSingleton<ICertificateStore, WindowsCertificateStore>();
        s.AddSingleton<IBitLocker, WmiBitLocker>();
        s.AddSingleton<IEventSink, EventLogSink>();
        s.AddSingleton<AgentEventWriter>();
        s.AddSingleton<IScheduledTasks>(sp =>
        {
            var p = sp.GetRequiredService<IAgentPaths>();
            return new SchtasksTool(sp.GetRequiredService<IProcessRunner>(), p.Tool("schtasks.exe"), p.DataDirectory);
        });
        s.AddSingleton<IMsiInstaller>(sp => new MsiexecTool(sp.GetRequiredService<IProcessRunner>(), sp.GetRequiredService<IAgentPaths>().Tool("msiexec.exe")));
        s.AddSingleton<ICodeSignatureVerifier, WinTrustCodeSignatureVerifier>();
        s.AddSingleton<IUserLogonDataStore>(sp => new FileUserLogonDataStore(sp.GetRequiredService<IAgentPaths>().UsersDirectory, sp.GetRequiredService<IDirectorySecurer>()));
        s.AddSingleton<IDriveMapper, WindowsDriveMapper>();
        s.AddSingleton<ICurrentUser, WindowsCurrentUser>();
        s.AddSingleton<IAgentLock, GlobalMutexLock>();
        s.AddSingleton<IAgentConsole, WindowsConsole>();
        s.AddSingleton<ITrustAnchorSource, StateTrustAnchorSource>();
        s.AddSingleton<PinnedHttpTransport>();
        s.AddSingleton<IHttpTransport>(sp => sp.GetRequiredService<PinnedHttpTransport>());
        s.AddSingleton<IKerberosClient>(sp => new KerberosNetClient(sp.GetRequiredService<ILoggerFactory>(), null));
        s.AddSingleton(_ => AgentVersionInfo.FromAssembly(typeof(AgentServices).Assembly));

        // Core services.
        s.AddSingleton<JsonRpcClient>();
        s.AddSingleton<WinJoinClient>();
        s.AddSingleton(sp =>
        {
            var store = sp.GetRequiredService<AgentStore>();
            return new HostNegotiateAuthenticator(sp.GetRequiredService<IKerberosClient>(), sp.GetRequiredService<ISecretProtector>(),
                sp.GetRequiredService<IClock>(), () => HostNegotiateAuthenticator.FromState(store.LoadState()));
        });
        s.AddSingleton(sp => new PolicyEngine(
            [
                new RegistryPolicyModule(sp.GetRequiredService<IRegistryPolicyStore>(), sp.GetRequiredService<IMachineRegistry>()),
                new SeceditModule(sp.GetRequiredService<ISecurityTemplate>(), sp.GetRequiredService<IMachineRegistry>()),
                new AuditModule(sp.GetRequiredService<IAuditPolicy>(), Path.Combine(sp.GetRequiredService<IAgentPaths>().BackupsDirectory, "auditpol-original.csv")),
                new FirewallModule(sp.GetRequiredService<IFirewall>()),
                new ServiceModule(sp.GetRequiredService<IServiceControl>()),
                new CertificateModule(sp.GetRequiredService<ICertificateStore>()),
                new UserRegistryModule(sp.GetRequiredService<IUserHiveWriter>()),
                new DriveMapModule(sp.GetRequiredService<IUserLogonDataStore>()),
            ],
            sp.GetRequiredService<AgentEventWriter>(),
            sp.GetRequiredService<IClock>()));
        s.AddSingleton<LapsManager>();
        s.AddSingleton<BitLockerEscrow>();
        s.AddSingleton<MachinePasswordRotator>();
        s.AddSingleton<UpdateManager>();
        s.AddSingleton<UserLogonDataWriter>();
        s.AddSingleton<RealmConfigurator>();
        s.AddSingleton(sp => new CheckinService(new CheckinDependencies
        {
            Store = sp.GetRequiredService<AgentStore>(),
            System = sp.GetRequiredService<ISystemInfo>(),
            Rpc = sp.GetRequiredService<JsonRpcClient>(),
            Http = sp.GetRequiredService<IHttpTransport>(),
            HostAuth = sp.GetRequiredService<HostNegotiateAuthenticator>(),
            Ksetup = sp.GetRequiredService<IKsetup>(),
            Accounts = sp.GetRequiredService<ILocalAccounts>(),
            Groups = sp.GetRequiredService<ILocalGroups>(),
            UserHives = sp.GetRequiredService<IUserHiveWriter>(),
            Policy = sp.GetRequiredService<PolicyEngine>(),
            Laps = sp.GetRequiredService<LapsManager>(),
            BitLocker = sp.GetRequiredService<BitLockerEscrow>(),
            Rotator = sp.GetRequiredService<MachinePasswordRotator>(),
            Updates = sp.GetRequiredService<UpdateManager>(),
            LogonData = sp.GetRequiredService<UserLogonDataWriter>(),
            Processes = sp.GetRequiredService<IProcessRunner>(),
            Paths = sp.GetRequiredService<IAgentPaths>(),
            Events = sp.GetRequiredService<AgentEventWriter>(),
            Clock = sp.GetRequiredService<IClock>(),
            Jitter = sp.GetRequiredService<IJitter>(),
            Delay = sp.GetRequiredService<IDelay>(),
            Version = sp.GetRequiredService<AgentVersionInfo>(),
        }));
        s.AddSingleton(sp => new UnjoinService(
            sp.GetRequiredService<AgentStore>(),
            sp.GetRequiredService<PolicyEngine>(),
            sp.GetRequiredService<IFirewall>(),
            sp.GetRequiredService<RealmConfigurator>(),
            sp.GetRequiredService<ILocalAccounts>(),
            sp.GetRequiredService<ILocalGroups>(),
            sp.GetRequiredService<IScheduledTasks>(),
            sp.GetRequiredService<IUserLogonDataStore>(),
            sp.GetRequiredService<IUserHiveWriter>(),
            sp.GetRequiredService<CheckinService>,
            sp.GetRequiredService<AgentEventWriter>()));
        s.AddSingleton(sp => new EnrollmentStateMachine(new EnrollmentDependencies
        {
            Store = sp.GetRequiredService<AgentStore>(),
            Protector = sp.GetRequiredService<ISecretProtector>(),
            System = sp.GetRequiredService<ISystemInfo>(),
            ComputerIdentity = sp.GetRequiredService<IComputerIdentity>(),
            Http = sp.GetRequiredService<IHttpTransport>(),
            WinJoin = sp.GetRequiredService<WinJoinClient>(),
            Kerberos = sp.GetRequiredService<IKerberosClient>(),
            Realm = sp.GetRequiredService<RealmConfigurator>(),
            Checkin = sp.GetRequiredService<CheckinService>(),
            Reboot = sp.GetRequiredService<IReboot>(),
            Bootstrap = sp.GetRequiredService<IBootstrapSource>(),
            Unjoin = sp.GetRequiredService<UnjoinService>(),
            Events = sp.GetRequiredService<AgentEventWriter>(),
            Clock = sp.GetRequiredService<IClock>(),
            Jitter = sp.GetRequiredService<IJitter>(),
            Version = sp.GetRequiredService<AgentVersionInfo>(),
        }));
        s.AddSingleton<AgentRuntime>();
        s.AddSingleton(sp => new UserLogonRunner(sp.GetRequiredService<IUserLogonDataStore>(), sp.GetRequiredService<ICurrentUser>(),
            sp.GetRequiredService<IDriveMapper>(), sp.GetRequiredService<IProcessRunner>(), sp.GetRequiredService<IAgentPaths>().SystemDirectory));
        s.AddSingleton(sp => new CliApp(
            sp.GetRequiredService<IAgentConsole>(),
            sp.GetRequiredService<AgentStore>(),
            sp.GetRequiredService<AgentRuntime>,
            sp.GetRequiredService<EnrollmentStateMachine>,
            sp.GetRequiredService<UnjoinService>,
            sp.GetRequiredService<UserLogonRunner>,
            sp.GetRequiredService<IAgentLock>(),
            sp.GetRequiredService<IKsetup>(),
            sp.GetRequiredService<ISystemInfo>(),
            sp.GetRequiredService<IAgentPaths>(),
            sp.GetRequiredService<IClock>(),
            sp.GetRequiredService<AgentVersionInfo>(),
            sp.GetRequiredService<IDirectorySecurer>()));
        return s;
    }
}
