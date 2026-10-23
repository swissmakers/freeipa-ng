using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Auth;
using FreeIpaNg.Agent.Core.Checkin;
using FreeIpaNg.Agent.Core.Cli;
using FreeIpaNg.Agent.Core.Common;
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
using FreeIpaNg.Agent.Core.Unjoin;
using FreeIpaNg.Agent.Core.Update;
using FreeIpaNg.Agent.Core.UserLogon;

namespace FreeIpaNg.Agent.Core.Tests.Fakes;

/// <summary>All Core services wired to fakes, like the Windows DI container wires them to platform adapters.</summary>
public sealed class AgentHarness : IDisposable
{
    public AgentHarness()
    {
        Server = new FakeIpaServer(Kdc, Clock);
        Server.Attach(Http);
        Store = new AgentStore(StateStore);
        Events = new AgentEventWriter(Sink);
        Rpc = new JsonRpcClient(Http);
        HostAuth = new HostNegotiateAuthenticator(Kdc, Protector, Clock, () => HostNegotiateAuthenticator.FromState(Store.LoadState()));
        Policy = new PolicyEngine(
            [
                new RegistryPolicyModule(Lgpo, Registry),
                new SeceditModule(Secedit, Registry),
                new AuditModule(Audit, Path.Combine(Paths.DataDirectory, "backups", "auditpol-original.csv")),
                new FirewallModule(Firewall),
                new ServiceModule(Services),
                new CertificateModule(Certificates),
                new UserRegistryModule(Registry),
                new DriveMapModule(LogonData),
            ],
            Events,
            Clock);
        Laps = new LapsManager(Protector, Accounts, Groups, Clock, Events);
        BitLockerEscrow = new BitLockerEscrow(BitLocker, Clock, Events);
        Rotator = new MachinePasswordRotator(Store, Protector, Kdc, Rpc, Ksetup, Clock, Jitter, Events, HostAuth);
        Updates = new UpdateManager(Http, Signature, Msi, Bootstrap, Paths, Events, Clock, Version);
        Checkin = new CheckinService(new CheckinDependencies
        {
            Store = Store,
            System = System,
            Rpc = Rpc,
            Http = Http,
            HostAuth = HostAuth,
            Ksetup = Ksetup,
            Accounts = Accounts,
            Groups = Groups,
            UserHives = Registry,
            Policy = Policy,
            Laps = Laps,
            BitLocker = BitLockerEscrow,
            Rotator = Rotator,
            Updates = Updates,
            LogonData = new UserLogonDataWriter(LogonData),
            Processes = Processes,
            Paths = Paths,
            Events = Events,
            Clock = Clock,
            Jitter = Jitter,
            Delay = Delay,
            Version = Version,
        });
        RealmConfigurator = new RealmConfigurator(Ksetup);
        Unjoin = new UnjoinService(Store, Policy, Firewall, RealmConfigurator, Accounts, Groups, Tasks, LogonData, Registry, () => Checkin, Events);
        Enrollment = new EnrollmentStateMachine(new EnrollmentDependencies
        {
            Store = Store,
            Protector = Protector,
            System = System,
            ComputerIdentity = Identity,
            Http = Http,
            WinJoin = new WinJoinClient(Http, Rpc),
            Kerberos = Kdc,
            Realm = RealmConfigurator,
            Checkin = Checkin,
            Reboot = Reboot,
            Bootstrap = Bootstrap,
            Unjoin = Unjoin,
            Events = Events,
            Clock = Clock,
            Jitter = Jitter,
            Version = Version,
        });
        Runtime = new AgentRuntime(Store, Enrollment, Checkin, Unjoin, Policy, Lock, Tasks, Paths, Events, Clock, Jitter);
        Cli = new CliApp(Console, Store, () => Runtime, () => Enrollment, () => Unjoin,
            () => new UserLogonRunner(LogonData, CurrentUser, Drives, Processes, Paths.SystemDirectory), Lock, Ksetup, System, Paths, Clock, Version,
            Securer);
    }

    public FakeClock Clock { get; } = new();

    public FakeJitter Jitter { get; } = new();

    public FakeDelay Delay { get; } = new();

    public FakeSecretProtector Protector { get; } = new();

    public InMemoryStateStore StateStore { get; } = new();

    public AgentStore Store { get; }

    public FakeEventSink Sink { get; } = new();

    public AgentEventWriter Events { get; }

    public FakeProcessRunner Processes { get; } = new();

    public FakeKsetup Ksetup { get; } = new();

    public FakeSystemInfo System { get; } = new();

    public FakeComputerIdentity Identity { get; } = new();

    public FakeReboot Reboot { get; } = new();

    public FakeBootstrap Bootstrap { get; } = new();

    public FakeAgentLock Lock { get; } = new();

    public FakeAgentPaths Paths { get; } = new();

    public FakeConsole Console { get; } = new();

    public FakeLocalAccounts Accounts { get; } = new();

    public FakeLocalGroups Groups { get; } = new();

    public FakeRegistryPolicyStore Lgpo { get; } = new();

    public FakeRegistry Registry { get; } = new();

    public FakeSecurityTemplate Secedit { get; } = new();

    public FakeAuditPolicy Audit { get; } = new();

    public FakeFirewall Firewall { get; } = new();

    public FakeServiceControl Services { get; } = new();

    public FakeCertificateStore Certificates { get; } = new();

    public FakeUserLogonDataStore LogonData { get; } = new();

    public FakeDirectorySecurer Securer { get; } = new();

    public FakeBitLocker BitLocker { get; } = new();

    public FakeScheduledTasks Tasks { get; } = new();

    public FakeMsiInstaller Msi { get; } = new();

    public FakeCodeSignatureVerifier Signature { get; } = new();

    public FakeDriveMapper Drives { get; } = new();

    public FakeCurrentUser CurrentUser { get; } = new();

    public FakeKerberosClient Kdc { get; } = new();

    public FakeHttpTransport Http { get; } = new();

    public FakeIpaServer Server { get; }

    public AgentVersionInfo Version { get; set; } = new("1.0.0");

    public JsonRpcClient Rpc { get; }

    public HostNegotiateAuthenticator HostAuth { get; }

    public PolicyEngine Policy { get; }

    public LapsManager Laps { get; }

    public BitLockerEscrow BitLockerEscrow { get; }

    public MachinePasswordRotator Rotator { get; }

    public UpdateManager Updates { get; }

    public CheckinService Checkin { get; }

    public RealmConfigurator RealmConfigurator { get; }

    public UnjoinService Unjoin { get; }

    public EnrollmentStateMachine Enrollment { get; }

    public AgentRuntime Runtime { get; }

    public CliApp Cli { get; }

    public const string Fqdn = "ws042.corp.example";

    /// <summary>Enrolls with a token through the state machine up to <c>RebootPending</c>.</summary>
    public async Task<EnrollmentStepResult> EnrollWithTokenAsync()
    {
        var token = TestTokens.Make("ipa1.corp.example", "*", ["corp.example"], Server.CaPin);
        Server.Tokens[token] = (1, "ipa1.corp.example");
        using var request = new EnrollmentRequest { Server = "https://ipa1.corp.example", Kind = CredentialKind.Token, Credential = new SecretString(token) };
        Enrollment.Begin(request);
        return await Enrollment.RunAsync(request, CancellationToken.None);
    }

    /// <summary>Enrolls and verifies (simulating the reboot) to <c>Operational</c>.</summary>
    public async Task EnrollToOperationalAsync()
    {
        var r = await EnrollWithTokenAsync();
        Assert.Equal(EnrollmentState.RebootPending, r.State);
        System.BootId = "boot-2";
        var v = await Enrollment.RunAsync(null, CancellationToken.None);
        Assert.Equal(EnrollmentState.Operational, v.State);
    }

    public string CurrentMachinePassword()
    {
        using var s = Protector.UnprotectFromBase64(Store.LoadState().MachinePassword!);
        return s.Reveal();
    }

    public void Dispose()
    {
        HostAuth.Dispose();
        try
        {
            Directory.Delete(Paths.DataDirectory, recursive: true);
        }
        catch (IOException)
        {
        }
    }
}
