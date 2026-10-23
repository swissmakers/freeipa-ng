using System.Security.Cryptography.X509Certificates;
using Kerberos.NET.Configuration;
using Kerberos.NET.Crypto;
using Kerberos.NET.Entities;
using Kerberos.NET.Server;
using Kerberos.NET.Transport;
using Microsoft.Extensions.Logging.Abstractions;

namespace FreeIpaNg.Agent.Kerberos.Tests;

/// <summary>A tiny in-process KDC (Kerberos.NET server side) with password principals, MIT-style salts.</summary>
internal sealed class InProcessKdc
{
    public const string Realm = "CORP.EXAMPLE";

    private readonly Dictionary<string, FakePrincipal> _principals = new(StringComparer.OrdinalIgnoreCase);

    public InProcessKdc()
    {
        AddService("krbtgt/" + Realm, "krbtgt-secret-0123456789");
        Server = new KdcServer(new KdcServerOptions
        {
            DefaultRealm = Realm,
            IsDebug = true,
            Log = NullLoggerFactory.Instance,
            Configuration = new Krb5Config(),
            RealmLocator = _ => new FakeRealm(this),
        });

        // Behave like MIT: a bad encrypted timestamp is KDC_ERR_PREAUTH_FAILED (Kerberos.NET's KDC answers KRB_ERR_GENERIC).
        Server.RegisterPreAuthHandler(PaDataType.PA_ENC_TIMESTAMP, realm => new MitLikeTimestampHandler(realm));
    }

    private sealed class MitLikeTimestampHandler : PaDataTimestampHandler
    {
        public MitLikeTimestampHandler(IRealmService service)
            : base(service)
        {
        }

        public override KrbPaData Validate(KrbKdcReq asReq, PreAuthenticationContext preauth)
        {
            try
            {
                return base.Validate(asReq, preauth);
            }
            catch (System.Security.SecurityException)
            {
                throw new global::Kerberos.NET.KerberosProtocolException(KerberosErrorCode.KDC_ERR_PREAUTH_FAILED, "Preauthentication failed");
            }
        }
    }

    public KdcServer Server { get; }

    public int Requests { get; private set; }

    public bool Down { get; set; }

    public FakePrincipal AddUser(string name, string password) => Add(name, password, PrincipalType.User);

    public FakePrincipal AddService(string name, string password) => Add(name, password, PrincipalType.Service);

    private FakePrincipal Add(string name, string password, PrincipalType type)
    {
        var p = new FakePrincipal(name, password, type);
        _principals[name] = p;
        return p;
    }

    public List<string> Lookups { get; } = [];

    public FakePrincipal? Find(string name)
    {
        Lookups.Add(name);
        var at = name.IndexOf('@', StringComparison.Ordinal);
        if (at > 0)
        {
            name = name[..at];
        }

        return _principals.TryGetValue(name, out var p) ? p : null;
    }

    public async Task<ReadOnlyMemory<byte>> ProcessAsync(ReadOnlyMemory<byte> request)
    {
        Requests++;
        if (Down)
        {
            throw new KerberosTransportException("KDC down");
        }

        return await Server.ProcessMessage(request);
    }

    public IKerberosTransport[] Transports() => [new InProcessTransport(this)];

    private sealed class FakeRealm : IRealmService, IPrincipalService, IRealmSettings, ITrustedRealmService
    {
        private readonly InProcessKdc _kdc;

        public FakeRealm(InProcessKdc kdc)
        {
            _kdc = kdc;
        }

        public Krb5Config Configuration { get; } = new();

        public string Name => Realm;

        public IPrincipalService Principals => this;

        public IRealmSettings Settings => this;

        public ITrustedRealmService TrustedRealms => this;

        public KerberosCompatibilityFlags Compatibility => KerberosCompatibilityFlags.None;

        public TimeSpan MaximumRenewalWindow => TimeSpan.FromDays(7);

        public TimeSpan MaximumSkew => TimeSpan.FromMinutes(5);

        public TimeSpan SessionLifetime => TimeSpan.FromHours(10);

        public DateTimeOffset Now() => DateTimeOffset.UtcNow;

        public IExchangeKey CacheKey(IExchangeKey key) => key;

        public IKerberosPrincipal Find(KrbPrincipalName principalName, string realm) => FindAsync(principalName, realm).GetAwaiter().GetResult();

        public Task<IKerberosPrincipal> FindAsync(KrbPrincipalName principalName, string realm)
            => Task.FromResult<IKerberosPrincipal>(_kdc.Find(string.Join('/', principalName.Name))!);

        public X509Certificate2 RetrieveKdcCertificate() => throw new NotSupportedException();

        public IExchangeKey RetrieveKeyCache(KeyAgreementAlgorithm algorithm) => null!;

        public IRealmReferral ProposeTransit(KrbTgsReq tgsReq, PreAuthenticationContext context) => null!;
    }

    private sealed class InProcessTransport : KerberosTransportBase
    {
        private readonly InProcessKdc _kdc;

        public InProcessTransport(InProcessKdc kdc)
            : base(NullLoggerFactory.Instance)
        {
            _kdc = kdc;
            Enabled = true;
        }

        public override Task<ReadOnlyMemory<byte>> SendMessage(string domain, ReadOnlyMemory<byte> req, CancellationToken cancellation)
            => _kdc.ProcessAsync(req);
    }
}

internal sealed class FakePrincipal : IKerberosPrincipal
{
    private readonly string _password;

    public FakePrincipal(string name, string password, PrincipalType type)
    {
        PrincipalName = name;
        _password = password;
        Type = type;
    }

    public string PrincipalName { get; }

    public IEnumerable<PaDataType> SupportedPreAuthenticationTypes { get; } = [PaDataType.PA_ENC_TIMESTAMP];

    public SupportedEncryptionTypes SupportedEncryptionTypes => SupportedEncryptionTypes.Aes256CtsHmacSha196 | SupportedEncryptionTypes.Aes128CtsHmacSha196;

    public PrincipalType Type { get; }

    public DateTimeOffset? Expires => null;

    /// <summary>MIT normal salt: realm followed by the name components.</summary>
    public string Salt => InProcessKdc.Realm + string.Concat(PrincipalName.Split('/'));

    public void Validate(X509Certificate2Collection certificates)
    {
    }

    public KerberosKey RetrieveLongTermCredential() => RetrieveLongTermCredential(EncryptionType.AES256_CTS_HMAC_SHA1_96);

    public KerberosKey RetrieveLongTermCredential(EncryptionType etype)
        => new(
            _password,
            new PrincipalName(Type == PrincipalType.User ? PrincipalNameType.NT_PRINCIPAL : PrincipalNameType.NT_SRV_INST, InProcessKdc.Realm, PrincipalName.Split('/')),
            salt: Salt,
            etype: etype == EncryptionType.AES128_CTS_HMAC_SHA1_96 ? etype : EncryptionType.AES256_CTS_HMAC_SHA1_96,
            saltType: SaltType.Rfc4120);

    public PrivilegedAttributeCertificate GeneratePac() => null!;
}
