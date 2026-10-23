using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Common;
using Kerberos.NET;
using Kerberos.NET.Crypto;
using Kerberos.NET.Entities;
using Microsoft.Extensions.Logging.Abstractions;

namespace FreeIpaNg.Agent.Kerberos.Tests;

public class KerberosNetClientTests
{
    private const string HostPrincipal = "host/ws042.corp.example";
    private const string HttpService = "HTTP/ipa1.corp.example";
    private static readonly string MachinePassword = new string('a', 60) + new string('Z', 60);

    private static (InProcessKdc Kdc, KerberosNetClient Client) Setup()
    {
        var kdc = new InProcessKdc();
        kdc.AddUser(HostPrincipal, MachinePassword);
        kdc.AddService(HttpService, "http-service-secret-0123456789");
        var client = new KerberosNetClient(NullLoggerFactory.Instance, (_, _) => kdc.Transports());
        return (kdc, client);
    }

    private static KerberosLogin Login(string password, string principal = HostPrincipal)
        => new(principal, InProcessKdc.Realm, new SecretString(password), ["ipa1.corp.example"]);

    [Fact]
    public async Task As_with_machine_password_succeeds()
    {
        var (kdc, client) = Setup();
        using var session = await client.LoginAsync(Login(MachinePassword), CancellationToken.None);
        Assert.Equal(HostPrincipal, session.Principal);
        Assert.Equal(InProcessKdc.Realm, session.Realm);
        Assert.True(session.EndTime > session.AuthTime);
        Assert.True(kdc.Requests >= 1);

        // The TGT lifetime comes from the ticket (the in-process KDC issues 10 h), not the 8 h fallback.
        var lifetime = session.EndTime - session.AuthTime;
        Assert.InRange(lifetime.TotalHours, 9.5, 10.5);
    }

    [Fact]
    public async Task Wrong_password_is_a_definitive_preauth_failure()
    {
        var (_, client) = Setup();
        var ex = await Assert.ThrowsAsync<KerberosAuthenticationException>(() => client.LoginAsync(Login("wrong-password-123"), CancellationToken.None));
        Assert.True(ex.IsDefinitiveAuthFailure, ex.Kind + " " + ex.InnerException);
        Assert.Equal(KerberosErrorKind.PreauthFailed, ex.Kind);
    }

    [Fact]
    public async Task Unknown_principal_is_definitive()
    {
        var (_, client) = Setup();
        var ex = await Assert.ThrowsAsync<KerberosAuthenticationException>(
            () => client.LoginAsync(Login(MachinePassword, "host/ghost.corp.example"), CancellationToken.None));
        Assert.True(ex.IsDefinitiveAuthFailure, ex.Kind.ToString());
    }

    [Fact]
    public async Task Unreachable_kdc_is_transient()
    {
        var (kdc, client) = Setup();
        kdc.Down = true;
        var ex = await Assert.ThrowsAsync<KerberosAuthenticationException>(() => client.LoginAsync(Login(MachinePassword), CancellationToken.None));
        Assert.False(ex.IsDefinitiveAuthFailure);
        Assert.Equal(KerberosErrorKind.KdcUnreachable, ex.Kind);
    }

    [Fact]
    public async Task Probe_maps_outcomes()
    {
        var (kdc, client) = Setup();
        Assert.Equal(ProbeOutcome.Success, await client.ProbeAsync(Login(MachinePassword), CancellationToken.None));
        Assert.Equal(ProbeOutcome.AuthFailed, await client.ProbeAsync(Login("nope-nope-nope"), CancellationToken.None));
        kdc.Down = true;
        Assert.Equal(ProbeOutcome.Inconclusive, await client.ProbeAsync(Login(MachinePassword), CancellationToken.None));
    }

    [Fact]
    public async Task Negotiate_token_is_spnego_with_krb5_ap_req_and_validates_at_the_service()
    {
        var (kdc, client) = Setup();
        using var session = await client.LoginAsync(Login(MachinePassword), CancellationToken.None);
        string b64;
        try
        {
            b64 = await session.GetNegotiateTokenAsync(HttpService, CancellationToken.None);
        }
        catch (KerberosAuthenticationException)
        {
            throw new InvalidOperationException("lookups: " + string.Join(" | ", kdc.Lookups));
        }

        var bytes = Convert.FromBase64String(b64);

        // Outer token: [APPLICATION 0] with the SPNEGO OID.
        Assert.Equal(0x60, bytes[0]);
        var gss = GssApiToken.Decode(bytes);
        Assert.Equal(Spnego.SpnegoOid.Value, gss.ThisMech.Value);
        var nego = NegotiationToken.Decode(gss.Token);
        Assert.NotNull(nego.InitialToken);
        Assert.Contains(nego.InitialToken!.MechTypes, o => o.Value == Spnego.KerberosV5Oid.Value);
        Assert.True(nego.InitialToken.MechToken.HasValue);

        // The service decrypts and validates the ticket with its long-term key.
        var serviceKey = kdc.Find(HttpService)!.RetrieveLongTermCredential();
        var validator = new KerberosValidator(serviceKey, NullLoggerFactory.Instance, null) { ValidateAfterDecrypt = ValidationActions.All & ~ValidationActions.Replay };
        var authenticator = new KerberosAuthenticator(validator);
        var identity = await authenticator.Authenticate(b64);
        Assert.Contains("host/ws042.corp.example", identity.Name, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Service_ticket_is_forwardable_and_aes()
    {
        var (kdc, client) = Setup();
        using var session = await client.LoginAsync(Login(MachinePassword), CancellationToken.None);
        var b64 = await session.GetNegotiateTokenAsync(HttpService, CancellationToken.None);
        var gss = GssApiToken.Decode(Convert.FromBase64String(b64));
        var nego = NegotiationToken.Decode(gss.Token);
        var krb5 = GssApiToken.Decode(nego.InitialToken!.MechToken!.Value);
        Assert.Equal(Spnego.KerberosV5Oid.Value, krb5.ThisMech.Value);
        var inner = krb5.Token;
        if (inner.Length > 2 && inner.Span[0] == 0x01 && inner.Span[1] == 0x00)
        {
            inner = inner[2..];
        }

        Assert.Equal(0x6E, inner.Span[0]);
        var apReq = KrbApReq.DecodeApplication(inner);
        Assert.Contains(apReq.Ticket.EncryptedPart.EType, new[] { EncryptionType.AES256_CTS_HMAC_SHA1_96, EncryptionType.AES128_CTS_HMAC_SHA1_96 });
        var decrypted = new DecryptedKrbApReq(apReq, MessageType.KRB_AP_REQ);
        decrypted.Decrypt(kdc.Find(HttpService)!.RetrieveLongTermCredential());
        Assert.True(decrypted.Ticket.Flags.HasFlag(TicketFlags.Forwardable));
    }

    [Fact]
    public void Config_permits_only_aes_and_no_dns()
    {
        var config = KerberosNetClient.BuildConfig(Login(MachinePassword));
        Assert.False(config.Defaults.AllowWeakCrypto);
        Assert.False(config.Defaults.DnsLookupKdc);
        Assert.DoesNotContain(config.Defaults.PermittedEncryptionTypes, e => e is EncryptionType.RC4_HMAC_NT or EncryptionType.DES_CBC_MD5 or EncryptionType.DES_CBC_CRC);
        Assert.All(config.Defaults.PermittedEncryptionTypes, e => Assert.True(e is EncryptionType.AES256_CTS_HMAC_SHA1_96 or EncryptionType.AES128_CTS_HMAC_SHA1_96
            or EncryptionType.AES256_CTS_HMAC_SHA384_192 or EncryptionType.AES128_CTS_HMAC_SHA256_128));
        Assert.True(config.Defaults.Forwardable);
        Assert.Equal(TimeSpan.FromMinutes(5), config.Defaults.ClockSkew);
        Assert.Equal(["ipa1.corp.example:88"], config.Realms[InProcessKdc.Realm].Kdc);
    }

    [Fact]
    public void Map_translates_kdc_errors()
    {
        var preauth = KerberosNetClient.Map(new KerberosProtocolException(new KrbError { ErrorCode = KerberosErrorCode.KDC_ERR_PREAUTH_FAILED }));
        Assert.Equal(KerberosErrorKind.PreauthFailed, preauth.Kind);
        var skew = KerberosNetClient.Map(new KerberosProtocolException(new KrbError { ErrorCode = KerberosErrorCode.KRB_AP_ERR_SKEW }));
        Assert.Equal(KerberosErrorKind.ClockSkew, skew.Kind);
        Assert.True(skew.IsTransient);
        var io = KerberosNetClient.Map(new IOException("x"));
        Assert.Equal(KerberosErrorKind.KdcUnreachable, io.Kind);
    }
}
