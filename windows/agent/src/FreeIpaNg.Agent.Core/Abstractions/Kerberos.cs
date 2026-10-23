using FreeIpaNg.Agent.Core.Common;

namespace FreeIpaNg.Agent.Core.Abstractions;

/// <summary>An AS exchange request with a password (machine password or an administrator's password).</summary>
public sealed record KerberosLogin(string Principal, string Realm, SecretString Password, IReadOnlyList<string> Kdcs)
{
    /// <summary>MS-KKDCP proxy URL (<c>https://…/KdcProxy</c>), used after TCP to the KDCs fails.</summary>
    public string? KdcProxyUrl { get; init; }

    public override string ToString() => $"{Principal}@{Realm}";
}

/// <summary>Kerberos client (Kerberos.NET; never SSPI, NTLM or Windows default credentials).</summary>
public interface IKerberosClient
{
    /// <summary>AS-REQ with PA-ENC-TIMESTAMP; AES only. The TGT is forwardable.</summary>
    Task<IKerberosSession> LoginAsync(KerberosLogin login, CancellationToken cancellationToken);
}

/// <summary>A TGT and the ability to obtain service tickets and SPNEGO tokens from it.</summary>
public interface IKerberosSession : IDisposable
{
    string Principal { get; }

    string Realm { get; }

    DateTimeOffset AuthTime { get; }

    DateTimeOffset EndTime { get; }

    /// <summary>
    /// Returns the base64 SPNEGO token for <c>Authorization: Negotiate</c> for
    /// <paramref name="servicePrincipal"/> (e.g. <c>HTTP/ipa1.corp.example</c>), with a forwardable ticket.
    /// </summary>
    Task<string> GetNegotiateTokenAsync(string servicePrincipal, CancellationToken cancellationToken);
}

public enum KerberosErrorKind
{
    PreauthFailed,
    PrincipalUnknown,
    ClientRevoked,
    KeyExpired,
    ClockSkew,
    Policy,
    KdcUnreachable,
    Other,
}

public sealed class KerberosAuthenticationException : Exception
{
    public KerberosAuthenticationException()
    {
    }

    public KerberosAuthenticationException(string message)
        : base(message)
    {
    }

    public KerberosAuthenticationException(string message, Exception inner)
        : base(message, inner)
    {
    }

    public KerberosAuthenticationException(KerberosErrorKind kind, int code, string message, Exception? inner = null)
        : base(message, inner)
    {
        Kind = kind;
        Code = code;
    }

    public KerberosErrorKind Kind { get; } = KerberosErrorKind.Other;

    /// <summary>RFC 4120 error code, or -1 for transport failures.</summary>
    public int Code { get; } = -1;

    /// <summary>The KDC definitively rejected the credential (wrong key or unknown principal).</summary>
    public bool IsDefinitiveAuthFailure
        => Kind is KerberosErrorKind.PreauthFailed or KerberosErrorKind.PrincipalUnknown or KerberosErrorKind.ClientRevoked;

    public bool IsTransient => Kind is KerberosErrorKind.KdcUnreachable or KerberosErrorKind.ClockSkew;
}

public enum ProbeOutcome
{
    Success,
    AuthFailed,
    /// <summary>Network error, clock skew or any non-definitive KDC answer.</summary>
    Inconclusive,
}

public static class KerberosClientExtensions
{
    /// <summary>
    /// AS-REQ probe of a password (enrollment and rotation recovery, design §13.4 and §13.6).
    /// The TGT is discarded.
    /// </summary>
    public static async Task<ProbeOutcome> ProbeAsync(this IKerberosClient client, KerberosLogin login, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(client);
        try
        {
            using var session = await client.LoginAsync(login, cancellationToken);
            return ProbeOutcome.Success;
        }
        catch (KerberosAuthenticationException ex) when (ex.IsDefinitiveAuthFailure)
        {
            return ProbeOutcome.AuthFailed;
        }
        catch (KerberosAuthenticationException)
        {
            return ProbeOutcome.Inconclusive;
        }
    }
}
