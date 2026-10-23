using System.Security.Cryptography;
using Kerberos.NET.Entities;

namespace FreeIpaNg.Agent.Kerberos;

/// <summary>SPNEGO (RFC 4178) initial token carrying a Kerberos AP-REQ (RFC 4121 §4.1).</summary>
public static class Spnego
{
    public static readonly Oid SpnegoOid = new("1.3.6.1.5.5.2");
    public static readonly Oid KerberosV5Oid = new("1.2.840.113554.1.2.2");

    /// <summary>
    /// <c>InitialContextToken{ thisMech=SPNEGO, NegTokenInit{ mechTypes=[krb5], mechToken=krb5 GSS token(AP-REQ) } }</c>.
    /// </summary>
    public static ReadOnlyMemory<byte> WrapInitialToken(KrbApReq apReq)
    {
        ArgumentNullException.ThrowIfNull(apReq);
        var init = new NegTokenInit
        {
            MechTypes = [KerberosV5Oid],
            // RFC 4121 §4.1 InitialContextToken: [APPLICATION 0] { krb5 OID, TOK_ID 01 00, AP-REQ }.
            // (KrbApReq.EncodeGssApi() already returns a complete SPNEGO token, so it is not used here.)
            MechToken = GssApiToken.Encode(KerberosV5Oid, apReq),
        };
        return GssApiToken.Encode(SpnegoOid, new NegotiationToken { InitialToken = init });
    }
}
