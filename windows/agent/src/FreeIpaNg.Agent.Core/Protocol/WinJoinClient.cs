using System.Text.Json.Nodes;
using FreeIpaNg.Agent.Core.Common;
using FreeIpaNg.Agent.Core.Transport;

namespace FreeIpaNg.Agent.Core.Protocol;

/// <summary>Parameters of <c>winjoin</c> (design §7.3.1).</summary>
public sealed record WinJoinParams
{
    public required string Fqdn { get; init; }

    public string? NetBiosName { get; init; }

    public required string DeviceId { get; init; }

    public required string OsVersion { get; init; }

    public required string OsBuild { get; init; }

    public required string Edition { get; init; }

    public required string Arch { get; init; }

    public required string AgentVersion { get; init; }

    public IReadOnlyList<string> MacAddresses { get; init; } = [];

    /// <summary>Agent-generated password; <c>null</c> requests a server-generated one.</summary>
    public SecretString? MachinePassword { get; init; }

    internal JsonObject ToJson(bool includeFqdn)
    {
        var o = new JsonObject();
        if (includeFqdn)
        {
            o["fqdn"] = Fqdn;
        }

        if (NetBiosName is not null)
        {
            o["netbios_name"] = NetBiosName;
        }

        o["device_id"] = DeviceId;
        o["os_version"] = OsVersion;
        o["os_build"] = OsBuild;
        o["edition"] = Edition;
        o["arch"] = Arch;
        o["agent_version"] = AgentVersion;
        o["macaddress"] = JsonAccess.ToJsonArray(MacAddresses.Take(16));
        if (MachinePassword is not null)
        {
            o["machine_password"] = MachinePassword.Reveal();
        }

        return o;
    }
}

public enum WinJoinCredentialKind
{
    Otp,
    Token,
    Admin,
}

/// <summary>An error of the enrollment endpoint (design §7.3.7) or the admin JSON-RPC path.</summary>
public sealed class WinJoinException : Exception
{
    public const string InvalidCredentials = "InvalidCredentials";
    public const string TokenExpired = "TokenExpired";
    public const string TokenConsumed = "TokenConsumed";
    public const string TokenWrongServer = "TokenWrongServer";
    public const string HostExists = "HostExists";
    public const string HostNotEnrollable = "HostNotEnrollable";
    public const string NotAllowedByToken = "NotAllowedByToken";
    public const string ValidationError = "ValidationError";
    public const string RealmEnctypes = "RealmEnctypes";
    public const string InternalError = "InternalError";
    public const string BadRequest = "BadRequest";
    public const string Forbidden = "Forbidden";

    public WinJoinException()
    {
    }

    public WinJoinException(string message)
        : base(message)
    {
    }

    public WinJoinException(string message, Exception inner)
        : base(message, inner)
    {
    }

    public WinJoinException(string name, string message, JsonObject? data)
        : base($"{name}: {message}")
    {
        ErrorName = name;
        ErrorData = data;
    }

    public string ErrorName { get; } = InternalError;

    public JsonObject? ErrorData { get; }

    /// <summary><c>data.server</c> of <see cref="TokenWrongServer"/>.</summary>
    public string? HomeServer => ErrorData is null ? null : JsonAccess.OptString(ErrorData, "server");

    /// <summary>The credential can definitely not be used again.</summary>
    public bool CredentialConsumed => ErrorName is TokenConsumed or TokenExpired;

    public bool IsTransient => ErrorName is InternalError;
}

/// <summary>Client for <c>/ipa/session/winjoin</c> (OTP and token) and <c>winjoin/1</c> on <c>/ipa/json</c> (admin).</summary>
public sealed class WinJoinClient
{
    private readonly IHttpTransport _http;
    private readonly JsonRpcClient _rpc;

    public WinJoinClient(IHttpTransport http, JsonRpcClient rpc)
    {
        _http = http;
        _rpc = rpc;
    }

    public static JsonObject BuildSessionRequest(WinJoinCredentialKind kind, SecretString credential, WinJoinParams p)
    {
        ArgumentNullException.ThrowIfNull(credential);
        ArgumentNullException.ThrowIfNull(p);
        var auth = kind switch
        {
            WinJoinCredentialKind.Otp => new JsonObject { ["type"] = "otp", ["otp"] = credential.Reveal() },
            WinJoinCredentialKind.Token => new JsonObject { ["type"] = "token", ["token"] = credential.Reveal() },
            _ => throw new ArgumentOutOfRangeException(nameof(kind), "The admin path uses JSON-RPC."),
        };
        return new JsonObject
        {
            ["auth"] = auth,
            ["params"] = p.ToJson(includeFqdn: true),
            ["version"] = JsonRpcClient.ApiVersion,
        };
    }

    /// <summary>OTP or token enrollment through <c>POST https://&lt;server&gt;/ipa/session/winjoin</c>.</summary>
    public async Task<JsonObject> JoinWithSessionAsync(
        string server,
        WinJoinCredentialKind kind,
        SecretString credential,
        WinJoinParams p,
        CancellationToken cancellationToken)
    {
        var body = CanonicalJson.Serialize(BuildSessionRequest(kind, credential, p));
        try
        {
            var request = new HttpRequestData(HttpMethod.Post, new Uri($"https://{server}/ipa/session/winjoin"))
            {
                Body = body,
                ContentType = "application/json",
                Headers = new Dictionary<string, string>
                {
                    ["Accept"] = "application/json",
                    ["Referer"] = $"https://{server}/ipa",
                },
            };
            var response = await _http.SendAsync(request, cancellationToken);
            return ParseSessionResponse(response);
        }
        finally
        {
            Array.Clear(body);
        }
    }

    public static JsonObject ParseSessionResponse(HttpResponseData response)
    {
        ArgumentNullException.ThrowIfNull(response);
        switch (response.StatusCode)
        {
            case 200:
                break;
            case 400:
                throw new WinJoinException(WinJoinException.BadRequest, "malformed enrollment request", null);
            case 403:
                throw new WinJoinException(WinJoinException.Forbidden, "enrollment request rejected (Referer)", null);
            default:
                throw new HttpStatusException(response.StatusCode, $"HTTP {response.StatusCode} from the enrollment endpoint.");
        }

        var envelope = JsonAccess.ParseObject(response.Body);
        var error = JsonAccess.OptObject(envelope, "error");
        if (error is not null)
        {
            throw new WinJoinException(
                JsonAccess.OptString(error, "name") ?? WinJoinException.InternalError,
                JsonAccess.OptString(error, "message") ?? string.Empty,
                JsonAccess.OptObject(error, "data"));
        }

        var result = JsonAccess.OptObject(envelope, "result") ?? throw new ProtocolException("winjoin response without result.");
        return JsonRpcClient.UnwrapResult(result);
    }

    /// <summary>Admin enrollment through <c>winjoin/1</c> with the administrator's Kerberos identity.</summary>
    public async Task<JsonObject> JoinAsAdminAsync(
        string server,
        WinJoinParams p,
        bool rejoin,
        INegotiateAuthenticator adminAuth,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(p);
        var options = p.ToJson(includeFqdn: false);
        if (rejoin)
        {
            options["rejoin"] = true;
        }

        try
        {
            var output = await _rpc.CallAsync(server, "winjoin/1", new JsonArray(p.Fqdn), options, adminAuth, cancellationToken);
            return JsonRpcClient.UnwrapResult(output);
        }
        catch (IpaRpcException ex)
        {
            var name = ex.ErrorName switch
            {
                "DuplicateEntry" => WinJoinException.HostExists,
                "ACIError" => WinJoinException.InvalidCredentials,
                "ValidationError" => WinJoinException.ValidationError,
                _ => ex.ErrorName,
            };
            throw new WinJoinException(name, ex.ServerMessage, ex.ErrorData);
        }
    }
}
