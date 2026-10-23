using System.Text.Json.Nodes;
using FreeIpaNg.Agent.Core.Common;
using FreeIpaNg.Agent.Core.Transport;

namespace FreeIpaNg.Agent.Core.Protocol;

/// <summary>An IPA JSON-RPC error (<c>error</c> object of the response).</summary>
public sealed class IpaRpcException : Exception
{
    public IpaRpcException()
    {
    }

    public IpaRpcException(string message)
        : base(message)
    {
    }

    public IpaRpcException(string message, Exception inner)
        : base(message, inner)
    {
    }

    public IpaRpcException(int code, string name, string message, JsonObject? data)
        : base($"{name} ({code}): {message}")
    {
        Code = code;
        ErrorName = name;
        ServerMessage = message;
        ErrorData = data;
    }

    public int Code { get; }

    public string ErrorName { get; } = string.Empty;

    public string ServerMessage { get; } = string.Empty;

    /// <summary>The <c>data</c> object of the error.</summary>
    public JsonObject? ErrorData { get; }
}

/// <summary>The server answered with an HTTP status that is not a JSON-RPC result.</summary>
public sealed class HttpStatusException : Exception
{
    public HttpStatusException()
    {
    }

    public HttpStatusException(string message)
        : base(message)
    {
    }

    public HttpStatusException(string message, Exception inner)
        : base(message, inner)
    {
    }

    public HttpStatusException(int status, string message)
        : base(message)
    {
        StatusCode = status;
    }

    public int StatusCode { get; }

    public bool IsTransient => StatusCode is >= 500 or 408 or 429;

    public bool IsAuthenticationFailure => StatusCode == 401;
}

/// <summary>Supplies <c>Authorization: Negotiate</c> tokens for <c>HTTP/&lt;server&gt;</c>.</summary>
public interface INegotiateAuthenticator
{
    Task<string> GetTokenAsync(string server, CancellationToken cancellationToken);

    /// <summary>Called after a 401: the next token must come from a fresh TGT.</summary>
    void Invalidate();
}

/// <summary>
/// IPA JSON-RPC over <c>https://&lt;server&gt;/ipa/json</c> (design §13.12): <c>Content-Type</c> and
/// <c>Accept</c> JSON, <c>Referer: https://&lt;server&gt;/ipa</c>, <c>Authorization: Negotiate</c>.
/// </summary>
public sealed class JsonRpcClient
{
    /// <summary>API version sent by the agent (design §7.1).</summary>
    public const string ApiVersion = "2.258";

    private readonly IHttpTransport _http;

    public JsonRpcClient(IHttpTransport http)
    {
        _http = http;
    }

    public static JsonObject BuildRequest(string method, JsonArray args, JsonObject options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var opts = (JsonObject)options.DeepClone();
        opts["version"] = ApiVersion;
        return new JsonObject
        {
            ["method"] = method.Contains('/', StringComparison.Ordinal) ? method : method + "/1",
            ["params"] = new JsonArray(args.DeepClone(), opts),
            ["id"] = 0,
        };
    }

    /// <summary>Calls <paramref name="method"/> and returns the command output dict (the <c>result</c> member).</summary>
    public async Task<JsonObject> CallAsync(
        string server,
        string method,
        JsonArray args,
        JsonObject options,
        INegotiateAuthenticator auth,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(auth);
        var body = CanonicalJson.Serialize(BuildRequest(method, args, options));
        try
        {
            return await SendAsync(server, body, auth, cancellationToken);
        }
        finally
        {
            // The body may carry a machine password (winhost_rotate_password) or envelopes.
            Array.Clear(body);
        }
    }

    private async Task<JsonObject> SendAsync(string server, byte[] body, INegotiateAuthenticator auth, CancellationToken cancellationToken)
    {
        for (var attempt = 0; ; attempt++)
        {
            var token = await auth.GetTokenAsync(server, cancellationToken);
            var request = new HttpRequestData(HttpMethod.Post, new Uri($"https://{server}/ipa/json"))
            {
                Body = body,
                ContentType = "application/json",
                Headers = new Dictionary<string, string>
                {
                    ["Accept"] = "application/json",
                    ["Referer"] = $"https://{server}/ipa",
                    ["Authorization"] = "Negotiate " + token,
                },
            };
            var response = await _http.SendAsync(request, cancellationToken);
            if (response.StatusCode == 401 && attempt == 0)
            {
                auth.Invalidate();
                continue;
            }

            return ParseResponse(response);
        }
    }

    /// <summary>Parses a JSON-RPC response envelope; throws <see cref="IpaRpcException"/> on <c>error</c>.</summary>
    public static JsonObject ParseResponse(HttpResponseData response)
    {
        ArgumentNullException.ThrowIfNull(response);
        if (response.StatusCode != 200)
        {
            throw new HttpStatusException(response.StatusCode, $"HTTP {response.StatusCode} from IPA JSON-RPC.");
        }

        var envelope = JsonAccess.ParseObject(response.Body);
        ThrowIfError(envelope);
        return JsonAccess.OptObject(envelope, "result") ?? throw new ProtocolException("JSON-RPC response without result.");
    }

    public static void ThrowIfError(JsonObject envelope)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        var error = JsonAccess.OptObject(envelope, "error");
        if (error is null)
        {
            return;
        }

        var code = (int)(JsonAccess.OptInt(error, "code") ?? 0);
        var name = JsonAccess.OptString(error, "name") ?? "UnknownError";
        var message = JsonAccess.OptString(error, "message") ?? string.Empty;
        throw new IpaRpcException(code, name, message, JsonAccess.OptObject(error, "data"));
    }

    /// <summary>
    /// <c>Output('result', dict)</c> commands return <c>{"result": {...}}</c>; this returns the inner dict.
    /// It also accepts the inner dict directly.
    /// </summary>
    public static JsonObject UnwrapResult(JsonObject output)
    {
        ArgumentNullException.ThrowIfNull(output);
        if (output.Count == 1 && output["result"] is JsonObject inner)
        {
            return inner;
        }

        return output;
    }
}
