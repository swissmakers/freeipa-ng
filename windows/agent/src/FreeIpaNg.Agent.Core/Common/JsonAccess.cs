using System.Text.Json;
using System.Text.Json.Nodes;

namespace FreeIpaNg.Agent.Core.Common;

/// <summary>A server response does not match the documented contract.</summary>
public sealed class ProtocolException : Exception
{
    public ProtocolException()
    {
    }

    public ProtocolException(string message)
        : base(message)
    {
    }

    public ProtocolException(string message, Exception inner)
        : base(message, inner)
    {
    }
}

/// <summary>Strict, null-safe accessors for <see cref="JsonNode"/> trees received from the server.</summary>
public static class JsonAccess
{
    public static JsonObject ParseObject(ReadOnlySpan<byte> utf8, int maxDepth = 64)
    {
        try
        {
            var node = JsonNode.Parse(utf8, documentOptions: new JsonDocumentOptions { MaxDepth = maxDepth });
            return node as JsonObject ?? throw new ProtocolException("Expected a JSON object.");
        }
        catch (JsonException ex)
        {
            throw new ProtocolException("Malformed JSON.", ex);
        }
    }

    public static JsonObject ParseObject(string json) => ParseObject(System.Text.Encoding.UTF8.GetBytes(json));

    public static bool IsNull(JsonNode? node)
        => node is null || (node is JsonValue v && v.GetValueKind() == JsonValueKind.Null);

    public static string RequireString(JsonObject obj, string name)
        => OptString(obj, name) ?? throw new ProtocolException($"Missing string field '{name}'.");

    public static string? OptString(JsonObject obj, string name)
    {
        ArgumentNullException.ThrowIfNull(obj);
        var n = obj[name];
        if (IsNull(n))
        {
            return null;
        }

        if (n is JsonValue v && v.GetValueKind() == JsonValueKind.String)
        {
            return v.GetValue<string>();
        }

        throw new ProtocolException($"Field '{name}' is not a string.");
    }

    public static long RequireInt(JsonObject obj, string name)
        => OptInt(obj, name) ?? throw new ProtocolException($"Missing integer field '{name}'.");

    public static long? OptInt(JsonObject obj, string name)
    {
        ArgumentNullException.ThrowIfNull(obj);
        var n = obj[name];
        if (IsNull(n))
        {
            return null;
        }

        if (n is JsonValue v)
        {
            if (v.GetValueKind() == JsonValueKind.Number && v.TryGetValue<long>(out var l))
            {
                return l;
            }

            if (v.TryGetValue<JsonElement>(out var e) && e.ValueKind == JsonValueKind.Number && e.TryGetInt64(out var el))
            {
                return el;
            }

            if (v.GetValueKind() == JsonValueKind.Number && v.TryGetValue<int>(out var i))
            {
                return i;
            }
        }

        throw new ProtocolException($"Field '{name}' is not an integer.");
    }

    public static bool? OptBool(JsonObject obj, string name)
    {
        ArgumentNullException.ThrowIfNull(obj);
        var n = obj[name];
        if (IsNull(n))
        {
            return null;
        }

        if (n is JsonValue v)
        {
            var k = v.GetValueKind();
            if (k == JsonValueKind.True)
            {
                return true;
            }

            if (k == JsonValueKind.False)
            {
                return false;
            }
        }

        throw new ProtocolException($"Field '{name}' is not a boolean.");
    }

    public static bool BoolOr(JsonObject obj, string name, bool fallback) => OptBool(obj, name) ?? fallback;

    public static JsonObject? OptObject(JsonObject obj, string name)
    {
        ArgumentNullException.ThrowIfNull(obj);
        var n = obj[name];
        if (IsNull(n))
        {
            return null;
        }

        return n as JsonObject ?? throw new ProtocolException($"Field '{name}' is not an object.");
    }

    public static JsonObject RequireObject(JsonObject obj, string name)
        => OptObject(obj, name) ?? throw new ProtocolException($"Missing object field '{name}'.");

    public static JsonArray? OptArray(JsonObject obj, string name)
    {
        ArgumentNullException.ThrowIfNull(obj);
        var n = obj[name];
        if (IsNull(n))
        {
            return null;
        }

        return n as JsonArray ?? throw new ProtocolException($"Field '{name}' is not an array.");
    }

    public static IReadOnlyList<string> StringList(JsonObject obj, string name)
    {
        var arr = OptArray(obj, name);
        if (arr is null)
        {
            return [];
        }

        var list = new List<string>(arr.Count);
        foreach (var item in arr)
        {
            if (item is JsonValue v && v.GetValueKind() == JsonValueKind.String)
            {
                list.Add(v.GetValue<string>());
            }
            else
            {
                throw new ProtocolException($"Field '{name}' must be a list of strings.");
            }
        }

        return list;
    }

    public static IEnumerable<JsonObject> ObjectList(JsonObject obj, string name)
    {
        var arr = OptArray(obj, name);
        if (arr is null)
        {
            yield break;
        }

        foreach (var item in arr)
        {
            yield return item as JsonObject ?? throw new ProtocolException($"Field '{name}' must be a list of objects.");
        }
    }

    /// <summary>Deep copy (JsonNode instances cannot have two parents).</summary>
    public static T? Clone<T>(T? node)
        where T : JsonNode
        => node?.DeepClone() as T;

    public static JsonArray ToJsonArray(IEnumerable<string> values)
    {
        var arr = new JsonArray();
        foreach (var v in values)
        {
            arr.Add(JsonValue.Create(v));
        }

        return arr;
    }
}
