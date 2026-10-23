using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace FreeIpaNg.Agent.Core.Common;

/// <summary>
/// Canonical JSON as defined in design §7.1: byte-identical to Python's
/// <c>json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')</c>.
/// </summary>
/// <remarks>
/// Only integers are supported as numbers (the wire formats never carry floats). Object keys are
/// sorted by Unicode code point, which is Python's ordering for <c>str</c> keys.
/// </remarks>
public static class CanonicalJson
{
    public static byte[] Serialize(JsonNode? node)
    {
        var sb = new StringBuilder();
        Write(sb, node);
        return Encoding.UTF8.GetBytes(sb.ToString());
    }

    public static string SerializeToString(JsonNode? node)
    {
        var sb = new StringBuilder();
        Write(sb, node);
        return sb.ToString();
    }

    /// <summary><c>sha256:&lt;lowercase hex&gt;</c> over the canonical form.</summary>
    public static string Digest(JsonNode? node) => Sha256Digest(Serialize(node));

    public static string Sha256Digest(ReadOnlySpan<byte> data)
        => "sha256:" + Convert.ToHexStringLower(SHA256.HashData(data));

    private static void Write(StringBuilder sb, JsonNode? node)
    {
        switch (node)
        {
            case null:
                sb.Append("null");
                break;
            case JsonObject obj:
                WriteObject(sb, obj);
                break;
            case JsonArray arr:
                sb.Append('[');
                for (var i = 0; i < arr.Count; i++)
                {
                    if (i > 0)
                    {
                        sb.Append(',');
                    }

                    Write(sb, arr[i]);
                }

                sb.Append(']');
                break;
            case JsonValue value:
                WriteValue(sb, value);
                break;
            default:
                throw new NotSupportedException($"Unsupported JSON node {node.GetType().Name}.");
        }
    }

    private static void WriteObject(StringBuilder sb, JsonObject obj)
    {
        var keys = new List<string>(obj.Count);
        foreach (var kv in obj)
        {
            keys.Add(kv.Key);
        }

        keys.Sort(CodePointComparer.Instance);
        sb.Append('{');
        for (var i = 0; i < keys.Count; i++)
        {
            if (i > 0)
            {
                sb.Append(',');
            }

            WriteString(sb, keys[i]);
            sb.Append(':');
            Write(sb, obj[keys[i]]);
        }

        sb.Append('}');
    }

    private static void WriteValue(StringBuilder sb, JsonValue value)
    {
        var kind = value.GetValueKind();
        switch (kind)
        {
            case JsonValueKind.String:
                WriteString(sb, value.GetValue<string>());
                break;
            case JsonValueKind.True:
                sb.Append("true");
                break;
            case JsonValueKind.False:
                sb.Append("false");
                break;
            case JsonValueKind.Null:
                sb.Append("null");
                break;
            case JsonValueKind.Number:
                sb.Append(FormatInteger(value));
                break;
            default:
                throw new NotSupportedException($"Unsupported JSON value kind {kind}.");
        }
    }

    private static string FormatInteger(JsonValue value)
    {
        if (value.TryGetValue<long>(out var l))
        {
            return l.ToString(CultureInfo.InvariantCulture);
        }

        if (value.TryGetValue<ulong>(out var ul))
        {
            return ul.ToString(CultureInfo.InvariantCulture);
        }

        if (value.TryGetValue<int>(out var i))
        {
            return i.ToString(CultureInfo.InvariantCulture);
        }

        if (value.TryGetValue<uint>(out var ui))
        {
            return ui.ToString(CultureInfo.InvariantCulture);
        }

        if (value.TryGetValue<JsonElement>(out var el) && el.ValueKind == JsonValueKind.Number)
        {
            if (el.TryGetInt64(out var el64))
            {
                return el64.ToString(CultureInfo.InvariantCulture);
            }

            if (el.TryGetUInt64(out var elu64))
            {
                return elu64.ToString(CultureInfo.InvariantCulture);
            }
        }

        throw new NotSupportedException("Canonical JSON supports integer numbers only.");
    }

    internal static void WriteString(StringBuilder sb, string s)
    {
        sb.Append('"');
        for (var i = 0; i < s.Length; i++)
        {
            var c = s[i];
            if (char.IsHighSurrogate(c))
            {
                if (i + 1 >= s.Length || !char.IsLowSurrogate(s[i + 1]))
                {
                    throw new ArgumentException("Lone surrogate in JSON string.", nameof(s));
                }

                sb.Append(c).Append(s[i + 1]);
                i++;
                continue;
            }

            if (char.IsLowSurrogate(c))
            {
                throw new ArgumentException("Lone surrogate in JSON string.", nameof(s));
            }

            switch (c)
            {
                case '"':
                    sb.Append("\\\"");
                    break;
                case '\\':
                    sb.Append("\\\\");
                    break;
                case '\n':
                    sb.Append("\\n");
                    break;
                case '\r':
                    sb.Append("\\r");
                    break;
                case '\t':
                    sb.Append("\\t");
                    break;
                case '\b':
                    sb.Append("\\b");
                    break;
                case '\f':
                    sb.Append("\\f");
                    break;
                default:
                    if (c < 0x20)
                    {
                        sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                    }
                    else
                    {
                        sb.Append(c);
                    }

                    break;
            }
        }

        sb.Append('"');
    }

    /// <summary>Orders strings by Unicode scalar value (Python <c>str</c> ordering).</summary>
    public sealed class CodePointComparer : IComparer<string>
    {
        public static readonly CodePointComparer Instance = new();

        public int Compare(string? x, string? y)
        {
            if (ReferenceEquals(x, y))
            {
                return 0;
            }

            if (x is null)
            {
                return -1;
            }

            if (y is null)
            {
                return 1;
            }

            var ex = x.EnumerateRunes();
            var ey = y.EnumerateRunes();
            while (true)
            {
                var hx = ex.MoveNext();
                var hy = ey.MoveNext();
                if (!hx || !hy)
                {
                    return hx == hy ? 0 : (hx ? 1 : -1);
                }

                var c = ex.Current.Value.CompareTo(ey.Current.Value);
                if (c != 0)
                {
                    return c;
                }
            }
        }
    }
}
