using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace FreeIpaNg.Agent.Core.Common;

/// <summary>
/// Holder for a secret (machine password, LAPS password, OTP, enrollment token, recovery password).
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item><see cref="ToString"/> always returns <c>***</c>, so a secret never reaches a log line by accident.</item>
/// <item>It is not serializable: the JSON converter throws. Secrets are persisted only as DPAPI blobs.</item>
/// <item><see cref="Dispose"/> zeroes the buffer. Copies handed out through <see cref="Reveal"/> are managed
/// strings and cannot be zeroed; callers keep them as short-lived as possible (design §13.3).</item>
/// </list>
/// </remarks>
[JsonConverter(typeof(SecretStringRejectingConverter))]
public sealed class SecretString : IDisposable, IEquatable<SecretString>
{
    public const string Redacted = "***";

    private char[] _chars;
    private bool _disposed;

    public SecretString(ReadOnlySpan<char> value)
    {
        _chars = value.ToArray();
    }

    public static SecretString FromUtf8(ReadOnlySpan<byte> utf8)
    {
        var chars = new char[Encoding.UTF8.GetCharCount(utf8)];
        try
        {
            Encoding.UTF8.GetChars(utf8, chars);
            return new SecretString(chars);
        }
        finally
        {
            Array.Clear(chars);
        }
    }

    public int Length
    {
        get
        {
            ThrowIfDisposed();
            return _chars.Length;
        }
    }

    public bool IsEmpty => Length == 0;

    /// <summary>Returns the secret as a managed string. Use only at the boundary that needs it.</summary>
    public string Reveal()
    {
        ThrowIfDisposed();
        return new string(_chars);
    }

    public ReadOnlySpan<char> AsSpan()
    {
        ThrowIfDisposed();
        return _chars;
    }

    public byte[] ToUtf8Bytes()
    {
        ThrowIfDisposed();
        return Encoding.UTF8.GetBytes(_chars);
    }

    public SecretString Clone()
    {
        ThrowIfDisposed();
        return new SecretString(_chars);
    }

    public bool Equals(SecretString? other)
    {
        if (other is null)
        {
            return false;
        }

        ThrowIfDisposed();
        var a = MemoryMarshalBytes(_chars);
        var b = MemoryMarshalBytes(other._chars);
        try
        {
            return a.Length == b.Length && CryptographicOperations.FixedTimeEquals(a, b);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(a);
            CryptographicOperations.ZeroMemory(b);
        }
    }

    public override bool Equals(object? obj) => obj is SecretString s && Equals(s);

    public override int GetHashCode() => 0;

    public override string ToString() => Redacted;

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        Array.Clear(_chars);
        _chars = [];
        _disposed = true;
    }

    private static byte[] MemoryMarshalBytes(char[] chars) => Encoding.UTF8.GetBytes(chars);

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(_disposed, this);
}

/// <summary>Prevents accidental serialization of <see cref="SecretString"/>.</summary>
public sealed class SecretStringRejectingConverter : JsonConverter<SecretString>
{
    public override SecretString Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        => throw new NotSupportedException("SecretString is not deserializable; store secrets as DPAPI blobs.");

    public override void Write(Utf8JsonWriter writer, SecretString value, JsonSerializerOptions options)
        => throw new NotSupportedException("SecretString is not serializable; store secrets as DPAPI blobs.");
}
