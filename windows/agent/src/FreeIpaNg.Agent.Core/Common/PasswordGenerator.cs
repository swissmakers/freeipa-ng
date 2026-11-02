using System.Security.Cryptography;

namespace FreeIpaNg.Agent.Core.Common;

/// <summary>CSPRNG password generation (never <c>System.Random</c>; BannedSymbols.txt).</summary>
public static class PasswordGenerator
{
    /// <summary>Alphabet for machine passwords: <c>[A-Za-z0-9]</c> (design §7.3.1, §13.4).</summary>
    public const string MachineAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

    /// <summary>LAPS alphabet without ambiguous glyphs (design §10.3 step 2).</summary>
    public const string LapsAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";

    public const int MachinePasswordLength = 120;
    public const int LapsPasswordLength = 24;
    public const int LocalAccountPasswordLength = 32;

    /// <summary>120 characters of <c>[A-Za-z0-9]</c> for <c>host/&lt;fqdn&gt;</c>.</summary>
    public static SecretString MachinePassword() => FromAlphabet(MachineAlphabet, MachinePasswordLength);

    /// <summary>
    /// 24 characters from <see cref="LapsAlphabet"/> with at least one uppercase letter, one lowercase
    /// letter and one digit.
    /// </summary>
    public static SecretString LapsPassword()
    {
        while (true)
        {
            var candidate = FromAlphabet(LapsAlphabet, LapsPasswordLength);
            var span = candidate.AsSpan();
            bool upper = false, lower = false, digit = false;
            foreach (var c in span)
            {
                upper |= char.IsAsciiLetterUpper(c);
                lower |= char.IsAsciiLetterLower(c);
                digit |= char.IsAsciiDigit(c);
            }

            if (upper && lower && digit)
            {
                return candidate;
            }

            candidate.Dispose();
        }
    }

    /// <summary>
    /// Initial password for a provisioned local account. It is never stored or shown: realm users log
    /// on with Kerberos, and the account only needs a password to satisfy local policy.
    /// The alphabet includes punctuation so complexity rules are met.
    /// </summary>
    public static SecretString LocalAccountPassword()
    {
        const string alphabet = MachineAlphabet + "!#%+-.:=?@_~";
        while (true)
        {
            var candidate = FromAlphabet(alphabet, LocalAccountPasswordLength);
            var span = candidate.AsSpan();
            bool upper = false, lower = false, digit = false, other = false;
            foreach (var c in span)
            {
                upper |= char.IsAsciiLetterUpper(c);
                lower |= char.IsAsciiLetterLower(c);
                digit |= char.IsAsciiDigit(c);
                other |= !char.IsAsciiLetterOrDigit(c);
            }

            if (upper && lower && digit && other)
            {
                return candidate;
            }

            candidate.Dispose();
        }
    }

    public static SecretString FromAlphabet(string alphabet, int length)
    {
        ArgumentException.ThrowIfNullOrEmpty(alphabet);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(length);
        var buffer = new char[length];
        try
        {
            for (var i = 0; i < length; i++)
            {
                buffer[i] = alphabet[RandomNumberGenerator.GetInt32(alphabet.Length)];
            }

            return new SecretString(buffer);
        }
        finally
        {
            Array.Clear(buffer);
        }
    }

    /// <summary>Validates a machine password: 64-256 characters of <c>[A-Za-z0-9]</c> (design §7.3.1).</summary>
    public static bool IsValidMachinePassword(ReadOnlySpan<char> value)
    {
        if (value.Length is < 64 or > 256)
        {
            return false;
        }

        foreach (var c in value)
        {
            if (!char.IsAsciiLetterOrDigit(c))
            {
                return false;
            }
        }

        return true;
    }
}
