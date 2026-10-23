using System.Text;

namespace FreeIpaNg.Agent.Core.Policy;

/// <summary>Text encodings of security templates and audit backups.</summary>
public static class TextFiles
{
    /// <summary>Decodes by BOM: UTF-16LE, UTF-8 (with or without BOM), otherwise UTF-8.</summary>
    public static string Decode(ReadOnlySpan<byte> data)
    {
        if (data.Length >= 2 && data[0] == 0xFF && data[1] == 0xFE)
        {
            return Encoding.Unicode.GetString(data[2..]);
        }

        if (data.Length >= 2 && data[0] == 0xFE && data[1] == 0xFF)
        {
            throw new FormatException("UTF-16BE is not supported.");
        }

        if (data.Length >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF)
        {
            return Encoding.UTF8.GetString(data[3..]);
        }

        return new UTF8Encoding(false, true).GetString(data);
    }

    public static byte[] EncodeUtf16LeBom(string text) => [0xFF, 0xFE, .. Encoding.Unicode.GetBytes(text)];

    public static byte[] EncodeUtf8Bom(string text) => [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(text)];
}

/// <summary>
/// A security template (secedit INF) reader/writer (design §13.10 <c>InfReader</c>/<c>InfWriter</c>).
/// Order of sections and keys is preserved; names compare case-insensitively.
/// </summary>
public sealed class InfDocument
{
    private readonly List<(string Section, List<(string Name, string Value)> Entries)> _sections = [];

    public IEnumerable<string> SectionNames => _sections.Select(s => s.Section);

    public static InfDocument Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var doc = new InfDocument();
        List<(string, string)>? current = null;
        var lineNo = 0;
        foreach (var raw in text.Split('\n'))
        {
            lineNo++;
            var line = raw.TrimEnd('\r').Trim();
            if (line.Length == 0 || line.StartsWith(';'))
            {
                continue;
            }

            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                current = doc.GetOrAddSection(line[1..^1].Trim());
                continue;
            }

            if (current is null)
            {
                throw new FormatException($"INF line {lineNo}: entry outside a section.");
            }

            var eq = line.IndexOf('=', StringComparison.Ordinal);
            if (eq < 0)
            {
                current.Add((line, string.Empty));
                continue;
            }

            current.Add((line[..eq].Trim(), line[(eq + 1)..].Trim()));
        }

        return doc;
    }

    public string? Get(string section, string name)
    {
        var s = FindSection(section);
        if (s is null)
        {
            return null;
        }

        for (var i = s.Count - 1; i >= 0; i--)
        {
            if (string.Equals(s[i].Name, name, StringComparison.OrdinalIgnoreCase))
            {
                return s[i].Value;
            }
        }

        return null;
    }

    public void Set(string section, string name, string value)
    {
        var s = GetOrAddSection(section);
        for (var i = 0; i < s.Count; i++)
        {
            if (string.Equals(s[i].Name, name, StringComparison.OrdinalIgnoreCase))
            {
                s[i] = (s[i].Name, value);
                return;
            }
        }

        s.Add((name, value));
    }

    public IReadOnlyList<(string Name, string Value)> Entries(string section)
        => FindSection(section) ?? (IReadOnlyList<(string, string)>)[];

    /// <summary>Writes UTF-16LE text (the caller adds the BOM): <c>[Unicode]</c> and <c>[Version]</c> first, CRLF.</summary>
    public string Write()
    {
        var sb = new StringBuilder();
        sb.Append("[Unicode]\r\nUnicode=yes\r\n");
        sb.Append("[Version]\r\nsignature=\"$CHICAGO$\"\r\nRevision=1\r\n");
        foreach (var (section, entries) in _sections)
        {
            if (section.Equals("Unicode", StringComparison.OrdinalIgnoreCase) || section.Equals("Version", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            sb.Append('[').Append(section).Append("]\r\n");
            foreach (var (name, value) in entries)
            {
                sb.Append(name).Append(" = ").Append(value).Append("\r\n");
            }
        }

        return sb.ToString();
    }

    private List<(string Name, string Value)>? FindSection(string section)
    {
        foreach (var s in _sections)
        {
            if (string.Equals(s.Section, section, StringComparison.OrdinalIgnoreCase))
            {
                return s.Entries;
            }
        }

        return null;
    }

    private List<(string Name, string Value)> GetOrAddSection(string section)
    {
        var s = FindSection(section);
        if (s is not null)
        {
            return s;
        }

        var list = new List<(string, string)>();
        _sections.Add((section, list));
        return list;
    }
}

/// <summary>One row of an <c>auditpol /backup</c> CSV.</summary>
public sealed record AuditCsvRow(
    string MachineName,
    string PolicyTarget,
    string Subcategory,
    string SubcategoryGuid,
    string InclusionSetting,
    string ExclusionSetting,
    string SettingValue);

/// <summary>RFC 4180 reader/writer for <c>audit.csv</c> (design §9.4, §13.10).</summary>
public static class AuditCsv
{
    public const string Header = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value";

    public static IReadOnlyList<AuditCsvRow> Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var records = ParseRecords(text);
        if (records.Count == 0)
        {
            return [];
        }

        var header = string.Join(',', records[0]);
        if (!string.Equals(header, Header, StringComparison.OrdinalIgnoreCase))
        {
            throw new FormatException("audit.csv header mismatch.");
        }

        var rows = new List<AuditCsvRow>();
        for (var i = 1; i < records.Count; i++)
        {
            var r = records[i];
            if (r.Count == 1 && r[0].Length == 0)
            {
                continue;
            }

            if (r.Count != 7)
            {
                throw new FormatException($"audit.csv record {i + 1}: expected 7 columns.");
            }

            rows.Add(new AuditCsvRow(r[0], r[1], r[2], r[3], r[4], r[5], r[6]));
        }

        return rows;
    }

    public static string Write(IEnumerable<AuditCsvRow> rows)
    {
        ArgumentNullException.ThrowIfNull(rows);
        var sb = new StringBuilder();
        sb.Append(Header).Append("\r\n");
        foreach (var r in rows)
        {
            sb.Append(string.Join(',', new[] { r.MachineName, r.PolicyTarget, r.Subcategory, r.SubcategoryGuid, r.InclusionSetting, r.ExclusionSetting, r.SettingValue }.Select(Quote)));
            sb.Append("\r\n");
        }

        return sb.ToString();
    }

    public static string InclusionText(int settingValue) => settingValue switch
    {
        0 => "No Auditing",
        1 => "Success",
        2 => "Failure",
        3 => "Success and Failure",
        _ => throw new ArgumentOutOfRangeException(nameof(settingValue)),
    };

    public static int SettingValue(string setting) => setting switch
    {
        "none" => 0,
        "success" => 1,
        "failure" => 2,
        "success_and_failure" => 3,
        _ => throw new ArgumentOutOfRangeException(nameof(setting)),
    };

    private static string Quote(string field)
        => field.IndexOfAny([',', '"', '\r', '\n']) >= 0 ? "\"" + field.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"" : field;

    private static List<List<string>> ParseRecords(string text)
    {
        var records = new List<List<string>>();
        var record = new List<string>();
        var field = new StringBuilder();
        var inQuotes = false;
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (inQuotes)
            {
                if (c == '"')
                {
                    if (i + 1 < text.Length && text[i + 1] == '"')
                    {
                        field.Append('"');
                        i++;
                    }
                    else
                    {
                        inQuotes = false;
                    }
                }
                else
                {
                    field.Append(c);
                }

                continue;
            }

            switch (c)
            {
                case '"' when field.Length == 0:
                    inQuotes = true;
                    break;
                case ',':
                    record.Add(field.ToString());
                    field.Clear();
                    break;
                case '\r':
                    break;
                case '\n':
                    record.Add(field.ToString());
                    field.Clear();
                    records.Add(record);
                    record = [];
                    break;
                default:
                    field.Append(c);
                    break;
            }
        }

        if (inQuotes)
        {
            throw new FormatException("audit.csv: unterminated quoted field.");
        }

        if (field.Length > 0 || record.Count > 0)
        {
            record.Add(field.ToString());
            records.Add(record);
        }

        return records;
    }
}
