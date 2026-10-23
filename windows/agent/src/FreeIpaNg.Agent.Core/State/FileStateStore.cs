using System.Text.Json;
using System.Text.Json.Serialization;
using FreeIpaNg.Agent.Core.Abstractions;

namespace FreeIpaNg.Agent.Core.State;

/// <summary>Shared JSON options for agent documents (snake_case, enums as strings).</summary>
public static class AgentJson
{
    public static readonly JsonSerializerOptions Options = Create();

    private static JsonSerializerOptions Create()
    {
        var o = new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
            DictionaryKeyPolicy = null,
            WriteIndented = true,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
            ReadCommentHandling = JsonCommentHandling.Disallow,
            AllowTrailingCommas = false,
            MaxDepth = 64,
            PreferredObjectCreationHandling = JsonObjectCreationHandling.Populate,
        };
        o.Converters.Add(new JsonStringEnumConverter(JsonNamingPolicy.SnakeCaseLower, allowIntegerValues: false));
        o.MakeReadOnly(populateMissingResolver: true);
        return o;
    }
}

/// <summary>The state document could not be read (neither the file nor its <c>.bak</c>).</summary>
public sealed class StateCorruptException : Exception
{
    public StateCorruptException()
    {
    }

    public StateCorruptException(string message)
        : base(message)
    {
    }

    public StateCorruptException(string message, Exception inner)
        : base(message, inner)
    {
    }
}

/// <summary>
/// Atomic JSON documents (design §13.3): write <c>*.tmp</c> in the same directory, flush to disk, then
/// atomically replace the target keeping <c>*.bak</c>.
/// </summary>
public sealed class FileStateStore : IStateStore
{
    private readonly string _directory;

    public FileStateStore(string directory)
    {
        _directory = directory;
    }

    public T? Load<T>(string name)
        where T : class
    {
        var path = PathFor(name);
        if (!File.Exists(path))
        {
            var bakOnly = path + ".bak";
            return File.Exists(bakOnly) ? Read<T>(bakOnly) : null;
        }

        try
        {
            return Read<T>(path);
        }
        catch (Exception ex) when (ex is JsonException or IOException)
        {
            var bak = path + ".bak";
            if (File.Exists(bak))
            {
                try
                {
                    return Read<T>(bak);
                }
                catch (Exception inner) when (inner is JsonException or IOException)
                {
                    throw new StateCorruptException($"{name}: document and backup are unreadable.", inner);
                }
            }

            throw new StateCorruptException($"{name}: document is unreadable.", ex);
        }
    }

    public void Save<T>(string name, T value)
        where T : class
    {
        Directory.CreateDirectory(_directory);
        var path = PathFor(name);
        var tmp = path + ".tmp";
        var bytes = JsonSerializer.SerializeToUtf8Bytes(value, AgentJson.Options);
        using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        {
            fs.Write(bytes);
            fs.Flush(flushToDisk: true);
        }

        if (File.Exists(path))
        {
            File.Replace(tmp, path, path + ".bak", ignoreMetadataErrors: true);
        }
        else
        {
            File.Move(tmp, path, overwrite: true);
        }
    }

    public void Delete(string name)
    {
        var path = PathFor(name);
        foreach (var p in new[] { path, path + ".bak", path + ".tmp" })
        {
            if (File.Exists(p))
            {
                File.Delete(p);
            }
        }
    }

    private string PathFor(string name)
    {
        if (name.Length == 0 || name.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '-' or '_')))
        {
            throw new ArgumentException("Invalid document name.", nameof(name));
        }

        return Path.Combine(_directory, name + ".json");
    }

    private static T? Read<T>(string path)
        where T : class
    {
        var bytes = File.ReadAllBytes(path);
        return JsonSerializer.Deserialize<T>(bytes, AgentJson.Options);
    }
}

/// <summary>Typed access to the three agent documents.</summary>
public sealed class AgentStore
{
    public const string StateName = "state";
    public const string LedgerName = "ledger";
    public const string CacheName = "cache";

    private readonly IStateStore _store;

    public AgentStore(IStateStore store)
    {
        _store = store;
    }

    public AgentState LoadState()
    {
        var s = _store.Load<AgentState>(StateName) ?? new AgentState();
        if (s.Schema > AgentState.CurrentSchema)
        {
            throw new StateCorruptException($"state.json schema {s.Schema} is newer than this agent supports.");
        }

        s.Schema = AgentState.CurrentSchema;
        return s;
    }

    public void SaveState(AgentState state) => _store.Save(StateName, state);

    public AgentLedger LoadLedger() => _store.Load<AgentLedger>(LedgerName) ?? new AgentLedger();

    public void SaveLedger(AgentLedger ledger) => _store.Save(LedgerName, ledger);

    public SectionCache LoadCache() => _store.Load<SectionCache>(CacheName) ?? new SectionCache();

    public void SaveCache(SectionCache cache) => _store.Save(CacheName, cache);

    public void DeleteAll()
    {
        _store.Delete(StateName);
        _store.Delete(LedgerName);
        _store.Delete(CacheName);
    }
}
