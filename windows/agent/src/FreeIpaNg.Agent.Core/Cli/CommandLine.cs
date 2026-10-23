namespace FreeIpaNg.Agent.Core.Cli;

/// <summary>A parsed <c>fng-agent.exe</c> command line (design §13.17).</summary>
public sealed record CliCommand(string Verb, IReadOnlyDictionary<string, string?> Options)
{
    public bool Flag(string name) => Options.ContainsKey(name);

    public string? Value(string name) => Options.TryGetValue(name, out var v) ? v : null;
}

public sealed class CliUsageException : Exception
{
    public CliUsageException()
    {
    }

    public CliUsageException(string message)
        : base(message)
    {
    }

    public CliUsageException(string message, Exception inner)
        : base(message, inner)
    {
    }
}

/// <summary>Strict parser: unknown verbs and options are errors; options take <c>--name value</c> or <c>--name=value</c>.</summary>
public static class CliParser
{
    private sealed record VerbSpec(IReadOnlySet<string> Flags, IReadOnlySet<string> Values, bool RequiresElevation);

    private static readonly Dictionary<string, VerbSpec> Verbs = new(StringComparer.Ordinal)
    {
        ["service"] = new(Set(), Set(), true),
        ["enroll"] = new(Set("otp", "server-generated-password", "rejoin"), Set("server", "token", "token-file", "admin", "ca-sha256", "domain", "reboot"), true),
        ["status"] = new(Set("json"), Set(), false),
        ["checkin"] = new(Set(), Set(), true),
        ["rotate-machine-password"] = new(Set(), Set(), true),
        ["rotate-laps"] = new(Set(), Set(), true),
        ["escrow-bitlocker"] = new(Set(), Set(), true),
        ["apply-policy"] = new(Set(), Set(), true),
        ["unjoin"] = new(Set("keep-accounts", "uninstall", "quiet"), Set(), true),
        ["diag"] = new(Set(), Set(), true),
        ["user-logon"] = new(Set(), Set(), false),
        ["version"] = new(Set(), Set(), false),
        ["help"] = new(Set(), Set(), false),
    };

    private static readonly string[] CredentialOptions = ["token", "token-file", "otp", "admin"];

    public const string Usage = """
        Usage: fng-agent <verb> [options]
          service                                  run as the Windows service (default under the SCM)
          enroll [--server URL] (--token T | --token-file F | --otp | --admin PRINCIPAL)
                 [--ca-sha256 H] [--domain D] [--reboot defer|auto|now] [--server-generated-password] [--rejoin]
          status [--json]                          show the state (no secrets)
          checkin                                  run a check-in now
          rotate-machine-password                  rotate the machine password now
          rotate-laps                              rotate the LAPS password now
          escrow-bitlocker                         escrow BitLocker recovery passwords now
          apply-policy                             apply policy now (full resync)
          unjoin [--keep-accounts] [--uninstall] [--quiet]
          diag                                     write a redacted diagnostic bundle
          user-logon                               user context (called by the logon task)
          version                                  print the version
        """;

    public static CliCommand Parse(IReadOnlyList<string> args)
    {
        ArgumentNullException.ThrowIfNull(args);
        if (args.Count == 0)
        {
            return new CliCommand("service", new Dictionary<string, string?>());
        }

        var verb = args[0].ToLowerInvariant();
        if (verb is "-h" or "--help" or "/?")
        {
            verb = "help";
        }

        if (!Verbs.TryGetValue(verb, out var spec))
        {
            throw new CliUsageException($"unknown verb '{args[0]}'");
        }

        var options = new Dictionary<string, string?>(StringComparer.Ordinal);
        for (var i = 1; i < args.Count; i++)
        {
            var a = args[i];
            if (!a.StartsWith("--", StringComparison.Ordinal))
            {
                throw new CliUsageException($"unexpected argument '{a}'");
            }

            var name = a[2..];
            string? value = null;
            var eq = name.IndexOf('=', StringComparison.Ordinal);
            if (eq >= 0)
            {
                value = name[(eq + 1)..];
                name = name[..eq];
            }

            if (options.ContainsKey(name))
            {
                throw new CliUsageException($"option --{name} given twice");
            }

            if (spec.Flags.Contains(name))
            {
                if (value is not null)
                {
                    throw new CliUsageException($"option --{name} takes no value");
                }

                options[name] = null;
            }
            else if (spec.Values.Contains(name))
            {
                if (value is null)
                {
                    if (i + 1 >= args.Count)
                    {
                        throw new CliUsageException($"option --{name} needs a value");
                    }

                    value = args[++i];
                }

                options[name] = value;
            }
            else
            {
                throw new CliUsageException($"unknown option --{name} for '{verb}'");
            }
        }

        if (verb == "enroll")
        {
            var kinds = CredentialOptions.Count(options.ContainsKey);
            if (kinds > 1)
            {
                throw new CliUsageException("give exactly one of --token, --token-file, --otp, --admin");
            }

            if (options.TryGetValue("reboot", out var reboot) && reboot is not ("defer" or "auto" or "now"))
            {
                throw new CliUsageException("--reboot must be defer, auto or now");
            }

            if (options.ContainsKey("rejoin") && !options.ContainsKey("admin"))
            {
                throw new CliUsageException("--rejoin is only valid with --admin");
            }
        }

        return new CliCommand(verb, options);
    }

    public static bool RequiresElevation(string verb)
        => Verbs.TryGetValue(verb, out var spec) && spec.RequiresElevation;

    private static HashSet<string> Set(params string[] names) => new(names, StringComparer.Ordinal);
}
