namespace AgentProbe.Util;

/// <summary>
/// Minimal option parser: <c>--key value</c>, <c>--key=value</c>, boolean flags and positionals.
/// Flags (options without a value) must be declared so <c>--tree foo</c> is not read as tree=foo.
/// </summary>
internal sealed class ArgParser
{
    private readonly Dictionary<string, string> _options = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _flags = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, List<string>> _all = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _valueless = new(StringComparer.OrdinalIgnoreCase); // came last, with nothing after them
    private readonly Dictionary<string, string> _swallowed = new(StringComparer.OrdinalIgnoreCase); // followed by what looks like the next option

    public List<string> Positionals { get; } = [];

    public static ArgParser Parse(IReadOnlyList<string> args, params string[] flagNames)
    {
        var known = new HashSet<string>(flagNames, StringComparer.OrdinalIgnoreCase);
        var p = new ArgParser();
        for (var i = 0; i < args.Count; i++)
        {
            var a = args[i];
            if (a == "--")
            {
                for (i++; i < args.Count; i++) p.Positionals.Add(args[i]);
                break;
            }

            if (a.Length > 1 && a[0] == '-' && !IsNumber(a))
            {
                var name = a.TrimStart('-');
                string? value = null;
                var eq = name.IndexOf('=');
                if (eq >= 0)
                {
                    value = name[(eq + 1)..];
                    name = name[..eq];
                }

                if (value == null && known.Contains(name))
                {
                    p._flags.Add(name);
                    continue;
                }

                if (value == null)
                {
                    if (i + 1 < args.Count)
                    {
                        value = args[++i];
                        if (name != "script" && value.TrimStart('-') is { Length: > 0 } word && value[0] == '-' && char.IsAsciiLetter(word[0])) p._swallowed[name] = value;
                    }
                    else
                    {
                        p._flags.Add(name);
                        p._valueless.Add(name);
                        continue;
                    }
                }

                p._options[name] = value;
                if (!p._all.TryGetValue(name, out var values)) p._all[name] = values = [];
                values.Add(value);
                continue;
            }

            p.Positionals.Add(a);
        }

        return p;
    }

    /// <summary>
    /// <c>--region 160 160 440 375</c> as <c>--region 160,160,440,375</c>: PowerShell can pass an unquoted list
    /// of numbers as separate words. Only when exactly that many whole numbers follow the option.
    /// </summary>
    public static string[] JoinNumbers(string[] args, string option, int count)
    {
        var i = Array.FindIndex(args, x => x.Equals(option, StringComparison.OrdinalIgnoreCase));
        if (i < 0 || i + count >= args.Length) return args;
        var values = args[(i + 1)..(i + 1 + count)];
        if (!values.All(v => int.TryParse(v, out _))) return args;
        return [.. args[..(i + 1)], string.Join(',', values), .. args[(i + 1 + count)..]];
    }

    /// <summary>Does the parser read this word as an option (and not as a value, a number or the lone -- that ends them)?</summary>
    public static bool IsOption(string word) => word.Length > 1 && word[0] == '-' && word != "--" && !IsNumber(word);

    private static bool IsNumber(string s) => double.TryParse(s, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out _);

    public bool Has(string name) => _flags.Contains(name) || _options.ContainsKey(name);

    /// <summary>The first option given that is none of these, or null: for a command where one passed over would change what its answer means.</summary>
    public string? Unknown(params string[] known) => _options.Keys.Concat(_flags).FirstOrDefault(o => !known.Contains(o, StringComparer.OrdinalIgnoreCase));

    public bool Flag(string name) => _flags.Contains(name) || (_options.TryGetValue(name, out var v) && v is "true" or "1" or "yes");

    /// <summary>
    /// An option's value, or null when it is not given. Refused are the ways it could be given and not be looked at: without
    /// a value (<c>events --since</c> would answer for the default time), with the next option in the value's place
    /// (<c>--grep --tail 2</c> would search for "--tail" and find nothing), and twice (only one would count). An option
    /// that may come without a value is asked for with <see cref="Bare"/> first.
    /// </summary>
    public string? Get(string name, string? alt = null)
    {
        NeedValue(name);
        if (alt != null) NeedValue(alt);
        if (_all.TryGetValue(name, out var values) && values.Count > 1)
            throw new UsageException($"--{name} is there {values.Count} times, and only one is looked at. Nothing was done.");
        if (_options.TryGetValue(name, out var v)) return v;
        if (alt != null && _options.TryGetValue(alt, out v)) return v;
        return null;
    }

    /// <summary>Was the option given as the last word, without a value?</summary>
    public bool Bare(string name) => _valueless.Contains(name);

    private void NeedValue(string name)
    {
        if (_valueless.Contains(name)) throw new UsageException($"--{name} needs a value after it. Nothing was done.");
        if (_swallowed.TryGetValue(name, out var next))
            throw new UsageException($"--{name} needs a value after it; {next} is an option (--{name}={next} if it is meant as text). Nothing was done.");
    }

    /// <summary>Every value of an option that may be given more than once (<c>--env A=1 --env B=2</c>), in order.</summary>
    public IReadOnlyList<string> GetAll(string name)
    {
        NeedValue(name);
        return _all.TryGetValue(name, out var v) ? v : [];
    }

    /// <summary>A decimal number option; a value that is not one (0,5 for 0.5) is refused rather than replaced by the default.</summary>
    public double GetDouble(string name, double fallback)
    {
        var v = Get(name);
        if (v == null) return fallback;
        return double.TryParse(v, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var d) && double.IsFinite(d)
            ? d
            : throw new UsageException($"--{name} wants a number like 0.5; '{v}' is not one. Nothing was done.");
    }

    /// <summary>
    /// Parses durations like <c>90</c>, <c>30s</c>, <c>10m</c>, <c>2h</c>, <c>7d</c>. Null when the option is not given;
    /// a value that is not a duration is refused (<see cref="UsageException"/>) rather than replaced by a default.
    /// </summary>
    public TimeSpan? GetDuration(string name)
    {
        var v = Get(name);
        if (v == null) return null;
        return ParseDuration(v) ?? throw new UsageException($"--{name} wants a length of time like 30s, 10m, 2h, 6h30m or 7d; '{v}' is not one. Nothing was done.");
    }

    /// <summary>
    /// A duration that a clock has to run for (--timeout, --for). Windows' and .NET's timers take no more than some
    /// weeks: refused here, before anything is begun, and not by the timer once the command runs or the file is locked.
    /// </summary>
    public TimeSpan? GetWait(string name) => GetDuration(name) is not { } t ? null
        : t >= TimeSpan.Zero && t <= TimeSpan.FromDays(24) ? t
        : throw new UsageException($"--{name} takes from 0 to 24 days; '{Get(name)}' is outside of that. Nothing was done.");

    /// <summary>A number option; a value that is not a number is refused rather than replaced by the default.</summary>
    public int GetInt(string name, int fallback, string? alt = null)
    {
        var v = Get(name, alt);
        if (v == null) return fallback;
        return int.TryParse(v, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var n)
            ? n
            : throw new UsageException($"--{(_options.ContainsKey(name) ? name : alt)} wants a whole number; '{v}' is not one. Nothing was done.");
    }

    public static TimeSpan? ParseDuration(string v)
    {
        v = v.Trim().ToLowerInvariant();
        if (v.Length == 0) return null;

        // Several parts, as people write it: 6h30m, 1h15m, 2m30s, 1d12h.
        var parts = System.Text.RegularExpressions.Regex.Matches(v, @"(\d+(?:\.\d+)?)(ms|d|h|m|s)");
        if (parts.Count > 1 && string.Concat(parts.Select(m => m.Value)) == v)
        {
            var total = TimeSpan.Zero;
            foreach (System.Text.RegularExpressions.Match m in parts)
            {
                if (ParseDuration(m.Value) is not { } part || part > TimeSpan.MaxValue - total) return null; // more than a TimeSpan holds
                total += part;
            }

            return total;
        }

        var ms = v.EndsWith("ms", StringComparison.Ordinal);
        var unit = v[^1];
        if (char.IsLetter(unit) && unit is not ('s' or 'm' or 'h' or 'd')) return null; // 2w is not 2 seconds
        var num = ms ? v[..^2] : char.IsLetter(unit) ? v[..^1] : v;
        if (!double.TryParse(num, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var n) || n < 0 || !double.IsFinite(n)) return null;
        try
        {
            return unit switch
            {
                _ when ms => TimeSpan.FromMilliseconds(n),
                'm' => TimeSpan.FromMinutes(n),
                'h' => TimeSpan.FromHours(n),
                'd' => TimeSpan.FromDays(n),
                _ => TimeSpan.FromSeconds(n),
            };
        }
        catch (OverflowException)
        {
            return null; // more than a TimeSpan holds
        }
    }
}

/// <summary>An option with a value it cannot have: the command is refused with this message (exit 2) and nothing is done.</summary>
internal sealed class UsageException(string message) : Exception(message);
