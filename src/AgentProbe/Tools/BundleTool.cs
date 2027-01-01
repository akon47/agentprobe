using System.IO.Compression;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>Everything about a problem in one file, for somebody who cannot look at the PC any more: a colleague, a ticket, tomorrow.</summary>
internal static class BundleTools
{
    public static IEnumerable<Tool> Tools =>
    [
        new("bundle", "Session", "The evidence of a problem in one zip: specs, crashes, errors, logs, dumps, screens",
            """
            bundle [name|pid] [--logs FOLDER-OR-FILE[,...]] [--since 1h] [--no-dumps] [--no-screens] [--max 300] [-o FILE.zip]
              Collects on the target and sends one zip: triage, sys, the crashes (--why) and error events of the time
              (--since), the processes and windows, a picture of each display, and for a program its details and its
              stacks. Also the log files this session follows, the files under --logs that were written in that time,
              the dumps hangs and crashdumps made in it, and what blackbox and hangs kept.
              index.txt says what is in it, what was left out and why (--max: megabytes in all; the largest file is
              left out first). A picture and a window's title show what the person at the PC has open: look before
              you pass the file on.
            """, BundleAsync),
    ];

    private static async Task<int> BundleAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "no-dumps", "no-screens");
        var name = a.Positionals.FirstOrDefault();
        var bare = name != null && name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? name[..^4] : name; // only that: My.App is a whole name
        if (bare != null) bare = Path.GetFileName(bare);
        var since = EventTools.Since(a) ?? TimeSpan.FromHours(1);
        var from = DateTime.UtcNow - since;
        var most = (long)Math.Clamp(a.GetInt("max", 300), 1, 4000) << 20;
        var logs = new List<string>();
        foreach (var l in (a.Get("logs") ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var path = ctx.Runtime.ResolvePath(Environment.ExpandEnvironmentVariables(l));
            if (!File.Exists(path) && !Directory.Exists(path)) return ctx.Fail($"bundle: --logs {PathLook.NotThere(path)} Nothing was collected.");
            logs.Add(path);
        }

        if (name != null && ProcessTools.Find(Native.ProcessSnapshot.Take(), name).Count == 0)
            ctx.Out.WriteLine($"[no process matches '{name}' now: its crashes and dumps are collected, not its details and stacks]");

        var folder = Path.Combine(Path.GetTempPath(), AppInfo.Name, "bundle-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(folder);
        var index = new List<string>();
        try
        {
            async Task Add(string file, string tool, params string[] options)
            {
                var output = new StringWriter { NewLine = "\r\n" };
                var inner = new ToolContext
                {
                    Out = output, Err = output, Ct = ctx.Ct, Runtime = ctx.Runtime, By = ToolContext.ForComparisonOnly,
                    SendFile = (sent, path, zip, delete) =>
                    {
                        var to = Path.Combine(folder, "screens");
                        Directory.CreateDirectory(to);
                        if (delete) File.Move(path, Path.Combine(to, sent), true);
                        else File.Copy(path, Path.Combine(to, sent), true);
                        return Task.CompletedTask;
                    },
                };
                var command = tool + (options.Length > 0 ? " " + string.Join(' ', options) : "");
                int code;
                try
                {
                    code = await ToolRegistry.Find(tool)!.Run(inner, options);
                }
                catch (System.Text.RegularExpressions.RegexMatchTimeoutException ex)
                {
                    output.WriteLine(Patterns.Unfinished(ex));
                    code = 2;
                }
                catch (Exception ex) when (ex is UsageException or IOException or InvalidOperationException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
                {
                    output.WriteLine(ex.Message);
                    code = 2;
                }

                if (file.Length > 0) await File.WriteAllTextAsync(Path.Combine(folder, file), output.ToString(), new System.Text.UTF8Encoding(true), ctx.Ct);
                index.Add($"{(file.Length > 0 ? file : "screens\\"),-22} {command}{(code is 0 or 1 ? "" : $"  (exit {code}: {Format.Clip(output.ToString().Trim().ReplaceLineEndings(" "), 120)})")}");
            }

            var span = $"{Math.Max(1, (int)Math.Ceiling(since.TotalMinutes))}m";
            await Add("triage.txt", "triage");
            await Add("sys.txt", "sys", "--hw");
            await Add("crashes.txt", "crashes", name != null ? [name, "--since", span] : ["--since", span]);
            if (name != null) await Add("newest-dump.txt", "crashes", name, "--since", span, "--why");
            await Add("events.txt", "events", "--since", span, "--max", "300");
            await Add("processes.txt", "ps", "--all");
            await Add("windows.txt", "windows");
            if (name != null && ProcessTools.Find(Native.ProcessSnapshot.Take(), name).Count > 0)
            {
                await Add("program.txt", "proc", name);
                await Add("modules.txt", "modules", name, "--all");
                await Add("stacks.txt", "stacks", name);
            }

            if (ctx.Runtime.Blackbox is { } box)
            {
                await Add("blackbox.txt", "blackbox", "--last", span, "--all-events");
                foreach (var i in box.Incidents()) await Add($"blackbox-{i.No}.txt", "blackbox", "show", i.No.ToString(), "--all-events");
            }

            if (ctx.Runtime.HangWatch is { } hangs)
                foreach (var c in hangs.Captures()) await Add($"hang-{c.No}.txt", "hangs", "show", c.No.ToString());
            if (!a.Flag("no-screens"))
                for (var d = 1; d <= Native.DisplayInfo.GdiDisplays().Count; d++) await Add("", "screenshot", "--display", d.ToString());

            // ---- files: logs, and dumps
            var files = new List<(string path, string to, string why)>();
            foreach (var f in ctx.Runtime.Followed.SelectMany(f => f.ReadFrom()).Distinct(StringComparer.OrdinalIgnoreCase).ToList()) files.Add((f, "logs", "followed"));
            var left = new List<string>();
            foreach (var l in logs)
            {
                if (File.Exists(l))
                {
                    files.Add((l, "logs", "--logs"));
                    continue;
                }

                var (unreadable, links) = (new List<string>(), new List<string>());
                try
                {
                    files.AddRange(FileTools.Walk(l, true, unreadable, links).OfType<FileInfo>().Where(f => FileTools.Fresh(f).writtenUtc >= from).Select(f => (f.FullName, Path.Combine("logs", Path.GetRelativePath(l, f.DirectoryName!)), "--logs")));
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    left.Add($"{l}: could not be read: {ex.Message}");
                }

                left.AddRange(unreadable.Select(d => $"{d}\\: the folder could not be read"));
                left.AddRange(links.Select(d => $"{d}\\: a link to another folder, not followed"));
            }

            if (!a.Flag("no-dumps"))
            {
                var places = new[] { Path.Combine(ctx.Runtime.WorkDir, "hangs"), ctx.Runtime.WorkDir, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CrashDumps") };
                foreach (var place in places.Where(Directory.Exists))
                    files.AddRange(new DirectoryInfo(place).EnumerateFiles("*.dmp").Where(f => f.LastWriteTimeUtc >= from && (bare == null || int.TryParse(bare, out _) || f.Name.Contains(bare, StringComparison.OrdinalIgnoreCase))).Select(f => (f.FullName, "dumps", "written in that time")));
            }

            long total = 0;
            var sized = new List<(string path, string to, string why, long size)>();
            foreach (var (path, to, why) in files.DistinctBy(f => f.path, StringComparer.OrdinalIgnoreCase))
            {
                try
                {
                    sized.Add((path, to, why, new FileInfo(path).Length));
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    left.Add($"{path}: {(ex is FileNotFoundException ? "is gone (it was there a moment ago, or when it was followed)" : "could not be read: " + ex.Message)}");
                }
            }

            foreach (var (path, to, why, size) in sized.OrderBy(f => f.size))
            {
                ctx.Ct.ThrowIfCancellationRequested();
                if (total + size > most)
                {
                    left.Add($"{path} ({Format.Bytes(size)}): more than --max allows; `pull` fetches it");
                    continue;
                }

                string? partial = null;
                try
                {
                    var target = Path.Combine(folder, to);
                    Directory.CreateDirectory(target);
                    var file = Path.Combine(target, Path.GetFileName(path));
                    for (var n = 2; File.Exists(file); n++) file = Path.Combine(target, $"{Path.GetFileNameWithoutExtension(path)}-{n}{Path.GetExtension(path)}");
                    await using (var source = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) // a program still writes its log
                    await using (var copy = File.Create(file))
                    {
                        partial = file;
                        await source.CopyToAsync(copy, ctx.Ct);
                    }

                    total += size;
                    index.Add($"{Path.GetRelativePath(folder, file),-22} {path} ({Format.Bytes(size)}, {why})");
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    left.Add($"{path}: could not be read: {ex.Message}");
                    if (partial != null) File.Delete(partial); // what is left out is not in it by half
                }
            }

            var lines = new List<string> { $"{AppInfo.Name} {AppInfo.Version}, collected on {Environment.MachineName} at {DateTime.Now:yyyy-MM-dd HH:mm:ss} (its local time), about the last {Format.Duration(since)}{(name != null ? $" of {name}" : "")}", "" };
            lines.AddRange(index);
            if (left.Count > 0) lines.AddRange(["", "LEFT OUT:", .. left]);
            await File.WriteAllLinesAsync(Path.Combine(folder, "index.txt"), lines, new System.Text.UTF8Encoding(true), ctx.Ct);
            foreach (var l in index) ctx.Out.WriteLine(l);
            foreach (var l in left) ctx.Out.WriteLine("LEFT OUT " + l);

            var zipName = $"{Environment.MachineName}{(bare != null ? "-" + bare : "")}-{DateTime.Now:MMdd-HHmmss}.zip";
            var made = Path.Combine(Path.GetTempPath(), AppInfo.Name, zipName);
            ZipFile.CreateFromDirectory(folder, made, CompressionLevel.Optimal, false);
            ctx.Runtime.Audit.Write($"bundle: {index.Count} items sent to the developer PC ({Format.Bytes(new FileInfo(made).Length)})");
            ctx.Out.WriteLine($"{index.Count} items, {Format.Bytes(new FileInfo(made).Length)} zipped");
            await ctx.SendFile(zipName, made, false, true);
            return 0;
        }
        finally
        {
            try
            {
                Directory.Delete(folder, true);
            }
            catch (IOException)
            {
                // a virus scanner still looks at one of them: the temporary folder is Windows' to clean
            }
        }
    }
}
