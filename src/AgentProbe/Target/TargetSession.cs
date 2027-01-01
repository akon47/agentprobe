using System.Collections.Concurrent;
using System.IO.Compression;
using System.Security.AccessControl;
using System.Threading.Channels;
using AgentProbe.Tools;
using AgentProbe.Transport;
using AgentProbe.Util;

namespace AgentProbe.Target;

/// <summary>One live connection to a developer PC: receives requests, runs tools, streams results back.</summary>
/// <param name="greeted">Called with the first thing the developer PC sends: how it calls itself, or null when it is an older version that does not say. The name comes from the PC that has proved its key, over the encrypted connection.</param>
internal sealed class TargetSession(SecureChannel channel, TargetRuntime runtime, Func<string> controllerName, Action<string> activity, Action<Dictionary<string, string>?> greeted)
{
    private readonly ConcurrentDictionary<int, CancellationTokenSource> _running = new();
    private readonly ConcurrentDictionary<int, Upload> _uploads = new();
    private readonly ConcurrentDictionary<int, TaskCompletionSource<Delivery>> _awaited = new(); // files on their way, until the developer PC has said what became of them
    private volatile bool _alive = true;

    private enum Delivery
    {
        Stored,
        ConnectionLost,
        NotSaved, // it arrived, but the developer PC could not save it (and has said why)
    }

    public async Task RunAsync(Dictionary<string, string> hello, CancellationToken ct)
    {
        await channel.SendAsync(new Msg { Type = "hello", Info = hello }, ct);
        using var statCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        _ = Task.Run(() => SendStatsAsync(statCts.Token), CancellationToken.None);
        var first = true;
        try
        {
            while (await channel.ReceiveAsync(ct) is { } frame)
            {
                if (first) greeted(frame.Message is { Type: "hello" } hi ? hi.Info : null);
                first = false;
                if (frame.Message is { } m)
                {
                    switch (m.Type)
                    {
                        case "run":
                            var stop = new CancellationTokenSource();
                            _running[m.Id] = stop; // before anything else: a `cancel` can come right behind it
                            _ = Task.Run(async () =>
                            {
                                try
                                {
                                    await HandleRunAsync(m, stop);
                                }
                                finally
                                {
                                    _running.TryRemove(m.Id, out _);
                                    stop.Dispose();
                                }
                            }, CancellationToken.None);
                            break;
                        case "cancel":
                            if (_running.TryGetValue(m.Id, out var cts))
                            {
                                try
                                {
                                    cts.Cancel();
                                }
                                catch (ObjectDisposedException)
                                {
                                    // it has ended in this very moment
                                }
                            }


                            if (_uploads.TryRemove(m.Id, out var cancelled)) cancelled.Abort(); // a push that was interrupted: drop its temp file
                            else if (cts != null) break; // being unpacked: FinishUploadAsync says how that ended
                            if (_uploadRuns.TryRemove(m.Id, out var stopped)) (stopped.ExitCode, stopped.EndUtc) = (130, DateTime.UtcNow);
                            _pausedUploads.TryRemove(m.Id, out _);
                            break;
                        case "stored":
                            if (_awaited.TryGetValue(m.Id, out var sent)) sent.TrySetResult(m.Code == 0 ? Delivery.Stored : Delivery.NotSaved);
                            break;
                        case "upload":
                            BeginUpload(m);
                            break;
                        case "ping":
                            await channel.SendAsync(new Msg { Type = "pong", Id = m.Id }, ct);
                            break;
                    }
                }
                else if (frame.Data != null)
                {
                    await HandleDataAsync(frame);
                }
            }
        }
        finally
        {
            _alive = false;
            statCts.Cancel();
            foreach (var waiting in _awaited.Values) waiting.TrySetResult(Delivery.ConnectionLost);

            // A push that was still arriving ends here, and is said to have: left open, `history` would list it as
            // running for the rest of the session, and `update` and `elevate` would wait for it. (One that has all
            // arrived and is being unpacked goes on, and FinishUploadAsync records how it ended.)
            foreach (var (id, upload) in _uploads)
            {
                upload.Abort();
                if (!_uploadRuns.TryRemove(id, out var cut)) continue;
                cut.Append("push failed: the connection was lost before all of it had arrived. Nothing was stored on the target.\n");
                (cut.ExitCode, cut.EndUtc, cut.Orphaned) = (1, DateTime.UtcNow, true);
                runtime.Audit.Write($"#{cut.No} push cut off by the lost connection: nothing was stored");
            }
        }
    }

    /// <summary>A heartbeat with CPU and RAM load every few seconds, for the developer PC's dashboard.</summary>
    private async Task SendStatsAsync(CancellationToken ct)
    {
        Native.Win32.GetSystemTimes(out var idle0, out var kernel0, out var user0);
        var addresses = string.Join(' ', ShareHost.OwnAddresses()); // what the hello said
        try
        {
            while (!ct.IsCancellationRequested)
            {
                await Task.Delay(5000, ct);
                Native.Win32.GetSystemTimes(out var idle1, out var kernel1, out var user1);
                var total = (kernel1 - kernel0) + (user1 - user0);
                var cpu = total > 0 ? 100.0 * (total - (idle1 - idle0)) / total : 0;
                (idle0, kernel0, user0) = (idle1, kernel1, user1);
                var info = new Dictionary<string, string>
                {
                    ["cpu"] = cpu.ToString("0", System.Globalization.CultureInfo.InvariantCulture),
                    ["mem"] = Tools.SystemTools.Memory().dwMemoryLoad.ToString(),
                    ["paused"] = runtime.Paused ? "1" : "0",
                };

                // This PC's addresses again when they changed (a DHCP lease, an adapter that came or went): the
                // developer PC's list must not keep showing the ones it had when it connected.
                var now = string.Join(' ', ShareHost.OwnAddresses());
                if (now != addresses)
                {
                    info["addrs"] = now;
                    addresses = now;
                }

                if (!await TrySendAsync(new Msg { Type = "stat", Info = info })) return;
            }
        }
        catch (OperationCanceledException)
        {
            // session over
        }
    }

    private readonly System.Collections.Concurrent.ConcurrentDictionary<int, RunRecord> _uploadRuns = new(); // a push in flight, as history lists it
    private readonly System.Collections.Concurrent.ConcurrentDictionary<int, bool> _pausedUploads = new(); // pushes refused because the person paused

    private const string PausedText = "paused by the person at the target: they have paused remote commands in agentprobe's window on that PC (Enter there resumes). " +
                                      "Nothing was run. Commands and jobs that were already running go on. Ask the user before trying again.";

    private async Task HandleRunAsync(Msg m, CancellationTokenSource cts)
    {
        var args = m.Args ?? [];
        var tool = ToolRegistry.Find(m.Tool ?? "");
        if (tool == null)
        {
            await TrySendAsync(new Msg { Type = "out", Id = m.Id, Err = true, Text = $"unknown command '{m.Tool}'. Run `agentprobe help`.\n" });
            await TrySendAsync(new Msg { Type = "exit", Id = m.Id, Code = 127 });
            return;
        }

        // The developer PC checks this too, but with the options of its own version: a newer one lets pass what this one
        // would ignore, or take the next word for the value of.
        if (Controller.Cli.UnknownToTarget(tool, args) is { } unknown)
        {
            await TrySendAsync(new Msg { Type = "out", Id = m.Id, Err = true, Text = $"{Controller.Cli.UnknownOptionText(tool, unknown)} (agentprobe {AppInfo.Version} on the target says so.)\n" });
            await TrySendAsync(new Msg { Type = "exit", Id = m.Id, Code = 2 });
            return;
        }

        // The person at this PC has said "not now": nothing new is run, whoever asks and whatever it is.
        if (runtime.Paused)
        {
            await TrySendAsync(new Msg { Type = "out", Id = m.Id, Err = true, Text = PausedText + "\n" });
            await TrySendAsync(new Msg { Type = "exit", Id = m.Id, Code = 5 });
            return;
        }

        if (runtime.IsLocal && LocalSession.Refusal(tool.Name, args) is { } notHere)
        {
            await TrySendAsync(new Msg { Type = "out", Id = m.Id, Err = true, Text = notHere + "\n" });
            await TrySendAsync(new Msg { Type = "exit", Id = m.Id, Code = 2 });
            return;
        }

        if (runtime.IsLocal && !string.IsNullOrEmpty(m.Cwd) && Directory.Exists(m.Cwd)) (runtime.CallerDir.Value, runtime.CallerEnv.Value) = (m.Cwd, m.Env); // for this command only

        // Shared read-only: what would change this PC is not run, and the answer says what is allowed instead.
        if (runtime.ReadOnly && ToolPolicy.ReadOnlyRefusal(tool, args) is { } refusal)
        {
            if (!m.Background) runtime.Audit.Write($"refused (read-only): {Format.Clip(tool.Name + " " + string.Join(' ', args.Where(x => x is not ("--script" or "--as-file"))), 200)}");
            await TrySendAsync(new Msg { Type = "out", Id = m.Id, Err = true, Text = refusal + "\n" });
            await TrySendAsync(new Msg { Type = "exit", Id = m.Id, Code = 6 });
            return;
        }

        // Background requests (dashboard refreshes) are not part of the session's story:
        // no history entry, no line in the activity log, no change to the banner.
        // The developer PC asks for this, but the target decides: only read-only tools may run unlogged, so nothing
        // that changes this PC (exec, kill, input, files...) can ever be kept out of the activity log.
        var background = m.Background && !ToolPolicy.Acts(tool, args) && (tool.IsQuiet(args) || (tool.Name == "screenshot" && tool.Parse(args).Has("thumb")));
        var record = background ? new RunRecord { Tool = tool.Name, Args = args } : runtime.NewRun(tool.Name, args, controllerName());
        if (!background)
        {
            runtime.Commands[record] = cts;
            await TrySendAsync(new Msg { Type = "started", Id = m.Id, Code = record.No });
            if (!tool.IsQuiet(args)) runtime.Audit.Write($"#{record.No} {Format.Clip(record.CommandLine, 300)}", record.CommandLine);
            activity(Format.Clip(record.CommandLine, 70));
        }

        var sink = new OutputSink(this, m.Id, record);
        var undelivered = false;
        var ctx = new ToolContext
        {
            Out = new CallbackWriter(s => sink.Write(s, false)),
            Err = new CallbackWriter(s => sink.Write(s, true)),
            Ct = cts.Token,
            Runtime = runtime,
            SendFile = async (name, path, zip, delete) => undelivered |= !await SendFileAsync(m, name, path, zip, delete, sink, cts.Token),
            By = m.By ?? [],
        };

        var code = 1;
        try
        {
            try
            {
                cts.Token.ThrowIfCancellationRequested();
                code = await tool.Run(ctx, args);
                if (undelivered && code == 0) code = 1; // `result` and `history` must not call it a success
            }
            catch (OperationCanceledException)
            {
                code = 130;
            }
            catch (UsageException ex)
            {
                sink.Write($"{tool.Name}: {ex.Message}\n", true);
                code = 2;
            }
            catch (System.Text.RegularExpressions.RegexMatchTimeoutException ex)
            {
                sink.Write($"{tool.Name}: {Patterns.Unfinished(ex)}\n", true);
                code = 2;
            }
            catch (Exception ex)
            {
                sink.Write($"{tool.Name}: {ex.GetType().Name}: {ex.Message}\n", true);
                code = 1;
            }

            // A crash or hang that Windows logged since the last command is said now, whatever this command
            // was about: otherwise an agent only learns of it by asking (`crashes`) after every step.
            // Not after an answer meant to be read by a script as it is (`windows --hwnd`) or by the developer PC (the
            // facts `compare` reads, the runs `report` makes a page of), nor in one that nobody receives (cancelled, or the connection is gone): they come with the next one.
            if (!background && _alive && !cts.IsCancellationRequested && tool.Name is not ("envsnap" or "report" or "history" or "result" or "events" or "end" or "reboot" or "selfupdate") && !(tool.Name == "windows" && args.Contains("--hwnd")) && !(tool.Name == "stat" && args.Contains("--hashes")))
            {
                // On stdout: they are part of the answer, not errors. (Windows PowerShell 5.1 turns every stderr line
                // of a program into an error record, which made each answer look like a failure.)
                CrashNotes.Report(runtime, ctx.Out, record.Output);

                // And what the followed logs gained, and a window that stopped responding (with what it waits for).
                SessionNotes.Report(runtime, ctx.Out, tool.Name, record.Output);
                if (tool.Name != "blackbox") Blackbox.Report(runtime, ctx.Out);
                DeviceTools.Report(ctx.Out);
            }

            _running.TryRemove(m.Id, out _);
            await sink.CompleteAsync();
        }
        finally
        {
            runtime.Commands.TryRemove(record, out _);

            // Whatever happened above, the developer PC must hear that this command is over,
            // or its CLI would wait forever and history would show it as still running.
            record.ExitCode = code;
            record.EndUtc = DateTime.UtcNow;
            if (!background)
            {
                if (!_alive)
                {
                    record.Orphaned = true;
                    runtime.Audit.Write($"#{record.No} finished while disconnected: exit {code}");
                }
                else if (!tool.Quiet && code != 0)
                {
                    runtime.Audit.Write($"#{record.No} exit {code}");
                }
            }

            await TrySendAsync(new Msg { Type = "exit", Id = m.Id, Code = code });
        }
    }

    private async Task<bool> TrySendAsync(Msg msg)
    {
        if (!_alive) return false;
        try
        {
            await channel.SendAsync(msg);
            return true;
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException or System.Net.Sockets.SocketException)
        {
            _alive = false;
            return false;
        }
        catch (ArgumentException)
        {
            return false; // a message too large for one frame: dropped, the session itself is fine
        }
    }

    /// <summary>
    /// Sends a file to the developer PC. A temporary file (a dump, a trace, a zipped folder) is deleted only once it
    /// has actually been delivered, which the developer PC says once it has stored it: if the link is down it is kept in
    /// the session workspace and the command's output says where, so it can be pulled after reconnecting. (A developer PC
    /// of an older version does not say so: then a file that went out whole counts as delivered.) Returns whether it was.
    /// </summary>
    /// <exception cref="IOException">The file could not be opened or read (another program holds it): the command's error, the connection is fine.</exception>
    /// <exception cref="UnauthorizedAccessException">This account may not read the file.</exception>
    private async Task<bool> SendFileAsync(Msg run, string name, string path, bool zip, bool deleteAfter, OutputSink sink, CancellationToken ct)
    {
        Delivery delivery;
        try
        {
            delivery = await SendFileContentAsync(run.Id, name, path, zip, run.Confirm, ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // Nobody waits for it any more: a temporary file goes, and the command ends as cancelled.
            if (deleteAfter)
            {
                try
                {
                    File.Delete(path);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // it goes with the workspace
                }
            }

            throw;
        }

        if (!deleteAfter)
        {
            if (delivery == Delivery.ConnectionLost) sink.Write($"[the connection dropped before {name} was delivered: it is NOT on the developer PC. Pull it again]\n", true);
            return delivery == Delivery.Stored;
        }

        try
        {
            if (delivery == Delivery.Stored)
            {
                File.Delete(path);
                return true;
            }

            var keep = Path.Combine(runtime.WorkDir, "undelivered");
            Directory.CreateDirectory(keep);
            var kept = Path.Combine(keep, zip ? name + ".zip" : name);
            File.Move(path, kept, overwrite: true);
            sink.Write($"[{(delivery == Delivery.NotSaved ? $"{name} was not saved on the developer PC" : $"the connection dropped before {name} was delivered")}. It is kept on the target: agentprobe pull \"{kept}\"]\n", true);
            runtime.Audit.Write($"undelivered file kept: {kept}");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // best effort: the file stays where the tool wrote it
        }

        return delivery == Delivery.Stored;
    }

    /// <summary>
    /// What became of the file, as far as this side can know (see <see cref="SendFileAsync"/>). Only what the channel
    /// throws is a lost connection. What the file throws (it is held by another program, a read fails halfway) is
    /// passed on: taken for a lost connection it would stop the heartbeat of a session that is fine, with no word
    /// of why.
    /// </summary>
    private async Task<Delivery> SendFileContentAsync(int id, string name, string path, bool zip, bool confirm, CancellationToken ct)
    {
        var stored = new TaskCompletionSource<Delivery>(TaskCreationOptions.RunContinuationsAsynchronously);
        if (confirm) _awaited[id] = stored; // before anything is sent: the session may end at any moment
        try
        {
            if (!await SendPiecesAsync(id, name, path, zip, confirm, ct)) return Delivery.ConnectionLost;
            return confirm ? await stored.Task.WaitAsync(ct) : Delivery.Stored;
        }
        finally
        {
            _awaited.TryRemove(id, out _);
        }
    }

    /// <summary>True when the whole file went out, false when the connection was lost on the way.</summary>
    private async Task<bool> SendPiecesAsync(int id, string name, string path, bool zip, bool confirm, CancellationToken ct)
    {
        await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16, true);
        var length = fs.Length;
        if (!await TrySendAsync(new Msg { Type = "blob", Id = id, Name = name, Size = length, Zip = zip, Confirm = confirm })) return false;
        var buf = new byte[256 * 1024];
        long sent = 0;
        while (true)
        {
            int n;
            try
            {
                n = await fs.ReadAsync(buf, ct);
            }
            catch (IOException ex)
            {
                throw new IOException($"{path} could not be read to its end: {ex.Message.TrimEnd('.')} ({sent} of {length} bytes had been sent: not the whole file).", ex);
            }

            if (n == 0) break;
            ct.ThrowIfCancellationRequested(); // between two pieces: one that is being sent goes out whole, the channel is shared
            if (!await TrySendDataAsync(id, buf, n, false)) return false;
            sent += n;
        }

        return await TrySendDataAsync(id, buf, 0, true);
    }

    /// <summary>One piece of a file (the last one empty, marked as the end). False when the connection is gone.</summary>
    private async Task<bool> TrySendDataAsync(int id, byte[] data, int count, bool eof)
    {
        if (!_alive) return false;
        try
        {
            await channel.SendDataAsync(id, data.AsSpan(0, count), eof);
            return true;
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or System.Net.Sockets.SocketException)
        {
            _alive = false;
            return false;
        }
    }

    private void BeginUpload(Msg m)
    {
        try
        {
            if (runtime.Paused || runtime.ReadOnly)
            {
                _pausedUploads[m.Id] = runtime.Paused; // its data is let pass, and the answer comes when it has all arrived
                if (!runtime.Paused) runtime.Audit.Write($"refused (read-only): push -> {Format.Clip(m.Path ?? "", 150)}");
                return;
            }

            var dest = runtime.ResolvePath(m.Path ?? "");
            var upload = new Upload(dest, m.Zip, m.Name);
            _uploads[m.Id] = upload;

            // A push is part of what was done here: `history` lists it (with the developer PC's path, when that PC
            // says it), so that the commands of a session can be run again as steps.
            _uploadRuns[m.Id] = runtime.NewRun("push", string.IsNullOrEmpty(m.Path) ? [m.Text ?? m.Name ?? "?"] : [m.Text ?? m.Name ?? "?", m.Path], controllerName());
            runtime.Audit.Write($"push {Format.Bytes(m.Size)} -> {dest}");
            activity("push " + Format.Clip(dest, 60));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            _uploads[m.Id] = Upload.Failed(ex.Message);
        }
    }

    private async Task HandleDataAsync(Frame frame)
    {
        if (_pausedUploads.ContainsKey(frame.DataId))
        {
            if (!frame.Eof) return;
            _pausedUploads.TryRemove(frame.DataId, out var paused);
            var why = paused ? PausedText : "this PC is shared read-only: nothing is written to it, so the file was not stored. For more, the person there starts agentprobe again without --read-only.";
            await TrySendAsync(new Msg { Type = "out", Id = frame.DataId, Err = true, Text = why + "\n" });
            await TrySendAsync(new Msg { Type = "exit", Id = frame.DataId, Code = paused ? 5 : 6 });
            return;
        }

        if (!_uploads.TryGetValue(frame.DataId, out var upload)) return;
        upload.Write(frame.Data!);
        if (!frame.Eof) return;

        // Everything has arrived. Unpacking a folder of thousands of files takes seconds, and this is the one loop that
        // reads the connection: other commands, and the cancelling of this one, must not wait for it.
        _uploads.TryRemove(frame.DataId, out _);
        var cts = new CancellationTokenSource();
        _running[frame.DataId] = cts;
        _ = Task.Run(() => FinishUploadAsync(frame.DataId, upload, cts), CancellationToken.None);
    }

    private async Task FinishUploadAsync(int id, Upload upload, CancellationTokenSource cts)
    {
        var (ok, text) = (false, "push failed");
        var code = 1;
        try
        {
            (ok, text) = upload.Finish(cts.Token);
            code = ok ? 0 : 1;
        }
        catch (OperationCanceledException)
        {
            (text, code) = (upload.IsFolder ? $"push cancelled while the folder was being unpacked: {upload.Progress}" : "push cancelled: nothing was stored", 130);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            text = "push failed: " + ex.Message;
        }

        _running.TryRemove(id, out _);
        if (_uploadRuns.TryRemove(id, out var pushed))
        {
            pushed.Append(text + "\n");
            pushed.ExitCode = code;
            pushed.EndUtc = DateTime.UtcNow;
            pushed.Orphaned = !_alive; // unpacked after the connection dropped: the developer PC never heard how it ended
        }

        if (code == 130) runtime.Audit.Write(text);
        await TrySendAsync(new Msg { Type = "out", Id = id, Err = !ok, Text = text + "\n" });
        await TrySendAsync(new Msg { Type = "exit", Id = id, Code = code });
    }

    /// <summary>Receives a pushed file (or a zipped folder) into a temp file, then writes/extracts it into place.</summary>
    private sealed class Upload
    {
        private readonly string _dest = "";
        private readonly bool _zip;
        private readonly string? _fileName;
        private FileStream? _stream; // in %TEMP%; Windows deletes the file when it is closed, also when this process is killed
        private string? _error;
        private long _bytes;
        private int _sent, _written;
        private string? _half; // the file that was being written when that failed

        public bool IsFolder => _zip;

        /// <summary>How far the unpacking of a folder came.</summary>
        public string Progress => (_written == 0 ? "no file was replaced or added" : $"{_written} of its {_sent} files are there already, the others are as they were") + (_half != null ? $", except {_half}, which may be there in part" : "");

        public Upload(string dest, bool zip, string? fileName)
        {
            _dest = dest;
            _zip = zip;
            _fileName = fileName;
            _stream = new FileStream(Path.Combine(Path.GetTempPath(), $"{AppInfo.Name}-up-{Guid.NewGuid():N}.tmp"), FileMode.Create, FileAccess.ReadWrite, FileShare.None, 1 << 16, FileOptions.DeleteOnClose);
        }

        private Upload(string error) => _error = error;

        public static Upload Failed(string error) => new(error);

        public void Write(byte[] data)
        {
            if (_error != null || _stream == null) return;
            try
            {
                _stream.Write(data);
                _bytes += data.Length;
            }
            catch (IOException ex)
            {
                _error = ex.Message;
            }
        }

        /// <exception cref="OperationCanceledException">Cancelled between two files of a folder, or before a file was in its place.</exception>
        public (bool ok, string text) Finish(CancellationToken ct)
        {
            if (_error != null || _stream == null)
            {
                Abort();
                return (false, "push failed: " + _error);
            }

            try
            {
                _stream.Flush();
                _stream.Position = 0;
                if (_zip)
                {
                    // Say how many files were SENT. When the folder already had content the two are merged, and the
                    // folder's total is a different number: give both, each with its name.
                    var merged = Directory.Exists(_dest) && Directory.EnumerateFileSystemEntries(_dest).Any();
                    using var zip = new ZipArchive(_stream, ZipArchiveMode.Read, leaveOpen: true);
                    _sent = zip.Entries.Count(e => !e.FullName.EndsWith('/') && !e.FullName.EndsWith('\\'));
                    Directory.CreateDirectory(_dest);
                    var scripts = zip.Entries.Where(e => IsPowerShellScript(e.FullName)).Select(e => Path.Combine(_dest, e.FullName)).ToList();
                    Extract(zip, ct);
                    var marked = MarkUtf8(scripts);
                    var files = _sent == 1 ? "1 file" : $"{_sent} files";
                    if (!merged) return (true, $"pushed folder -> {_dest} ({files}, {Format.Bytes(_bytes)} zipped){marked}");
                    return (true, $"pushed folder -> {_dest} ({files} sent, {Format.Bytes(_bytes)} zipped; merged into the existing folder, which now holds {FolderHashes.CountFiles(_dest)}){marked}");
                }

                // Pushing a file onto an existing folder, or a path ending in a slash, drops it inside under its own
                // name. So does a name without an extension for a file that has one (`push .\pub\Probe.exe probe`):
                // read like the folder in `push .\bin\Release build`, it would otherwise make a file "probe" that
                // nothing runs or opens. A file that already has that name is replaced as before.
                var dest = _dest;
                var why = "";
                var endsInSlash = dest.EndsWith('\\') || dest.EndsWith('/');
                if (_fileName != null && (Directory.Exists(dest) || endsInSlash))
                {
                    dest = Path.Combine(dest, _fileName);
                }
                else if (_fileName != null && Path.HasExtension(_fileName) && !Path.HasExtension(dest) && !File.Exists(dest))
                {
                    dest = Path.Combine(dest, _fileName);
                    why = $"; \"{Path.GetFileName(_dest)}\" has no extension, so it was taken as a folder";
                }

                Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
                PutInPlace(_stream, dest, ct);
                return (true, $"pushed file -> {dest} ({Format.Bytes(_bytes)}{why}){(IsPowerShellScript(dest) ? MarkUtf8([dest]) : "")}");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
            {
                return (false, "push failed: " + ex.Message + (_written > 0 || _half != null ? $" The folder is NOT as it was: {Progress}." : ""));
            }
            finally
            {
                Abort();
            }
        }

        /// <summary>
        /// Writes a file in the folder it belongs in, and not by moving it there: a file that is moved keeps the
        /// permissions of the folder it came from (%TEMP%). A new one gets those of its folder; one that is replaced
        /// keeps its own, and is as it was until the new content is complete.
        /// </summary>
        private static void PutInPlace(Stream content, string dest, CancellationToken ct)
        {
            var replaces = File.Exists(dest);
            var path = replaces ? $"{dest}.{AppInfo.Name}-{Guid.NewGuid().ToString("N")[..8]}" : dest;
            var made = false;
            try
            {
                using (var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.Read, 1 << 16))
                {
                    made = true;
                    if (replaces) CopyPermissions(dest, path); // before anything is in it: who could not read the old file must not read this one either
                    var buffer = new byte[1 << 20];
                    for (int n; (n = content.Read(buffer)) > 0;)
                    {
                        ct.ThrowIfCancellationRequested();
                        file.Write(buffer, 0, n);
                    }
                }

                if (!replaces) return;
                File.Move(path, dest, overwrite: true);
            }
            catch
            {
                if (made) Discard(path);
                throw;
            }
        }

        /// <exception cref="IOException">They could not be kept: the file must not end up open to more, or to fewer, than before.</exception>
        private static void CopyPermissions(string from, string to)
        {
            try
            {
                var wanted = new FileInfo(from).GetAccessControl(AccessControlSections.Access);
                var has = new FileInfo(to).GetAccessControl(AccessControlSections.Access);
                if (wanted.GetSecurityDescriptorSddlForm(AccessControlSections.Access) == has.GetSecurityDescriptorSddlForm(AccessControlSections.Access)) return;
                has.SetSecurityDescriptorBinaryForm(wanted.GetSecurityDescriptorBinaryForm(), AccessControlSections.Access);
                new FileInfo(to).SetAccessControl(has);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SystemException and not (OutOfMemoryException or IOException))
            {
                throw new IOException($"the permissions of {from} could not be kept ({ex.Message.TrimEnd('.')}). Nothing was replaced.", ex);
            }
        }

        private static void Discard(string file)
        {
            try
            {
                File.Delete(file);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // best effort
            }
        }

        /// <summary>As ZipFile.ExtractToDirectory with overwriting, but it can be stopped between two files.</summary>
        private void Extract(ZipArchive zip, CancellationToken ct)
        {
            var root = Path.GetFullPath(_dest).TrimEnd('\\') + "\\";
            foreach (var entry in zip.Entries)
            {
                ct.ThrowIfCancellationRequested();
                var path = Path.GetFullPath(Path.Combine(root, entry.FullName));
                if (!path.StartsWith(root, StringComparison.OrdinalIgnoreCase)) throw new IOException($"the archive names a file outside the folder ({entry.FullName})");
                if (entry.FullName.EndsWith('/') || entry.FullName.EndsWith('\\'))
                {
                    Directory.CreateDirectory(path);
                    continue;
                }

                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                try
                {
                    entry.ExtractToFile(path, overwrite: true);
                }
                catch (IOException ex) when (ex.HResult != unchecked((int)0x80070020)) // not when a program holds the file: then it is untouched
                {
                    _half = entry.FullName;
                    throw;
                }

                _written++;
            }
        }

        private static bool IsPowerShellScript(string path) => Path.GetExtension(path).ToLowerInvariant() is ".ps1" or ".psm1" or ".psd1";

        /// <summary>
        /// Windows PowerShell 5.1 reads a script without a byte-order mark in the PC's ANSI code page, so the Korean
        /// (or any non-ASCII) text of a UTF-8 script turns into other characters when it runs it (`powershell -File`).
        /// A pushed script that is UTF-8 with such text and no mark gets the mark; PowerShell 7 reads it either way.
        /// Returns what the answer says about it.
        /// </summary>
        private static string MarkUtf8(IEnumerable<string> scripts)
        {
            var marked = new List<string>();
            var failed = new List<string>();
            foreach (var file in scripts)
            {
                try
                {
                    var bytes = File.ReadAllBytes(file);
                    if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF) continue; // has it
                    if (bytes.Length >= 2 && (bytes[0] == 0xFF || bytes[0] == 0xFE)) continue; // UTF-16
                    if (bytes.All(b => b < 0x80)) continue; // plain ASCII reads the same either way
                    try
                    {
                        _ = new System.Text.UTF8Encoding(false, true).GetString(bytes);
                    }
                    catch (System.Text.DecoderFallbackException)
                    {
                        continue; // not UTF-8 (saved in the ANSI code page already): left as it is
                    }

                    // Written next to it and moved over it: a write that fails leaves the pushed file as it came.
                    using (var content = new MemoryStream([0xEF, 0xBB, 0xBF, .. bytes])) PutInPlace(content, file, CancellationToken.None);
                    marked.Add(Path.GetFileName(file));
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    failed.Add($"{Path.GetFileName(file)} ({ex.Message.TrimEnd('.')})");
                }
            }

            return (marked.Count == 0 ? ""
                       : $"; added a UTF-8 byte-order mark to {(marked.Count == 1 ? marked[0] : $"{marked.Count} scripts ({string.Join(", ", marked.Take(3))}{(marked.Count > 3 ? ", …" : "")})")}: Windows PowerShell 5.1 reads non-ASCII text in a script without one wrongly") +
                   (failed.Count == 0 ? "" : $"; could NOT add the byte-order mark to {string.Join(", ", failed.Take(3))}: Windows PowerShell 5.1 will read its non-ASCII text wrongly");
        }

        public void Abort()
        {
            try
            {
                _stream?.Dispose();
            }
            catch (IOException)
            {
                // what was not written yet cannot be (a full disk); the file is gone all the same
            }

            _stream = null;
        }
    }

    /// <summary>Batches a tool's output into few messages, keeps a copy in the run record, and survives a dead connection.</summary>
    private sealed class OutputSink
    {
        private readonly TargetSession _session;
        private readonly int _id;
        private readonly RunRecord _record;
        private readonly Channel<(bool err, string text)> _queue = Channel.CreateUnbounded<(bool, string)>(new UnboundedChannelOptions { SingleReader = true });
        private readonly Task _pump;

        public OutputSink(TargetSession session, int id, RunRecord record)
        {
            _session = session;
            _id = id;
            _record = record;
            _pump = Task.Run(PumpAsync);
        }

        /// <summary>
        /// Largest piece of text put into one message. JSON may expand a character to six bytes (\uXXXX), so this
        /// keeps every message far below the 4 MiB frame limit no matter what a tool writes in one go.
        /// </summary>
        private const int MaxChunk = 100_000;

        public void Write(string text, bool err)
        {
            _record.Append(text);
            for (var i = 0; i < text.Length; i += MaxChunk)
            {
                var length = Math.Min(MaxChunk, text.Length - i);

                // Do not cut a surrogate pair in half.
                if (i + length < text.Length && char.IsHighSurrogate(text[i + length - 1])) length--;
                _queue.Writer.TryWrite((err, text.Substring(i, length)));
                if (length < MaxChunk && i + length < text.Length) i -= MaxChunk - length;
            }
        }

        public async Task CompleteAsync()
        {
            _queue.Writer.TryComplete();
            try
            {
                await _pump;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // a failed send must not keep the command from reporting its exit code
            }
        }

        private async Task PumpAsync()
        {
            var sb = new System.Text.StringBuilder();
            while (await _queue.Reader.WaitToReadAsync())
            {
                await Task.Delay(15); // let a burst of lines collect into one message
                var currentErr = false;
                while (_queue.Reader.TryRead(out var item))
                {
                    if (sb.Length > 0 && (item.err != currentErr || sb.Length + item.text.Length > MaxChunk))
                    {
                        await _session.TrySendAsync(new Msg { Type = "out", Id = _id, Err = currentErr, Text = sb.ToString() });
                        sb.Clear();
                    }

                    currentErr = item.err;
                    sb.Append(item.text);
                }

                if (sb.Length > 0)
                {
                    await _session.TrySendAsync(new Msg { Type = "out", Id = _id, Err = currentErr, Text = sb.ToString() });
                    sb.Clear();
                }
            }
        }
    }
}
