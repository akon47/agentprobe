using System.Diagnostics;
using System.Globalization;
using System.Text;
using AgentProbe.Native;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>
/// The text in a picture of the screen, read by Windows' own text recognition (Windows.Media.Ocr): for what UI
/// Automation cannot read (a game, a video overlay, a control that paints its own text). Text with the place of
/// each line comes back instead of an image. Windows offers this recognition to scripts, so it is asked through
/// Windows PowerShell, with the languages installed on that PC.
/// </summary>
internal static class ScreenText
{
    public sealed record Line(int X, int Y, int Width, int Height, string Text);

    private const string Script = """
        $ErrorActionPreference = 'Stop'
        [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
        Add-Type -AssemblyName System.Runtime.WindowsRuntime
        $null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType = WindowsRuntime]
        $null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics, ContentType = WindowsRuntime]
        $null = [Windows.Storage.StorageFile, Windows.Storage, ContentType = WindowsRuntime]
        $null = [Windows.Globalization.Language, Windows.Globalization, ContentType = WindowsRuntime]
        $asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
        function Await($operation, $type) { $task = $asTask.MakeGenericMethod($type).Invoke($null, @($operation)); [void]$task.Wait(-1); $task.Result }
        $languages = @([Windows.Media.Ocr.OcrEngine]::AvailableRecognizerLanguages | ForEach-Object { $_.LanguageTag })
        if ('__LANG__') { $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage((New-Object Windows.Globalization.Language '__LANG__')) }
        else { $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages() }
        if (-not $engine) { 'NOENGINE ' + ($languages -join ','); exit 3 }
        $max = [Windows.Media.Ocr.OcrEngine]::MaxImageDimension
        $file = Await ([Windows.Storage.StorageFile]::GetFileFromPathAsync('__PATH__')) ([Windows.Storage.StorageFile])
        $stream = Await ($file.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
        $decoder = Await ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
        if ($decoder.PixelWidth -gt $max -or $decoder.PixelHeight -gt $max) { "TOOBIG $max"; exit 4 }
        $bitmap = Await ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
        $result = Await ($engine.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
        'LANG ' + $engine.RecognizerLanguage.LanguageTag + ' ' + ($languages -join ',')
        foreach ($line in $result.Lines) {
            $l = [double]::MaxValue; $t = [double]::MaxValue; $r = 0.0; $b = 0.0
            foreach ($w in $line.Words) { $q = $w.BoundingRect; if ($q.X -lt $l) { $l = $q.X }; if ($q.Y -lt $t) { $t = $q.Y }; if ($q.X + $q.Width -gt $r) { $r = $q.X + $q.Width }; if ($q.Y + $q.Height -gt $b) { $b = $q.Y + $q.Height } }
            'LINE {0} {1} {2} {3} {4}' -f [int]$l, [int]$t, [int]($r - $l), [int]($b - $t), $line.Text
        }
        """;

    /// <summary>Recognizes the text in a PNG. Null with the reason when it cannot be done on this PC.</summary>
    public static async Task<(List<Line> lines, string language)?> ReadAsync(string png, string? language, CancellationToken ct, Action<string> problem)
    {
        if (language != null && !System.Text.RegularExpressions.Regex.IsMatch(language, "^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})*$"))
        {
            problem($"'{language}' is not a language tag (such as en-US or ko)");
            return null;
        }

        var script = Script.Replace("__PATH__", Shell.PsEscape(png)).Replace("__LANG__", language ?? "");
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"))
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        // Started from PowerShell 7, agentprobe inherits a module path that names PowerShell 7's own modules, which
        // Windows PowerShell cannot load: without the variable it makes its own.
        psi.Environment.Remove("PSModulePath");
        foreach (var arg in new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", Convert.ToBase64String(Encoding.Unicode.GetBytes(script)) }) psi.ArgumentList.Add(arg);
        string output, errors;
        int code;
        try
        {
            using var process = Process.Start(psi)!;
            var readErrors = process.StandardError.ReadToEndAsync(ct);
            output = await process.StandardOutput.ReadToEndAsync(ct);
            errors = await readErrors;
            await process.WaitForExitAsync(ct);
            code = process.ExitCode;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or IOException)
        {
            problem("Windows PowerShell, through which Windows' text recognition is asked, could not be started: " + ex.Message);
            return null;
        }

        var rows = output.Replace("\r", "").Split('\n', StringSplitOptions.RemoveEmptyEntries);
        if (rows.FirstOrDefault(r => r.StartsWith("NOENGINE", StringComparison.Ordinal)) is { } none)
        {
            var have = none.Length > 9 ? none[9..] : "";
            problem(language != null
                ? $"this PC has no text recognition for '{language}'" + (have.Length > 0 ? $" (it has: {have})" : " (it has none at all)")
                : "this PC has no text recognition for the languages of its user" + (have.Length > 0 ? $" (it has: {have}; --lang picks one)" : ": no OCR language is installed (Settings > Time & language > Language, \"Optical character recognition\")"));
            return null;
        }

        if (rows.FirstOrDefault(r => r.StartsWith("TOOBIG", StringComparison.Ordinal)) is { } big)
        {
            problem($"the picture is larger than Windows' text recognition takes ({big[7..]} pixels a side): take a part (--window, --control, --region) or a smaller --scale");
            return null;
        }

        var header = rows.FirstOrDefault(r => r.StartsWith("LANG ", StringComparison.Ordinal));
        if (code != 0 || header == null)
        {
            var said = PsErrors.ToPlainText(errors).Trim();
            problem("Windows' text recognition did not answer: " + (said.Length > 0 || output.Trim().Length > 0 ? Format.Clip((said.Length > 0 ? said : output).ReplaceLineEndings(" ").Trim(), 300) : $"Windows PowerShell ended with exit code {code} and said nothing"));
            return null;
        }

        var lines = new List<Line>();
        foreach (var row in rows.Where(r => r.StartsWith("LINE ", StringComparison.Ordinal)))
        {
            var p = row.Split(' ', 6);
            if (p.Length == 6 && int.TryParse(p[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out var x) && int.TryParse(p[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out var y) &&
                int.TryParse(p[3], NumberStyles.Integer, CultureInfo.InvariantCulture, out var w) && int.TryParse(p[4], NumberStyles.Integer, CultureInfo.InvariantCulture, out var h))
            {
                lines.Add(new Line(x, y, w, h, p[5]));
            }
        }

        return (lines, header.Split(' ')[1]);
    }
}
