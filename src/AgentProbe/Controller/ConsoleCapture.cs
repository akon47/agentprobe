using System.Diagnostics.CodeAnalysis;
using System.Text;

namespace AgentProbe.Controller;

/// <summary>
/// What a command prints, collected for the caller that runs it instead of shown. A step of `run` and a call through
/// MCP both run a command the way the command line does (<see cref="Cli.DispatchAsync"/>), which prints to the
/// console; here the console's writers are replaced once by ones that look up who is asking. Several calls can so
/// run side by side in one process (an MCP server answers a `wait` and a `ps` at the same time), each with its own
/// text, and what nobody collects goes where it always went.
/// </summary>
internal static class ConsoleCapture
{
    private static readonly AsyncLocal<Writers?> Current = new();
    private static readonly Lock Installing = new();
    private static bool _installed;

    private sealed record Writers(TextWriter Output, TextWriter Error);

    /// <summary>From here until the result is disposed, what this call (and everything it starts) prints goes to the two writers.</summary>
    public static IDisposable Begin(TextWriter output, TextWriter error)
    {
        lock (Installing)
        {
            if (!_installed)
            {
                Console.SetOut(new Routed(Console.Out, false));
                Console.SetError(new Routed(Console.Error, true));
                _installed = true;
            }
        }

        var before = Current.Value;
        Current.Value = new Writers(output, error);
        return new Restore(before);
    }

    private sealed class Restore(Writers? before) : IDisposable
    {
        public void Dispose() => Current.Value = before;
    }

    private sealed class Routed(TextWriter console, bool error) : TextWriter
    {
        private TextWriter To => Current.Value is { } w ? (error ? w.Error : w.Output) : console;

        public override Encoding Encoding => console.Encoding;

        [AllowNull]
        public override string NewLine
        {
            get => To.NewLine;
            set => To.NewLine = value;
        }

        public override void Write(char value) => To.Write(value);

        public override void Write(string? value) => To.Write(value);

        public override void Write(char[] buffer, int index, int count) => To.Write(buffer, index, count);

        public override void WriteLine() => To.WriteLine();

        public override void WriteLine(string? value) => To.WriteLine(value);

        public override void Flush() => To.Flush();
    }
}
