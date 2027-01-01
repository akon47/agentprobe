using System.Text.RegularExpressions;

namespace AgentProbe.Util;

/// <summary>
/// Patterns that people and agents write. One such as <c>(a+)+$</c> takes longer than anybody waits on a line that
/// nearly matches, so every pattern has a time limit per text, and one that runs into it is refused with a word: it
/// is neither "no match" nor a command that never ends.
/// </summary>
internal static class Patterns
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(3);

    /// <summary>The limit of every <see cref="Regex"/> made without one of its own. Called first, before any is made.</summary>
    public static void LimitTime() => AppContext.SetData("REGEX_DEFAULT_MATCH_TIMEOUT", Limit);

    /// <summary>What a command answers when its pattern ran out of time.</summary>
    public static string Unfinished(RegexMatchTimeoutException ex) =>
        $"the pattern /{Format.Clip(ex.Pattern, 80)}/ did not finish within {Format.Duration(ex.MatchTimeout)} on a text of {ex.Input.Length} characters. That is not \"no match\": what is there is NOT known. " +
        "A repetition inside a repetition, such as (a+)+, takes that long; write it without.";
}
