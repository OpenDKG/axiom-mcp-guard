// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text;
using Axiom.McpGuard.Core.Inspection;

namespace Axiom.McpGuard.Tests;

public sealed class AsciiLiteralMatcherTests
{
    private static readonly string[] Literals =
    [
        "AKIA", "ASIA", "AGPA", "AIDA", "AROA", "ANPA", "ANVA",
        "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
        "sk-", "xox", "-----BEGIN", "Bearer", "Basic", "Digest", "://", "curl",
        "169.254", "fd00:ec2", "100.100.100.200", "metadata.google.internal",
    ];

    [Fact]
    public void MatchesTheSameAsOrdinalIgnoreCaseContains()
    {
        var matcher = new AsciiLiteralMatcher(Literals);
        var random = new Random(20261203);
        const string alphabet = "abcXYZ019_-:/@. \t\r\nAKIAghp_sk-xoxBearéЖ";

        for (var iteration = 0; iteration < 500; iteration++)
        {
            var length = random.Next(0, 200);
            var builder = new StringBuilder(length);
            for (var index = 0; index < length; index++)
            {
                builder.Append(alphabet[random.Next(alphabet.Length)]);
            }

            if (iteration % 3 == 0)
            {
                var literal = Literals[random.Next(Literals.Length)];
                var insertion = random.Next(builder.Length + 1);
                builder.Insert(insertion, FlipCase(literal, random));
            }

            var text = builder.ToString();
            var expected = Literals.Any(literal => text.Contains(literal, StringComparison.OrdinalIgnoreCase));

            Assert.Equal(expected, matcher.ContainsAny(text));
        }
    }

    [Fact]
    public void MatchesAtTheEndOfTheInput()
    {
        var matcher = new AsciiLiteralMatcher(["Bearer"]);

        Assert.True(matcher.ContainsAny("prefix beArEr"));
        Assert.False(matcher.ContainsAny("prefix beArE"));
    }

    [Fact]
    public void ResetsAcrossNonAsciiCharacters()
    {
        var matcher = new AsciiLiteralMatcher(["AKIA"]);

        Assert.True(matcher.ContainsAny("éAKIAé"));
        Assert.False(matcher.ContainsAny("AéKIA"));
        Assert.False(matcher.ContainsAny("AKéIA"));
    }

    [Fact]
    public void RejectsNonAsciiLiterals()
    {
        Assert.Throws<ArgumentException>(() => new AsciiLiteralMatcher(["café"]));
    }

    private static string FlipCase(string value, Random random)
    {
        var characters = value.ToCharArray();
        for (var index = 0; index < characters.Length; index++)
        {
            if (random.Next(2) == 0)
            {
                characters[index] = char.IsUpper(characters[index])
                    ? char.ToLowerInvariant(characters[index])
                    : char.ToUpperInvariant(characters[index]);
            }
        }

        return new string(characters);
    }
}
