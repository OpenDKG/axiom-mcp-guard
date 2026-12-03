// SPDX-License-Identifier: GPL-3.0-or-later
namespace Axiom.McpGuard.Core.Inspection;

/// <summary>
/// Case-insensitive Aho-Corasick matcher for a small set of ASCII literals. It performs one
/// bounded pass over the input with a flat transition table, which is markedly faster than the
/// <c>SearchValues&lt;string&gt;</c> path in NativeAOT for the large payloads the guard inspects.
/// </summary>
internal sealed class AsciiLiteralMatcher
{
    private const int Alphabet = 128;

    private readonly int[] _next;
    private readonly bool[] _terminal;

    public AsciiLiteralMatcher(IEnumerable<string> literals)
    {
        var edges = new Dictionary<(int State, int Char), int>();
        var terminal = new List<bool> { false };
        var count = 1;

        foreach (var literal in literals)
        {
            if (literal.Length == 0)
            {
                continue;
            }

            var state = 0;
            foreach (var raw in literal)
            {
                var character = Fold(raw);
                if (character >= Alphabet)
                {
                    throw new ArgumentException("Only ASCII literals are supported.", nameof(literals));
                }

                if (!edges.TryGetValue((state, character), out var next))
                {
                    next = count++;
                    edges[(state, character)] = next;
                    terminal.Add(false);
                }

                state = next;
            }

            terminal[state] = true;
        }

        _terminal = terminal.ToArray();
        _next = new int[count * Alphabet];
        Array.Fill(_next, -1);
        foreach (var ((state, character), next) in edges)
        {
            _next[(state * Alphabet) + character] = next;
        }

        var fail = new int[count];
        var queue = new Queue<int>();
        for (var character = 0; character < Alphabet; character++)
        {
            var next = _next[character];
            if (next < 0)
            {
                _next[character] = 0;
            }
            else
            {
                fail[next] = 0;
                queue.Enqueue(next);
            }
        }

        while (queue.Count > 0)
        {
            var state = queue.Dequeue();
            if (_terminal[fail[state]])
            {
                _terminal[state] = true;
            }

            var row = state * Alphabet;
            var failRow = fail[state] * Alphabet;
            for (var character = 0; character < Alphabet; character++)
            {
                var next = _next[row + character];
                if (next < 0)
                {
                    _next[row + character] = _next[failRow + character];
                }
                else
                {
                    fail[next] = _next[failRow + character];
                    queue.Enqueue(next);
                }
            }
        }
    }

    public bool ContainsAny(ReadOnlySpan<char> text)
    {
        var state = 0;
        var next = _next;
        var terminal = _terminal;
        foreach (var raw in text)
        {
            var character = Fold(raw);
            if (character >= Alphabet)
            {
                state = 0;
                continue;
            }

            state = next[(state * Alphabet) + character];
            if (terminal[state])
            {
                return true;
            }
        }

        return false;
    }

    private static int Fold(char character) =>
        character is >= 'A' and <= 'Z' ? character | 0x20 : character;
}
