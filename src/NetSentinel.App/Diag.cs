using System.IO;

namespace NetSentinel.App;

/// <summary>Opt-in local diagnostics used only when NETSENTINEL_DIAG_LOG names a file (smoke triage).</summary>
internal static class Diag
{
    private static readonly string? Path = Environment.GetEnvironmentVariable("NETSENTINEL_DIAG_LOG");
    private static readonly object Gate = new();
    private static readonly System.Diagnostics.Stopwatch Watch = System.Diagnostics.Stopwatch.StartNew();

    public static void Log(string message)
    {
        if (string.IsNullOrEmpty(Path)) return;
        try
        {
            lock (Gate)
                File.AppendAllText(Path, $"{Watch.ElapsedMilliseconds,6}ms [{Environment.CurrentManagedThreadId}] {message}{Environment.NewLine}");
        }
        catch { /* diagnostics never affect behavior */ }
    }
}
