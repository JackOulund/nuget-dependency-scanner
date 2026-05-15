using System.Text.Json;
using System.Text.Json.Serialization;
using NuGetTransitiveScanner.Core.Model;

namespace NuGetTransitiveScanner.Cli.Output;

internal static class JsonFormatter
{
    private static readonly JsonSerializerOptions Opts = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    public static async Task WriteAsync(IReadOnlyList<ScanResult> results, string outputPath, CancellationToken ct)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(outputPath)!);
        await using var stream = File.Create(outputPath);
        await JsonSerializer.SerializeAsync(stream, results, Opts, ct);
    }
}
