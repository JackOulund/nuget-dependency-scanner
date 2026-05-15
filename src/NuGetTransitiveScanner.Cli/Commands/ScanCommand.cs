using NuGetTransitiveScanner.Cli.Output;
using NuGetTransitiveScanner.Core.Cve;
using NuGetTransitiveScanner.Core.Discovery;
using NuGetTransitiveScanner.Core.Graph;
using NuGetTransitiveScanner.Core.Model;

namespace NuGetTransitiveScanner.Cli.Commands;

public sealed class ScanCommand(
    IProjectDiscoverer discoverer,
    IDependencyGraphBuilder graphBuilder,
    IReadOnlyList<ICveSource> cveSources)
{
    public async Task<int> ExecuteAsync(
        string path,
        IReadOnlyList<Severity> failOn,
        IReadOnlyList<OutputFormat> formats,
        string? outputDir,
        IEnumerable<string>? excludeGlobs,
        CancellationToken ct = default)
    {
        IReadOnlyList<ScanResult> results;
        try
        {
            results = await RunScanAsync(path, excludeGlobs, ct);
        }
        catch (Exception ex) when (ex is AssetsFileMissingException or DirectoryNotFoundException)
        {
            Console.Error.WriteLine($"ERROR: {ex.Message}");
            return 2;
        }

        await WriteOutputAsync(results, formats, outputDir, ct);


        var breachFound = results.Any(r => failOn.Contains(r.Severity));
        return breachFound ? 1 : 0;
    }

    private async Task<IReadOnlyList<ScanResult>> RunScanAsync(
        string path,
        IEnumerable<string>? excludeGlobs,
        CancellationToken ct)
    {
        var projects = discoverer.Discover(path, excludeGlobs);

        var allNodes = projects
            .SelectMany(p => graphBuilder.Build(p)
                .Select(n => (Project: p, Node: n)))
            .ToList();

        var uniquePackages = allNodes
            .Select(x => x.Node.Key)
            .Distinct()
            .ToList();

        var advisoryLists = await Task.WhenAll(
            cveSources.Select(s => s.QueryAsync(uniquePackages, ct)));

        var advisories = AdvisoryMerger.Merge(
            advisoryLists.SelectMany(a => a).Where(a => a.Source == CveSource.GitHubAdvisory).ToList(),
            advisoryLists.SelectMany(a => a).Where(a => a.Source == CveSource.OssIndex).ToList());

        var results = new List<ScanResult>();
        foreach (var (project, node) in allNodes)
        {
            foreach (var advisory in advisories)
            {
                if (!string.Equals(advisory.PackageId, node.PackageId, StringComparison.OrdinalIgnoreCase))
                    continue;
                if (!advisory.VulnerableRange.Satisfies(node.Version))
                    continue;

                results.Add(new ScanResult(
                    ProjectPath: project.ProjectPath,
                    PackageId: node.PackageId,
                    Version: node.Version,
                    CveId: advisory.CveId,
                    Severity: advisory.Severity,
                    Description: advisory.Description,
                    FixedInVersion: advisory.FixedInVersion,
                    Chains: node.Chains,
                    Source: advisory.Source));
            }
        }

        return results;
    }

    private static async Task WriteOutputAsync(
        IReadOnlyList<ScanResult> results,
        IReadOnlyList<OutputFormat> formats,
        string? outputDir,
        CancellationToken ct)
    {
        var dir = outputDir ?? Path.Combine(Directory.GetCurrentDirectory(), "scan-results");

        foreach (var format in formats)
        {
            switch (format)
            {
                case OutputFormat.Console:
                    ConsoleWriter.Write(results);
                    break;
                case OutputFormat.Json:
                    await JsonFormatter.WriteAsync(results, Path.Combine(dir, "results.json"), ct);
                    break;
                case OutputFormat.Sarif:
                    SarifFormatter.Write(results, Path.Combine(dir, "results.sarif"));
                    break;
            }
        }
    }
}
