using Microsoft.Extensions.FileSystemGlobbing;

namespace NuGetTransitiveScanner.Core.Discovery;

public sealed class ProjectDiscoverer : IProjectDiscoverer
{
    public IReadOnlyList<DiscoveredProject> Discover(
        string rootPath,
        IEnumerable<string>? excludeGlobs = null)
    {
        if (string.IsNullOrWhiteSpace(rootPath))
            throw new ArgumentException("Root path is required", nameof(rootPath));

        var fullRoot = Path.GetFullPath(rootPath);
        if (!Directory.Exists(fullRoot))
            throw new DirectoryNotFoundException($"Scan root '{fullRoot}' does not exist.");

        var matcher = new Matcher();
        if (excludeGlobs is not null)
            foreach (var glob in excludeGlobs)
                matcher.AddExclude(glob);
        matcher.AddInclude("**/*.csproj");

        var hits = matcher.GetResultsInFullPath(fullRoot);

        var discovered = new List<DiscoveredProject>();
        foreach (var csproj in hits.OrderBy(p => p, StringComparer.Ordinal))
        {
            var dir = Path.GetDirectoryName(csproj)!;
            var assets = Path.Combine(dir, "obj", "project.assets.json");
            if (!File.Exists(assets))
                throw new AssetsFileMissingException(csproj, assets);
            discovered.Add(new DiscoveredProject(csproj, assets));
        }

        return discovered;
    }
}
