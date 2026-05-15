namespace NuGetTransitiveScanner.Core.Discovery;

public interface IProjectDiscoverer
{
    IReadOnlyList<DiscoveredProject> Discover(string rootPath, IEnumerable<string>? excludeGlobs = null);
}
