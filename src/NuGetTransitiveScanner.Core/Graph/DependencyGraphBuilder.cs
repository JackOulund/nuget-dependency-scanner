using NuGet.Common;
using NuGet.ProjectModel;
using NuGet.Versioning;
using NuGetTransitiveScanner.Core.Discovery;
using NuGetTransitiveScanner.Core.Model;

namespace NuGetTransitiveScanner.Core.Graph;

public sealed class DependencyGraphBuilder : IDependencyGraphBuilder
{
    public IReadOnlyList<DependencyNode> Build(DiscoveredProject project)
    {
        var lockFile = LockFileUtilities.GetLockFile(project.AssetsFilePath, NullLogger.Instance)
            ?? throw new InvalidOperationException($"Failed to parse '{project.AssetsFilePath}'.");

        var rootName = Path.GetFileNameWithoutExtension(project.ProjectPath);
        var directDeps = new HashSet<string>(
            lockFile.PackageSpec.TargetFrameworks
                .SelectMany(tf => tf.Dependencies)
                .Select(d => d.Name),
            StringComparer.OrdinalIgnoreCase);

        var packageNodes = new Dictionary<PackageVersionKey, List<List<string>>>();

        foreach (var target in lockFile.Targets)
        {
            var libsByName = target.Libraries
                .Where(l => string.Equals(l.Type, "package", StringComparison.OrdinalIgnoreCase) && l.Name is not null)
                .ToDictionary(l => l.Name!, StringComparer.OrdinalIgnoreCase);

            foreach (var direct in directDeps)
            {
                if (!libsByName.ContainsKey(direct)) continue;
                Walk(libsByName, direct, [rootName], packageNodes, []);
            }
        }

        return packageNodes
            .Select(kvp => new DependencyNode(
                kvp.Key.PackageId,
                kvp.Key.Version,
                kvp.Value.Select(c => (IReadOnlyList<string>)c).ToList(),
                IsDirect: directDeps.Contains(kvp.Key.PackageId)))
            .ToList();
    }

    private static void Walk(
        IReadOnlyDictionary<string, LockFileTargetLibrary> libs,
        string current,
        List<string> chain,
        Dictionary<PackageVersionKey, List<List<string>>> nodes,
        HashSet<string> visitedInPath)
    {
        if (!libs.TryGetValue(current, out var lib) || lib.Version is null || lib.Name is null) return;
        if (!visitedInPath.Add(current)) return; // cycle guard

        var thisChain = new List<string>(chain) { $"{lib.Name}@{lib.Version.ToNormalizedString()}" };
        var key = new PackageVersionKey(lib.Name!, lib.Version);

        if (!nodes.TryGetValue(key, out var chains))
            nodes[key] = chains = [];
        chains.Add(thisChain);

        foreach (var dep in lib.Dependencies)
            Walk(libs, dep.Id, thisChain, nodes, visitedInPath);

        visitedInPath.Remove(current);
    }
}
