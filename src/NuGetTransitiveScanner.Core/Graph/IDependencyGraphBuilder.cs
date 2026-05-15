using NuGetTransitiveScanner.Core.Discovery;
using NuGetTransitiveScanner.Core.Model;

namespace NuGetTransitiveScanner.Core.Graph;

public interface IDependencyGraphBuilder
{
    IReadOnlyList<DependencyNode> Build(DiscoveredProject project);
}
