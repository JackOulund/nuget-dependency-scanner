using NuGetTransitiveScanner.Core.Discovery;
using NuGetTransitiveScanner.Core.Graph;
using Shouldly;

namespace NuGetTransitiveScanner.Core.Tests;

public class DependencyGraphBuilderTests
{
    private static string SampleRoot()
    {
        var dir = AppContext.BaseDirectory;
        while (dir is not null && !Directory.GetFiles(dir, "*.slnx").Any() && !Directory.GetFiles(dir, "*.sln").Any())
            dir = Path.GetDirectoryName(dir);
        return dir ?? throw new InvalidOperationException("solution root not found");
    }

    private static DiscoveredProject SampleProject()
    {
        var root = SampleRoot();
        var csproj = Path.Combine(root, "samples", "VulnerableSampleApp", "VulnerableSampleApp.csproj");
        var assets = Path.Combine(root, "samples", "VulnerableSampleApp", "obj", "project.assets.json");
        return new DiscoveredProject(csproj, assets);
    }

    [Fact]
    public void Resolves_direct_dependencies()
    {
        var nodes = new DependencyGraphBuilder().Build(SampleProject());

        nodes.ShouldContain(n => n.PackageId == "Newtonsoft.Json" && n.IsDirect);
        nodes.ShouldContain(n => n.PackageId == "Microsoft.Extensions.Logging" && n.IsDirect);
    }

    [Fact]
    public void Includes_transitive_dependencies_with_chains()
    {
        var nodes = new DependencyGraphBuilder().Build(SampleProject());

        var abstractions = nodes.FirstOrDefault(n => n.PackageId == "Microsoft.Extensions.Logging.Abstractions");
        abstractions.ShouldNotBeNull();
        abstractions!.IsDirect.ShouldBeFalse();
        abstractions.Chains.ShouldNotBeEmpty();

        var chain = abstractions.Chains[0];
        chain[0].ShouldBe("VulnerableSampleApp");
        chain[^1].ShouldStartWith("Microsoft.Extensions.Logging.Abstractions@");
    }

    [Fact]
    public void Deduplicates_packages_across_chains()
    {
        var nodes = new DependencyGraphBuilder().Build(SampleProject());

        var groups = nodes.GroupBy(n => (n.PackageId, n.Version));
        groups.ShouldAllBe(g => g.Count() == 1);
    }
}
