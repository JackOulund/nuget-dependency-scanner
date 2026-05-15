using NSubstitute;
using NuGet.Versioning;
using NuGetTransitiveScanner.Cli.Commands;
using NuGetTransitiveScanner.Core.Cve;
using NuGetTransitiveScanner.Core.Discovery;
using NuGetTransitiveScanner.Core.Graph;
using NuGetTransitiveScanner.Core.Model;
using Shouldly;

namespace NuGetTransitiveScanner.Cli.Tests;

public class ScanCommandTests
{
    private static Advisory MakeAdvisory(string cveId, Severity severity) =>
        new(cveId, "PkgA", VersionRange.Parse("[1.0.0]"), severity, "desc", "2.0.0", CveSource.OssIndex);

    [Fact]
    public async Task Returns_exit_code_0_when_no_vulnerabilities()
    {
        var discoverer = Substitute.For<IProjectDiscoverer>();
        discoverer.Discover(Arg.Any<string>(), Arg.Any<IEnumerable<string>?>())
            .Returns([new DiscoveredProject("/proj/App.csproj", "/proj/obj/project.assets.json")]);

        var graphBuilder = Substitute.For<IDependencyGraphBuilder>();
        graphBuilder.Build(Arg.Any<DiscoveredProject>()).Returns([]);

        var cveSource = Substitute.For<ICveSource>();
        cveSource.QueryAsync(Arg.Any<IReadOnlyCollection<PackageVersionKey>>(), Arg.Any<CancellationToken>())
            .Returns([]);

        var sut = new ScanCommand(discoverer, graphBuilder, [cveSource]);

        var exitCode = await sut.ExecuteAsync(
            path: "/proj",
            failOn: [Severity.Critical, Severity.High],
            formats: [OutputFormat.Console],
            outputDir: null,
            excludeGlobs: null);

        exitCode.ShouldBe(0);
    }

    [Fact]
    public async Task Returns_exit_code_1_when_finding_meets_threshold()
    {
        var discoverer = Substitute.For<IProjectDiscoverer>();
        var project = new DiscoveredProject("/proj/App.csproj", "/proj/obj/project.assets.json");
        discoverer.Discover(Arg.Any<string>(), Arg.Any<IEnumerable<string>?>()).Returns([project]);

        var node = new DependencyNode("PkgA", new NuGetVersion("1.0.0"), [["/proj/App.csproj", "PkgA@1.0.0"]], IsDirect: true);
        var graphBuilder = Substitute.For<IDependencyGraphBuilder>();
        graphBuilder.Build(Arg.Any<DiscoveredProject>()).Returns([node]);

        var cveSource = Substitute.For<ICveSource>();
        cveSource.QueryAsync(Arg.Any<IReadOnlyCollection<PackageVersionKey>>(), Arg.Any<CancellationToken>())
            .Returns([MakeAdvisory("CVE-2024-0001", Severity.High)]);

        var sut = new ScanCommand(discoverer, graphBuilder, [cveSource]);

        var exitCode = await sut.ExecuteAsync(
            path: "/proj",
            failOn: [Severity.Critical, Severity.High],
            formats: [OutputFormat.Console],
            outputDir: null,
            excludeGlobs: null);

        exitCode.ShouldBe(1);
    }

    [Fact]
    public async Task Returns_exit_code_0_when_finding_below_threshold()
    {
        var discoverer = Substitute.For<IProjectDiscoverer>();
        var project = new DiscoveredProject("/proj/App.csproj", "/proj/obj/project.assets.json");
        discoverer.Discover(Arg.Any<string>(), Arg.Any<IEnumerable<string>?>()).Returns([project]);

        var node = new DependencyNode("PkgA", new NuGetVersion("1.0.0"), [["/proj/App.csproj", "PkgA@1.0.0"]], IsDirect: true);
        var graphBuilder = Substitute.For<IDependencyGraphBuilder>();
        graphBuilder.Build(Arg.Any<DiscoveredProject>()).Returns([node]);

        var cveSource = Substitute.For<ICveSource>();
        cveSource.QueryAsync(Arg.Any<IReadOnlyCollection<PackageVersionKey>>(), Arg.Any<CancellationToken>())
            .Returns([MakeAdvisory("CVE-2024-0001", Severity.Low)]);

        var sut = new ScanCommand(discoverer, graphBuilder, [cveSource]);

        var exitCode = await sut.ExecuteAsync(
            path: "/proj",
            failOn: [Severity.Critical, Severity.High],
            formats: [OutputFormat.Console],
            outputDir: null,
            excludeGlobs: null);

        exitCode.ShouldBe(0);
    }

    [Fact]
    public async Task Returns_exit_code_2_on_scan_error()
    {
        var discoverer = Substitute.For<IProjectDiscoverer>();
        discoverer.Discover(Arg.Any<string>(), Arg.Any<IEnumerable<string>?>())
            .Returns(_ => throw new AssetsFileMissingException("/proj/App.csproj", "/proj/obj/project.assets.json"));

        var sut = new ScanCommand(discoverer, Substitute.For<IDependencyGraphBuilder>(), []);

        var exitCode = await sut.ExecuteAsync(
            path: "/proj",
            failOn: [Severity.Critical],
            formats: [OutputFormat.Console],
            outputDir: null,
            excludeGlobs: null);

        exitCode.ShouldBe(2);
    }
}
