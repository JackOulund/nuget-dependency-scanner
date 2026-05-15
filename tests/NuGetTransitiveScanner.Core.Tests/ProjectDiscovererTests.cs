using NuGetTransitiveScanner.Core.Discovery;
using Shouldly;

namespace NuGetTransitiveScanner.Core.Tests;

public class ProjectDiscovererTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "nts-tests-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_root)) Directory.Delete(_root, recursive: true);
    }

    private string MakeProject(string relativeDir, bool withAssets)
    {
        var dir = Path.Combine(_root, relativeDir);
        Directory.CreateDirectory(dir);
        var csproj = Path.Combine(dir, Path.GetFileName(relativeDir) + ".csproj");
        File.WriteAllText(csproj, "<Project Sdk=\"Microsoft.NET.Sdk\" />");
        if (withAssets)
        {
            var objDir = Path.Combine(dir, "obj");
            Directory.CreateDirectory(objDir);
            File.WriteAllText(Path.Combine(objDir, "project.assets.json"), "{}");
        }
        return csproj;
    }

    [Fact]
    public void Finds_csproj_with_assets_file()
    {
        var csproj = MakeProject("ProjA", withAssets: true);
        var sut = new ProjectDiscoverer();

        var result = sut.Discover(_root);

        result.Count.ShouldBe(1);
        result[0].ProjectPath.ShouldBe(csproj);
        result[0].AssetsFilePath.ShouldEndWith(Path.Combine("obj", "project.assets.json"));
    }

    [Fact]
    public void Throws_when_assets_missing()
    {
        MakeProject("ProjA", withAssets: false);
        var sut = new ProjectDiscoverer();

        Should.Throw<AssetsFileMissingException>(() => sut.Discover(_root));
    }

    [Fact]
    public void Honours_exclude_globs()
    {
        MakeProject("KeepMe", withAssets: true);
        MakeProject("SkipMe", withAssets: false);
        var sut = new ProjectDiscoverer();

        var result = sut.Discover(_root, ["**/SkipMe/**"]);

        result.Count.ShouldBe(1);
        result[0].ProjectPath.ShouldContain("KeepMe");
    }

    [Fact]
    public void Throws_when_root_does_not_exist()
    {
        var sut = new ProjectDiscoverer();
        Should.Throw<DirectoryNotFoundException>(() => sut.Discover(Path.Combine(_root, "nope")));
    }
}
