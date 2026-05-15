namespace NuGetTransitiveScanner.Core.Discovery;

public sealed record DiscoveredProject(string ProjectPath, string AssetsFilePath);

public sealed class AssetsFileMissingException(string projectPath, string expectedAssetsPath)
    : Exception($"project.assets.json not found for '{projectPath}' (expected at '{expectedAssetsPath}'). Run `dotnet restore` first.")
{
    public string ProjectPath { get; } = projectPath;
    public string ExpectedAssetsPath { get; } = expectedAssetsPath;
}
