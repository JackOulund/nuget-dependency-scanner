'use strict';

const tl   = require('azure-pipelines-task-lib/task');
const path = require('path');
const cp   = require('child_process');
const fs   = require('fs');

async function run() {
    try {
        const scanPath      = tl.getInput('scanPath', false)      || tl.getVariable('Build.SourcesDirectory') || '.';
        const failOn        = tl.getInput('failOnSeverity', false) || 'Critical,High';
        const outputFormat  = tl.getInput('outputFormat', false)   || 'console,sarif';
        const publishSarif  = tl.getBoolInput('publishSarif', false);
        const excludeProjs  = tl.getInput('excludeProjects', false);
        const ossToken      = tl.getInput('ossIndexToken', false);
        const noGitHub      = tl.getBoolInput('noGitHub', false);
        const noOssIndex    = tl.getBoolInput('noOssIndex', false);
        const toolVersion   = tl.getInput('toolVersion', false)    || '1.0.0';

        const outputDir = path.join(tl.getVariable('Agent.TempDirectory') || '.', 'nuget-scanner-results');

        // Ensure the dotnet tool is installed
        ensureToolInstalled(toolVersion);

        // Build CLI args
        const args = [
            'scan',
            '--path', scanPath,
            '--fail-on', failOn,
            '--format', outputFormat,
            '--output', outputDir,
        ];
        if (excludeProjs) args.push('--exclude', excludeProjs);
        if (ossToken)     args.push('--ossindex-token', ossToken);
        if (noGitHub)     args.push('--no-github');
        if (noOssIndex)   args.push('--no-ossindex');

        tl.debug(`Running: nuget-transitive-scanner ${args.join(' ')}`);

        const result = cp.spawnSync('nuget-transitive-scanner', args, {
            stdio: ['ignore', 'pipe', 'pipe'],
            encoding: 'utf8'
        });

        if (result.stdout) process.stdout.write(result.stdout);
        if (result.stderr) process.stderr.write(result.stderr);

        // Emit VSO log issue lines for each finding (surfaces in build summary)
        const jsonPath = path.join(outputDir, 'results.json');
        if (outputFormat.includes('json') && fs.existsSync(jsonPath)) {
            emitVsoLogIssues(jsonPath, failOn);
        }

        // Upload SARIF artifact
        if (publishSarif) {
            const sarifPath = path.join(outputDir, 'results.sarif');
            if (fs.existsSync(sarifPath)) {
                tl.uploadArtifact('CodeAnalysisLogs', sarifPath, 'nuget-scan-sarif');
                console.log(`SARIF uploaded: ${sarifPath}`);
            }
        }

        // Exit with the CLI's exit code
        if (result.status === 1) {
            tl.setResult(tl.TaskResult.Failed, 'Vulnerabilities found above the configured threshold.');
        } else if (result.status === 2) {
            tl.setResult(tl.TaskResult.Failed, 'Scan error — see output for details.');
        } else {
            tl.setResult(tl.TaskResult.Succeeded, 'Scan complete. No vulnerabilities above threshold.');
        }
    } catch (err) {
        tl.setResult(tl.TaskResult.Failed, `Unexpected error: ${err.message}`);
    }
}

function ensureToolInstalled(version) {
    const check = cp.spawnSync('nuget-transitive-scanner', ['--version'], { encoding: 'utf8' });
    if (check.status === 0) {
        tl.debug(`Tool already installed: ${check.stdout.trim()}`);
        return;
    }
    console.log(`Installing NuGetTransitiveScanner@${version}...`);
    const install = cp.spawnSync(
        'dotnet', ['tool', 'install', '-g', 'NuGetTransitiveScanner', '--version', version],
        { stdio: 'inherit' }
    );
    if (install.status !== 0) {
        throw new Error('Failed to install NuGetTransitiveScanner dotnet tool.');
    }
}

function emitVsoLogIssues(jsonPath, failOn) {
    try {
        const results = JSON.parse(fs.readFileSync(jsonPath, 'utf8'));
        const failSeverities = failOn.split(',').map(s => s.trim().toLowerCase());
        for (const r of results) {
            const sev = (r.Severity || '').toLowerCase();
            if (failSeverities.includes(sev)) {
                console.log(`##vso[task.logissue type=error;]${r.PackageId}@${r.Version}: ${r.CveId} [${r.Severity}] — fix in ${r.FixedInVersion || 'unknown'}`);
            }
        }
    } catch (_) {
        // Non-fatal — console output already has details
    }
}

run();
