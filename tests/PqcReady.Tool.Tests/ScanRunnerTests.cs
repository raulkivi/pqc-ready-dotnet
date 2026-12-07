using System.Text.Json.Nodes;
using PqcReady.Tool.Analysis;
using PqcReady.Tool.Files;
using PqcReady.Tool.Model;
using PqcReady.Tool.Reports;

namespace PqcReady.Tool.Tests;

[Collection(MsBuildCollection.Name)]
public sealed class ScanRunnerTests : IDisposable
{
    private readonly TempDirectory temp = new();

    public void Dispose() => temp.Dispose();

    private async Task<(int ExitCode, string Output)> RunAsync(ScanOptions options)
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exitCode = await new ScanRunner(output, error, TimeProvider.System).RunAsync(options, CancellationToken.None);
        return (exitCode, output.ToString());
    }

    private async Task<(int ExitCode, string Output, string Error)> RunWithErrorAsync(ScanOptions options)
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exitCode = await new ScanRunner(output, error, TimeProvider.System).RunAsync(options, CancellationToken.None);
        return (exitCode, output.ToString(), error.ToString());
    }

    private static string Cnsa2Project => Path.Combine(RepositoryRoot.Find(), "samples", "Cnsa2", "Cnsa2.csproj");

    private static string LegacyProject => Path.Combine(RepositoryRoot.Find(), "samples", "Legacy", "Legacy.csproj");

    [Theory]
    [InlineData(CbomVersion.V1_7, "bom-1.7.schema.json")]
    [InlineData(CbomVersion.V1_6, "bom-1.6.schema.json")]
    public async Task Writes_schema_valid_outputs_for_the_legacy_sample(CbomVersion version, string schema)
    {
        var (exitCode, output) = await RunAsync(new ScanOptions(LegacyProject, temp.Path, version, Sarif: true, FailOn.None, IncludeHidden: true));

        Assert.Equal(ExitCodes.Success, exitCode);
        Assert.Contains("PQC001", output, StringComparison.Ordinal);
        var cbom = File.ReadAllText(Path.Combine(temp.Path, ScanRunner.CbomFile));
        var result = SchemaValidator.Validate(schema, cbom);
        Assert.True(result.IsValid, SchemaValidator.Errors(result));
        Assert.StartsWith("# PQC readiness: Legacy", File.ReadAllText(Path.Combine(temp.Path, ScanRunner.MarkdownFile)), StringComparison.Ordinal);
        Assert.NotEmpty(SarifWriter.Deserialize(File.ReadAllText(Path.Combine(temp.Path, ScanRunner.SarifFile))).Runs[0].Results);
    }

    [Fact]
    public async Task Writes_a_sarif_log_that_is_valid_against_the_sarif_210_schema()
    {
        await RunAsync(new ScanOptions(LegacyProject, temp.Path, CbomVersion.V1_7, Sarif: true, FailOn.None, IncludeHidden: true));

        var result = SchemaValidator.ValidateSarif(File.ReadAllText(Path.Combine(temp.Path, ScanRunner.SarifFile)));
        Assert.True(result.IsValid, SchemaValidator.Errors(result));
    }

    [Fact]
    public async Task Markdown_and_console_summaries_list_merged_rules_separately()
    {
        var (_, output) = await RunAsync(new ScanOptions(LegacyProject, temp.Path, CbomVersion.V1_7, Sarif: false, FailOn.None, IncludeHidden: true));

        var markdown = File.ReadAllText(Path.Combine(temp.Path, ScanRunner.MarkdownFile));
        foreach (var text in new[] { output, markdown })
        {
            Assert.Matches(@"PQC001\s*\|?\s*RSA", text);
            Assert.Matches(@"PQC010\s*\|?\s*RSA", text);
        }
    }

    [Fact]
    public async Task Cbom_bom_refs_for_the_legacy_sample_are_exactly_the_sized_algorithms()
    {
        await RunAsync(new ScanOptions(LegacyProject, temp.Path, CbomVersion.V1_7, Sarif: false, FailOn.None, IncludeHidden: true));

        var refs = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(Path.Combine(temp.Path, ScanRunner.CbomFile)))!["components"]!
            .AsArray().Select(c => (string)c!["bom-ref"]!).ToList();
        Assert.Equal(
            [
                "algorithm:AES-128", "algorithm:ECDSA-P-256", "algorithm:ML-DSA-87", "algorithm:ML-KEM-512",
                "algorithm:RSA-2048", "algorithm:SHA-256", "protocol:TLS-1.2",
            ],
            refs.Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task Fails_on_quantum_vulnerable_findings_by_default()
    {
        var (exitCode, _) = await RunAsync(new ScanOptions(LegacyProject, temp.Path));

        Assert.Equal(ExitCodes.FindingsAtOrAboveThreshold, exitCode);
        Assert.False(File.Exists(Path.Combine(temp.Path, ScanRunner.SarifFile)));
    }

    [Fact]
    public async Task Cbom_and_markdown_keep_hidden_findings_that_the_console_and_sarif_drop()
    {
        var (_, output, _) = await RunWithErrorAsync(new ScanOptions(Cnsa2Project, temp.Path, CbomVersion.V1_7, Sarif: true, FailOn.None));

        var refs = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(Path.Combine(temp.Path, ScanRunner.CbomFile)))!["components"]!
            .AsArray().Select(c => (string)c!["bom-ref"]!).ToList();
        Assert.Contains("algorithm:ML-KEM-1024", refs);
        Assert.Contains("algorithm:ML-DSA-87", refs);
        Assert.Contains("PQC020", File.ReadAllText(Path.Combine(temp.Path, ScanRunner.MarkdownFile)), StringComparison.Ordinal);
        Assert.DoesNotContain("PQC020", output, StringComparison.Ordinal);
        Assert.DoesNotContain(
            SarifWriter.Deserialize(File.ReadAllText(Path.Combine(temp.Path, ScanRunner.SarifFile))).Runs[0].Results,
            r => r.RuleId == "PQC020");
    }

    [Fact]
    public async Task An_unwritable_output_path_exits_4_with_one_line_and_no_stack_trace()
    {
        var blocker = temp.File("blocker");
        File.WriteAllText(blocker, string.Empty);

        var (exitCode, _, error) = await RunWithErrorAsync(new ScanOptions(LegacyProject, Path.Combine(blocker, "out"), FailOn: FailOn.None));

        Assert.Equal(ExitCodes.InternalError, exitCode);
        Assert.Equal(4, ExitCodes.InternalError);
        var lines = error.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Single(lines);
        Assert.StartsWith("pqc-ready: internal error: ", lines[0], StringComparison.Ordinal);
        Assert.DoesNotContain(" at ", error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_timeout_that_surfaces_as_task_canceled_is_an_internal_error_not_an_unhandled_exception()
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var runner = new ScanRunner(output, error, TimeProvider.System, new ThrowingAnalyzer(new TaskCanceledException("timeout")));

        var exitCode = await runner.RunAsync(new ScanOptions(LegacyProject, temp.Path, FailOn: FailOn.None), CancellationToken.None);

        Assert.Equal(ExitCodes.InternalError, exitCode);
        Assert.StartsWith("pqc-ready: internal error: ", error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_cancellation_the_caller_requested_is_not_swallowed()
    {
        using var cancellation = new CancellationTokenSource();
        await cancellation.CancelAsync();
        var runner = new ScanRunner(new StringWriter(), new StringWriter(), TimeProvider.System, new ThrowingAnalyzer(new OperationCanceledException(cancellation.Token)));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            runner.RunAsync(new ScanOptions(LegacyProject, temp.Path), cancellation.Token));
    }

    private sealed class FixedAnalyzer(params LocatedFinding[] findings) : ICodeAnalyzer
    {
        public Task<CodeAnalysisResult> AnalyzeAsync(string path, DiagnosticFindingFactory factory, CancellationToken cancellationToken) =>
            Task.FromResult(new CodeAnalysisResult(findings, [], [], ScanCoverage.Empty));
    }

    private static LocatedFinding Vulnerable(bool suppressed) =>
        SampleScan.Create().Findings.First(f => f.Classification == PqcReady.Core.Classification.QuantumVulnerable) with { IsSuppressed = suppressed };

    private async Task<(int ExitCode, string Output, SarifResult[] Sarif)> RunWithAsync(LocatedFinding finding, bool includeHidden)
    {
        Directory.CreateDirectory(temp.File("app/x"));
        using var output = new StringWriter();
        var options = new ScanOptions(temp.File("app/App.csproj"), temp.File("out/x"), Sarif: true, IncludeHidden: includeHidden);
        var exitCode = await new ScanRunner(output, new StringWriter(), TimeProvider.System, new FixedAnalyzer(finding)).RunAsync(options, CancellationToken.None);
        var sarif = SarifWriter.Deserialize(File.ReadAllText(Path.Combine(options.OutputDirectory, ScanRunner.SarifFile))).Runs[0].Results;
        return (exitCode, output.ToString(), [.. sarif]);
    }

    [Fact]
    public async Task A_suppressed_finding_never_counts_toward_the_exit_code()
    {
        var (exitCode, _, _) = await RunWithAsync(Vulnerable(suppressed: true), includeHidden: true);

        Assert.Equal(ExitCodes.Success, exitCode);
    }

    [Fact]
    public async Task With_include_hidden_a_suppressed_finding_is_listed_and_marked_suppressed_in_sarif()
    {
        var (_, output, sarif) = await RunWithAsync(Vulnerable(suppressed: true), includeHidden: true);

        Assert.Contains("PQC", output, StringComparison.Ordinal);
        Assert.Equal("inSource", Assert.Single(Assert.Single(sarif).Suppressions!).Kind);
    }

    [Fact]
    public async Task An_unsuppressed_finding_still_fails_the_scan_and_has_no_suppression()
    {
        var (exitCode, _, sarif) = await RunWithAsync(Vulnerable(suppressed: false), includeHidden: true);

        Assert.Equal(ExitCodes.FindingsAtOrAboveThreshold, exitCode);
        Assert.Null(Assert.Single(sarif).Suppressions);
    }

    private async Task<string> ErrorFor(string appDirectory)
    {
        Directory.CreateDirectory(appDirectory);
        using var error = new StringWriter();
        await new ScanRunner(new StringWriter(), error, TimeProvider.System, new FixedAnalyzer())
            .RunAsync(new ScanOptions(Path.Combine(appDirectory, "App.csproj"), temp.File("out/x"), FailOn: FailOn.None), CancellationToken.None);
        return error.ToString();
    }

    [Fact]
    public async Task Outside_a_git_repository_one_warning_says_paths_are_relative_to_the_scanned_directory()
    {
        var error = await ErrorFor(Path.Combine(temp.Path, "plain"));

        var line = Assert.Single(error.Split('\n', StringSplitOptions.RemoveEmptyEntries), l => l.Contains("no git repository", StringComparison.Ordinal));
        Assert.StartsWith("warning: ", line, StringComparison.Ordinal);
        Assert.Contains("paths are relative to", line, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Inside_a_git_repository_there_is_no_git_warning()
    {
        Directory.CreateDirectory(Path.Combine(temp.Path, "repo", ".git"));

        var error = await ErrorFor(Path.Combine(temp.Path, "repo", "app"));

        Assert.DoesNotContain("no git repository", error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Text_from_the_repository_reaches_stderr_without_control_characters_or_extra_lines()
    {
        Directory.CreateDirectory(temp.File("repo/.git/x"));
        Directory.CreateDirectory(temp.File("repo/app/x"));
        using var error = new StringWriter();
        var analyzer = new WarningAnalyzer("evil\u001b[2J\nerror: forged line", "bad\u202e.csproj: no\rcompilation");

        await new ScanRunner(new StringWriter(), error, TimeProvider.System, analyzer)
            .RunAsync(new ScanOptions(temp.File("repo/app/App.csproj"), temp.File("out/x"), FailOn: FailOn.None), CancellationToken.None);

        var lines = error.ToString().Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(["warning: evil [2J error: forged line", "error: project failed to load: bad .csproj: no compilation"], lines);
    }

    private async Task<(string Output, string Error)> RunWithLinksAsync(int links)
    {
        Directory.CreateDirectory(temp.File("repo/.git/x"));
        File.WriteAllText(temp.File("repo/app/real/a.txt"), string.Empty);
        for (var i = 0; i < links; i++)
        {
            Directory.CreateSymbolicLink(temp.File($"repo/app/link{i}"), temp.File("repo/app/real"));
        }

        using var output = new StringWriter();
        using var error = new StringWriter();
        await new ScanRunner(output, error, TimeProvider.System, new FixedAnalyzer())
            .RunAsync(new ScanOptions(temp.File("repo/app/App.csproj"), temp.File("out/x"), FailOn: FailOn.None), CancellationToken.None);
        return (output.ToString(), error.ToString());
    }

    [Theory]
    [InlineData(1, "Skipped 1 linked entry.")]
    [InlineData(3, "Skipped 3 linked entries.")]
    public async Task Skipped_links_are_summarized_in_one_stderr_line_and_not_on_stdout(int links, string expected)
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Symbolic links need a privilege on Windows.");

        var (output, error) = await RunWithLinksAsync(links);

        Assert.Equal([expected], error.Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries));
        Assert.DoesNotContain("Skipped", output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Without_links_the_summary_line_is_absent()
    {
        var (_, error) = await RunWithLinksAsync(0);

        Assert.DoesNotContain("linked", error, StringComparison.Ordinal);
    }

    private sealed class WarningAnalyzer(string warning, string failure) : ICodeAnalyzer
    {
        public Task<CodeAnalysisResult> AnalyzeAsync(string path, DiagnosticFindingFactory factory, CancellationToken cancellationToken) =>
            Task.FromResult(new CodeAnalysisResult([], [failure], [warning], ScanCoverage.Empty));
    }

    private sealed class ThrowingAnalyzer(Exception exception) : ICodeAnalyzer
    {
        public Task<CodeAnalysisResult> AnalyzeAsync(string path, DiagnosticFindingFactory factory, CancellationToken cancellationToken) =>
            throw exception;
    }

    [Fact]
    public async Task Verbose_adds_the_stack_trace_to_an_internal_error()
    {
        var blocker = temp.File("blocker");
        File.WriteAllText(blocker, string.Empty);

        var (exitCode, _, error) = await RunWithErrorAsync(new ScanOptions(LegacyProject, Path.Combine(blocker, "out"), FailOn: FailOn.None, Verbose: true));

        Assert.Equal(ExitCodes.InternalError, exitCode);
        Assert.Contains("   at ", error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Load_failures_in_every_output_are_repository_relative()
    {
        var repo = temp.File("repo/.git/HEAD");
        File.WriteAllText(repo, "ref: refs/heads/main");
        var missing = Path.Combine(temp.Path, "repo", "x.csproj");

        var (exitCode, _, error) = await RunWithErrorAsync(new ScanOptions(missing, Path.Combine(temp.Path, "out"), FailOn: FailOn.None));

        Assert.Equal(ExitCodes.IncompleteScan, exitCode);
        Assert.DoesNotContain(temp.Path, File.ReadAllText(Path.Combine(temp.Path, "out", ScanRunner.MarkdownFile)), StringComparison.Ordinal);
        Assert.DoesNotContain(temp.Path, error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Fail_on_partial_exits_2_when_references_do_not_resolve_and_the_warning_names_the_project()
    {
        using var unresolved = new UnresolvedProject();

        var (exitCode, output, error) = await RunWithErrorAsync(new ScanOptions(unresolved.ProjectPath, temp.Path, FailOn: FailOn.None, FailOnPartial: true));

        Assert.Equal(ExitCodes.IncompleteScan, exitCode);
        Assert.Contains("Scan is partial", output, StringComparison.Ordinal);
        Assert.Contains($"samples/{Path.GetFileName(unresolved.Directory)}/Unresolved.csproj", error, StringComparison.Ordinal);
        Assert.Contains("unresolved references", error, StringComparison.Ordinal);
        Assert.Contains("| Unresolved references |", File.ReadAllText(Path.Combine(temp.Path, ScanRunner.MarkdownFile)), StringComparison.Ordinal);
        Assert.Contains("\"pqc-ready:coverage:partial\"", File.ReadAllText(Path.Combine(temp.Path, ScanRunner.CbomFile)), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Partial_coverage_does_not_change_the_exit_code_without_fail_on_partial()
    {
        using var unresolved = new UnresolvedProject();

        var (exitCode, _) = await RunAsync(new ScanOptions(unresolved.ProjectPath, temp.Path, FailOn: FailOn.None));

        Assert.Equal(ExitCodes.Success, exitCode);
    }

    [Fact]
    public async Task Fail_on_partial_passes_a_fully_covered_project()
    {
        var (exitCode, output) = await RunAsync(new ScanOptions(Cnsa2Project, temp.Path, FailOn: FailOn.None, FailOnPartial: true));

        Assert.Equal(ExitCodes.Success, exitCode);
        Assert.Contains("Coverage: 1 project analyzed, 0 failed, 0 skipped, 0 unresolved references", output, StringComparison.Ordinal);
        Assert.DoesNotContain("Scan is partial", output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task File_scan_covers_the_project_directory_unless_files_root_widens_it()
    {
        var sibling = Path.Combine(RepositoryRoot.Find(), "samples", $"files-root-{Guid.NewGuid():N}");
        Directory.CreateDirectory(sibling);
        try
        {
            using var key = System.Security.Cryptography.RSA.Create(2048);
            File.WriteAllText(Path.Combine(sibling, "test.pem"), key.ExportSubjectPublicKeyInfoPem());
            var keyRef = $"key:samples/{Path.GetFileName(sibling)}/test.pem";

            await RunAsync(new ScanOptions(LegacyProject, temp.Path, FailOn: FailOn.None));
            Assert.DoesNotContain(keyRef, File.ReadAllText(Path.Combine(temp.Path, ScanRunner.CbomFile)), StringComparison.Ordinal);

            await RunAsync(new ScanOptions(LegacyProject, temp.Path, FailOn: FailOn.None, FilesRoot: Path.GetDirectoryName(sibling)));
            Assert.Contains(keyRef, File.ReadAllText(Path.Combine(temp.Path, ScanRunner.CbomFile)), StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(sibling, recursive: true);
        }
    }

    [Fact]
    public async Task Scans_a_slnx_solution()
    {
        var slnx = temp.File("Samples.slnx");
        var legacy = Path.Combine(RepositoryRoot.Find(), "samples", "Legacy", "Legacy.csproj");
        File.WriteAllText(slnx, $"<Solution><Project Path=\"{legacy}\" /></Solution>");

        var (exitCode, output, _) = await RunWithErrorAsync(new ScanOptions(slnx, Path.Combine(temp.Path, "out"), FailOn: FailOn.None, IncludeHidden: true));

        Assert.Equal(ExitCodes.Success, exitCode);
        Assert.Contains("PQC001", output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_web_config_beside_a_project_adds_config_findings_to_every_output()
    {
        var app = Path.Combine(temp.Path, "repo", "app");
        Directory.CreateDirectory(app);
        File.Copy(Path.Combine(RepositoryRoot.Find(), "samples", "Legacy", "Program.cs"), Path.Combine(app, "Program.cs"));
        File.WriteAllText(Path.Combine(app, "App.csproj"), """
            <Project Sdk="Microsoft.NET.Sdk">
              <PropertyGroup>
                <OutputType>Exe</OutputType>
                <TargetFramework>net10.0</TargetFramework>
              </PropertyGroup>
            </Project>
            """);
        File.WriteAllText(Path.Combine(app, "web.config"), """
            <configuration>
              <system.web>
                <machineKey validation="SHA1" decryption="AES" />
                <httpRuntime targetFramework="4.5" />
              </system.web>
              <system.serviceModel>
                <bindings>
                  <wsHttpBinding>
                    <binding>
                      <security mode="Message">
                        <message algorithmSuite="Basic128" />
                      </security>
                    </binding>
                  </wsHttpBinding>
                </bindings>
              </system.serviceModel>
            </configuration>
            """);
        var output = Path.Combine(temp.Path, "out");

        var (_, _, _) = await RunWithErrorAsync(new ScanOptions(Path.Combine(app, "App.csproj"), output, CbomVersion.V1_7, Sarif: true, FailOn.None, IncludeHidden: true));

        var markdown = File.ReadAllText(Path.Combine(output, ScanRunner.MarkdownFile));
        Assert.Contains("web.config:3", markdown, StringComparison.Ordinal);
        Assert.Matches(@"PQC004\s*\|\s*TLS\s*\|\s*1\.0\s*\|\s*1\s*\|\s*web\.config:4", markdown);
        var sarif = SarifWriter.Deserialize(File.ReadAllText(Path.Combine(output, ScanRunner.SarifFile))).Runs[0].Results;
        Assert.Contains(sarif, r => r.RuleId == "PQC011" && r.Locations[0].PhysicalLocation.ArtifactLocation.Uri == "web.config"
            && r.Locations[0].PhysicalLocation.Region?.StartLine == 3);
        Assert.Contains(sarif, r => r.RuleId == "PQC013" && r.Locations[0].PhysicalLocation.Region?.StartLine == 11);
        var cbomText = File.ReadAllText(Path.Combine(output, ScanRunner.CbomFile));
        var components = System.Text.Json.Nodes.JsonNode.Parse(cbomText)!["components"]!.AsArray();
        Assert.Contains(components, c => (string?)c!["bom-ref"] == "protocol:TLS-1.0");
        Assert.Contains(components, c => (string?)c!["bom-ref"] == "algorithm:AES-128");
        Assert.Contains("web.config", cbomText, StringComparison.Ordinal);
        var validation = SchemaValidator.Validate("bom-1.7.schema.json", cbomText);
        Assert.True(validation.IsValid, SchemaValidator.Errors(validation));

        await RunAsync(new ScanOptions(Path.Combine(app, "App.csproj"), output, CbomVersion.V1_6, Sarif: false, FailOn.None, IncludeHidden: true));
        var validation16 = SchemaValidator.Validate("bom-1.6.schema.json", File.ReadAllText(Path.Combine(output, ScanRunner.CbomFile)));
        Assert.True(validation16.IsValid, SchemaValidator.Errors(validation16));
    }

    [Fact]
    public async Task Writes_schema_valid_outputs_from_the_sources_of_a_framework_directory()
    {
        var directory = Path.Combine(RepositoryRoot.Find(), "samples", "NetFramework");
        var sources = new SourcesOptions(NetFrameworkTarget.Default, []);

        var (exitCode, output, error) = await RunWithErrorAsync(
            new ScanOptions(directory, temp.Path, CbomVersion.V1_7, Sarif: true, FailOn.None, IncludeHidden: true, FailOnPartial: true, Sources: sources));

        Assert.True(exitCode == ExitCodes.Success, error);
        Assert.Contains("Coverage: 1 project analyzed, 0 failed, 0 skipped, 0 unresolved references", output, StringComparison.Ordinal);
        var cbom = File.ReadAllText(Path.Combine(temp.Path, ScanRunner.CbomFile));
        var cbomResult = SchemaValidator.Validate("bom-1.7.schema.json", cbom);
        Assert.True(cbomResult.IsValid, SchemaValidator.Errors(cbomResult));
        Assert.Contains("algorithm:RSA-1024", cbom, StringComparison.Ordinal);
        var markdown = File.ReadAllText(Path.Combine(temp.Path, ScanRunner.MarkdownFile));
        Assert.StartsWith("# PQC readiness: NetFramework", markdown, StringComparison.Ordinal);
        Assert.Contains("| samples/NetFramework | analyzed | 1 | 0 |", markdown, StringComparison.Ordinal);
        var sarif = File.ReadAllText(Path.Combine(temp.Path, ScanRunner.SarifFile));
        var sarifResult = SchemaValidator.ValidateSarif(sarif);
        Assert.True(sarifResult.IsValid, SchemaValidator.Errors(sarifResult));
        Assert.Contains(
            SarifWriter.Deserialize(sarif).Runs[0].Results,
            r => r.RuleId == "PQC004" && r.Locations[0].PhysicalLocation.ArtifactLocation.Uri == "samples/NetFramework/Legacy48.cs");
    }

    // A from-sources scan needs no MSBuild and no restore, so these tests exercise the signature step alone.
    private async Task<(int ExitCode, string Sarif, string Cbom, string Markdown)> RunSourcesAsync(SignatureOptions? signatures, CbomVersion version = CbomVersion.V1_7)
    {
        var app = Path.Combine(temp.Path, "app");
        Directory.CreateDirectory(app);
        File.WriteAllText(Path.Combine(app, "Empty.cs"), "class Empty { }");
        var output = Path.Combine(temp.Path, "out" + Guid.NewGuid().ToString("N"));
        var options = new ScanOptions(
            app, output, version, Sarif: true, FailOn.None, IncludeHidden: true,
            Sources: new SourcesOptions(NetFrameworkTarget.Default, []), Signatures: signatures);

        var (exitCode, _, error) = await RunWithErrorAsync(options);

        Assert.True(exitCode == ExitCodes.Success, error);
        return (
            exitCode,
            File.ReadAllText(Path.Combine(output, ScanRunner.SarifFile)),
            File.ReadAllText(Path.Combine(output, ScanRunner.CbomFile)),
            File.ReadAllText(Path.Combine(output, ScanRunner.MarkdownFile)));
    }

    [Fact]
    public async Task Without_signatures_the_scan_reads_no_signed_file()
    {
        var app = Path.Combine(temp.Path, "app", "sigs");
        Directory.CreateDirectory(app);
        using var chain = TestChain.Build(KeySpec.Rsa(2048), KeySpec.Rsa(2048), KeySpec.Rsa(2048));
        File.WriteAllBytes(Path.Combine(app, "Signed.dll"), SignedFixtures.SignedPe(SignedFixtures.RealPe(), SignedFixtures.TestSignature(chain)));

        var (_, sarif, cbom, _) = await RunSourcesAsync(null);

        Assert.DoesNotContain("PQC011", sarif, StringComparison.Ordinal);
        Assert.DoesNotContain("Signed.dll", cbom, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_signed_dll_with_a_mixed_chain_gives_one_component_per_certificate_and_an_own_digest_component()
    {
        var sigs = Path.Combine(temp.Path, "app", "sigs");
        Directory.CreateDirectory(sigs);
        using var chain = TestChain.Build(KeySpec.Rsa(3072), KeySpec.P256, KeySpec.Rsa(2048));
        File.WriteAllBytes(Path.Combine(sigs, "Signed.dll"), SignedFixtures.SignedPe(SignedFixtures.RealPe(), SignedFixtures.TestSignature(chain)));

        var (_, sarif, cbom, markdown) = await RunSourcesAsync(new SignatureOptions(sigs));

        var result17 = SchemaValidator.Validate("bom-1.7.schema.json", cbom);
        Assert.True(result17.IsValid, SchemaValidator.Errors(result17));
        var components = JsonNode.Parse(cbom)!["components"]!.AsArray();
        var certificates = components.Where(c => (string?)c!["cryptoProperties"]?["assetType"] == "certificate").ToList();
        Assert.Equal(3, certificates.Count);
        Assert.Equal(3, certificates.Select(c => (string?)c!["bom-ref"]).Distinct().Count());
        foreach (var certificate in certificates)
        {
            var ruleIds = certificate!["properties"]!.AsArray()
                .Where(p => ((string?)p!["name"])!.EndsWith(".ruleId", StringComparison.Ordinal))
                .Select(p => (string?)p!["value"])
                .ToList();
            Assert.True(ruleIds.Count(r => r == "PQC011") <= 1, string.Join(",", ruleIds));
        }

        var digest = components.Single(c => (string?)c!["bom-ref"] == "algorithm:SHA-256");
        Assert.Contains(
            digest!["properties"]!.AsArray(),
            p => (string?)p!["name"] == "pqc:finding.1.ruleId" && (string?)p["value"] == "PQC011");
        Assert.Equal(3, markdown.Split('\n').Count(l => l.StartsWith("| sigs/Signed.dll | CN=Test", StringComparison.Ordinal)));
        var cbom16 = (await RunSourcesAsync(new SignatureOptions(sigs), CbomVersion.V1_6)).Cbom;
        var result16 = SchemaValidator.Validate("bom-1.6.schema.json", cbom16);
        Assert.True(result16.IsValid, SchemaValidator.Errors(result16));
        Assert.Contains(SarifWriter.Deserialize(sarif).Runs[0].Results, r => r.RuleId == "PQC011");
    }

    [Fact]
    public async Task An_unreadable_signature_warns_on_stderr_only_and_does_not_fail_the_scan()
    {
        var app = Path.Combine(temp.Path, "app");
        var sigs = Path.Combine(app, "sigs");
        Directory.CreateDirectory(sigs);
        File.WriteAllText(Path.Combine(app, "Empty.cs"), "class Empty { }");
        File.WriteAllBytes(Path.Combine(sigs, "Broken.dll"), SignedFixtures.SignedPe(SignedFixtures.RealPe(), Enumerable.Range(0, 64).Select(i => (byte)i).ToArray()));
        var options = new ScanOptions(
            app, Path.Combine(temp.Path, "out"), CbomVersion.V1_7, Sarif: true, FailOn.None,
            Sources: new SourcesOptions(NetFrameworkTarget.Default, []), Signatures: new SignatureOptions(sigs));

        var (exitCode, output, error) = await RunWithErrorAsync(options);

        Assert.Equal(ExitCodes.Success, exitCode);
        Assert.Contains("warning: sigs/Broken.dll: unreadable signature", error, StringComparison.Ordinal);
        Assert.DoesNotContain("unreadable signature", output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task With_signatures_a_signed_dll_gives_a_pqc011_result_at_its_relative_path()
    {
        var sigs = Path.Combine(temp.Path, "app", "sigs");
        Directory.CreateDirectory(sigs);
        using var chain = TestChain.Build(KeySpec.Rsa(2048), KeySpec.Rsa(2048), KeySpec.Rsa(2048));
        File.WriteAllBytes(Path.Combine(sigs, "Signed.dll"), SignedFixtures.SignedPe(SignedFixtures.RealPe(), SignedFixtures.TestSignature(chain)));

        var (_, sarif, cbom, _) = await RunSourcesAsync(new SignatureOptions(sigs));

        Assert.Contains(
            SarifWriter.Deserialize(sarif).Runs[0].Results,
            r => r.RuleId == "PQC011" && r.Locations[0].PhysicalLocation.ArtifactLocation.Uri == "sigs/Signed.dll");
        Assert.Contains("sigs/Signed.dll", cbom, StringComparison.Ordinal);
    }

    private sealed class FixedTime : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => new(2026, 12, 7, 12, 0, 0, TimeSpan.Zero);
    }

    // Only the CBOM serial number differs between two runs at a fixed time.
    private async Task<(string Cbom, string Markdown, string Sarif)> RunFixedAsync(string app, SignatureOptions? signatures)
    {
        var output = Path.Combine(temp.Path, "out" + Guid.NewGuid().ToString("N"));
        var options = new ScanOptions(
            app, output, CbomVersion.V1_7, Sarif: true, FailOn.None, IncludeHidden: true,
            Sources: new SourcesOptions(NetFrameworkTarget.Default, []), Signatures: signatures);
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = await new ScanRunner(stdout, stderr, new FixedTime()).RunAsync(options, CancellationToken.None);

        Assert.True(exitCode == ExitCodes.Success, stderr.ToString());
        var cbom = System.Text.RegularExpressions.Regex.Replace(
            File.ReadAllText(Path.Combine(output, ScanRunner.CbomFile)), "urn:uuid:[0-9a-f-]{36}", "urn:uuid:serial");
        return (cbom, File.ReadAllText(Path.Combine(output, ScanRunner.MarkdownFile)), File.ReadAllText(Path.Combine(output, ScanRunner.SarifFile)));
    }

    [Fact]
    public async Task Without_signatures_the_outputs_are_byte_identical_to_a_tree_without_signed_files()
    {
        var app = Path.Combine(temp.Path, "app");
        Directory.CreateDirectory(app);
        File.WriteAllText(Path.Combine(app, "Empty.cs"), "class Empty { }");
        File.WriteAllText(Path.Combine(app, "App.csproj"), "<Project />");
        File.WriteAllText(Path.Combine(app, "test.pem"), SelfSignedPem());
        using var chain = TestChain.Build(KeySpec.Rsa(2048), KeySpec.P256, KeySpec.Rsa(2048));
        var signature = SignedFixtures.TestSignature(chain, digestOid: "1.3.14.3.2.26");
        var bin = Path.Combine(app, "bin", "Release");
        Directory.CreateDirectory(bin);
        File.WriteAllBytes(Path.Combine(bin, "App.dll"), SignedFixtures.SignedPe(SignedFixtures.RealPe(), signature));
        File.WriteAllBytes(Path.Combine(bin, "App.1.0.0.nupkg"), SignedFixtures.SignedNupkg(signature));

        var signed = await RunFixedAsync(app, null);
        var discovered = await RunFixedAsync(app, new SignatureOptions(null));
        Directory.Delete(Path.Combine(app, "bin"), recursive: true);
        var unsigned = await RunFixedAsync(app, null);

        // The signed files are found when asked for, so their absence below is the flag's doing.
        Assert.Contains("| bin/Release/App.dll |", discovered.Markdown, StringComparison.Ordinal);
        Assert.Contains("| bin/Release/App.1.0.0.nupkg |", discovered.Markdown, StringComparison.Ordinal);
        Assert.Contains("bin/Release/App.dll", discovered.Cbom, StringComparison.Ordinal);
        Assert.Contains("bin/Release/App.1.0.0.nupkg", discovered.Cbom, StringComparison.Ordinal);
        Assert.Contains("Authenticode signature: ", discovered.Sarif, StringComparison.Ordinal);
        Assert.Contains("Package signature: ", discovered.Sarif, StringComparison.Ordinal);
        foreach (var text in new[] { signed.Cbom, signed.Markdown, signed.Sarif })
        {
            Assert.DoesNotContain(SignatureFileScanner.Authenticode, text, StringComparison.Ordinal);
            Assert.DoesNotContain("Package signature", text, StringComparison.Ordinal);
            Assert.DoesNotContain("App.dll", text, StringComparison.Ordinal);
            Assert.DoesNotContain("App.1.0.0.nupkg", text, StringComparison.Ordinal);
        }

        Assert.Equal(unsigned.Cbom, signed.Cbom);
        Assert.Equal(unsigned.Markdown, signed.Markdown);
        Assert.Equal(unsigned.Sarif, signed.Sarif);
    }

    private static string SelfSignedPem()
    {
        using var certificate = TestChain.SelfSigned("CN=Repository File", KeySpec.Rsa(2048));
        return certificate.ExportCertificatePem();
    }
}
