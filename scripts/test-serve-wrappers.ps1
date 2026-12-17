param([string]$WrapperUnderTest, [string]$ModelPath, [string]$Location, [switch]$CaptureOutput)

$ErrorActionPreference = 'Stop'
# Exercise the legacy binder even when running the fixture in PowerShell 7.
$PSNativeCommandArgumentPassing = 'Legacy'

function Get-ForwardedArguments($model, $folder = 'with spaces\') {
    return @('--model', $model, '--api-key', 'example\"quoted', '--folder', $folder, '')
}

if ($WrapperUnderTest) {
    if ($Location) {
        Set-Location -LiteralPath $Location
        $forwarded = Get-ForwardedArguments $ModelPath 'relative artifacts'
    } else {
        $forwarded = Get-ForwardedArguments $ModelPath
    }
    if ($CaptureOutput) {
        $printed = & $WrapperUnderTest @forwarded
        $javaExitCode = $LASTEXITCODE
        if ($printed -cne 'print-only fixture command' -or @($printed).Count -ne 1) {
            throw 'PowerShell did not capture Java stdout.'
        }
        exit $javaExitCode
    }
    & $WrapperUnderTest @forwarded
    exit $LASTEXITCODE
}

$sourceWrapper = Join-Path $PSScriptRoot 'serve-embedding-model.ps1'
$fixture = Join-Path ([IO.Path]::GetTempPath()) ('serve wrappers ' + [Guid]::NewGuid())
$windowsHost = [IO.Path]::DirectorySeparatorChar -eq '\'
$javaName = if ($windowsHost) { 'java.exe' } else { 'java' }
$original = @{}
foreach ($name in 'JAVA_HOME', 'PATH', 'GHIDRA_INSTALL_DIR', 'EBSIM_HOME', 'JAVA_INVOCATION') {
    $original[$name] = [Environment]::GetEnvironmentVariable($name)
}

function New-FakeJava($directory, $version) {
    $stub = Join-Path $directory $javaName
    if ($windowsHost) {
        $source = @"
using System;
using System.IO;
public class JavaStub {
    public static int Main(string[] args) {
        if (args[0] == "-XshowSettings:properties") {
            Console.Error.WriteLine("    java.specification.version = $version");
            return 0;
        }
        using (var output = new StreamWriter(Environment.GetEnvironmentVariable("JAVA_INVOCATION"))) {
            output.WriteLine(typeof(JavaStub).Assembly.Location);
            output.WriteLine(Environment.CurrentDirectory);
            foreach (var arg in args) {
                output.WriteLine(arg);
            }
        }
        Console.WriteLine("print-only fixture command");
        return 7;
    }
}
"@
        $sourceFile = Join-Path $directory 'JavaStub.cs'
        Set-Content -LiteralPath $sourceFile -Value $source
        $compiler = Get-Item "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
        & $compiler.FullName /nologo "/out:$stub" $sourceFile
        if ($LASTEXITCODE -ne 0) { throw 'Could not build the Java stub.' }
    } else {
        $source = @'
#!/bin/sh
if [ "$1" = "-XshowSettings:properties" ]; then
    printf '    java.specification.version = %s\n' VERSION >&2
    exit 0
fi
printf '%s\n' "$0" "$(pwd -P)" "$@" > "$JAVA_INVOCATION"
printf '%s\n' 'print-only fixture command'
exit 7
'@
        [IO.File]::WriteAllText($stub, $source.Replace('VERSION', $version).Replace("`r", '') + "`n")
        & chmod +x $stub
        if ($LASTEXITCODE -ne 0) { throw 'Could not make the Java stub executable.' }
    }
}

function Assert-WindowsArgumentQuoting {
    $tokens = $errors = $null
    $script = [System.Management.Automation.Language.Parser]::ParseFile(
        $sourceWrapper, [ref]$tokens, [ref]$errors)
    if ($errors) { throw "Could not parse the wrapper: $errors" }
    $quote = $script.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq 'ConvertTo-WindowsArgument'
    }, $false)
    if (!$quote) { throw 'The wrapper has no Windows argument encoder.' }
    . ([scriptblock]::Create($quote.Extent.Text))
    foreach ($case in @(
        @('', '""'),
        @('with spaces', '"with spaces"'),
        @('has"quote', '"has\"quote"'),
        @('C:\with spaces\', '"C:\with spaces\\"'),
        @('before\\"after\', '"before\\\\\"after\\"')
    )) {
        if ((ConvertTo-WindowsArgument $case[0]) -cne $case[1]) {
            throw "Incorrect Windows encoding for argument [$($case[0])]."
        }
    }
}

function Assert-JavaHomeOverrideDecoding {
    $tokens = $errors = $null
    $script = [System.Management.Automation.Language.Parser]::ParseFile(
        $sourceWrapper, [ref]$tokens, [ref]$errors)
    if ($errors) { throw "Could not parse the wrapper: $errors" }
    $decoder = $script.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq 'ConvertFrom-JavaHomeOverride'
    }, $false)
    if (!$decoder) { throw 'The wrapper has no JAVA_HOME_OVERRIDE decoder.' }
    . ([scriptblock]::Create($decoder.Extent.Text))
    $localHome = 'C:\Program Files\Java\jdk-21'
    $uncHome = '\\host\share\jdk-21'
    foreach ($homePath in $localHome, $uncHome) {
        if ((ConvertFrom-JavaHomeOverride ($homePath.Replace('\', '\\'))) -cne $homePath) {
            throw "The wrapper did not decode the escaped JAVA_HOME_OVERRIDE [$homePath]."
        }
    }
    foreach ($homePath in $localHome, $uncHome) {
        if ((ConvertFrom-JavaHomeOverride $homePath) -cne $homePath) {
            throw "The wrapper changed an ordinary Windows path [$homePath]."
        }
    }
}

function Assert-Run($wrapper, $javaHome, $searchPath, $ebsimHome, $selected, $location) {
    $env:JAVA_HOME = $javaHome
    $env:PATH = $searchPath
    $env:EBSIM_HOME = $ebsimHome
    $model = Join-Path $fixture 'custom model.gguf'
    # Start each discovery case with a fresh command cache. The child script supplies
    # the literal test arguments directly to the wrapper within that PowerShell process.
    if ($location) {
        & $shell -NoProfile -File $PSCommandPath $wrapper $model $location
    } else {
        & $shell -NoProfile -File $PSCommandPath $wrapper $model
    }
    if ($LASTEXITCODE -ne 7) { throw "Expected the Java exit code 7, got $LASTEXITCODE." }
    $actual = [IO.File]::ReadAllLines($env:JAVA_INVOCATION)
    $folder = 'with spaces\'
    if ($location) {
        $folder = 'relative artifacts'
    }
    $expected = @((Join-Path $selected $javaName), "-Debsim.serve.home=$module",
        '-jar', $jar, 'serve') + (Get-ForwardedArguments $model $folder)
    $actualArguments = @($actual[0]) + $actual[2..($actual.Length - 1)]
    if (($actualArguments -join "`n") -cne ($expected -join "`n")) {
        throw 'The wrapper changed the Java argument list.'
    }
    if ($location -and $actual[1] -cne $location) {
        throw "Java used working directory [$($actual[1])] for the relative --folder, expected [$location]."
    }
}

try {
    Assert-WindowsArgumentQuoting
    Assert-JavaHomeOverrideDecoding
    [void][IO.Directory]::CreateDirectory($fixture)
    Push-Location -LiteralPath $fixture
    try {
        $fixture = if ($windowsHost) { (Get-Location).ProviderPath } else { & /bin/pwd -P }
    } finally {
        Pop-Location
    }
    $module = Join-Path $fixture 'extension with spaces'
    $scripts = Join-Path $module 'scripts'
    $caller = Join-Path $fixture 'caller directory'
    $home21 = Join-Path $caller 'java home'
    $home17 = Join-Path $fixture 'old home'
    $path25 = Join-Path $fixture 'path'
    $path17 = Join-Path $fixture 'old path'
    $empty = Join-Path $fixture 'empty path'
    $ghidra = Join-Path $fixture 'ghidra'
    $ghidraJdk = Join-Path $fixture 'ghidra jdk'
    $support = Join-Path $ghidra 'support'
    foreach ($directory in $scripts, "$home21/bin", "$home17/bin", $path25, $path17, $empty, $support,
            "$ghidraJdk/bin") {
        [void][IO.Directory]::CreateDirectory($directory)
    }
    $shellName = if ($PSVersionTable.PSEdition -eq 'Desktop') { 'powershell.exe' }
        elseif ($windowsHost) { 'pwsh.exe' } else { 'pwsh' }
    $shell = Join-Path $PSHOME $shellName
    $wrapper = Join-Path $scripts 'serve-embedding-model.ps1'
    $detached = Join-Path $fixture 'detached wrapper.ps1'
    $jar = Join-Path $scripts 'ebsim-serve.jar'
    Copy-Item -LiteralPath $sourceWrapper -Destination $wrapper
    Copy-Item -LiteralPath $sourceWrapper -Destination $detached
    [IO.File]::WriteAllText($jar, '')
    $escapedHome = $ghidraJdk.Replace('\', '\\')
    [IO.File]::WriteAllText((Join-Path $support 'launch.properties'),
        "# JAVA_HOME_OVERRIDE=ignored`r`n JAVA_HOME_OVERRIDE = $escapedHome`r`n")
    New-FakeJava "$home21/bin" '21'
    New-FakeJava "$home17/bin" '17'
    New-FakeJava $path25 '25'
    New-FakeJava $path17 '17'
    New-FakeJava "$ghidraJdk/bin" '21'
    $env:GHIDRA_INSTALL_DIR = $ghidra
    foreach ($selection in @(
        @($wrapper, $home21, $path25, '', "$home21/bin"),
        @($wrapper, $home17, $path25, '', $path25),
        @($wrapper, $home17, $path17, '', "$ghidraJdk/bin"),
        @($detached, $home21, $path25, $module, "$home21/bin")
    )) {
        $env:JAVA_INVOCATION = Join-Path $selection[4] 'invocation'
        if (Test-Path -LiteralPath $env:JAVA_INVOCATION) {
            Remove-Item -LiteralPath $env:JAVA_INVOCATION
        }
        Assert-Run $selection[0] $selection[1] $selection[2] $selection[3] $selection[4]
    }
    Assert-Run $wrapper $home21 $path25 '' "$home21/bin" $caller
    Assert-Run $wrapper 'java home' $path25 '' "$home21/bin" $caller
    if ($PSVersionTable.PSVersion -ge [version]'7.3') {
        & $shell -NoProfile -File $PSCommandPath $wrapper (Join-Path $fixture 'custom model.gguf') -CaptureOutput
        if ($LASTEXITCODE -ne 7) { throw "Expected captured run to return Java exit code 7, got $LASTEXITCODE." }
    }
    $env:JAVA_HOME = $home17
    $env:PATH = $empty
    $env:GHIDRA_INSTALL_DIR = ''
    $env:EBSIM_HOME = ''
    $errorFile = Join-Path $fixture 'missing-java.txt'
    $ErrorActionPreference = 'Continue'
    & $shell -NoProfile -File $wrapper --help 2> $errorFile
    if ($LASTEXITCODE -eq 0) { throw 'Expected missing Java to fail.' }
    $message = Get-Content -LiteralPath $errorFile -Raw
    if ($message -notmatch 'Java 21 or later' -or $message -notmatch 'JAVA_HOME') {
        throw 'Missing Java guidance was not reported.'
    }
    Write-Output 'PowerShell serve wrapper tests passed'
} finally {
    foreach ($name in $original.Keys) {
        [Environment]::SetEnvironmentVariable($name, $original[$name])
    }
    if (Test-Path -LiteralPath $fixture) {
        Remove-Item -LiteralPath $fixture -Recurse -Force
    }
}
