$PSNativeCommandUseErrorActionPreference = $false

function ConvertTo-WindowsArgument([string]$argument) {
    # Escape each literal quote and double backslashes before a quote or closing delimiter.
    $escaped = ($argument -replace '(\\*)"', '$1$1\"') -replace '(\\+)\z', '$1$1'
    return '"' + $escaped + '"'
}

function ConvertFrom-JavaHomeOverride([string]$value) {
    # Keep a plain UNC prefix and decode doubled backslashes from a properties file.
    if ($value.StartsWith('\\') -and !$value.Substring(2).Contains('\\')) {
        return $value
    }
    return $value.Replace('\\', '\')
}

function Test-ServeJava($candidate) {
    if (!$candidate -or !(Test-Path -LiteralPath $candidate -PathType Leaf)) {
        return $false
    }
    try {
        $ErrorActionPreference = 'Continue'
        $properties = & $candidate '-XshowSettings:properties' '-version' 2>&1
        if ($LASTEXITCODE -ne 0) { return $false }
        foreach ($line in $properties) {
            if ($line.ToString() -match '^\s*java\.specification\.version\s*=\s*(\d{1,9})\s*$') {
                return [int]$Matches[1] -ge 21
            }
        }
    } catch {
        return $false
    }
    return $false
}

$modulePath = if ($env:EBSIM_HOME) { $env:EBSIM_HOME } else { Join-Path $PSScriptRoot '..' }
$module = Get-Item -LiteralPath $modulePath -ErrorAction SilentlyContinue
$jar = $null
if ($module -and $module.PSIsContainer) {
    $jar = Join-Path $module.FullName 'scripts/ebsim-serve.jar'
}
if (!$jar -or !(Test-Path -LiteralPath $jar -PathType Leaf)) {
    [Console]::Error.WriteLine('Unpack the matching BSimEmbedding extension zip and set EBSIM_HOME to its module folder.')
    exit 1
}

$javaName = if ([IO.Path]::DirectorySeparatorChar -eq '\') { 'java.exe' } else { 'java' }
$javaPath = $null
if ($env:JAVA_HOME) {
    $javaPath = Join-Path $env:JAVA_HOME "bin/$javaName"
}
if (!(Test-ServeJava $javaPath)) {
    $javaPath = (Get-Command $javaName -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1).Source
    if (!(Test-ServeJava $javaPath)) {
        $javaPath = $null
        if ($env:GHIDRA_INSTALL_DIR) {
            $launch = Join-Path $env:GHIDRA_INSTALL_DIR 'support/launch.properties'
            if (Test-Path -LiteralPath $launch -PathType Leaf) {
                $override = $null
                foreach ($line in (Get-Content -LiteralPath $launch -ErrorAction SilentlyContinue)) {
                    if ($line -match '^\s*JAVA_HOME_OVERRIDE\s*=\s*(.*?)\s*$') {
                        $override = ConvertFrom-JavaHomeOverride $Matches[1]
                    }
                }
                if ($override) { $javaPath = Join-Path $override "bin/$javaName" }
            }
        }
        if (!(Test-ServeJava $javaPath)) {
            [Console]::Error.WriteLine('Java 21 or later is required. Set JAVA_HOME to a compatible Java installation.')
            exit 1
        }
    }
}

$javaPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($javaPath)
$javaArguments = @("-Debsim.serve.home=$($module.FullName)", '-jar', $jar, 'serve') + $args
if ($PSVersionTable.PSVersion -ge [version]'7.3') {
    $PSNativeCommandArgumentPassing = 'Standard'
    & $javaPath @javaArguments
    exit $LASTEXITCODE
}

$encoded = foreach ($argument in $javaArguments) {
    ConvertTo-WindowsArgument $argument
}
$startInfo = New-Object System.Diagnostics.ProcessStartInfo
$startInfo.FileName = $javaPath
$startInfo.Arguments = $encoded -join ' '
$startInfo.WorkingDirectory = (Get-Location -PSProvider FileSystem).ProviderPath
# Inherit the console and its streams so Java receives Ctrl+C and interactive input.
$startInfo.UseShellExecute = $false
$process = [System.Diagnostics.Process]::Start($startInfo)
try {
    $process.WaitForExit()
    $exitCode = $process.ExitCode
} finally {
    $process.Dispose()
}
exit $exitCode
