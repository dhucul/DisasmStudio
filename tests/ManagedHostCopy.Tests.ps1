# Exercise the copy targets in isolation. The second target copies files only.
$ErrorActionPreference = 'Stop'
$project = Join-Path $PSScriptRoot '../src/DisasmStudio.Wpf/DisasmStudio.Wpf.csproj'
$fixture = [IO.Directory]::CreateTempSubdirectory('DisasmStudio-host-copy-').FullName
try {
    foreach ($target in 'CopyManagedDbgHost', 'CopyManagedDbgHostToPublish') {
        $output = Join-Path $fixture $target
        foreach ($arch in 'win-x64', 'win-x86') {
            $dest = [IO.Directory]::CreateDirectory((Join-Path $output "mdbghost/$arch")).FullName
            [IO.File]::WriteAllText((Join-Path $dest 'ClrDebug.dll'), 'obsolete fixture')
            [IO.File]::WriteAllText((Join-Path $dest 'keep.txt'), 'preserve')
        }
        & dotnet msbuild $project "-target:$target" "-p:OutDir=$output/" "-p:PublishDir=$output/" -v:quiet
        if ($LASTEXITCODE -ne 0) { throw "Failed to run $target" }
        foreach ($arch in 'win-x64', 'win-x86') {
            $dest = Join-Path $output "mdbghost/$arch"
            if (Test-Path -LiteralPath (Join-Path $dest 'ClrDebug.dll')) { throw "$target retained the obsolete host library" }
            if ([IO.File]::ReadAllText((Join-Path $dest 'keep.txt')) -ne 'preserve') { throw "$target removed an unrelated file" }
        }
    }
}
finally {
    # Delete only the exact disposable directory returned by CreateTempSubdirectory.
    $root = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
    if ([IO.Path]::GetDirectoryName($fixture).TrimEnd('\') -eq $root.TrimEnd('\') -and
        [IO.Path]::GetFileName($fixture).StartsWith('DisasmStudio-host-copy-')) {
        Remove-Item -LiteralPath $fixture -Recurse -Force
    }
}
