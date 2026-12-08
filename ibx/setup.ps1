# Per-user installer and updater for ibx on Windows 10/11 (PowerShell 5.1 and 7).
# Usage:
#   irm https://raw.githubusercontent.com/EswaranS-06/instabox-worker/main/ibx/setup.ps1 | iex

function Main {
    $ErrorActionPreference = 'Stop'

    $repo = 'EswaranS-06/instabox-worker'
    $installDir = Join-Path $env:LOCALAPPDATA 'Programs\ibx'
    $binPath = Join-Path $installDir 'ibx.exe'
    $vaultDir = Join-Path $env:APPDATA 'ibx'
    $fromSource = ($env:IBX_FROM_SOURCE -eq '1')
    $reqVersion = if ($env:IBX_VERSION) { $env:IBX_VERSION.Trim() } else { '' }
    $reqRef = if ($env:IBX_REF) { $env:IBX_REF.Trim() } else { 'main' }
    $repoUrl = if ($env:IBX_REPO_URL) { $env:IBX_REPO_URL.Trim() } else { "https://github.com/$repo.git" }
    $apiUrl = if ($env:IBX_RELEASES_API_URL) { $env:IBX_RELEASES_API_URL } else { "https://api.github.com/repos/$repo/releases?per_page=20" }

    $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("ibx-setup-" + [System.Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null

    try {
        $arch = $env:PROCESSOR_ARCHITECTURE
        if ($env:PROCESSOR_ARCHITEW6432) { $arch = $env:PROCESSOR_ARCHITEW6432 }
        $assetName = $null
        if ($arch -eq 'AMD64') {
            $assetName = 'ibx-windows-x86_64.exe'
        } else {
            Write-Warning "[ibx-setup] Unsupported CPU architecture for prebuilt binary: $arch"
        }

        $running = Get-Process -Name 'ibx' -ErrorAction SilentlyContinue
        if ($running) {
            throw '[ibx-setup] ibx is currently running. Close ibx and re-run setup.'
        }

        $installedVer = ''
        if (Test-Path $binPath) {
            try {
                $verOut = & $binPath --version 2>$null
                if ($verOut -match '^ibx\s+(\S+)') {
                    $installedVer = $Matches[1]
                }
            } catch {
                $installedVer = ''
            }
        }

        $builtBin = ''
        $targetVer = ''

        if (-not $fromSource -and $assetName) {
            $releaseTag = ''
            if ($reqVersion) {
                $targetVer = $reqVersion -replace '^ibx-v', ''
                $releaseTag = "ibx-v$targetVer"
            } else {
                try {
                    $headers = @{ 'Accept' = 'application/vnd.github+json'; 'User-Agent' = 'ibx-setup' }
                    $releases = Invoke-RestMethod -Uri $apiUrl -Headers $headers -TimeoutSec 15
                    foreach ($rel in $releases) {
                        if (-not $rel.draft -and -not $rel.prerelease -and $rel.tag_name -like 'ibx-v*') {
                            $releaseTag = [string]$rel.tag_name
                            $targetVer = $releaseTag -replace '^ibx-v', ''
                            break
                        }
                    }
                } catch {
                    $msg = $_.Exception.Message
                    if ($msg -match '403|429') {
                        throw "[ibx-setup] GitHub API rate limit reached. Retry later or set IBX_VERSION=x.y.z."
                    }
                    Write-Warning "[ibx-setup] GitHub Releases lookup failed ($msg); falling back to source build."
                }
            }

            if ($releaseTag) {
                if ($installedVer -and ($installedVer -eq $targetVer)) {
                    Write-Host "[ibx-setup] ibx $installedVer is already up to date."
                } else {
                    $baseDl = "https://github.com/$repo/releases/download/$releaseTag"
                    $sumsFile = Join-Path $tmpDir 'SHA256SUMS'
                    $dlBin = Join-Path $tmpDir $assetName
                    Write-Host "[ibx-setup] Downloading $releaseTag ($assetName)..."
                    try {
                        Invoke-WebRequest -Uri "$baseDl/SHA256SUMS" -OutFile $sumsFile -TimeoutSec 30
                        Invoke-WebRequest -Uri "$baseDl/$assetName" -OutFile $dlBin -TimeoutSec 120
                        $expected = ''
                        foreach ($line in (Get-Content $sumsFile)) {
                            $parts = ($line.Trim() -split '\s+')
                            if ($parts.Length -ge 2) {
                                $fname = $parts[1].TrimStart('*')
                                if ($fname -eq $assetName) {
                                    $expected = $parts[0].ToLowerInvariant()
                                    break
                                }
                            }
                        }
                        if (-not $expected) {
                            throw "[ibx-setup] Missing SHA256 entry for $assetName."
                        }
                        $actual = (Get-FileHash -Path $dlBin -Algorithm SHA256).Hash.ToLowerInvariant()
                        if ($expected -ne $actual) {
                            throw "[ibx-setup] SHA256 mismatch for $assetName (expected $expected, got $actual)."
                        }
                        $builtBin = $dlBin
                    } catch {
                        if ($_.Exception.Message -match 'SHA256') {
                            throw
                        }
                        Write-Warning "[ibx-setup] Release download failed; falling back to source build."
                    }
                }
            }
        }

        if (-not $builtBin -and ((-not $installedVer) -or $fromSource -or (-not $targetVer))) {
            Write-Host "[ibx-setup] Building ibx from source (ref: $reqRef)..."
            if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
                if (Get-Command winget -ErrorAction SilentlyContinue) {
                    winget install -e --id Git.Git --accept-package-agreements --accept-source-agreements | Out-Null
                    Sync-SessionPath
                }
            }
            if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
                throw '[ibx-setup] git is required to build from source.'
            }

            $cargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
            if (Test-Path $cargoBin) {
                Add-SessionPath $cargoBin
            }
            if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
                Write-Host '[ibx-setup] Installing Rust toolchain via rustup-init...'
                $rustupExe = Join-Path $tmpDir 'rustup-init.exe'
                Invoke-WebRequest -Uri 'https://win.rustup.rs/x86_64' -OutFile $rustupExe -TimeoutSec 120
                & $rustupExe -y --no-modify-path
                if ($LASTEXITCODE -ne 0) {
                    throw '[ibx-setup] rustup-init failed.'
                }
                Add-SessionPath $cargoBin
            }

            $srcDir = Join-Path $tmpDir 'src'
            if ((Invoke-Native { & git clone --depth 1 --filter=blob:none --sparse --branch $reqRef $repoUrl $srcDir }) -ne 0) {
                throw '[ibx-setup] git clone failed.'
            }
            if ((Invoke-Native { & git -C $srcDir sparse-checkout set ibx }) -ne 0) {
                throw '[ibx-setup] git sparse-checkout failed.'
            }

            Push-Location (Join-Path $srcDir 'ibx')
            try {
                if ((Invoke-Native { & cargo build --release }) -ne 0) {
                    throw '[ibx-setup] cargo build failed.'
                }
            } finally {
                Pop-Location
            }
            $builtBin = Join-Path $srcDir 'ibx\target\release\ibx.exe'
        }

        if ($builtBin) {
            if (-not (Test-Path $installDir)) {
                New-Item -ItemType Directory -Path $installDir -Force | Out-Null
            }
            $stageBin = Join-Path $installDir 'ibx.exe.tmp'
            Copy-Item -Path $builtBin -Destination $stageBin -Force
            Move-Item -Path $stageBin -Destination $binPath -Force
            Write-Host "[ibx-setup] Installed ibx to $binPath"
        }

        Add-UserPath $installDir

        if (-not (Test-Path $vaultDir)) {
            New-Item -ItemType Directory -Path $vaultDir -Force | Out-Null
            $user = $env:USERNAME
            if ($user) {
                Invoke-Native { & icacls $vaultDir /inheritance:r /grant:r "${user}:(OI)(CI)F" | Out-Null } | Out-Null
            }
        }

        Install-RuntimeDependency

        if ((Invoke-Native { & $binPath --version }) -ne 0) {
            throw '[ibx-setup] ibx --version failed.'
        }
        if ((Invoke-Native { & $binPath doctor }) -ne 0) {
            throw '[ibx-setup] ibx doctor reported an issue.'
        }
    } finally {
        if (Test-Path $tmpDir) {
            Remove-Item -Path $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Invoke-Native([scriptblock]$Command) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $Command | Out-Host
        return [int]$LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prev
    }
}

function Add-SessionPath([string]$Dir) {
    $parts = ($env:Path -split ';') | Where-Object { $_ }
    if ($parts -notcontains $Dir) {
        $env:Path = "$Dir;$env:Path"
    }
}

function Sync-SessionPath {
    $machine = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $user = [Environment]::GetEnvironmentVariable('Path', 'User')
    $env:Path = @($user, $machine) -join ';'
}

function Add-UserPath([string]$Dir) {
    Add-SessionPath $Dir
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $parts = @()
    if ($userPath) {
        $parts = ($userPath -split ';') | Where-Object { $_ }
    }
    if ($parts -notcontains $Dir) {
        $newPath = if ($userPath) { "$userPath;$Dir" } else { $Dir }
        [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
    }
}

function Install-RuntimeDependency {
    if (-not (Get-Command ssh -ErrorAction SilentlyContinue)) {
        Write-Warning '[ibx-setup] ssh not found on PATH. Enable Windows OpenSSH Client to use ibx ssh.'
    }

    if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
        if (Get-Command winget -ErrorAction SilentlyContinue) {
            Write-Host '[ibx-setup] Installing Node.js LTS via winget...'
            winget install -e --id OpenJS.NodeJS.LTS --accept-package-agreements --accept-source-agreements | Out-Null
            Sync-SessionPath
        } else {
            Write-Warning '[ibx-setup] Node.js not found. Install Node.js LTS, then run: npm install -g instabox'
            return
        }
    }

    if (-not (Get-Command instabox -ErrorAction SilentlyContinue)) {
        if (Get-Command npm -ErrorAction SilentlyContinue) {
            Write-Host '[ibx-setup] Installing instabox CLI via npm...'
            if ((Invoke-Native { & npm install -g instabox }) -ne 0) {
                Write-Warning '[ibx-setup] Failed to install instabox CLI via npm.'
            } else {
                $prevEap = $ErrorActionPreference
                $ErrorActionPreference = 'Continue'
                try {
                    $npmPrefix = (& npm prefix -g 2>$null)
                } finally {
                    $ErrorActionPreference = $prevEap
                }
                if ($npmPrefix) {
                    $prefixTrim = ([string]$npmPrefix).Trim()
                    if ($prefixTrim) {
                        Add-SessionPath $prefixTrim
                        Add-SessionPath (Join-Path $prefixTrim 'bin')
                    }
                }
                if ($env:APPDATA) {
                    Add-SessionPath (Join-Path $env:APPDATA 'npm')
                }
            }
        } else {
            Write-Warning '[ibx-setup] npm not found. Install Node.js LTS, then run: npm install -g instabox'
        }
    }
}

Main
