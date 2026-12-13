# SPDX-License-Identifier: MPL-2.0
# Run with PowerShell 7 from a checkout, with dart on PATH.
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$temporary = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$name = 'fuzevpn-l10n-' + [guid]::NewGuid().ToString('N')
$work = (New-Item -ItemType Directory -Path (Join-Path $temporary $name)).FullName
try {
  $tool = New-Item -ItemType Directory -Path (Join-Path $work 'tool/l10n')
  $l10n = New-Item -ItemType Directory -Path (Join-Path $work 'lib/l10n')
  Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'import_review_batch.ps1') -Destination $tool.FullName
  Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'protected_terms.txt') -Destination $tool.FullName
  Copy-Item -LiteralPath (Join-Path $root 'lib/l10n/catalogs') -Destination $l10n.FullName -Recurse
  Copy-Item -LiteralPath (Join-Path $root 'lib/l10n/generated_catalogs.dart') -Destination $l10n.FullName
  $batch = Join-Path $work 'review.json'
  $importer = Join-Path $tool.FullName 'import_review_batch.ps1'
  $entry = @{ id = 'app.1 serveur'; source = '1 serveur'; target = '1 serveur' }
  @{ locale = 'fr'; entries = @($entry) } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $batch
  & $importer -Path $batch
  if (Test-Path -LiteralPath (Join-Path $work 'installer')) { throw 'Unexpected installer tree' }
  Push-Location -LiteralPath $work
  try {
    & dart (Join-Path $PSScriptRoot 'generate_catalogs.dart') --check
    if ($LASTEXITCODE -ne 0) { throw 'Application catalog changed after a no-op import' }
  } finally { Pop-Location }

  # A protocol substitution must fail before the catalog or review log is written.
  $invalidBatch = Join-Path $work 'invalid.json'
  $source = "AmneziaWG n’est pas disponible pour le moment."
  $wrong = @{ id = "app.$source"; source = $source; target = 'OpenVPN is unavailable at the moment.' }
  @{ locale = 'en'; entries = @($wrong) } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $invalidBatch
  $english = Join-Path $l10n.FullName 'catalogs/en.json'
  $before = (Get-FileHash -LiteralPath $english).Hash
  try {
    & $importer -Path $invalidBatch
    throw 'Protocol substitution accepted'
  } catch {
    if ($_.Exception.Message -cnotlike 'Changed protected term AmneziaWG /*') { throw }
  }
  if ((Get-FileHash -LiteralPath $english).Hash -cne $before -or
      (Test-Path -LiteralPath (Join-Path $work 'build/l10n/reviewed/invalid.json'))) {
    throw 'Rejected import modified the catalog or review log'
  }

  # Editing the JSON directly must not bypass the same check during generation.
  $catalog = Get-Content -LiteralPath $english -Raw | ConvertFrom-Json -AsHashtable
  $catalog[$source] = $wrong.target
  $catalog | ConvertTo-Json | Set-Content -LiteralPath $english
  Push-Location -LiteralPath $work
  try {
    $result = & dart (Join-Path $PSScriptRoot 'generate_catalogs.dart') 2>&1 | Out-String
    if ($LASTEXITCODE -eq 0 -or $result -cnotlike '*changed protected term AmneziaWG*') {
      throw "Expected generator to reject protocol substitution. Output: $result"
    }
  } finally { Pop-Location }

  # In a checkout with the installer, mixed batches still update both catalogs.
  $installer = New-Item -ItemType Directory -Path (Join-Path $work 'installer/l10n/catalogs')
  '{"Fermer":"Fermer"}' | Set-Content -LiteralPath (Join-Path $work 'installer/l10n/source.json')
  $entry.target = 'Un serveur'
  $other = @{ id = 'installer.Fermer'; source = 'Fermer'; target = 'Quitter' }
  @{ locale = 'fr'; entries = @($entry, $other) } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $batch
  & $importer -Path $batch
  $app = Get-Content -LiteralPath (Join-Path $l10n.FullName 'catalogs/fr.json') -Raw | ConvertFrom-Json -AsHashtable
  $setup = Get-Content -LiteralPath (Join-Path $installer.FullName 'fr.json') -Raw | ConvertFrom-Json -AsHashtable
  if ($app['1 serveur'] -cne 'Un serveur' -or $setup['Fermer'] -cne 'Quitter') { throw 'Mixed import failed' }
} finally {
  if ((Resolve-Path -LiteralPath $work).Path -ceq (Join-Path $temporary $name)) {
    Remove-Item -LiteralPath $work -Recurse -Force
  }
}
