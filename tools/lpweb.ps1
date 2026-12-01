# Prints the website docs, recent commits and uncommitted changes to the terminal.
# Used to start a working session: run lpweb, then copy the output.
function lpweb {
  [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
  $repo = Join-Path $HOME 'lionpike-website'
  foreach ($d in 'README.md','WEBSITE.md','DECISIONS.md','BACKLOG.md','CHANGELOG.md') {
    Write-Host ""
    Write-Host "===== $d =====" -ForegroundColor Yellow
    Get-Content -Raw -Encoding UTF8 (Join-Path $repo $d)
  }
  Write-Host ""
  Write-Host "===== Recent commits =====" -ForegroundColor Yellow
  git -C $repo log --oneline -10
  Write-Host ""
  Write-Host "===== Uncommitted changes =====" -ForegroundColor Yellow
  git -C $repo status --short
}