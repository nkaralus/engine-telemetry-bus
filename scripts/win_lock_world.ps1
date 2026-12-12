param(
    [string]$WorldDir = "$PSScriptRoot\..\world",
    [string]$Principal = "$env:USERNAME"
)
if (-not (Test-Path $WorldDir)) {
    New-Item -ItemType Directory -Path $WorldDir -Force | Out-Null
}
icacls $WorldDir /deny "${Principal}:(OI)(CI)(W,M,DC)" /T /C
Write-Host "Locked $WorldDir against direct writes for $Principal."
