param(
    [string]$WorldDir = "$PSScriptRoot\..\world",
    [string]$Principal = "$env:USERNAME"
)
if (Test-Path $WorldDir) {
    icacls $WorldDir /remove:d $Principal /T /C
    Write-Host "Unlocked $WorldDir for $Principal."
} else {
    Write-Host "World directory not found: $WorldDir"
}
