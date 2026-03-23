# Get-DefenderSecureScore.ps1
# Exports Microsoft Defender for Cloud secure score and top recommendations
# Used for governance reporting and NCSC CAF compliance evidence

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [string]$SubscriptionId,

    [Parameter(Mandatory=$false)]
    [string]$OutputPath = ".\secure_score_report.json",

    [Parameter(Mandatory=$false)]
    [int]$TopRecommendations = 20
)

# Connect to Azure (in CI, uses managed identity)
if (-not (Get-AzContext)) {
    Connect-AzAccount -Identity
}

Set-AzContext -SubscriptionId $SubscriptionId

# Get secure score
$secureScore = Get-AzSecuritySecureScore | Where-Object { $_.Name -eq "ascScore" }

$scoreData = @{
    SubscriptionId    = $SubscriptionId
    CurrentScore      = [math]::Round($secureScore.Current, 1)
    MaxScore          = [math]::Round($secureScore.Max, 1)
    Percentage        = [math]::Round(($secureScore.Percentage * 100), 1)
    ReportedAt        = (Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ")
}

Write-Host "Secure Score: $($scoreData.Percentage)% ($($scoreData.CurrentScore)/$($scoreData.MaxScore))"

# Get top recommendations by severity
$recommendations = Get-AzSecurityTask | Sort-Object -Property State | Select-Object -First $TopRecommendations

$recommendationList = $recommendations | ForEach-Object {
    @{
        Name        = $_.Name
        State       = $_.State
        ResourceId  = $_.ResourceId
        TaskType    = $_.TaskType
    }
}

$report = @{
    SecureScore      = $scoreData
    Recommendations  = $recommendationList
    TopRisks         = ($recommendationList | Where-Object { $_.State -eq "Active" }).Count
}

$report | ConvertTo-Json -Depth 5 | Out-File -FilePath $OutputPath -Encoding utf8
Write-Host "Report saved to: $OutputPath"
