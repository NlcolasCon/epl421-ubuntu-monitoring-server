# Ubuntu Server -> Windows: tests node_network_transmit_bytes_total
param(
    [int]$Duration = 180,
    [int]$Streams = 4,
    [string]$Iperf = 'iperf3.exe'
)
$ErrorActionPreference = 'Stop'
if ($Duration -lt 15 -or $Duration -gt 600) { throw 'Duration must be 15-600 seconds.' }
if ($Streams -lt 1 -or $Streams -gt 8) { throw 'Streams must be 1-8.' }
New-Item -ItemType Directory -Force -Path "$PSScriptRoot\results" | Out-Null
$out = Join-Path $PSScriptRoot ('results\network-transmit-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.json')
Write-Host "Ubuntu network TRANSMIT test: $Duration seconds, $Streams streams"
Write-Host 'Reverse mode (-R): the Ubuntu VM sends TCP traffic to Windows.'
& $Iperf -c 127.0.0.1 -p 9003 -t $Duration -P $Streams -i 5 -R -J | Set-Content -Encoding UTF8 $out
if ($LASTEXITCODE -ne 0) { throw "iperf3 failed; inspect $out" }
$result = Get-Content $out -Raw | ConvertFrom-Json
if ($result.error) { throw "iperf3 error: $($result.error)" }
$mbps = [math]::Round($result.end.sum_received.bits_per_second / 1e6, 2)
Write-Host "Receiver throughput: $mbps Mbps"
Write-Host "Saved: $out"
Write-Host 'PromQL: host:network_transmit:bytes_per_second'
