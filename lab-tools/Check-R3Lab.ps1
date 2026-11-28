# Read-only R3 preflight. Restricted to the explicitly approved 127.0.0.1:8080 disposable PHP fixture.
# Refuses to scan when another service owns the port, a proof already exists, or a baseline GET fails.
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$origin = 'http://127.0.0.1:8080'
function Read-LocalResponse([string]$path) {
    $url = $origin + $path
    $req = [System.Net.HttpWebRequest][System.Net.WebRequest]::Create($url)
    $req.Method = 'GET'
    $req.Proxy = $null
    $req.AllowAutoRedirect = $false
    $req.Timeout = 4000
    $req.ReadWriteTimeout = 4000
    $response = $null
    try {
        try { $response = $req.GetResponse() }
        catch [System.Net.WebException] {
            if ($null -eq $_.Exception.Response) {
                throw ("Request failed: {0} ({1})" -f $url, $_.Exception.Status)
            }
            $response = $_.Exception.Response
        }
        $stream = $response.GetResponseStream()
        $reader = New-Object System.IO.StreamReader($stream)
        try {
            $chars = New-Object char[] 16384
            $n = $reader.Read($chars, 0, $chars.Length)
            $body = [string]::new($chars, 0, $n)
        }
        finally { $reader.Dispose() }
        return [pscustomobject]@{
            Path = $path
            Status = [int]$response.StatusCode
            Body = $body
        }
    }
    finally {
        if ($null -ne $response) { $response.Close() }
    }
}
try {
    $root = Read-LocalResponse '/'
    $upload = Read-LocalResponse '/upload-vulnerable/upload.php'
    $textProof = Read-LocalResponse '/r3-proof.php'
    $execProof = Read-LocalResponse '/upload-vulnerable/received/vulnora-r3-exec.php'
    foreach ($r in @($root, $upload, $textProof, $execProof)) {
        Write-Output ("R3 preflight: {0} -> HTTP {1}" -f $r.Path, $r.Status)
    }
    if ($root.Status -ne 200 -or -not $root.Body.Contains('Vulnora PHP Security Laboratory')) {
        throw 'Wrong server/document root on port 8080: expected the Vulnora PHP training lab index.'
    }
    if ($upload.Status -ne 405 -or -not $upload.Body.Contains('Not allowed')) {
        throw 'Wrong upload fixture on port 8080: expected the Vulnora POST-only upload handler.'
    }
    if ($textProof.Status -ne 404 -or $execProof.Status -ne 404) {
        throw 'R3 baseline is not clean: both exact approved proof URLs must return HTTP 404 before any uploads. Stop the server and reset files in its ACTUAL document root.'
    }
    Write-Output 'R3 preflight passed: correct loopback lab and absent-before-upload baselines.'
}
catch {
    [Console]::Error.WriteLine('R3 preflight blocked: ' + $_.Exception.Message)
    exit 2
}
