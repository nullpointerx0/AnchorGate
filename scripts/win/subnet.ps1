function ConvertTo-NetworkPrefix([string]$Value) {
    $parts=$Value.Split('/')
    if ($parts.Count -ne 2) { throw "Invalid IPv4 subnet: $Value" }
    $address=[System.Net.IPAddress]::Parse($parts[0])
    if ($address.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { throw 'IPv4 subnet required.' }
    $prefix=0
    if ($parts[1].Contains('.')) {
        $mask=[System.Net.IPAddress]::Parse($parts[1])
        if ($mask.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { throw 'IPv4 mask required.' }
        $bits=($mask.GetAddressBytes() | ForEach-Object { [Convert]::ToString($_,2).PadLeft(8,'0') }) -join ''
        if ($bits -notmatch '^1*0*$') { throw 'Non-contiguous subnet mask.' }
        $prefix=($bits.ToCharArray() | Where-Object { $_ -eq '1' } | Measure-Object).Count
    } elseif (-not [int]::TryParse($parts[1],[ref]$prefix) -or $prefix -lt 0 -or $prefix -gt 32) { throw 'Invalid prefix length.' }
    $network=$address.GetAddressBytes()
    for ($i=0; $i -lt 4; $i++) {
        $remaining=[math]::Max(0,[math]::Min(8,$prefix-8*$i))
        $maskByte=if ($remaining -eq 0) {0} else { (255 -shl (8-$remaining)) -band 255 }
        $network[$i]=$network[$i] -band $maskByte
    }
    return (($network -join '.')+'/'+$prefix)
}
