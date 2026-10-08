param(
    [Parameter(Mandatory = $true)][string]$In,
    [Parameter(Mandatory = $true)][string]$Out
)
$ErrorActionPreference = "Stop"
# Cifrado stream reversible: b[i] ^= K[i%16] ^ ((i*0x5D+0x17) & 0xFF)
# (misma formula en inject.cpp:DecryptAbdec)
$K = [byte[]](0x7E, 0x2B, 0xC4, 0x91, 0x55, 0x0F, 0xA3, 0x6D,
               0xE8, 0x34, 0x9B, 0xC0, 0x12, 0x77, 0x4A, 0xDD)
$raw = [System.IO.File]::ReadAllBytes($In)
for ($i = 0; $i -lt $raw.Length; $i++) {
    $raw[$i] = $raw[$i] -bxor $K[$i % 16] -bxor (($i * 0x5D + 0x17) -band 0xFF)
}
$sb = New-Object System.Text.StringBuilder
[void]$sb.AppendLine("// Generado por tools/enc_abdec.ps1 - no editar, no commitear (vive en build/)")
[void]$sb.AppendLine("extern const unsigned char kAbdec[] = {")
for ($i = 0; $i -lt $raw.Length; $i += 16) {
    $end = [Math]::Min($i + 16, $raw.Length)
    $row = for ($j = $i; $j -lt $end; $j++) { "0x{0:X2}" -f $raw[$j] }
    [void]$sb.AppendLine(($row -join ",") + ",")
}
[void]$sb.AppendLine("};")
[void]$sb.AppendLine("extern const unsigned kAbdecSize = " + $raw.Length + "u;")
[System.IO.File]::WriteAllText($Out, $sb.ToString())
Write-Output ("abdec cifrado: {0} bytes -> {1}" -f $raw.Length, $Out)
