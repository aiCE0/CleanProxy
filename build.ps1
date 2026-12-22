param(
    [switch]$SkipTests
)

# Native tools such as javac write informational notes to stderr. Exit codes
# are checked explicitly after every step instead of treating stderr as fatal.
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$build = Join-Path $root 'build'
$dist = Join-Path $root 'dist'
$app = Join-Path $root 'app'
$jdkDir = Get-ChildItem -LiteralPath (Join-Path $root 'toolchain') -Directory |
    Where-Object { $_.Name -like 'jdk-21*' } | Select-Object -First 1
if (-not $jdkDir) { throw 'Portable JDK 21 not found under toolchain\' }
$jdk = $jdkDir.FullName
$sdk = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { Join-Path $env:LOCALAPPDATA 'Android\Sdk' }
$bt = Join-Path $sdk 'build-tools\35.0.0'
$platform = Join-Path $sdk 'platforms\android-35\android.jar'
$aapt2 = Join-Path $bt 'aapt2.exe'
$d8 = Join-Path $bt 'd8.bat'
$zipalign = Join-Path $bt 'zipalign.exe'
$apksigner = Join-Path $bt 'apksigner.bat'
$androidJar = $platform
foreach ($required in @($aapt2, $d8, $zipalign, $apksigner, $androidJar, (Join-Path $jdk 'bin\javac.exe'))) {
    if (-not (Test-Path -LiteralPath $required)) { throw "Missing build prerequisite: $required" }
}
$env:JAVA_HOME = $jdk
$env:PATH = (Join-Path $jdk 'bin') + ';' + $env:PATH

New-Item -ItemType Directory -Force -Path $build, $dist | Out-Null
foreach ($p in @('gen', 'classes', 'dex')) {
    $target = Join-Path $build $p
    if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Recurse -Force }
}
foreach ($f in @('compiled-res.zip', 'base-linked.apk', 'app-classes.jar', 'app-unsigned.apk',
                 'app-aligned.apk', 'sources.txt')) {
    $target = Join-Path $build $f
    if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Force }
}

Write-Host '[1/7] Compiling resources with aapt2'
& $aapt2 compile --dir (Join-Path $app 'src\main\res') -o (Join-Path $build 'compiled-res.zip')
if ($LASTEXITCODE -ne 0) { throw 'aapt2 compile failed' }
& $aapt2 link -o (Join-Path $build 'base-linked.apk') `
    -I $androidJar `
    --manifest (Join-Path $app 'src\main\AndroidManifest.xml') `
    -R (Join-Path $build 'compiled-res.zip') `
    --java (Join-Path $build 'gen') `
    --auto-add-overlay `
    --version-code 2 --version-name 1.1
if ($LASTEXITCODE -ne 0) { throw 'aapt2 link failed' }

Write-Host '[2/7] Compiling Java sources'
$sources = @()
$sources += Get-ChildItem -LiteralPath (Join-Path $app 'src\main\java') -Recurse -Filter '*.java' |
    ForEach-Object FullName
$sources += Get-ChildItem -LiteralPath (Join-Path $build 'gen') -Recurse -Filter '*.java' |
    ForEach-Object FullName
Set-Content -LiteralPath (Join-Path $build 'sources.txt') -Value $sources -Encoding ascii
$lib = Join-Path $app 'libs\hev-socks5-tunnel-binding.jar'
$cp = $androidJar + ';' + $lib
& (Join-Path $jdk 'bin\javac.exe') -encoding UTF-8 -source 8 -target 8 -Xlint:-options `
    -bootclasspath ($androidJar + ';' + (Join-Path $bt 'core-lambda-stubs.jar')) `
    -cp $cp -d (Join-Path $build 'classes') ('@' + (Join-Path $build 'sources.txt'))
if ($LASTEXITCODE -ne 0) { throw 'javac failed' }

Write-Host '[3/7] Converting class files to Dalvik with D8'
& (Join-Path $jdk 'bin\jar.exe') --create --file (Join-Path $build 'app-classes.jar') `
    -C (Join-Path $build 'classes') .
if ($LASTEXITCODE -ne 0) { throw 'jar failed' }
New-Item -ItemType Directory -Force -Path (Join-Path $build 'dex') | Out-Null
& $d8 --release --min-api 29 --lib $androidJar `
    --output (Join-Path $build 'dex') `
    (Join-Path $build 'app-classes.jar') $lib
if ($LASTEXITCODE -ne 0) { throw 'd8 failed' }

Write-Host '[4/7] Packaging APK'
& python (Join-Path $root 'tools\package_apk.py') `
    (Join-Path $build 'base-linked.apk') `
    (Join-Path $build 'dex\classes.dex') `
    (Join-Path $app 'src\main\jniLibs\arm64-v8a\libhev-socks5-tunnel.so') `
    (Join-Path $build 'app-unsigned.apk')
if ($LASTEXITCODE -ne 0) { throw 'package_apk.py failed' }
& $zipalign -f -p 4 (Join-Path $build 'app-unsigned.apk') (Join-Path $build 'app-aligned.apk')
if ($LASTEXITCODE -ne 0) { throw 'zipalign failed' }

Write-Host '[5/7] Signing APK (project-local development key)'
$signing = Join-Path $root 'signing'
$ks = Join-Path $signing 'cleanproxy-local.jks'
if (-not (Test-Path -LiteralPath $ks)) {
    New-Item -ItemType Directory -Force -Path $signing | Out-Null
    & (Join-Path $jdk 'bin\keytool.exe') -genkeypair -v -keystore $ks `
        -storepass 'cleanproxy-local' -keypass 'cleanproxy-local' `
        -alias cleanproxy -keyalg RSA -keysize 3072 -validity 10000 `
        -dname 'CN=CleanProxy Local Build, O=CleanProxy'
    if ($LASTEXITCODE -ne 0) { throw 'keytool failed' }
}
$apkOut = Join-Path $dist 'CleanProxy-1.1-arm64.apk'
& $apksigner sign --ks $ks --ks-key-alias cleanproxy `
    --ks-pass 'pass:cleanproxy-local' --key-pass 'pass:cleanproxy-local' `
    --v1-signing-enabled true --v2-signing-enabled true --v3-signing-enabled true `
    --out $apkOut (Join-Path $build 'app-aligned.apk')
if ($LASTEXITCODE -ne 0) { throw 'apksigner sign failed' }

Write-Host '[6/7] Verifying signing certificate'
& $apksigner verify --verbose --print-certs $apkOut
if ($LASTEXITCODE -ne 0) { throw 'apksigner verify failed' }

if (-not $SkipTests) {
    Write-Host '[7/7] Running plain-JVM bridge integration test'
    $testClasses = Join-Path $build 'testclasses'
    if (Test-Path -LiteralPath $testClasses) { Remove-Item -LiteralPath $testClasses -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $testClasses | Out-Null
    & (Join-Path $jdk 'bin\javac.exe') -encoding UTF-8 -d $testClasses `
        (Join-Path $app 'src\main\java\com\cleanproxy\LocalSocks5Server.java') `
        (Join-Path $root 'tests\com\cleanproxy\LocalSocks5ServerTest.java')
    if ($LASTEXITCODE -ne 0) { throw 'bridge test compile failed' }
    & (Join-Path $jdk 'bin\java.exe') -cp $testClasses com.cleanproxy.LocalSocks5ServerTest
    if ($LASTEXITCODE -ne 0) { throw 'bridge integration test failed' }
} else {
    Write-Host '[7/7] Tests skipped'
}

Write-Host ''
Write-Host "Built: $apkOut"
$hash = Get-FileHash -LiteralPath $apkOut -Algorithm SHA256
Write-Host "SHA-256: $($hash.Hash)"
