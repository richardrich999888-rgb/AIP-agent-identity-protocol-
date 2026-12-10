#!/usr/bin/env bash
set -euo pipefail
lab="$RUNNER_TEMP/android-lab"
out="$RUNNER_TEMP/android-public"
mkdir -p "$lab/classes" "$out"
repo="$GITHUB_WORKSPACE"
sdk="${ANDROID_HOME:?Android SDK is required}"
manager="$sdk/cmdline-tools/latest/bin/sdkmanager"
avd="$sdk/cmdline-tools/latest/bin/avdmanager"
export PATH="$sdk/platform-tools:$sdk/emulator:$PATH"
image='system-images;android-35;google_apis;x86_64'
if [ ! -e /dev/kvm ]; then echo 'Android hardware accelerator is unavailable' > "$out/setup.txt"; exit 2; fi
sudo setfacl -m "u:$(id -un):rw" /dev/kvm
"$manager" --install 'platforms;android-35' 'build-tools;35.0.0' 'emulator' 'platform-tools' "$image"
# Keep the AVD private to this hosted fixture job.
export ANDROID_AVD_HOME="$lab/avd"
mkdir -p "$ANDROID_AVD_HOME"
"$avd" create avd --name vanianlab --package "$image" --device pixel_5 --force <<<'no'
emulator -version > "$out/emulator-version.txt"
emulator -avd vanianlab -port 5554 -no-window -no-audio -no-boot-anim -no-snapshot -gpu swiftshader_indirect -accel on -cores 2 -memory 2048 >"$lab/emulator.log" 2>&1 &
emulator_pid=$!
server_pid=''
finish(){
  if [ -n "$server_pid" ]; then kill "$server_pid" 2>/dev/null || true; fi
  adb emu kill >/dev/null 2>&1 || true
  if kill -0 "$emulator_pid" 2>/dev/null; then kill "$emulator_pid" || true; fi
  if [ ! -f "$out/android-results.json" ]; then tail -55 "$lab/emulator.log" > "$out/emulator-diagnostic.txt"; fi
}
trap finish EXIT
cd "$lab"
cat > AndroidManifest.xml <<'MANIFEST'
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="lab.vanian.smoke"><uses-sdk android:minSdkVersion="28" android:targetSdkVersion="33"/><uses-permission android:name="android.permission.INTERNET"/><application android:debuggable="true" android:usesCleartextTraffic="true" android:label="VANIAN local test" android:theme="@android:style/Theme.Material.Light.NoActionBar"><activity android:name=".Smoke" android:exported="true"/></application></manifest>
MANIFEST
bt="$sdk/build-tools/35.0.0"; framework="$sdk/platforms/android-35/android.jar"
"$bt/aapt2" link -I "$framework" --manifest AndroidManifest.xml -o shell.apk
javac -source 8 -target 8 -classpath "$framework" -d classes "$repo/validation/console-android-lab/Smoke.java"
jar cf bytecode.jar -C classes .
"$bt/d8" --lib "$framework" --min-api 28 --output . bytecode.jar
zip -q shell.apk classes.dex
"$bt/zipalign" -f 4 shell.apk aligned.apk
keytool -genkeypair -keystore lab.keystore -storepass android -keypass android -alias androiddebugkey -dname 'CN=Ephemeral Android Lab' -keyalg RSA -validity 1 >/dev/null 2>&1
"$bt/apksigner" sign --ks lab.keystore --ks-pass pass:android --key-pass pass:android --out lab.apk aligned.apk
cd "$repo/apps/vanian-console"
cp "$repo/validation/console-android-lab/server.mjs" tests/temporary-android-server.mjs
export TEST_SITE_PORT="$lab/worker.port"
node tests/temporary-android-server.mjs >"$lab/worker.log" 2>&1 & server_pid=$!
for n in $(seq 90); do [ -s "$TEST_SITE_PORT" ] && break; if ! kill -0 "$server_pid"; then cat "$lab/worker.log";exit 1;fi; sleep 1; done
test -s "$TEST_SITE_PORT"
worker_port=$(cat "$TEST_SITE_PORT"); curl -fsS "http://127.0.0.1:$worker_port/home?mode=demo" -o /dev/null
export ANDROID_SERIAL=emulator-5554
timeout 210 adb wait-for-device
for n in $(seq 90); do [ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ] && break; sleep 2; done
test "$(adb shell getprop sys.boot_completed | tr -d '\r')" = 1
adb shell wm size 1080x2280
adb shell wm density 440
adb shell input keyevent KEYCODE_WAKEUP
adb shell wm dismiss-keyguard
adb shell cmd webviewupdate getCurrentWebViewPackage > "$out/webview-provider.txt" || true
adb shell dumpsys webviewupdate | head -25 > "$out/webview-provider.txt" || true
adb shell getprop ro.build.fingerprint > "$out/image-fingerprint.txt"
adb reverse tcp:8799 "tcp:$worker_port"
adb install -r "$lab/lab.apk"
adb shell am start -W -n lab.vanian.smoke/.Smoke
for n in $(seq 120); do if adb shell run-as lab.vanian.smoke test -f files/report.json; then break;fi; sleep 2; done
for file in demo.png unavailable.png recovered.png; do if adb shell run-as lab.vanian.smoke test -f "files/$file"; then adb exec-out run-as lab.vanian.smoke cat "files/$file" > "$out/$file";fi;done
if ! adb shell run-as lab.vanian.smoke test -f files/report.json; then adb logcat -d -t 120 AndroidRuntime:E Smoke:E chromium:E '*:S' > "$out/app-diagnostic.txt"; exit 3; fi
adb exec-out run-as lab.vanian.smoke cat files/report.json > "$out/android-results.json"
cat "$out/android-results.json"
python3 - "$out/android-results.json" <<'PY'
import json,sys
with open(sys.argv[1]) as f: data=json.load(f)
assert data['pass'], data
PY
