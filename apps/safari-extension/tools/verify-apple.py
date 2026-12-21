"""Validate a built Simulator handoff without installing or accessing wallet data."""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import plistlib
import subprocess

parser = argparse.ArgumentParser()
parser.add_argument("--app", type=Path, required=True)
args = parser.parse_args()
app = args.app.resolve()
source = Path(__file__).resolve().parents[1]
extension = app / "PlugIns/CastaliaMembershipExtension.appex"
assert app.suffix == ".app" and extension.is_dir()
host_info = plistlib.loads((app / "Info.plist").read_bytes())
info = plistlib.loads((extension / "Info.plist").read_bytes())
assert host_info["CFBundleIdentifier"] == "ca.zenith.castalia.membership.safari"
assert info["CFBundleIdentifier"] == host_info["CFBundleIdentifier"] + ".extension"
assert info["CFBundlePackageType"] == "XPC!"
assert info["NSExtension"]["NSExtensionPointIdentifier"] == "com.apple.Safari.web-extension"
assert info["CFBundleSupportedPlatforms"] == ["iPhoneSimulator"]
assert all(p.name.lower() != "resources" for p in extension.iterdir())
manifest = json.loads((extension / "manifest.json").read_text())
assert manifest["action"]["default_popup"] == "WebAssets/popup.html"
assert manifest["permissions"] == manifest["host_permissions"] == []
hashes = {}
for name in ["manifest.json", "WebAssets/popup.html", "WebAssets/popup.css", "WebAssets/handoff.mjs", "WebAssets/popup.mjs"]:
    data = (extension / name).read_bytes()
    assert data == (source / name).read_bytes(), name
    hashes[name] = hashlib.sha256(data).hexdigest()
assert 'href="popup.css"' in (extension / manifest["action"]["default_popup"]).read_text()
for bundle in [app, extension]:
    subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", str(bundle)], check=True)
    signature = subprocess.check_output(["/usr/bin/codesign", "--display", "--verbose=4", str(bundle)], stderr=subprocess.STDOUT).decode()
    assert "Signature=adhoc" in signature and "TeamIdentifier=not set" in signature
subprocess.run(["/Applications/Xcode.app/Contents/Developer/usr/bin/embeddedBinaryValidationUtility", str(extension), "-info-plist-path", str(app / "Info.plist")], check=True)
cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
cf.CFURLCreateFromFileSystemRepresentation.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_long, ctypes.c_bool]
cf.CFURLCreateFromFileSystemRepresentation.restype = ctypes.c_void_p
cf.CFBundleCreate.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
cf.CFBundleCreate.restype = ctypes.c_void_p
cf.CFBundleGetInfoDictionary.argtypes = [ctypes.c_void_p]
cf.CFBundleGetInfoDictionary.restype = ctypes.c_void_p
cf.CFDictionaryGetCount.argtypes = [ctypes.c_void_p]
cf.CFDictionaryGetCount.restype = ctypes.c_long
cf.CFRelease.argtypes = [ctypes.c_void_p]
p = str(extension).encode()
url = cf.CFURLCreateFromFileSystemRepresentation(None, p, len(p), True)
bundle = cf.CFBundleCreate(None, url)
assert bundle
info_dict = cf.CFBundleGetInfoDictionary(bundle)
assert info_dict
keys = cf.CFDictionaryGetCount(info_dict)
assert keys > 0
cf.CFRelease(bundle)
cf.CFRelease(url)
print(json.dumps({"app": str(app), "adHocSignaturesVerified": True, "embeddedValidationPassed": True, "foundationInfoDictionaryKeys": keys, "popupPath": manifest["action"]["default_popup"], "resourceHashes": hashes}, indent=2))
