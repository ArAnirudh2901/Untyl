# Turns a browser results.json (from web/index.html) into <dir>/<name>.untyl + <name>.json for `untyl xopen`.
import json, sys
r = json.load(open(sys.argv[1])); x = r["xplat"]; d, name = sys.argv[2], sys.argv[3]
open(f"{d}/{name}.untyl", "wb").write(bytes.fromhex(x["capsule_hex"]))
json.dump({"sha256": x["sha256"], "password": x["password"], "platform": name + " (" + r["ua"].split(")")[-1].strip()[:60] + ")"}, open(f"{d}/{name}.json", "w"))
