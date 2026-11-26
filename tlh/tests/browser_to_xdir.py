# Turns a browser results.json (from web/index.html) into <dir>/<name>.tlh + <name>.json for `tlh xopen`.
import json, sys
r = json.load(open(sys.argv[1])); x = r["xplat"]; d, name = sys.argv[2], sys.argv[3]
open(f"{d}/{name}.tlh", "wb").write(bytes.fromhex(x["capsule_hex"]))
json.dump({"sha256": x["sha256"], "password": x["password"], "platform": name + " (" + r["ua"].split(")")[-1].strip()[:60] + ")"}, open(f"{d}/{name}.json", "w"))
