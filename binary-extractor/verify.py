"""Verification suite for binary-extractor/output/isaac_repentogon_api.json."""
from __future__ import annotations

import json
import sys
from pathlib import Path


def fmt_sig(entry: dict) -> str:
    ps = ", ".join(
        p["type"] + ("?" if p.get("optional") else "") + (f"={p['default']}" if "default" in p else "")
        for p in entry.get("params", [])
    )
    rs = ", ".join(entry.get("returns", ["void"]))
    return f"({ps}) -> {rs} [{entry.get('source', '?')}]"


def main() -> int:
    root = Path(__file__).resolve().parent
    json_path = root / "output" / "isaac_repentogon_api.json"
    if not json_path.is_file():
        print(f"ERROR: {json_path} not found")
        return 1

    data = json.loads(json_path.read_text(encoding="utf-8"))
    meta = data["meta"]
    st = meta["stats"]
    classes = data["classes"]
    diag = data["diagnostics"]

    print("=== BUILD & EXTRACTION SUMMARY ===")
    print(f"  Game EXE:   {meta['game_exe']} ({meta['game_pdb']})")
    print(f"  REPENTOGON: {meta['repentogon_version']} ({meta['repentogon_dll']} + {meta['libzhl_dll']})")
    print(f"  Lua DLL:    {meta['lua_dll']} | zhlLoader Lua imports: {meta['zhl_loader_lua_imports']}")
    for k, v in st.items():
        print(f"  {k}: {v}")
    print(f"  unresolved_builders: {len(diag['vanilla_unresolved_builders'])} | unresolved_rep_sites: {len(diag['repentogon_unresolved_sites'])}")

    # Property & signature resolution percentages
    total_props = 0
    typed_props = 0
    total_fns = 0
    typed_ret_fns = 0
    for c in classes.values():
        for p in c["properties"].values():
            total_props += 1
            if p["type"] not in ("any", "userdata", ""):
                typed_props += 1
        for m in list(c["methods"].values()) + list(c["static_methods"].values()) + list(c["operators"].values()):
            total_fns += 1
            if m.get("returns"):
                typed_ret_fns += 1
    print(f"  Property exact type coverage: {typed_props}/{total_props} ({100*typed_props/max(1,total_props):.1f}%)")
    print(f"  Function signature coverage:  {typed_ret_fns}/{total_fns} ({100*typed_ret_fns/max(1,total_fns):.1f}%)")

    # Spot checks
    print("\n=== SPOT CHECKS ===")
    failures: list[str] = []

    def check_fn(cname: str, sec: str, mname: str, expect_source: str | None = None, expect_ret: str | None = None):
        c = classes.get(cname)
        if not c or mname not in c[sec]:
            failures.append(f"Missing {cname}.{mname} ({sec})")
            print(f"  [FAIL] Missing {cname}.{mname} ({sec})")
            return
        m = c[sec][mname]
        print(f"  {cname}.{mname}{fmt_sig(m)}")
        if expect_source and m["source"] != expect_source:
            failures.append(f"{cname}.{mname} source={m['source']} != {expect_source}")
        if expect_ret and expect_ret not in m["returns"]:
            failures.append(f"{cname}.{mname} returns={m['returns']} missing {expect_ret}")

    def check_prop(cname: str, pname: str, expect_type: str | None = None, expect_w: bool | None = None):
        c = classes.get(cname)
        if not c or pname not in c["properties"]:
            failures.append(f"Missing prop {cname}.{pname}")
            print(f"  [FAIL] Missing prop {cname}.{pname}")
            return
        p = c["properties"][pname]
        print(f"  {cname}.{pname}: {p['type']} (r={p['readable']}, w={p['writable']}) [{p['source']}]")
        if expect_type and p["type"] != expect_type:
            failures.append(f"{cname}.{pname} type={p['type']} != {expect_type}")
        if expect_w is not None and p["writable"] != expect_w:
            failures.append(f"{cname}.{pname} writable={p['writable']} != {expect_w}")

    assert classes["EntityPlayer"]["parent"] == "Entity", "EntityPlayer parent must be Entity"
    print(f"  EntityPlayer parent = {classes['EntityPlayer']['parent']}")

    check_fn("EntityPlayer", "methods", "AddCacheFlags", "repentogon_modified")
    check_fn("EntityPlayer", "methods", "GetCostumeLayerMap", "repentogon_added", "table")
    check_fn("EntityPlayer", "methods", "GetHeadColor", "vanilla", "integer")
    check_fn("EntityPlayer", "methods", "AddCollectible", "repentogon_modified")
    check_fn("EntityPlayer", "methods", "GetActiveItem", "repentogon_modified", "integer")
    check_fn("EntityPlayer", "methods", "HasCollectible", "repentogon_modified", "boolean")
    check_fn("EntityPlayer", "methods", "FireTear", "vanilla")
    check_prop("EntityPlayer", "IBSCharge", "number", True)
    check_prop("EntityPlayer", "TearFlags", "BitSet128", True)

    check_prop("Entity", "Position", "Vector", True)
    check_prop("Entity", "Parent", "Entity?", True)
    check_prop("Entity", "SpawnerEntity", "Entity?", True)
    check_prop("Entity", "Type", "integer", False)
    check_prop("Entity", "Variant", "integer", True)
    check_fn("Entity", "methods", "TakeDamage", "vanilla", "boolean")
    check_fn("Entity", "methods", "SetColor", "vanilla")
    check_fn("Entity", "methods", "ToPlayer", "vanilla", "EntityPlayer?")
    check_fn("Entity", "methods", "ToSlot", "repentogon_added", "EntitySlot?")
    check_fn("Entity", "methods", "ToDelirium", "repentogon_added", "EntityDelirium?")
    assert "EntityDelirium" in classes, "Missing EntityDelirium class"
    print(f"  EntityDelirium: parent={classes['EntityDelirium']['parent']} methods={len(classes['EntityDelirium']['methods'])} props={len(classes['EntityDelirium']['properties'])}")
    check_fn("Entity", "methods", "GetData", "vanilla", "table")

    check_fn("Room", "methods", "GetGridEntity", "vanilla")
    check_fn("Room", "methods", "GetGridCollision", "vanilla")
    check_fn("Room", "methods", "GetGridPath", "vanilla")
    assert "Difficulty" not in classes["Room"]["properties"], "RoomConfigRoom leaked into Room"
    check_prop("RoomConfigRoom", "Difficulty", "integer", False)
    check_prop("RoomConfigRoom", "Doors", "integer", False)
    check_prop("RoomDescriptor", "Doors", None, False)
    check_prop("RoomConfigSet", "Size", "integer", False)
    check_prop("ColorModifier", "Brightness", "number", True)
    check_prop("BlendMode", "Equation", "integer", True)
    check_prop("FXParams", "WaterColor", None, True)
    check_fn("MusicManager", "methods", "PlayJingle", "repentogon_added")
    check_fn("MusicManager", "methods", "StopJingle", "repentogon_added")
    check_fn("Seeds", "methods", "SetStageSeed", "repentogon_added")
    check_fn("Renderer", "static_methods", "CreateImage", "repentogon_added")
    check_fn("SourceQuad", "static_methods", "NewFromBounds", "repentogon_added")
    check_fn("DestinationQuad", "static_methods", "NewFromBounds", "repentogon_added")
    assert "GetPtrHash" in data["globals"]["functions"], "Missing global GetPtrHash"
    print(f"  Global GetPtrHash{fmt_sig(data['globals']['functions']['GetPtrHash'])}")
    for lcls in ("CardConfigList", "VectorList", "EffectList", "ItemConfigList"):
        assert lcls in classes, f"Missing CppContainer list class {lcls}"
        assert "Get" in classes[lcls]["methods"], f"Missing {lcls}.Get"
        assert "Size" in classes[lcls]["properties"], f"Missing {lcls}.Size"
    print(f"  CardConfigList: Get{fmt_sig(classes['CardConfigList']['methods']['Get'])} Size={classes['CardConfigList']['properties']['Size']['type']}")

    check_fn("Game", "methods", "GetPlayer", "repentogon_modified", "EntityPlayer?")
    check_fn("Game", "methods", "GetRoom", "vanilla", "Room?")
    check_fn("Game", "methods", "GetLevel", "vanilla", "Level?")
    check_fn("Game", "methods", "GetLastDevilRoomStage", "repentogon_modified", "integer")
    check_fn("Room", "methods", "GetGridEntity", "vanilla")
    check_fn("Room", "methods", "TrySpawnSpecialQuestDoor", "repentogon_modified", "boolean")
    check_fn("Level", "methods", "GetCurrentRoomDesc", "vanilla")

    check_prop("Vector", "X", "number", True)
    check_prop("Vector", "Y", "number", True)
    check_fn("Vector", "methods", "Length", "vanilla", "number")
    check_fn("Vector", "methods", "Distance", "vanilla", "number")
    check_fn("Vector", "methods", "Rotated", "vanilla", "Vector")
    check_fn("Vector", "static_methods", "FromAngle", "repentogon_modified", "Vector")
    check_fn("Vector", "operators", "__add", "repentogon_modified", "Vector")
    check_fn("Vector", "operators", "__sub", "repentogon_modified", "Vector")
    check_fn("Vector", "operators", "__mul", "repentogon_modified", "Vector")
    check_fn("Vector", "operators", "__div", "repentogon_modified", "Vector")
    check_fn("Vector", "operators", "__unm", "vanilla", "Vector")

    check_fn("Isaac", "static_methods", "Spawn", "vanilla", "Entity?")
    check_fn("Isaac", "static_methods", "AllMarksFilled", "repentogon_added", "integer?")
    check_fn("Isaac", "static_methods", "GetRoomEntities", "repentogon_modified", "table")
    check_fn("Isaac", "static_methods", "WorldToScreen", "vanilla", "Vector")

    check_fn("ImGui", "static_methods", "AddTab", "repentogon_added")
    check_fn("ImGui", "static_methods", "AddButton", "repentogon_added")
    check_fn("ImGui", "static_methods", "PushNotification", "repentogon_added")
    check_fn("ImGui", "static_methods", "Show", "repentogon_added")
    check_fn("Console", "static_methods", "PrintError", "repentogon_added")
    check_fn("Console", "static_methods", "RegisterCommand", "repentogon_added")
    check_fn("Console", "static_methods", "GetHistory", "repentogon_added")
    check_fn("DebugRenderer", "static_methods", "Get", "repentogon_added")
    for cn in ("Minimap", "EntityConfig", "Beam", "WeightedOutcomePicker", "AnimationData", "MenuManager"):
        if cn not in classes:
            failures.append(f"Missing class {cn}")
            print(f"  [FAIL] Missing class {cn}")
        else:
            c = classes[cn]
            print(f"  {cn}: methods={len(c['methods'])} static={len(c['static_methods'])} props={len(c['properties'])} [{c['source']}]")

    # Optional read-only comparison against repentogon-docs/references/ if present
    refs_dir = root.parent / "repentogon-docs" / "references"
    for sub, label in [("docs", "REPENTOGON docs"), ("vanilla_docs", "Vanilla docs")]:
        d = refs_dir / sub
        if d.is_dir():
            doc_classes = {
                p.stem for p in d.glob("*.md")
                if p.stem[0:1].isupper() and p.stem not in ("README", "TODO", "CHANGELOG", "CONTRIBUTING")
            }
            bin_lower = {k.lower(): k for k in classes}
            matched = [dc for dc in sorted(doc_classes) if dc.lower() in bin_lower]
            missing = [dc for dc in sorted(doc_classes) if dc.lower() not in bin_lower]
            print(f"\n=== READ-ONLY DOCS COMPARISON ({label}) ===")
            print(f"  Doc class pages: {len(doc_classes)} | Found in binary: {len(matched)} | Not in binary: {len(missing)}")
            if missing:
                print(f"  Missing from binary: {missing[:30]}")

    if failures:
        print(f"\n[VERIFY FAILED] {len(failures)} failures:")
        for f in failures:
            print("  -", f)
        return 1

    print("\n[VERIFY PASSED] All spot checks and assertions passed!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
