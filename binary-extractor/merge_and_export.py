"""Merge Vanilla (isaac-ng.exe) + REPENTOGON (zhlREPENTOGON.dll + libzhl.dll) into ground-truth JSON."""
from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any


def _fmt_va(va: Any) -> Any:
    return hex(va) if isinstance(va, int) else va


def _clean_fn_entry(entry: dict, *, source_override: str | None = None) -> dict:
    out = {
        "name": entry.get("name", ""),
        "params": list(entry.get("params") or []),
        "returns": list(entry.get("returns") or ["void"]),
        "va": _fmt_va(entry.get("va")),
        "source": source_override or entry.get("source", "vanilla"),
    }
    if entry.get("member_ptr") is not None:
        out["member_ptr"] = _fmt_va(entry["member_ptr"])
    if "is_cfunction" in entry:
        out["is_cfunction"] = bool(entry["is_cfunction"])
    if "vanilla_signature" in entry:
        out["vanilla_signature"] = entry["vanilla_signature"]
    return out


def _clean_ctor(entry: dict) -> dict:
    out = {
        "params": list(entry.get("params") or []),
        "returns": list(entry.get("returns") or []),
        "va": _fmt_va(entry.get("va")),
        "source": entry.get("source", "vanilla"),
    }
    if "vanilla_signature" in entry:
        out["vanilla_signature"] = entry["vanilla_signature"]
    return out


def _clean_prop(entry: dict, *, source_override: str | None = None) -> dict:
    out = {
        "name": entry.get("name", ""),
        "type": entry.get("type", "any"),
        "readable": bool(entry.get("readable", True)),
        "writable": bool(entry.get("writable", False)),
        "getter_va": _fmt_va(entry.get("getter_va")),
        "setter_va": _fmt_va(entry.get("setter_va")),
        "source": source_override or entry.get("source", "vanilla"),
    }
    if entry.get("field_val") is not None:
        out["field_val"] = _fmt_va(entry["field_val"])
    if "vanilla_signature" in entry:
        out["vanilla_signature"] = entry["vanilla_signature"]
    return out


def _merge_fn_dict(van_map: dict[str, dict], rep_map: dict[str, dict]) -> dict[str, dict]:
    merged: dict[str, dict] = {}
    for k, v in van_map.items():
        merged[k] = _clean_fn_entry(v, source_override="vanilla")
    for k, r in rep_map.items():
        if k in merged:
            prev = merged[k]
            entry = _clean_fn_entry(r, source_override="repentogon_modified")
            entry["vanilla_signature"] = {
                "params": prev["params"],
                "returns": prev["returns"],
                "va": prev["va"],
            }
            merged[k] = entry
        else:
            merged[k] = _clean_fn_entry(r, source_override="repentogon_added")
    return {k: merged[k] for k in sorted(merged)}


def _merge_prop_dict(van_map: dict[str, dict], rep_map: dict[str, dict]) -> dict[str, dict]:
    merged: dict[str, dict] = {}
    for k, v in van_map.items():
        merged[k] = _clean_prop(v, source_override="vanilla")
    for k, r in rep_map.items():
        if k in merged:
            prev = merged[k]
            new_type = r.get("type", "any")
            if new_type in ("any", "userdata", "void") and prev["type"] not in ("any", "userdata", "void"):
                new_type = prev["type"]
            entry = {
                "name": k,
                "type": new_type,
                "readable": bool(prev["readable"] or r.get("readable", False)),
                "writable": bool(prev["writable"] or r.get("writable", False)),
                "getter_va": _fmt_va(r.get("getter_va")) or prev.get("getter_va"),
                "setter_va": _fmt_va(r.get("setter_va")) or prev.get("setter_va"),
                "source": "repentogon_modified",
                "vanilla_signature": {
                    "type": prev["type"],
                    "readable": prev["readable"],
                    "writable": prev["writable"],
                    "getter_va": prev.get("getter_va"),
                    "setter_va": prev.get("setter_va"),
                },
            }
            merged[k] = entry
        else:
            merged[k] = _clean_prop(r, source_override="repentogon_added")
    return {k: merged[k] for k in sorted(merged)}


def merge_apis(libzhl_meta: dict, vanilla: dict, repentogon: dict) -> dict:
    """Produce the merged ground-truth API dictionary."""
    merged_classes: dict[str, dict] = {}

    van_classes = vanilla["classes"]
    rep_classes = repentogon["classes"]

    for cname, vcls in van_classes.items():
        merged_classes[cname] = {
            "name": cname,
            "metatable": cname,
            "parent": vcls.get("parent"),
            "source": "vanilla",
            "is_global_namespace": bool(vcls.get("is_global_namespace", False)),
            "constructors": [_clean_ctor(c) for c in vcls.get("constructors", [])],
            "methods": _merge_fn_dict(vcls.get("methods", {}), {}),
            "static_methods": _merge_fn_dict(vcls.get("static_methods", {}), {}),
            "properties": _merge_prop_dict(vcls.get("properties", {}), {}),
            "operators": _merge_fn_dict(vcls.get("operators", {}), {}),
            "constants": copy.deepcopy(vcls.get("constants", {})),
        }

    for cname, rcls in rep_classes.items():
        if cname in merged_classes:
            base = merged_classes[cname]
            has_changes = bool(
                rcls.get("constructors")
                or rcls.get("methods")
                or rcls.get("static_methods")
                or rcls.get("properties")
                or rcls.get("operators")
                or rcls.get("constants")
            )
            if has_changes:
                base["source"] = "repentogon_modified"
            if rcls.get("metatable"):
                base["metatable"] = rcls["metatable"]
            if rcls.get("is_global_namespace") and not base["is_global_namespace"]:
                base["is_global_namespace"] = True

            # Constructors: REPENTOGON adds or overrides
            if rcls.get("constructors"):
                rep_ctors = [_clean_ctor({**c, "source": "repentogon_added"}) for c in rcls["constructors"]]
                if base["constructors"]:
                    for rc in rep_ctors:
                        rc["source"] = "repentogon_modified"
                        rc["vanilla_signature"] = base["constructors"][0]
                    base["constructors"] = rep_ctors
                else:
                    base["constructors"] = rep_ctors

            base["methods"] = _merge_fn_dict(
                van_classes[cname].get("methods", {}),
                rcls.get("methods", {}),
            )
            base["static_methods"] = _merge_fn_dict(
                van_classes[cname].get("static_methods", {}),
                rcls.get("static_methods", {}),
            )
            base["properties"] = _merge_prop_dict(
                van_classes[cname].get("properties", {}),
                rcls.get("properties", {}),
            )
            base["operators"] = _merge_fn_dict(
                van_classes[cname].get("operators", {}),
                rcls.get("operators", {}),
            )
            for ck, cv in rcls.get("constants", {}).items():
                base["constants"][ck] = {**cv, "source": "repentogon_added"}
            base["constants"] = {k: base["constants"][k] for k in sorted(base["constants"])}
        else:
            merged_classes[cname] = {
                "name": cname,
                "metatable": rcls.get("metatable") or cname,
                "parent": rcls.get("parent"),
                "source": "repentogon_added",
                "is_global_namespace": bool(rcls.get("is_global_namespace", False)),
                "constructors": [_clean_ctor({**c, "source": "repentogon_added"}) for c in rcls.get("constructors", [])],
                "methods": _merge_fn_dict({}, rcls.get("methods", {})),
                "static_methods": _merge_fn_dict({}, rcls.get("static_methods", {})),
                "properties": _merge_prop_dict({}, rcls.get("properties", {})),
                "operators": _merge_fn_dict({}, rcls.get("operators", {})),
                "constants": {k: {**v, "source": "repentogon_added"} for k, v in sorted(rcls.get("constants", {}).items())},
            }

    merged_classes = {k: merged_classes[k] for k in sorted(merged_classes)}

    # Merge globals
    merged_global_fns = _merge_fn_dict(
        vanilla.get("globals", {}),
        repentogon.get("globals_functions", {}),
    )
    merged_global_consts = {
        k: {**v, "source": "repentogon_added"}
        for k, v in sorted(repentogon.get("globals_constants", {}).items())
    }

    # Compute summary stats
    total_methods = sum(len(c["methods"]) for c in merged_classes.values())
    total_static = sum(len(c["static_methods"]) for c in merged_classes.values())
    total_props = sum(len(c["properties"]) for c in merged_classes.values())
    total_ops = sum(len(c["operators"]) for c in merged_classes.values())
    total_ctors = sum(len(c["constructors"]) for c in merged_classes.values())
    total_consts = sum(len(c["constants"]) for c in merged_classes.values())

    modified_methods = sum(
        1 for c in merged_classes.values()
        for m in list(c["methods"].values()) + list(c["static_methods"].values())
        if m["source"] == "repentogon_modified"
    )
    added_methods = sum(
        1 for c in merged_classes.values()
        for m in list(c["methods"].values()) + list(c["static_methods"].values())
        if m["source"] == "repentogon_added"
    )

    build_meta = libzhl_meta["build_meta"]
    return {
        "meta": {
            "game_exe": "isaac-ng.exe",
            "game_pdb": build_meta["isaac_pdb"],
            "game_timestamp": build_meta["isaac_timestamp"],
            "repentogon_dll": "zhlREPENTOGON.dll",
            "repentogon_version": build_meta["repentogon_version"],
            "libzhl_dll": "libzhl.dll",
            "lua_dll": "Lua5.3.3r.dll",
            "zhl_loader_lua_imports": build_meta["zhl_loader_lua_imports"],
            "notes_on_lua_script_enums": (
                "Enums and ModCallbacks tables live in external Lua script files (enums.lua / enums_ex.lua) "
                "loaded at runtime rather than compiled into isaac-ng.exe or zhlREPENTOGON.dll."
            ),
            "stats": {
                "classes_total": len(merged_classes),
                "classes_vanilla_only": sum(1 for c in merged_classes.values() if c["source"] == "vanilla"),
                "classes_repentogon_modified": sum(1 for c in merged_classes.values() if c["source"] == "repentogon_modified"),
                "classes_repentogon_added": sum(1 for c in merged_classes.values() if c["source"] == "repentogon_added"),
                "constructors": total_ctors,
                "methods": total_methods,
                "static_methods": total_static,
                "methods_repentogon_modified": modified_methods,
                "methods_repentogon_added": added_methods,
                "properties": total_props,
                "operators": total_ops,
                "class_constants": total_consts,
                "global_functions": len(merged_global_fns),
                "global_constants": len(merged_global_consts),
            },
        },
        "classes": merged_classes,
        "globals": {
            "functions": merged_global_fns,
            "constants": merged_global_consts,
        },
        "enums": {},
        "callbacks_in_binary": repentogon.get("callbacks_in_binary", []),
        "diagnostics": {
            "vanilla_register_funcs": vanilla.get("register_funcs", []),
            "vanilla_class_keys_count": len(vanilla.get("class_key_map", {})),
            "vanilla_unresolved_builders": vanilla.get("unresolved_builders", []),
            "repentogon_metatable_exports_count": len(libzhl_meta.get("metatable_exports", {})),
            "repentogon_metatables_enum_count": len(libzhl_meta.get("metatables_enum", {})),
            "repentogon_unresolved_sites": repentogon.get("unresolved_sites", []),
        },
    }


def write_merged_json(data: dict, out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
