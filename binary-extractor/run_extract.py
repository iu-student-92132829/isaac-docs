"""CLI entry point for binary reverse-engineering extraction of Isaac + REPENTOGON Lua API."""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from extract_libzhl import extract_libzhl_metadata
from extract_repentogon import extract_repentogon_api
from extract_vanilla import extract_vanilla_api
from merge_and_export import merge_apis, write_merged_json


def main() -> int:
    root = Path(__file__).resolve().parent
    default_dlls = root.parent / "game-dlls"
    default_out = root / "output" / "isaac_repentogon_api.json"

    ap = argparse.ArgumentParser(description="Extract ground-truth Isaac + REPENTOGON Lua API from game binaries.")
    ap.add_argument("--game-dlls", type=Path, default=default_dlls, help="Path to game-dlls directory")
    ap.add_argument("--out", type=Path, default=default_out, help="Output JSON file path")
    args = ap.parse_args()

    t0 = time.perf_counter()
    print(f"[1/4] Extracting libzhl metadata from {args.game_dlls} ...")
    libzhl_meta = extract_libzhl_metadata(args.game_dlls)
    print(f"      REPENTOGON {libzhl_meta['build_meta']['repentogon_version']} | "
          f"Metatables enum: {len(libzhl_meta['metatables_enum'])} | "
          f"MT exports: {len(libzhl_meta['metatable_exports'])}")

    print("[2/4] Extracting vanilla LuaBridge API from isaac-ng.exe ...")
    vanilla = extract_vanilla_api(args.game_dlls)
    print(f"      Vanilla classes: {len(vanilla['classes'])} | globals: {len(vanilla['globals'])} | "
          f"unresolved builders: {len(vanilla['unresolved_builders'])}")

    print("[3/4] Extracting REPENTOGON API from zhlREPENTOGON.dll ...")
    repentogon = extract_repentogon_api(args.game_dlls, libzhl_meta)
    print(f"      REPENTOGON touched/added classes: {len(repentogon['classes'])} | "
          f"globals: {len(repentogon['globals_functions'])} | "
          f"unresolved sites: {len(repentogon['unresolved_sites'])}")

    print("[4/4] Merging & writing ground-truth JSON ...")
    merged = merge_apis(libzhl_meta, vanilla, repentogon)
    write_merged_json(merged, args.out)
    dt = time.perf_counter() - t0
    st = merged["meta"]["stats"]
    print(f"[OK] Wrote {args.out} in {dt:.2f}s")
    print(f"     Classes={st['classes_total']} (van={st['classes_vanilla_only']}, "
          f"mod={st['classes_repentogon_modified']}, add={st['classes_repentogon_added']}) | "
          f"Methods={st['methods']} Static={st['static_methods']} Props={st['properties']} "
          f"Ctors={st['constructors']} Ops={st['operators']} Globals={st['global_functions']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
