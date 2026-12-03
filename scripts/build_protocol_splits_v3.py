"""Build data_v3/manifests/protocol_splits_v3.csv (benign uniform cohort, SEED=42)
matching data_v3/manifests/protocol_splits_v3_schema.json.

Malware rows remain 0 until raw malware retrieval and uniform extraction run.
"""

from __future__ import annotations

import json
from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
MANIFESTS = ROOT / "data_v3" / "manifests"


def main() -> int:
    schema = json.loads((MANIFESTS / "protocol_splits_v3_schema.json").read_text(encoding="utf-8"))
    cols = schema["columns"]

    sp2 = pd.read_csv(MANIFESTS / "protocol_splits_v2.csv")
    sp2["sha256"] = sp2["sha256"].astype(str).str.lower()
    tc = pd.read_csv(MANIFESTS / "benign_v3_toolchain_tags.csv")
    tc["sha256"] = tc["sha256"].astype(str).str.lower()
    ext = pd.read_csv(MANIFESTS / "extraction_v3_uniform_benign.csv")
    ext["sha256"] = ext["sha256"].astype(str).str.lower()

    df = (
        ext.merge(sp2, on="sha256", how="inner")
        .merge(
            tc[["sha256", "is_dll", "toolchain_tag", "has_rich_header", "linker_ver"]],
            on="sha256",
            how="left",
        )
    )
    assert len(df) == len(ext), f"Merge mismatch: {len(df)} vs {len(ext)}"
    assert not df["is_dll"].any(), "DLL rows must be excluded upfront in protocol_splits_v3"

    df = df.rename(columns={"status": "extraction_status"})
    df["v3_cohort"] = "benign_uniform_2026-12-03"
    df = df[cols].copy()

    out_csv = MANIFESTS / "protocol_splits_v3.csv"
    df.to_csv(out_csv, index=False)

    print(f"Wrote {len(df)} rows -> {out_csv}")
    print("Splits:", df["split"].value_counts().to_dict())
    print("Statuses:", df["extraction_status"].value_counts().to_dict())
    print("Rich header:", df["has_rich_header"].value_counts(dropna=False).to_dict())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
