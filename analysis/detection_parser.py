#!/usr/bin/env python3
"""Parse Falco or Tetragon JSON lines into normalized detection records (protocol §11.3).

Usage::

    analysis/detection_parser.py --tool falco --input falco.jsonl --out detections.jsonl
    analysis/detection_parser.py --tool tetragon --input tetragon.jsonl --out detections.jsonl

Output is JSONL with the draft ``detections.jsonl`` fields::

    tool, rule_or_policy, event_ts_ns, nonce, in_scope

Nonce matching against the generator emission log and computation of latency,
loss, and false positives is implemented in ``bench/detections.py`` and will be
wired into the collection step by the P2.2 runner. The exact field mapping is
frozen with this parser in pre-registration v1.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from bench.detections import (  # noqa: E402
    DEFAULT_FALCO_RULE,
    DEFAULT_SCOPE_BINARY,
    load_tool_records,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Parse tool JSON lines into normalized detection records")
    parser.add_argument("--tool", choices=("falco", "tetragon"), required=True)
    parser.add_argument("--input", required=True, help="raw tool output (JSON lines)")
    parser.add_argument("--out", required=True, help="output JSONL path")
    parser.add_argument("--falco-rule", default=DEFAULT_FALCO_RULE)
    parser.add_argument("--tetragon-binary", default=DEFAULT_SCOPE_BINARY)
    args = parser.parse_args(argv)

    records = load_tool_records(
        args.input,
        tool=args.tool,
        scope_rule=args.falco_rule,
        scope_binary=args.tetragon_binary,
    )
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            handle.write(
                json.dumps(
                    {
                        "tool": record.tool,
                        "rule_or_policy": record.rule_or_policy,
                        "event_ts_ns": record.timestamp_ns,
                        "nonce": record.nonce,
                        "in_scope": record.in_scope,
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )
    print(f"parsed {len(records)} records -> {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
