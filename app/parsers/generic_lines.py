"""Fallback parser: record the output file as an artifact with a line count.
Used for tools we don't structure yet (gau, ffuf raw, etc.)."""


def parse(*, output_path=None, text=None, ctx=None):
    if not output_path:
        return []
    try:
        with open(output_path, encoding="utf-8", errors="ignore") as f:
            n = sum(1 for _ in f)
    except FileNotFoundError:
        return []
    return [{"type": "artifact", "path": output_path, "kind": "output", "lines": n}]
