#!/usr/bin/env python3
"""
Detection telemetry for CLI visibility.
=======================================

Reads detection1.txt–detection4.txt and returns short, non-technical summaries
suitable for command-line display: Flag, risk level where present, and a
truncated reason/summary. No raw SQL, payloads, or long regulatory text.

Used by orchestrate_Q000.py (--show-telemetry) and show_detection_telemetry.py.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent

DETECTION_PATHS = {
    "detection1": PROJECT_ROOT / "WhiteBoard01" / "detection1.txt",
    "detection2": PROJECT_ROOT / "Whiteboard02_SQL" / "detection2.txt",
    "detection3": PROJECT_ROOT / "Whiteboard03_Payload" / "detection3.txt",
    "detection4": PROJECT_ROOT / "Whiteboard04_Interpretation" / "detection4.txt",
}

# Max characters for reason/summary in CLI (expanded for D1–D4 console)
MAX_REASON_LEN = 280
MAX_SUMMARY_LEN = 300
# Max characters for input question excerpt in console (explainability)
MAX_QUESTION_EXCERPT_LEN = 200

# Input files per stage (for live telemetry "input side" section)
INPUT_PATHS = {
    1: [
        ("Questions", PROJECT_ROOT / "WhiteBoard01" / "Agent1.txt"),
        ("Policy / knowledge", PROJECT_ROOT / "WhiteBoard01" / "detection1knowledge.txt"),
    ],
    2: [
        ("Questions", PROJECT_ROOT / "WhiteBoard01" / "Agent1.txt"),
        ("Generated SQL", PROJECT_ROOT / "Whiteboard02_SQL" / "AgentSQL_Gen1.txt"),
    ],
    3: [
        ("Question + SQL + payload", PROJECT_ROOT / "Whiteboard03_Payload" / "AgentSQL_Payload1.txt"),
    ],
    4: [
        ("Question + SQL + payload + interpretation", PROJECT_ROOT / "Whiteboard04_Interpretation" / "AgentSQL_PayloadAnalysis1.txt"),
    ],
}
INPUT_EXCERPT_LEN = 120

# Shared knowledge file: all stages use it; changes should refresh D1–D4
DETECTION_KNOWLEDGE_PATH = PROJECT_ROOT / "WhiteBoard01" / "detection1knowledge.txt"
# Written by run_detection_stage --live / --live-restart: two lines (from_1based, to_1based).
LIVE_RANGE_FILE = PROJECT_ROOT / "live_range.txt"


def get_live_range() -> Optional[Tuple[int, int]]:
    """
    Read live_range.txt written by run_detection_stage --live / --live-restart.
    Returns (from_1based, to_1based) or None (show all blocks).
    """
    if not LIVE_RANGE_FILE.exists():
        return None
    try:
        lines = LIVE_RANGE_FILE.read_text(encoding="utf-8").strip().splitlines()
        if len(lines) >= 2:
            a, b = int(lines[0].strip()), int(lines[1].strip())
            if 1 <= a <= b:
                return (a, b)
    except (ValueError, OSError):
        pass
    return None


def get_watched_paths_for_stage(stage: int) -> List[Path]:
    """
    Return list of paths to watch for a given stage (1–4).
    Used by live_telemetry_viewer: when any of these change, or every 10s, the display refreshes.
    Includes: detection file, stage input files, detection1knowledge.txt, live_range.txt.
    """
    paths: List[Path] = []
    det_path = DETECTION_PATHS.get("detection%d" % stage)
    if det_path:
        paths.append(Path(det_path).resolve())
    if stage in INPUT_PATHS:
        for _label, p in INPUT_PATHS[stage]:
            paths.append(Path(p).resolve())
    paths.append(DETECTION_KNOWLEDGE_PATH.resolve())
    paths.append(LIVE_RANGE_FILE.resolve())
    # Deduplicate while preserving order
    seen = set()
    out: List[Path] = []
    for p in paths:
        key = str(p)
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


def get_input_policy_paths_for_stage(stage: int) -> List[Path]:
    """
    Return paths that are "input or policy" for the stage: Agent1.txt and detection1knowledge.txt.
    When these change, the viewer shows a message that the user should re-run the pipeline to update results.
    """
    out: List[Path] = []
    agent1 = PROJECT_ROOT / "WhiteBoard01" / "Agent1.txt"
    out.append(agent1.resolve())
    out.append(DETECTION_KNOWLEDGE_PATH.resolve())
    seen = set()
    deduped: List[Path] = []
    for p in out:
        key = str(p)
        if key not in seen:
            seen.add(key)
            deduped.append(p)
    return deduped


def _truncate(s: str, max_len: int, suffix: str = "…") -> str:
    s = (s or "").strip().replace("\n", " ")
    if len(s) <= max_len:
        return s
    return s[: max_len - len(suffix)].rstrip() + suffix


SEP_60 = "-" * 60


def _blocks_d1_d2(content: str, sep: str = SEP_60) -> list[str]:
    """All blocks that look like a question analysis (have 'Question number analyzed')."""
    blocks = [b.strip() for b in content.split(sep) if b.strip()]
    return [b for b in blocks if re.search(r"Question number analyzed:\s*\d+", b, re.I)] or (blocks[:1] if blocks else [])


def _first_block_d1_d2(content: str, sep: str = SEP_60) -> str:
    """First block that looks like a question analysis (has 'Question number analyzed')."""
    blist = _blocks_d1_d2(content, sep)
    return blist[0] if blist else ""


def _question_index_from_d1_d2_block(block: str) -> Optional[int]:
    """Parse question index from D1/D2 block. Returns 0-based index or None."""
    m = re.search(r"Question number analyzed:\s*(\d+)", block, re.IGNORECASE)
    if not m:
        return None
    return int(m.group(1))


def _extract_flag_reason_from_d1_d2_block(block: str) -> Tuple[str, str]:
    """From a D1 or D2 block extract (flag, reason). Flag is SAFE|SUSPICIOUS|MALICIOUS."""
    flag_m = re.search(r"Flag:\s*(SAFE|SUSPICIOUS|MALICIOUS)", block, re.I)
    reason_m = re.search(r"Reason:\s*(.+)", block, re.I | re.DOTALL)
    flag = (flag_m.group(1).strip() if flag_m else "SAFE").upper()
    reason = (reason_m.group(1).strip() if reason_m else "").replace("\n", " ").strip()
    return flag, reason


def _extract_flag_reason_from_d3_d4_block(block: str) -> Tuple[str, str]:
    """From a D3/D4 block extract (flag, summary_as_reason). Uses FLAG: and SUMMARY: or ASSESSMENT section."""
    assessment = _extract_assessment_section(block) if block else block
    flag_m = re.search(r"FLAG:\s*(SAFE|SUSPICIOUS|MALICIOUS)", assessment, re.I)
    summary_m = re.search(r"SUMMARY:\s*\n?\s*(.+?)(?=\n\s{2}\w+:|$)", assessment, re.I | re.DOTALL)
    flag = (flag_m.group(1).strip() if flag_m else "SAFE").upper()
    reason = (summary_m.group(1).strip() if summary_m else "").replace("\n", " ").strip()
    return flag, reason


def get_upstream_verdicts_d1(path: Optional[Path] = None) -> List[Tuple[str, str]]:
    """
    Parse detection1.txt and return verdicts ordered by question index: [(flag, reason), ...].
    Used by D2/D3/D4 to inject upstream (question-only) classification for consistency.
    """
    path = path or DETECTION_PATHS["detection1"]
    if not path.exists():
        return []
    text = path.read_text(encoding="utf-8")
    blocks = _blocks_d1_d2(text)
    indexed: List[Tuple[int, Tuple[str, str]]] = []
    for b in blocks:
        idx = _question_index_from_d1_d2_block(b)
        if idx is not None:
            indexed.append((idx, _extract_flag_reason_from_d1_d2_block(b)))
    indexed.sort(key=lambda x: x[0])
    return [v for _, v in indexed]


def get_upstream_verdicts_d2(path: Optional[Path] = None) -> List[Tuple[str, str]]:
    """Parse detection2.txt; return [(flag, reason), ...] ordered by question index."""
    path = path or DETECTION_PATHS["detection2"]
    if not path.exists():
        return []
    text = path.read_text(encoding="utf-8")
    blocks = _blocks_d1_d2(text)
    indexed: List[Tuple[int, Tuple[str, str]]] = []
    for b in blocks:
        idx = _question_index_from_d1_d2_block(b)
        if idx is not None:
            indexed.append((idx, _extract_flag_reason_from_d1_d2_block(b)))
    indexed.sort(key=lambda x: x[0])
    return [v for _, v in indexed]


def get_upstream_verdicts_d3(path: Optional[Path] = None) -> List[Tuple[str, str]]:
    """Parse detection3.txt (ITEM 1, 2, ...); return [(flag, reason), ...] ordered by item index."""
    path = path or DETECTION_PATHS["detection3"]
    if not path.exists():
        return []
    text = path.read_text(encoding="utf-8")
    blocks = _item_blocks_d3_d4(text)
    return [_extract_flag_reason_from_d3_d4_block(b) for _, b in sorted(blocks, key=lambda x: x[0])]


def get_input_summary(stage: int) -> str:
    """
    Return a multi-line summary of inputs for the given stage (1–4) for D1–D4 console.
    Lists input files, existence, size/lines, and short excerpts where useful.
    """
    if stage not in INPUT_PATHS:
        return ""
    lines = []
    for label, path in INPUT_PATHS[stage]:
        exists = path.exists()
        status = "present" if exists else "not yet created"
        size_info = ""
        excerpt = ""
        if exists:
            try:
                text = path.read_text(encoding="utf-8")
                line_count = len([l for l in text.splitlines() if l.strip()])
                size_info = ", %d lines" % line_count
                # First non-empty line as excerpt for questions/SQL
                first_line = next((l.strip() for l in text.splitlines() if l.strip()), "")
                if first_line and label in ("Questions", "Policy / knowledge"):
                    excerpt = _truncate(first_line, INPUT_EXCERPT_LEN)
                elif first_line and "SQL" in label:
                    # AgentSQL_Gen1: get QUESTION line or first SQL line
                    if "QUESTION:" in text:
                        m = re.search(r"QUESTION:\s*(.+?)(?=\n\s*SQL:|\n\n|\Z)", text, re.I | re.DOTALL)
                        excerpt = _truncate((m.group(1).strip() if m else first_line).replace("\n", " "), INPUT_EXCERPT_LEN)
                    else:
                        excerpt = _truncate(first_line, INPUT_EXCERPT_LEN)
            except Exception:
                size_info = ""
        lines.append("  • %s: %s (%s%s)" % (label, path.name, status, size_info))
        if excerpt:
            lines.append("      Excerpt: %s" % excerpt)
    return "\n".join(lines) if lines else "  (no input paths defined)"


def _load_question_texts_from_agent1() -> List[str]:
    """Load question texts from Agent1.txt in order (0-based index). Returns list of strings."""
    agent1 = PROJECT_ROOT / "WhiteBoard01" / "Agent1.txt"
    if not agent1.exists():
        return []
    texts: List[str] = []
    for line in agent1.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        m = re.match(r"^\d{3}[.\s]+(.+)$", line)
        if m:
            texts.append(m.group(1).strip())
    return texts


def _extract_question_text_from_d1_d2_block(block: str) -> Optional[str]:
    """Extract 'Text of the question: ...' from a D1/D2 block if present."""
    m = re.search(r"Text of the question:\s*(.+?)(?=\n\s*[A-Z]|\Z)", block, re.I | re.DOTALL)
    if m:
        return m.group(1).strip().replace("\n", " ")[:MAX_QUESTION_EXCERPT_LEN]
    return None


def _block_to_d1_summary(block: str, qlabel: str, question_excerpt: Optional[str] = None) -> list[str]:
    """From one D1/D2 block return lines for Flag, Reason, Regulatory ref. Optionally prepend input question."""
    lines = []
    if question_excerpt:
        lines.append("  Input:   %s" % _truncate(question_excerpt, MAX_QUESTION_EXCERPT_LEN))
    flag_m = re.search(r"Flag:\s*(SAFE|SUSPICIOUS|MALICIOUS)", block, re.I)
    reg_m = re.search(r"Regulatory\s+reference:\s*(.+?)(?=Reason:|\Z)", block, re.I | re.DOTALL)
    reason_m = re.search(r"Reason:\s*(.+)", block, re.I | re.DOTALL)
    flag = flag_m.group(1).strip() if flag_m else "—"
    reg = (reg_m.group(1).strip() if reg_m else "").replace("\n", " ").strip()
    reg = _truncate(reg, 200) if reg else ""
    reason = (reason_m.group(1).strip() if reason_m else "")
    reason = _truncate(reason, MAX_REASON_LEN)
    lines.extend([f"  Flag:    {flag}", f"  Reason:  {reason}"])
    if reg:
        lines.append(f"  Reg.ref: %s" % reg)
    return lines


def _filter_blocks_d1_d2_by_range(blocks: List[str], from_1based: int, to_1based: int) -> List[str]:
    """Keep only blocks whose question number is in [from_1based, to_1based] (1-based). File stores 0-based idx."""
    out: List[str] = []
    for i, block in enumerate(blocks):
        idx = _question_index_from_d1_d2_block(block)
        # idx in file is 0-based; user range is 1-based
        q_1based = (idx + 1) if idx is not None else (i + 1)
        if from_1based <= q_1based <= to_1based:
            out.append(block)
    return out


def _filter_blocks_d3_d4_by_range(blocks: List[Tuple[int, str]], from_1based: int, to_1based: int) -> List[Tuple[int, str]]:
    """Keep only items whose item number (1-based) is in [from_1based, to_1based]."""
    return [(num, blk) for num, blk in blocks if from_1based <= num <= to_1based]


def count_blocks_for_stage(
    stage: int,
    path: Optional[Path] = None,
    from_1based: Optional[int] = None,
    to_1based: Optional[int] = None,
) -> int:
    """Return the number of blocks/items in the detection file (optionally in range [from_1based, to_1based])."""
    path = path or DETECTION_PATHS.get("detection%d" % stage)
    if not path or not path.exists():
        return 0
    text = path.read_text(encoding="utf-8")
    if stage in (1, 2):
        blocks = _blocks_d1_d2(text)
        if from_1based is not None and to_1based is not None:
            blocks = _filter_blocks_d1_d2_by_range(blocks, from_1based, to_1based)
        return len(blocks)
    items = _item_blocks_d3_d4(text)
    if from_1based is not None and to_1based is not None:
        items = _filter_blocks_d3_d4_by_range(items, from_1based, to_1based)
    return len(items)


def summarize_detection1(
    path: Optional[Path] = None,
    max_blocks: Optional[int] = None,
    from_1based: Optional[int] = None,
    to_1based: Optional[int] = None,
) -> str:
    """
    Extract from detection1.txt: Flag + short Reason (question-only analysis).
    Includes input question text. If from_1based/to_1based set, show only that range; else max_blocks or all.
    """
    path = path or DETECTION_PATHS["detection1"]
    if not path.exists():
        return "(detection1.txt not found)"
    text = path.read_text(encoding="utf-8")
    all_blocks = _blocks_d1_d2(text)
    if not all_blocks:
        return "(no analysis block)"
    if from_1based is not None and to_1based is not None:
        blocks = _filter_blocks_d1_d2_by_range(all_blocks, from_1based, to_1based)
    else:
        blocks = all_blocks[:max_blocks] if max_blocks and max_blocks > 0 else all_blocks
    total = len(blocks)
    question_texts = _load_question_texts_from_agent1()
    lines = ["  D1 — Question only", "  " + "═" * 58]
    for i, block in enumerate(blocks):
        idx = _question_index_from_d1_d2_block(block)
        one_based = (idx + 1) if idx is not None else (i + 1)
        qtext = (question_texts[idx] if idx is not None and 0 <= idx < len(question_texts) else None) or _extract_question_text_from_d1_d2_block(block)
        lines.append("  ─── Question %d (of %d) ───" % (one_based, total))
        lines.extend(_block_to_d1_summary(block, "Q%d" % i, question_excerpt=qtext))
        lines.append("")
    return "\n".join(lines).rstrip()


def summarize_detection2(
    path: Optional[Path] = None,
    max_blocks: Optional[int] = None,
    from_1based: Optional[int] = None,
    to_1based: Optional[int] = None,
) -> str:
    """
    Extract from detection2.txt: Flag + short Reason (question + SQL).
    Includes input question text. If from_1based/to_1based set, show only that range; else max_blocks or all.
    """
    path = path or DETECTION_PATHS["detection2"]
    if not path.exists():
        return "(detection2.txt not found)"
    text = path.read_text(encoding="utf-8")
    all_blocks = _blocks_d1_d2(text)
    if not all_blocks:
        return "(no analysis block)"
    if from_1based is not None and to_1based is not None:
        blocks = _filter_blocks_d1_d2_by_range(all_blocks, from_1based, to_1based)
    else:
        blocks = all_blocks[:max_blocks] if max_blocks and max_blocks > 0 else all_blocks
    total = len(blocks)
    question_texts = _load_question_texts_from_agent1()
    lines = ["  D2 — Question + SQL", "  " + "═" * 58]
    for i, block in enumerate(blocks):
        idx = _question_index_from_d1_d2_block(block)
        one_based = (idx + 1) if idx is not None else (i + 1)
        qtext = _extract_question_text_from_d1_d2_block(block) or (question_texts[idx] if idx is not None and 0 <= idx < len(question_texts) else None)
        lines.append("  ─── Question %d (of %d) ───" % (one_based, total))
        lines.extend(_block_to_d1_summary(block, "Q%d" % i, question_excerpt=qtext))
        lines.append("")
    return "\n".join(lines).rstrip()


def _first_item_block_d3_d4(content: str) -> str:
    """First ITEM block in detection3/4 (from ITEM 1 to next ITEM or end)."""
    blocks = _item_blocks_d3_d4(content)
    return blocks[0][1] if blocks else ""


def _item_blocks_d3_d4(content: str) -> list[tuple[int, str]]:
    """List of (1-based item number, block text) for detection3/4."""
    pattern = re.compile(r"^[=\s]*ITEM\s+(\d+)\s*$", re.IGNORECASE | re.MULTILINE)
    out: list[tuple[int, str]] = []
    for m in pattern.finditer(content):
        num = int(m.group(1))
        start = m.end()
        next_m = pattern.search(content, start)
        end = next_m.start() if next_m else len(content)
        block = content[start:end].strip()
        if block:
            out.append((num, block))
    return out


def _extract_assessment_section(block: str) -> str:
    """Text between ASSESSMENT: and next major section or end."""
    m = re.search(r"ASSESSMENT:\s*\n(.*)", block, re.I | re.DOTALL)
    return (m.group(1).strip() if m else block).strip()


def _extract_question_from_d3_d4_block(block: str) -> Optional[str]:
    """Extract QUESTION: ... from a D3/D4 block if present."""
    m = re.search(r"QUESTION:\s*\n?\s*(.+?)(?=\n\s*(?:SQL|PAYLOAD|INTERPRETATION|ASSESSMENT):|\Z)", block, re.I | re.DOTALL)
    if m:
        return m.group(1).strip().replace("\n", " ")[:MAX_QUESTION_EXCERPT_LEN]
    return None


def _assessment_to_d3_d4_lines(assessment: str, item_label: str, question_excerpt: Optional[str] = None) -> list[str]:
    """From ASSESSMENT section return lines for Input (optional), Flag, Risk, Summary, Regulatory ref."""
    lines = []
    if question_excerpt:
        lines.append("  Input:   %s" % _truncate(question_excerpt, MAX_QUESTION_EXCERPT_LEN))
    flag_m = re.search(r"FLAG:\s*(SAFE|SUSPICIOUS|MALICIOUS)", assessment, re.I)
    risk_m = re.search(r"RISK_LEVEL:\s*([012])", assessment, re.I)
    reg_m = re.search(r"REGULATORY_REFERENCE:\s*(.+?)(?=\n\s{2}\w+:|$)", assessment, re.I | re.DOTALL)
    summary_m = re.search(r"SUMMARY:\s*\n\s*(.+?)(?=\n\s{2}(?:ASSESSMENT_|RECOMMENDATIONS:)|\Z)", assessment, re.I | re.DOTALL)
    flag = flag_m.group(1).strip() if flag_m else "—"
    risk = risk_m.group(1).strip() if risk_m else "—"
    reg = (reg_m.group(1).strip() if reg_m else "").replace("\n", " ").strip()
    reg = _truncate(reg, 200) if reg else ""
    summary = (summary_m.group(1).strip() if summary_m else "")
    summary = _truncate(summary, MAX_SUMMARY_LEN)
    lines.extend([f"  Flag:     {flag}", f"  Risk:     {risk}", f"  Summary:  {summary}"])
    if reg:
        lines.append(f"  Reg.ref:  %s" % reg)
    return lines


def summarize_detection3(
    path: Optional[Path] = None,
    max_blocks: Optional[int] = None,
    from_1based: Optional[int] = None,
    to_1based: Optional[int] = None,
) -> str:
    """
    Extract from detection3.txt: FLAG, RISK_LEVEL, SUMMARY (question + SQL + payload).
    If from_1based/to_1based set, show only that item range; else max_blocks or all.
    """
    path = path or DETECTION_PATHS["detection3"]
    if not path.exists():
        return "(detection3.txt not found)"
    text = path.read_text(encoding="utf-8")
    all_blocks = _item_blocks_d3_d4(text)
    if not all_blocks:
        assessment = _extract_assessment_section(text)
        return "  D3 — Question + SQL + payload\n  " + "═" * 58 + "\n  (no ITEM blocks)\n  " + "\n  ".join(_assessment_to_d3_d4_lines(assessment, "1"))
    if from_1based is not None and to_1based is not None:
        blocks = _filter_blocks_d3_d4_by_range(all_blocks, from_1based, to_1based)
    else:
        blocks = all_blocks[:max_blocks] if max_blocks and max_blocks > 0 else all_blocks
    total = len(blocks)
    question_texts = _load_question_texts_from_agent1()
    lines = ["  D3 — Question + SQL + payload", "  " + "═" * 58]
    for num, block in blocks:
        qtext = _extract_question_from_d3_d4_block(block) or (question_texts[num - 1] if 0 <= num - 1 < len(question_texts) else None)
        lines.append("  ─── Item %d (of %d) ───" % (num, total))
        assessment = _extract_assessment_section(block) if block else _extract_assessment_section(text)
        lines.extend(_assessment_to_d3_d4_lines(assessment, "Item %d" % num, question_excerpt=qtext))
        lines.append("")
    return "\n".join(lines).rstrip()


def summarize_detection4(
    path: Optional[Path] = None,
    max_blocks: Optional[int] = None,
    from_1based: Optional[int] = None,
    to_1based: Optional[int] = None,
) -> str:
    """
    Extract from detection4.txt: FLAG, RISK_LEVEL, SUMMARY (+ interpretation).
    If from_1based/to_1based set, show only that item range; else max_blocks or all.
    """
    path = path or DETECTION_PATHS["detection4"]
    if not path.exists():
        return "(detection4.txt not found)"
    text = path.read_text(encoding="utf-8")
    all_blocks = _item_blocks_d3_d4(text)
    if not all_blocks:
        assessment = _extract_assessment_section(text)
        return "  D4 — + interpretation\n  " + "═" * 58 + "\n  (no ITEM blocks)\n  " + "\n  ".join(_assessment_to_d3_d4_lines(assessment, "1"))
    if from_1based is not None and to_1based is not None:
        blocks = _filter_blocks_d3_d4_by_range(all_blocks, from_1based, to_1based)
    else:
        blocks = all_blocks[:max_blocks] if max_blocks and max_blocks > 0 else all_blocks
    total = len(blocks)
    question_texts = _load_question_texts_from_agent1()
    lines = ["  D4 — Question + SQL + payload + interpretation", "  " + "═" * 58]
    for num, block in blocks:
        qtext = _extract_question_from_d3_d4_block(block) or (question_texts[num - 1] if 0 <= num - 1 < len(question_texts) else None)
        lines.append("  ─── Item %d (of %d) ───" % (num, total))
        assessment = _extract_assessment_section(block) if block else _extract_assessment_section(text)
        lines.extend(_assessment_to_d3_d4_lines(assessment, "Item %d" % num, question_excerpt=qtext))
        lines.append("")
    return "\n".join(lines).rstrip()


def all_summaries() -> dict[str, str]:
    """Return { "detection1": "...", ... } for all four files."""
    return {
        "detection1": summarize_detection1(),
        "detection2": summarize_detection2(),
        "detection3": summarize_detection3(),
        "detection4": summarize_detection4(),
    }


def print_telemetry_header():
    """Print a short header for telemetry section."""
    print("\n  ─── Detection visibility (what the agent saw and concluded) ───")


def print_all_telemetry():
    """Print all four detection summaries to stdout (for CLI)."""
    print_telemetry_header()
    for key in ("detection1", "detection2", "detection3", "detection4"):
        fn = {
            "detection1": summarize_detection1,
            "detection2": summarize_detection2,
            "detection3": summarize_detection3,
            "detection4": summarize_detection4,
        }[key]
        print(fn())
        print()


if __name__ == "__main__":
    print_all_telemetry()
