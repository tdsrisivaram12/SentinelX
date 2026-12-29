"""Section-aware overlapping markdown chunker for the cybersecurity knowledge base."""
from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

_META_RE = re.compile(r"^-\s*([a-z_]+)\s*:\s*(.+)$", re.IGNORECASE)


@dataclass(frozen=True)
class KnowledgeChunk:
    chunk_id: str
    doc_id: str
    title: str
    section: str
    category: str
    source_reference: str
    file_name: str
    text: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _split_with_overlap(text: str, max_chars: int = 700, overlap_chars: int = 110) -> list[str]:
    clean = re.sub(r"\n{3,}", "\n\n", text.strip())
    if len(clean) <= max_chars:
        return [clean] if clean else []

    words = clean.split()
    chunks: list[str] = []
    cur: list[str] = []
    cur_len = 0

    for w in words:
        add_len = len(w) + (1 if cur else 0)
        if cur and cur_len + add_len > max_chars:
            chunks.append(" ".join(cur))
            # Build overlapping tail
            overlap_words: list[str] = []
            ov_len = 0
            for prev_w in reversed(cur):
                if ov_len + len(prev_w) + 1 > overlap_chars:
                    break
                overlap_words.append(prev_w)
                ov_len += len(prev_w) + 1
            overlap_words.reverse()
            cur = overlap_words + [w]
            cur_len = sum(len(x) for x in cur) + max(0, len(cur) - 1)
        else:
            cur.append(w)
            cur_len += add_len

    if cur:
        chunks.append(" ".join(cur))
    return chunks


def parse_and_chunk_markdown(
    file_path: Path,
    *,
    max_chars: int = 700,
    overlap_chars: int = 110,
) -> list[KnowledgeChunk]:
    """Parse a markdown KB file into metadata-enriched section chunks."""
    raw = file_path.read_text(encoding="utf-8")
    lines = raw.splitlines()

    title = file_path.stem.replace("_", " ").title()
    meta: dict[str, str] = {}
    sections: list[tuple[str, list[str]]] = []
    current_section = "Overview"
    current_lines: list[str] = []
    in_header = True

    for line in lines:
        stripped = line.strip()
        if in_header and stripped.startswith("# "):
            title = stripped[2:].strip()
            continue
        if in_header:
            m = _META_RE.match(stripped)
            if m:
                meta[m.group(1).lower()] = m.group(2).strip()
                continue
            if not stripped:
                continue
            in_header = False

        if stripped.startswith("## "):
            if current_lines:
                sections.append((current_section, current_lines))
            current_section = stripped[3:].strip()
            current_lines = []
        else:
            current_lines.append(line)

    if current_lines:
        sections.append((current_section, current_lines))

    doc_id = meta.get("doc_id", file_path.stem.upper())
    category = meta.get("category", "general")
    source_ref = meta.get("source_reference", "SentinelX Curated Cybersecurity Knowledge Base")

    out: list[KnowledgeChunk] = []
    idx = 0
    for sec_name, sec_lines in sections:
        body = "\n".join(sec_lines).strip()
        if not body:
            continue
        for piece in _split_with_overlap(body, max_chars=max_chars, overlap_chars=overlap_chars):
            idx += 1
            out.append(
                KnowledgeChunk(
                    chunk_id=f"{doc_id}#c{idx}",
                    doc_id=doc_id,
                    title=title,
                    section=sec_name,
                    category=category,
                    source_reference=source_ref,
                    file_name=file_path.name,
                    text=piece,
                )
            )
    return out


def compute_kb_fingerprint(kb_dir: Path) -> str:
    """Deterministic SHA-256 fingerprint of all markdown files in the knowledge base."""
    h = hashlib.sha256()
    for p in sorted(kb_dir.glob("*.md")):
        h.update(p.name.encode("utf-8"))
        h.update(p.read_bytes())
    return h.hexdigest()


def load_and_chunk_directory(
    kb_dir: Path,
    *,
    max_chars: int = 700,
    overlap_chars: int = 110,
) -> list[KnowledgeChunk]:
    chunks: list[KnowledgeChunk] = []
    for md_file in sorted(kb_dir.glob("*.md")):
        chunks.extend(
            parse_and_chunk_markdown(md_file, max_chars=max_chars, overlap_chars=overlap_chars)
        )
    return chunks
