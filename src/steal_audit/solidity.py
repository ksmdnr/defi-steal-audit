"""A lightweight Solidity source parser.

This is deliberately not a full compiler front end. It strips comments and
string literals, then extracts contracts, their functions (name, parameters,
visibility, modifiers, body) and their state-variable names using regular
expressions plus brace matching. That is enough structure for the
direct-steal detectors in :mod:`steal_audit.detectors` while keeping the
tool dependency-free and fast on large codebases.

Line numbers are preserved through the stripping pass: stripped characters
are replaced with spaces and newlines are kept, so offsets in the cleaned
text map back to lines in the original file.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

_VISIBILITY = ("public", "external", "internal", "private")
_TAIL_KEYWORDS = {
    "public",
    "external",
    "internal",
    "private",
    "pure",
    "view",
    "payable",
    "virtual",
    "override",
    "memory",
    "calldata",
    "storage",
    "returns",
    "return",
}


@dataclass
class Function:
    """One Solidity function (or constructor) extracted from a contract."""

    name: str
    params: str
    visibility: str
    modifiers: list[str]
    body: str
    line: int
    body_line: int
    is_constructor: bool = False
    contract: str = ""

    def param_names(self) -> list[str]:
        """Return the declared parameter names, in order."""
        names: list[str] = []
        for chunk in _split_top_level(self.params):
            tokens = chunk.strip().split()
            if not tokens:
                continue
            candidate = tokens[-1].strip()
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", candidate):
                names.append(candidate)
        return names

    def line_at(self, body_offset: int) -> int:
        """Map an offset inside ``body`` to a 1-based source line."""
        return self.body_line + self.body.count("\n", 0, body_offset)


@dataclass
class Contract:
    """One contract (or library) with its functions and state variables."""

    name: str
    functions: list[Function] = field(default_factory=list)
    state_vars: list[str] = field(default_factory=list)
    text: str = ""
    line: int = 1
    file: str = ""

    def function_named(self, name: str) -> Function | None:
        for fn in self.functions:
            if fn.name == name:
                return fn
        return None


def strip_comments_and_strings(source: str) -> str:
    """Blank out comments and string literals, preserving line structure."""
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
        elif ch == "/" and nxt == "*":
            out.append(" ")
            out.append(" ")
            i += 2
            while i < n and not (source[i] == "*" and i + 1 < n and source[i + 1] == "/"):
                out.append("\n" if source[i] == "\n" else " ")
                i += 1
            if i < n:
                out.append(" ")
                out.append(" ")
                i += 2
        elif ch in ("'", '"'):
            quote = ch
            out.append(" ")
            i += 1
            while i < n and source[i] != quote:
                if source[i] == "\\" and i + 1 < n:
                    out.append(" ")
                    out.append("\n" if source[i + 1] == "\n" else " ")
                    i += 2
                else:
                    out.append("\n" if source[i] == "\n" else " ")
                    i += 1
            if i < n:
                out.append(" ")
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _match_brace(text: str, open_index: int) -> int:
    """Return the index of the ``}`` matching the ``{`` at ``open_index``."""
    depth = 0
    for i in range(open_index, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(text) - 1


def _match_paren(text: str, open_index: int) -> int:
    depth = 0
    for i in range(open_index, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return i
    return len(text) - 1


def _split_top_level(text: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    current: list[str] = []
    for ch in text:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(current))
            current = []
        else:
            current.append(ch)
    if current:
        parts.append("".join(current))
    return parts


def _parse_tail(tail: str) -> tuple[str, list[str]]:
    """Extract visibility and modifier names from a function tail.

    The tail is the text between the parameter list and the body, e.g.
    ``" external onlyOwner nonReentrant returns (uint256)"``.
    """
    visibility = "internal"
    for vis in _VISIBILITY:
        if re.search(rf"\b{vis}\b", tail):
            visibility = vis
            break
    cleaned = tail
    returns_match = re.search(r"\breturns\s*\(", cleaned)
    if returns_match:
        open_idx = cleaned.index("(", returns_match.start())
        close_idx = _match_paren(cleaned, open_idx)
        cleaned = cleaned[: returns_match.start()] + cleaned[close_idx + 1 :]
    modifiers: list[str] = []
    for token in re.finditer(r"[A-Za-z_][A-Za-z0-9_]*", cleaned):
        word = token.group(0)
        if word in _TAIL_KEYWORDS:
            continue
        modifiers.append(word)
    return visibility, modifiers


_FUNCTION_RE = re.compile(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_CONSTRUCTOR_RE = re.compile(r"\bconstructor\s*\(")
_CONTRACT_RE = re.compile(r"\b(?:abstract\s+)?(?:contract|library)\s+([A-Za-z_][A-Za-z0-9_]*)[^{]*\{")


def _extract_functions(
    text: str, start: int, end: int, contract_name: str
) -> tuple[list[Function], list[tuple[int, int]]]:
    functions: list[Function] = []
    spans: list[tuple[int, int]] = []

    def add_function(name: str, match_start: int, paren_open: int, is_ctor: bool) -> None:
        paren_close = _match_paren(text, paren_open)
        params = text[paren_open + 1 : paren_close]
        brace = text.find("{", paren_close, end)
        semicolon = text.find(";", paren_close, end)
        if brace == -1 or (semicolon != -1 and semicolon < brace):
            return  # declaration without a body (interface-style)
        tail = text[paren_close + 1 : brace]
        visibility, modifiers = _parse_tail(tail)
        body_close = _match_brace(text, brace)
        body = text[brace + 1 : body_close]
        functions.append(
            Function(
                name=name,
                params=params,
                visibility=visibility,
                modifiers=modifiers,
                body=body,
                line=_line_of(text, match_start),
                body_line=_line_of(text, brace + 1),
                is_constructor=is_ctor,
                contract=contract_name,
            )
        )
        spans.append((match_start, body_close + 1))

    for match in _FUNCTION_RE.finditer(text, start, end):
        add_function(match.group(1), match.start(), match.end() - 1, False)
    for match in _CONSTRUCTOR_RE.finditer(text, start, end):
        add_function("constructor", match.start(), match.end() - 1, True)
    functions.sort(key=lambda fn: fn.line)
    return functions, spans


_STATE_VAR_PATTERNS = (
    re.compile(
        r"\bmapping\s*\([^;]*?\)\s+(?:public|private|internal)?\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|;)"
    ),
    re.compile(
        r"\b(?:uint\d*|int\d*|address|bool|bytes\d*|string)\s+"
        r"(?:public\s+|private\s+|internal\s+|immutable\s+|constant\s+|payable\s+|override\s+)*"
        r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|;)"
    ),
    re.compile(
        r"\b([A-Z][A-Za-z0-9_]*)\s+(?:public\s+|private\s+|internal\s+|immutable\s+)*"
        r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|;)"
    ),
)


def _extract_state_vars(text: str, start: int, end: int, fn_spans: list[tuple[int, int]]) -> list[str]:
    chars = list(text[start:end])
    for span_start, span_end in fn_spans:
        for i in range(span_start - start, min(span_end - start, len(chars))):
            if chars[i] != "\n":
                chars[i] = " "
    region = "".join(chars)
    names: list[str] = []
    for pattern in _STATE_VAR_PATTERNS:
        for match in pattern.finditer(region):
            name = match.group(match.lastindex)
            if name not in names:
                names.append(name)
    return names


def parse_source(source: str, filename: str = "<source>") -> list[Contract]:
    """Parse Solidity source text into contracts."""
    cleaned = strip_comments_and_strings(source)
    contracts: list[Contract] = []
    for match in _CONTRACT_RE.finditer(cleaned):
        name = match.group(1)
        brace = cleaned.index("{", match.start())
        close = _match_brace(cleaned, brace)
        functions, spans = _extract_functions(cleaned, brace + 1, close, name)
        state_vars = _extract_state_vars(cleaned, brace + 1, close, spans)
        contracts.append(
            Contract(
                name=name,
                functions=functions,
                state_vars=state_vars,
                text=cleaned[match.start() : close + 1],
                line=_line_of(cleaned, match.start()),
                file=filename,
            )
        )
    return contracts


def parse_file(path: str | Path) -> list[Contract]:
    """Parse a Solidity file from disk."""
    file_path = Path(path)
    return parse_source(file_path.read_text(encoding="utf-8", errors="replace"), str(file_path))
