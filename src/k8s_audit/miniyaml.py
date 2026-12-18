"""Small YAML subset parser for Kubernetes manifests.

Supports block mappings and sequences, quoted and plain scalars, inline JSON
flow values, literal/folded block scalars, comments and multi-document files.
It is not a complete YAML 1.2 implementation; anchors, aliases, tags, complex
keys and multi-line flow collections are rejected or treated as plain text.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

_INT_RE = re.compile(r"^[+-]?(?:0|[1-9]\d*)$")
_FLOAT_RE = re.compile(r"^[+-]?(?:\d+\.\d*|\.\d+)(?:[eE][+-]?\d+)?$")
_BLOCK_MARKERS = {"|", "|-", "|+", ">", ">-", ">+"}
_DOC_START = re.compile(r"^---\s*$")
_DOC_END = re.compile(r"^\.\.\.\s*$")


class YamlError(ValueError):
    """Raised when the restricted YAML parser cannot parse a document."""

    def __init__(self, line: int, message: str) -> None:
        super().__init__(message)
        self.line = line
        self.message = message


@dataclass
class _Line:
    number: int
    indent: int
    content: str


def _strip_comment(raw: str) -> str:
    quote = ""
    index = 0
    while index < len(raw):
        char = raw[index]
        if quote:
            if char == "\\" and quote == '"':
                index += 2
                continue
            if char == quote:
                quote = ""
        elif char in {'"', "'"}:
            quote = char
        elif char == "#" and (index == 0 or raw[index - 1].isspace()):
            return raw[:index]
        index += 1
    return raw


def _preprocess(raw_lines: list[str], base_line: int) -> list[_Line]:
    result: list[_Line] = []
    for offset, raw in enumerate(raw_lines):
        number = base_line + offset
        stripped = raw.rstrip("\r\n")
        leading = stripped[: len(stripped) - len(stripped.lstrip(" \t"))]
        if "\t" in leading:
            raise YamlError(number, "tab indentation is not supported")
        without_comment = _strip_comment(stripped).rstrip()
        if not without_comment.strip():
            continue
        indent = len(without_comment) - len(without_comment.lstrip(" "))
        result.append(_Line(number, indent, without_comment[indent:]))
    return result


def _split_documents(text: str) -> list[tuple[int, list[str]]]:
    documents: list[tuple[int, list[str]]] = []
    current: list[str] = []
    start = 1
    for number, raw in enumerate(text.splitlines(), start=1):
        if _DOC_START.match(raw.strip()):
            if any(line.strip() for line in current):
                documents.append((start, current))
            current = []
            start = number + 1
            continue
        if _DOC_END.match(raw.strip()):
            if any(line.strip() for line in current):
                documents.append((start, current))
            current = []
            start = number + 1
            continue
        if not current and raw.strip():
            start = number
        current.append(raw)
    if any(line.strip() for line in current):
        documents.append((start, current))
    return documents


def _split_key(rest: str, number: int) -> tuple[str, str]:
    quote = ""
    depth = 0
    for index, char in enumerate(rest):
        if quote:
            if char == quote:
                quote = ""
            continue
        if char in {'"', "'"}:
            quote = char
            continue
        if char in "[{":
            depth += 1
        elif char in "]}":
            depth = max(0, depth - 1)
        elif char == ":" and depth == 0:
            after = rest[index + 1 : index + 2]
            if index == 0 or (after == "" or after.isspace()):
                key = rest[:index].strip().strip('"').strip("'")
                if not key:
                    break
                return key, rest[index + 1 :].strip()
    raise YamlError(number, "expected key: value")


def _split_flow(inner: str) -> list[str]:
    parts: list[str] = []
    current: list[str] = []
    quote = ""
    depth = 0
    for char in inner:
        if quote:
            current.append(char)
            if char == quote:
                quote = ""
            continue
        if char in {'"', "'"}:
            quote = char
            current.append(char)
        elif char in "[{":
            depth += 1
            current.append(char)
        elif char in "]}":
            depth = max(0, depth - 1)
            current.append(char)
        elif char == "," and depth == 0:
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(char)
    parts.append("".join(current).strip())
    return parts


def _parse_scalar(text: str, number: int) -> Any:
    value = text.strip()
    if value == "":
        return None
    if value[0] == "[" and value[-1:] == "]":
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part, number) for part in _split_flow(inner)]
    if value[0] in "[{":
        try:
            return json.loads(value)
        except json.JSONDecodeError as exc:
            raise YamlError(number, f"invalid inline value: {value[:80]}") from exc
    if len(value) >= 2 and value[0] == value[-1] == "'":
        return value[1:-1].replace("''", "'")
    if len(value) >= 2 and value[0] == value[-1] == '"':
        try:
            decoded = json.loads(value)
        except json.JSONDecodeError:
            return value[1:-1]
        return decoded
    lowered = value.lower()
    if lowered in {"true", "false"}:
        return lowered == "true"
    if lowered in {"null", "~"}:
        return None
    if _INT_RE.match(value):
        return int(value)
    if _FLOAT_RE.match(value):
        return float(value)
    return value


class _Parser:
    def __init__(self, lines: list[_Line]) -> None:
        self.lines = lines

    def parse(self) -> Any:
        if not self.lines:
            return None
        value, index = self._block(0, self.lines[0].indent)
        if index < len(self.lines):
            line = self.lines[index]
            raise YamlError(line.number, f"unexpected content: {line.content[:80]}")
        return value

    def _block(self, index: int, indent: int) -> tuple[Any, int]:
        line = self.lines[index]
        if line.content == "-" or line.content.startswith("- "):
            return self._sequence(index, indent)
        return self._mapping(index, indent)

    def _block_scalar(self, index: int, parent_indent: int, marker: str) -> tuple[str, int]:
        collected: list[str] = []
        while index < len(self.lines) and self.lines[index].indent > parent_indent:
            collected.append(self.lines[index].content)
            index += 1
        if marker.startswith(">"):
            return " ".join(collected), index
        return "\n".join(collected), index

    def _mapping(self, index: int, indent: int) -> tuple[dict[str, Any], int]:
        result: dict[str, Any] = {}
        while index < len(self.lines):
            line = self.lines[index]
            if line.indent < indent:
                break
            if line.indent > indent:
                raise YamlError(line.number, "unexpected indentation")
            if line.content == "-" or line.content.startswith("- "):
                break
            key, rest = _split_key(line.content, line.number)
            index += 1
            if rest in _BLOCK_MARKERS:
                value, index = self._block_scalar(index, indent, rest)
            elif rest == "":
                if index < len(self.lines) and self.lines[index].indent > indent:
                    value, index = self._block(index, self.lines[index].indent)
                else:
                    value = None
            else:
                value = _parse_scalar(rest, line.number)
            result[key] = value
        return result, index

    def _sequence(self, index: int, indent: int) -> tuple[list[Any], int]:
        items: list[Any] = []
        while index < len(self.lines):
            line = self.lines[index]
            if line.indent != indent or not (line.content == "-" or line.content.startswith("- ")):
                break
            rest = line.content[1:].strip()
            index += 1
            if rest == "":
                if index < len(self.lines) and self.lines[index].indent > indent:
                    value, index = self._block(index, self.lines[index].indent)
                else:
                    value = None
            elif rest not in _BLOCK_MARKERS and rest[0] not in {"[", "{", '"', "'"} and ":" in rest:
                key, tail = _split_key(rest, line.number)
                item: dict[str, Any] = {}
                map_indent = indent + 2
                if tail in _BLOCK_MARKERS:
                    item[key], index = self._block_scalar(index, map_indent, tail)
                elif tail == "":
                    if (
                        index < len(self.lines)
                        and self.lines[index].indent > map_indent
                        or (
                            index < len(self.lines)
                            and self.lines[index].indent > indent
                            and not self.lines[index].content.startswith("- ")
                        )
                    ):
                        item[key], index = self._block(index, self.lines[index].indent)
                    else:
                        item[key] = None
                else:
                    item[key] = _parse_scalar(tail, line.number)
                if index < len(self.lines) and self.lines[index].indent > indent:
                    if self.lines[index].indent != map_indent:
                        raise YamlError(self.lines[index].number, "unexpected indentation")
                    more, index = self._mapping(index, map_indent)
                    item.update(more)
                value = item
            elif rest in _BLOCK_MARKERS:
                value, index = self._block_scalar(index, indent, rest)
            else:
                value = _parse_scalar(rest, line.number)
                if index < len(self.lines) and self.lines[index].indent > indent:
                    raise YamlError(self.lines[index].number, "unexpected indentation")
            items.append(value)
        return items, index


def parse_documents(text: str) -> tuple[list[tuple[int, Any]], list[tuple[int, str]]]:
    """Parse multi-document YAML text. Return documents and (line, error) pairs."""
    documents: list[tuple[int, Any]] = []
    errors: list[tuple[int, str]] = []
    for start, raw_lines in _split_documents(text):
        try:
            lines = _preprocess(raw_lines, start)
            if not lines:
                continue
            stripped = "\n".join(line.strip() for line in raw_lines).strip()
            if stripped.startswith(("{", "[")):
                try:
                    documents.append((start, json.loads("\n".join(raw_lines))))
                    continue
                except json.JSONDecodeError:
                    pass
            documents.append((start, _Parser(lines).parse()))
        except YamlError as exc:
            errors.append((exc.line, exc.message))
    return documents, errors
