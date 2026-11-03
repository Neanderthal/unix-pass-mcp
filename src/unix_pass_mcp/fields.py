"""Parse and serialize the canonical `pass` multi-line body format.

Line 1 is the password (opaque). Subsequent lines may be `Key: value` fields,
freeform text, or empty. Round-trip-safe: parse → serialize yields byte-equal
output for any entry we produced ourselves, and preserves unknown lines for
anything hand-authored.

See architecture §7 for the conventions (browserpass / pass-git-helper
compatible).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_FIELD_KEY = re.compile(r"[A-Za-z][A-Za-z0-9_\-]*")
_FIELD_LINE = re.compile(r"^([A-Za-z][A-Za-z0-9_\-]*):\s?(.*)$")
_OTPAUTH_LINE = re.compile(r"^otpauth://", re.IGNORECASE)


@dataclass
class ParsedEntry:
    password: str
    lines: list[str] = field(default_factory=list)

    # Derived views ----------------------------------------------------------

    @property
    def fields(self) -> dict[str, str]:
        """Case-insensitive view: last occurrence wins (matches `pass` behavior)."""
        out: dict[str, str] = {}
        seen_ci: dict[str, str] = {}
        for line in self.lines:
            match = _FIELD_LINE.match(line)
            if not match:
                continue
            key, value = match.group(1), match.group(2)
            canonical = seen_ci.setdefault(key.lower(), key)
            out[canonical] = value
        return out

    # Mutators ---------------------------------------------------------------

    def get_field(self, key: str) -> str | None:
        target = key.lower()
        value: str | None = None
        for line in self.lines:
            match = _FIELD_LINE.match(line)
            if match and match.group(1).lower() == target:
                value = match.group(2)
        return value

    def set_field(self, key: str, value: str) -> None:
        """Update existing field in place (preserving original case), else append."""
        if not _FIELD_KEY.fullmatch(key):
            raise ValueError("invalid field key")
        if "\n" in value or "\r" in value:
            raise ValueError("field value must not contain newlines")
        target = key.lower()
        updated = False
        for idx, line in enumerate(self.lines):
            match = _FIELD_LINE.match(line)
            if match and match.group(1).lower() == target:
                self.lines[idx] = f"{match.group(1)}: {value}"
                updated = True
        if not updated:
            self.lines.append(f"{key}: {value}")

    def get_otpauth_uri(self) -> str | None:
        """Return the `otpauth://` URI in the entry, or None.

        pass-otp / browserpass convention: the URI is a bare line (NOT a
        `Key: value` pair). We accept either case: `otpauth://...` or
        `OTPAUTH://...`. We also check line 1 (the password line) because
        `pass otp insert` (without `append`) replaces the entire file with
        just the URI, putting it on line 1 in OTP-only entries.
        """
        if _OTPAUTH_LINE.match(self.password):
            return self.password
        for line in self.lines:
            if _OTPAUTH_LINE.match(line):
                return line
        return None

    def set_otpauth_uri(self, uri: str) -> bool:
        """Replace the existing otpauth line, else append. Returns True if replaced."""
        if "\n" in uri or "\r" in uri:
            raise ValueError("otpauth URI must not contain newlines")
        if not _OTPAUTH_LINE.match(uri):
            raise ValueError("otpauth URI must start with 'otpauth://'")
        password_is_uri = bool(_OTPAUTH_LINE.match(self.password))
        replaced = password_is_uri or any(_OTPAUTH_LINE.match(line) for line in self.lines)
        if password_is_uri:
            self.password = uri
        kept = []
        inserted = password_is_uri
        for line in self.lines:
            if _OTPAUTH_LINE.match(line):
                if not inserted:
                    kept.append(uri)
                    inserted = True
            else:
                kept.append(line)
        if not inserted:
            kept.append(uri)
        self.lines = kept
        return replaced

    def unset_otpauth_uri(self) -> bool:
        """Remove all OTP URIs, including an OTP-only first line."""
        password_is_uri = bool(_OTPAUTH_LINE.match(self.password))
        if password_is_uri:
            self.password = ""
        before = len(self.lines)
        self.lines = [line for line in self.lines if not _OTPAUTH_LINE.match(line)]
        return password_is_uri or len(self.lines) < before

    def unset_field(self, key: str) -> bool:
        """Remove *all* lines matching `key` (case-insensitive). Returns True if any removed."""
        target = key.lower()
        before = len(self.lines)
        self.lines = [
            line
            for line in self.lines
            if not (
                (match := _FIELD_LINE.match(line)) is not None and match.group(1).lower() == target
            )
        ]
        return len(self.lines) < before


def parse(text: str) -> ParsedEntry:
    """Split a decrypted entry body into password + remaining lines.

    The password is always the content of line 1 (verbatim, no trim). Every
    line after that is kept as-is so round-tripping never mangles custom
    formatting. A trailing newline at end-of-file is discarded on parse and
    re-added on serialize.
    """
    if text == "":
        return ParsedEntry(password="", lines=[])
    # Strip at most one trailing newline (matches how `pass show` emits).
    if text.endswith("\n"):
        text = text[:-1]
    parts = text.split("\n")
    password = parts[0]
    rest = parts[1:]
    return ParsedEntry(password=password, lines=rest)


def serialize(entry: ParsedEntry) -> str:
    """Inverse of `parse`. Always ends with a trailing newline."""
    pieces = [entry.password, *entry.lines]
    return "\n".join(pieces) + "\n"


def metadata_view(entry: ParsedEntry) -> dict[str, object]:
    """Safe projection for `show_metadata`: no password, no free-text bodies."""
    return {
        "password_present": bool(entry.password),
        "field_names": list(entry.fields),
        "raw_lines": len(entry.lines) + 1,  # +1 for password line
    }
