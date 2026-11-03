"""Public structured tool results; errors use the separate MCP error envelope."""

from typing import NotRequired

from typing_extensions import TypedDict

from .store import PinentryInfo


class StoreResult(TypedDict):
    store_dir: str
    exists: bool
    is_git_repo: bool
    recipients_by_subdir: dict[str, list[str]]
    signing_required: bool
    signing_key_fingerprints: list[str]
    gpg_agent_available: bool
    pinentry: PinentryInfo | None
    pass_version: str | None
    umask: str
    git_remotes: list[dict[str, str]]
    warnings: list[str]


class NamesResult(TypedDict):
    names: list[str]
    count: int
    subfolder: NotRequired[str | None]
    query: NotRequired[str]


class ShowResult(TypedDict):
    value: str
    line: int
    sensitive: bool


class FieldResult(TypedDict):
    field: str
    value: str | None
    present: bool
    sensitive: bool


class MetadataResult(TypedDict):
    name: str
    password_present: bool
    field_names: list[str]
    raw_lines: int


class UnlockResult(TypedDict):
    ok: bool
    reason: NotRequired[str]
    method: NotRequired[str]
    dialog: NotRequired[str]
    warmup_target_size_bytes: NotRequired[int]


class WriteResult(TypedDict):
    name: str
    ok: bool
    bytes: NotRequired[int]
    replaced: NotRequired[bool]


class FieldEditResult(TypedDict):
    name: str
    field: str
    ok: NotRequired[bool]
    fields_count: NotRequired[int]
    removed: NotRequired[bool]
    simulated: NotRequired[bool]
    before: NotRequired[str]
    after: NotRequired[str]
    changed: NotRequired[bool]
    sensitive: NotRequired[bool]


class GenerateResult(TypedDict):
    name: str
    value: str
    length: int
    no_symbols: bool
    in_place: bool
    sensitive: bool


class OtpResult(TypedDict):
    code: str
    seconds_remaining: int
    period: int
    digits: int
    algorithm: str
    issuer: str | None
    account: str | None
    sensitive: bool


class OtpUriResult(TypedDict):
    name: str
    uri: str
    sensitive: bool


class MoveResult(TypedDict):
    src: str
    dst: str
    ok: bool


class SearchMatch(TypedDict):
    name: str
    line: str


class SearchResult(TypedDict):
    matches: list[SearchMatch]
    count: int
    pattern: str
    case_insensitive: bool
    redacted_entries: int
    sensitive: bool


class DirtyFile(TypedDict):
    status: str
    path: str
    original_path: NotRequired[str]


class GitStatusResult(TypedDict):
    clean: bool
    branch: str | None
    upstream: str | None
    ahead: int
    behind: int
    dirty_files: list[DirtyFile]


class Commit(TypedDict):
    hash: str
    subject: str


class GitLogResult(TypedDict):
    commits: list[Commit]
    count: int


class NetworkResult(TypedDict):
    ok: bool
    output: str
    stderr: str


class RecipientResult(TypedDict):
    subfolder: str | None
    ok: bool
    gpg_ids: list[str]
    removed: NotRequired[bool]
