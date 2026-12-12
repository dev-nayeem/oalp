"""OALP core: a content-addressed, hash-chained store of AI agent decisions.

Think of it as git for agent decisions:

    git commit   ->  decision record (what the agent decided, why, and what it did)
    git blob     ->  context blob (large inputs: documents, tool output, prompts)
    git branch   ->  a line of decisions (one agent run, session or task)
    git log      ->  the decision history of a branch
    git fsck     ->  verify: recompute every hash and check every parent link
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

OALP_VERSION = "0.1"
OALP_DIR = ".oalp"
DEFAULT_BRANCH = "main"
LOCK_TIMEOUT = 10.0  # seconds to wait for another writer before giving up

DECISION_FIELDS = (
    "intent",        # what the agent was trying to achieve
    "context",       # inputs it relied on (inline or blob references)
    "reasoning",     # the agent's stated rationale
    "alternatives",  # options it considered and rejected
    "action",        # what it did: {"tool": ..., "args": ...}
    "outcome",       # what happened: {"status": ..., "result": ...}
)

# Branch names become file names, so keep them to a safe character set (no path separators).
_BRANCH_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
_HEX_RE = re.compile(r"[0-9a-f]{4,64}")
_UNHASHED = ("id", "signature")  # fields stored with an object but not covered by its hash


class OALPError(Exception):
    pass


def canonical_json(obj: Any) -> bytes:
    """Deterministic JSON encoding used for hashing (sorted keys, no whitespace, UTF-8)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def object_id(obj: dict) -> str:
    """Content address of an object: SHA-256 over its canonical JSON, without its id or signature."""
    body = {k: v for k, v in obj.items() if k not in _UNHASHED}
    return hashlib.sha256(canonical_json(body)).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _parse_time(value: str) -> datetime:
    try:
        t = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        raise OALPError(f"invalid timestamp: {value!r} (use RFC 3339, e.g. 2026-01-01T00:00:00.000Z)")
    if t.tzinfo is None:
        raise OALPError(f"timestamp needs a timezone: {value!r}")
    return t


def check_branch_name(name: str) -> str:
    if not isinstance(name, str) or name == "HEAD" or not _BRANCH_RE.fullmatch(name) or name.endswith((".lock", ".tmp")):
        raise OALPError(f"invalid branch name: {name!r} (use letters, digits, '.', '_' or '-')")
    return name


# ----- signing (optional: pip install 'oalp-core[sign]') ---------------------------

def _crypto():
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519
    except ImportError as e:
        raise OALPError("signing needs the 'cryptography' package: pip install 'oalp-core[sign]'") from e
    return serialization, ed25519


def generate_key(path: str | os.PathLike) -> str:
    """Create an Ed25519 private key file (refuses to overwrite) and return its public key as hex."""
    serialization, ed25519 = _crypto()
    key = ed25519.Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise OALPError(f"key file already exists: {path}")
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    return public_key_hex(key)


def load_key(path: str | os.PathLike):
    serialization, ed25519 = _crypto()
    try:
        key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    except (OSError, ValueError) as e:
        raise OALPError(f"cannot load signing key {path}: {e}")
    if not isinstance(key, ed25519.Ed25519PrivateKey):
        raise OALPError(f"{path} is not an Ed25519 private key")
    return key


def public_key_hex(key) -> str:
    serialization, _ = _crypto()
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def _signature_problem(sig: Any, oid: str, trusted: set[str]) -> str | None:
    if not isinstance(sig, dict) or sig.get("alg") != "ed25519":
        return "not signed"
    if sig.get("public_key") not in trusted:
        return "signed by an untrusted key"
    _, ed25519 = _crypto()
    from cryptography.exceptions import InvalidSignature
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(sig["public_key"])).verify(
            bytes.fromhex(sig.get("sig", "")), oid.encode("ascii"))
    except (InvalidSignature, ValueError):
        return "signature does not match the record"
    return None


@dataclass
class VerifyIssue:
    object_id: str
    problem: str

    def __str__(self) -> str:
        return f"{self.object_id[:12]}: {self.problem}"


class Repository:
    """A decision repository on disk, laid out like a tiny git repo:

    .oalp/
      HEAD                  "ref: refs/heads/main"
      refs/heads/<branch>   id of the branch's latest decision
      objects/ab/cdef...    one JSON file per object, named by its hash

    signing_key: an Ed25519 private key (or a path to its PEM file) used to sign every
    decision. Defaults to the file named by the OALP_SIGNING_KEY environment variable.
    """

    def __init__(self, root: str | os.PathLike = ".", signing_key: Any = None):
        self.root = Path(root)
        self.dir = self.root / OALP_DIR
        signing_key = signing_key or os.environ.get("OALP_SIGNING_KEY") or None
        self.signing_key = load_key(signing_key) if isinstance(signing_key, (str, os.PathLike)) else signing_key

    # ----- setup -------------------------------------------------------------

    @classmethod
    def init(cls, root: str | os.PathLike = ".", signing_key: Any = None) -> "Repository":
        repo = cls(root, signing_key)
        if repo.dir.exists():
            raise OALPError(f"already an OALP repository: {repo.dir}")
        (repo.dir / "objects").mkdir(parents=True)
        (repo.dir / "refs" / "heads").mkdir(parents=True)
        (repo.dir / "HEAD").write_text(f"ref: refs/heads/{DEFAULT_BRANCH}\n")
        return repo

    def _require(self) -> None:
        if not self.dir.exists():
            raise OALPError(f"not an OALP repository (no {OALP_DIR}/ in {self.root}); run `oalp init`")

    @contextmanager
    def _lock(self):
        """Serialise writers (threads, processes, several MCP clients) so no decision is lost."""
        lock = self.dir / "lock"
        deadline = time.monotonic() + LOCK_TIMEOUT
        while True:
            try:
                os.close(os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
                break
            except (FileExistsError, PermissionError) as e:
                # Windows raises PermissionError while another writer's lock file is being deleted
                if isinstance(e, PermissionError) and os.name != "nt":
                    raise
                if time.monotonic() > deadline:
                    # shortcut: no stale-lock detection; a crashed writer leaves the lock behind
                    raise OALPError(f"repository is locked by another writer; if none is running, delete {lock}")
                time.sleep(0.005)
        try:
            yield
        finally:
            lock.unlink()

    # ----- objects -----------------------------------------------------------

    def _object_path(self, oid: str) -> Path:
        return self.dir / "objects" / oid[:2] / f"{oid[2:]}.json"

    def _write_object(self, obj: dict, sign: bool = False) -> str:
        oid = object_id(obj)
        obj = {**obj, "id": oid}
        if sign and self.signing_key is not None:
            obj["signature"] = {"alg": "ed25519", "public_key": public_key_hex(self.signing_key),
                                "sig": self.signing_key.sign(oid.encode("ascii")).hex()}
        path = self._object_path(oid)
        if not path.exists():  # objects are immutable: never overwrite
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(f".{os.getpid()}.tmp")
            tmp.write_bytes(canonical_json(obj))
            tmp.replace(path)
        return oid

    def read(self, oid: str) -> dict:
        self._require()
        oid = self.resolve(oid)
        return json.loads(self._object_path(oid).read_text("utf-8"))

    def resolve(self, ref: str) -> str:
        """Accept a full id, a unique id prefix (min 4 chars), a branch name or HEAD."""
        self._require()
        if ref == "HEAD":
            head = self.head_id()
            if head is None:
                raise OALPError("HEAD has no decisions yet")
            return head
        if isinstance(ref, str) and _BRANCH_RE.fullmatch(ref):
            branch_file = self.dir / "refs" / "heads" / ref
            if branch_file.is_file():
                return branch_file.read_text().strip()
        if isinstance(ref, str) and _HEX_RE.fullmatch(ref):
            if len(ref) == 64 and self._object_path(ref).exists():
                return ref
            folder = self.dir / "objects" / ref[:2]
            matches = [ref[:2] + p.stem for p in folder.glob(f"{ref[2:]}*.json")] if folder.exists() else []
            if len(matches) == 1:
                return matches[0]
            if len(matches) > 1:
                raise OALPError(f"ambiguous id prefix: {ref}")
        raise OALPError(f"unknown decision or branch: {ref}")

    def put_blob(self, content: str, media_type: str = "text/plain") -> str:
        """Store a large context item once and reference it from decisions by id."""
        self._require()
        return self._write_object({"type": "blob", "oalp_version": OALP_VERSION,
                                   "media_type": media_type, "content": content})

    # ----- branches ----------------------------------------------------------

    def current_branch(self) -> str:
        self._require()
        head = (self.dir / "HEAD").read_text().strip()
        if not head.startswith("ref: refs/heads/"):
            raise OALPError("detached HEAD is not supported in v0.1")
        return check_branch_name(head.removeprefix("ref: refs/heads/"))

    def head_id(self, branch: str | None = None) -> str | None:
        branch = check_branch_name(branch) if branch else self.current_branch()
        f = self.dir / "refs" / "heads" / branch
        return f.read_text().strip() if f.exists() else None

    def _set_head(self, branch: str, oid: str) -> None:
        f = self.dir / "refs" / "heads" / branch
        tmp = f.with_name(f"{branch}.{os.getpid()}.tmp")
        tmp.write_text(oid + "\n")
        tmp.replace(f)  # atomic: readers never see a half-written ref

    def branches(self) -> dict[str, str]:
        self._require()
        heads = self.dir / "refs" / "heads"
        return {p.name: p.read_text().strip() for p in sorted(heads.iterdir())
                if p.is_file() and _BRANCH_RE.fullmatch(p.name) and not p.name.endswith((".lock", ".tmp"))}

    def create_branch(self, name: str, start: str | None = None) -> str:
        self._require()
        check_branch_name(name)
        with self._lock():
            if (self.dir / "refs" / "heads" / name).exists():
                raise OALPError(f"branch already exists: {name}")
            start_id = self.resolve(start) if start else self.head_id()
            if start_id is None:
                raise OALPError("nothing to branch from: commit a decision first")
            self._set_head(name, start_id)
        return start_id

    def checkout(self, name: str) -> None:
        self._require()
        check_branch_name(name)
        if name != DEFAULT_BRANCH and not (self.dir / "refs" / "heads" / name).exists():
            raise OALPError(f"unknown branch: {name}")
        (self.dir / "HEAD").write_text(f"ref: refs/heads/{name}\n")

    # ----- decisions ---------------------------------------------------------

    def commit(self, *, agent: dict | str, intent: str, action: dict | None = None,
               reasoning: str | None = None, context: list | None = None,
               alternatives: list | None = None, outcome: dict | None = None,
               metadata: dict | None = None, branch: str | None = None,
               timestamp: str | None = None) -> str:
        """Record one agent decision on a branch and advance the branch to it."""
        self._require()
        if not intent:
            raise OALPError("a decision needs an intent")
        branch = check_branch_name(branch) if branch else self.current_branch()
        with self._lock():
            parent = self.head_id(branch)
            timestamp = timestamp or _now()
            if parent and _parse_time(timestamp) < _parse_time(self.read(parent)["timestamp"]):
                raise OALPError(f"timestamp {timestamp} is earlier than the previous decision on {branch}")
            _parse_time(timestamp)  # also validates the first decision on a branch
            record: dict[str, Any] = {
                "type": "decision",
                "oalp_version": OALP_VERSION,
                "parent": parent,
                "branch": branch,
                "timestamp": timestamp,
                "agent": {"id": agent} if isinstance(agent, str) else agent,
                "intent": intent,
            }
            for key, value in (("context", context), ("reasoning", reasoning),
                               ("alternatives", alternatives), ("action", action),
                               ("outcome", outcome), ("metadata", metadata)):
                if value is not None:
                    record[key] = value
            oid = self._write_object(record, sign=True)
            self._set_head(branch, oid)
        return oid

    def log(self, ref: str | None = None, limit: int | None = None) -> Iterator[dict]:
        """Walk the parent chain from a branch tip (newest first), like `git log`."""
        self._require()
        oid = self.resolve(ref) if ref else self.head_id()
        count = 0
        while oid and (limit is None or count < limit):
            obj = self.read(oid)
            yield obj
            oid = obj.get("parent")
            count += 1

    def diff(self, a: str, b: str) -> dict[str, tuple[Any, Any]]:
        """Field-level differences between two decisions."""
        da, db = self.read(a), self.read(b)
        skip = {"id", "parent", "timestamp", "signature"}
        keys = sorted((set(da) | set(db)) - skip)
        return {k: (da.get(k), db.get(k)) for k in keys if da.get(k) != db.get(k)}

    def verify(self, ref: str | None = None, *, expect: Iterable[str] = (),
               trusted_keys: Iterable[str] | None = None) -> list[VerifyIssue]:
        """Check integrity like `git fsck`: every stored object must hash to its own
        name and id, every parent must exist, and every referenced blob must be intact.

        expect: decision ids recorded somewhere else earlier (anchors). Each must still be
            in the history, so deleting recent decisions or rewriting the chain is caught.
        trusted_keys: Ed25519 public keys (hex). When given, every decision must carry a
            valid signature from one of them, so a rewritten chain cannot be re-signed.
            Defaults to the comma-separated OALP_TRUSTED_KEYS environment variable.
        """
        self._require()
        if trusted_keys is None:
            trusted_keys = [k for k in os.environ.get("OALP_TRUSTED_KEYS", "").split(",") if k.strip()]
        trusted = {k.strip().lower() for k in trusted_keys}
        issues: list[VerifyIssue] = []
        tips = [self.resolve(ref)] if ref else list(self.branches().values())
        seen: set[str] = set()
        for oid in tips:
            child_time = None
            while oid and oid not in seen:
                seen.add(oid)
                path = self._object_path(oid)
                if not path.exists():
                    issues.append(VerifyIssue(oid, "missing object (referenced but not stored)"))
                    break
                try:
                    obj = json.loads(path.read_text("utf-8"))
                except json.JSONDecodeError:
                    issues.append(VerifyIssue(oid, "object is not valid JSON"))
                    break
                if obj.get("id") != oid:
                    issues.append(VerifyIssue(oid, f"stored id {str(obj.get('id'))[:12]} does not match its name"))
                if object_id(obj) != oid:
                    issues.append(VerifyIssue(oid, "content hash mismatch: record was modified after commit"))
                if trusted:
                    problem = _signature_problem(obj.get("signature"), oid, trusted)
                    if problem:
                        issues.append(VerifyIssue(oid, problem))
                try:
                    t = _parse_time(obj.get("timestamp"))
                    if child_time and t > child_time:
                        issues.append(VerifyIssue(oid, "timestamp is later than the decision after it"))
                    child_time = t
                except OALPError:
                    issues.append(VerifyIssue(oid, "invalid timestamp"))
                for item in obj.get("context") or []:
                    if isinstance(item, dict) and "blob" in item:
                        bpath = self._object_path(str(item["blob"]))
                        if not _HEX_RE.fullmatch(str(item["blob"])) or not bpath.exists():
                            issues.append(VerifyIssue(oid, f"missing context blob {str(item['blob'])[:12]}"))
                        elif object_id(json.loads(bpath.read_text("utf-8"))) != item["blob"]:
                            issues.append(VerifyIssue(oid, f"context blob {item['blob'][:12]} was modified"))
                oid = obj.get("parent")
        for anchor in expect:
            if not any(s.startswith(anchor.lower()) for s in seen) or len(anchor) < 4:
                issues.append(VerifyIssue(anchor, "expected decision is no longer in the history "
                                                  "(rewritten or deleted)"))
        return issues
