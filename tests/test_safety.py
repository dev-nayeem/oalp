import json
import threading

import pytest

from oalp import OALPError, Repository, canonical_json, generate_key, object_id
from oalp.cli import main


@pytest.fixture
def repo(tmp_path):
    return Repository.init(tmp_path)


@pytest.mark.parametrize("name", ["../../../app.py", r"..\..\app.py", "a/b", r"a\b", ".hidden",
                                  "HEAD", "x.lock", "x.tmp"])
def test_unsafe_branch_names_are_rejected_everywhere(repo, tmp_path, name):
    (tmp_path / "app.py").write_text("my code")
    repo.commit(agent="a", intent="base")
    for call in (lambda: repo.commit(agent="a", intent="x", branch=name),
                 lambda: repo.create_branch(name), lambda: repo.checkout(name)):
        with pytest.raises(OALPError):
            call()
    assert (tmp_path / "app.py").read_text() == "my code"
    assert repo.current_branch() == "main"


def test_resolve_does_not_follow_paths(repo):
    repo.commit(agent="a", intent="x")
    for ref in ("../HEAD", "../../oalp", "..ab"):
        with pytest.raises(OALPError):
            repo.resolve(ref)


def test_concurrent_commits_are_all_kept(repo, tmp_path):
    repo.commit(agent="a", intent="base")
    threads = [threading.Thread(target=lambda i=i: Repository(tmp_path).commit(agent=f"t{i}", intent=f"c{i}"))
               for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(list(repo.log())) == 21
    assert repo.verify() == []
    assert not (repo.dir / "lock").exists()


def _rewrite_first_decision(repo, first, second):
    """What an attacker with write access does: edit, rehash the chain, move the branch."""
    def store(obj):
        obj = {k: v for k, v in obj.items() if k not in ("id", "signature")}
        oid = object_id(obj)
        path = repo._object_path(oid)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(canonical_json({**obj, "id": oid}))
        return oid
    old, new = repo.read(first), repo.read(second)
    old["intent"] = "Approve refund of 5000"
    new["parent"] = store(old)
    (repo.dir / "refs" / "heads" / "main").write_text(store(new) + "\n")


def test_anchor_catches_rewritten_history(repo):
    first = repo.commit(agent="a", intent="Approve refund of 50")
    second = repo.commit(agent="a", intent="Notify customer")
    _rewrite_first_decision(repo, first, second)
    assert repo.verify() == []  # a hash chain alone cannot see this
    assert repo.verify(expect=[second])  # the saved head id can


def test_anchor_catches_deleted_recent_decisions(repo):
    keep = repo.commit(agent="a", intent="keep")
    drop = repo.commit(agent="a", intent="embarrassing")
    (repo.dir / "refs" / "heads" / "main").write_text(keep + "\n")
    assert repo.verify() == []
    assert any("no longer in the history" in i.problem for i in repo.verify(expect=[drop[:12]]))
    assert repo.verify(expect=[keep]) == []


def test_signatures_catch_rewrites(tmp_path):
    pub = generate_key(tmp_path / "key.pem")
    repo = Repository.init(tmp_path / "logs", signing_key=tmp_path / "key.pem")
    first = repo.commit(agent="a", intent="Approve refund of 50")
    second = repo.commit(agent="a", intent="Notify customer")
    assert repo.read(first)["signature"]["public_key"] == pub
    assert repo.verify(trusted_keys=[pub]) == []
    _rewrite_first_decision(repo, first, second)
    assert {i.problem for i in repo.verify(trusted_keys=[pub])} == {"not signed"}


def test_signatures_reject_other_keys_and_forged_sigs(tmp_path):
    trusted = generate_key(tmp_path / "trusted.pem")
    generate_key(tmp_path / "attacker.pem")
    repo = Repository.init(tmp_path / "logs", signing_key=tmp_path / "attacker.pem")
    oid = repo.commit(agent="a", intent="x")
    assert [i.problem for i in repo.verify(trusted_keys=[trusted])] == ["signed by an untrusted key"]
    path = repo._object_path(oid)
    obj = json.loads(path.read_text())
    obj["signature"]["public_key"] = trusted  # claim the trusted key without having it
    path.write_text(json.dumps(obj))
    assert [i.problem for i in repo.verify(trusted_keys=[trusted])] == ["signature does not match the record"]


def test_keygen_refuses_to_overwrite(tmp_path):
    generate_key(tmp_path / "k.pem")
    with pytest.raises(OALPError):
        generate_key(tmp_path / "k.pem")


def test_backdated_timestamps_are_rejected_and_detected(repo):
    repo.commit(agent="a", intent="first", timestamp="2026-06-01T00:00:00.000Z")
    with pytest.raises(OALPError):
        repo.commit(agent="a", intent="backdated", timestamp="2026-01-01T00:00:00.000Z")
    with pytest.raises(OALPError):
        repo.commit(agent="a", intent="bad", timestamp="yesterday")
    repo.commit(agent="a", intent="later", timestamp="2026-07-01T00:00:00.000Z")
    assert repo.verify() == []


def test_cli_without_repository_gives_clean_error(tmp_path, capsys):
    for cmd in (["branch"], ["log"], ["show"], ["verify"], ["checkout", "main"]):
        assert main(["-C", str(tmp_path), *cmd]) == 1
    assert "not an OALP repository" in capsys.readouterr().err


def test_cli_sign_and_verify(tmp_path, capsys):
    key, root = str(tmp_path / "k.pem"), str(tmp_path / "logs")
    assert main(["keygen", key]) == 0
    pub = capsys.readouterr().out.split("Public key: ")[1].split()[0]
    assert main(["-C", root, "init"]) == 0
    repo = Repository(root, signing_key=key)
    head = repo.commit(agent="a", intent="x")
    assert main(["-C", root, "verify", "--trusted-key", pub, "--expect", head]) == 0
    assert "signed by a trusted key" in capsys.readouterr().out
    assert main(["-C", root, "verify", "--expect", "deadbeef"]) == 1


def test_mcp_errors_reach_the_agent(tmp_path, monkeypatch):
    pytest.importorskip("mcp")
    import asyncio

    from oalp import mcp_server

    monkeypatch.setenv("OALP_ROOT", str(tmp_path))
    with pytest.raises(Exception, match="invalid branch name"):
        asyncio.run(mcp_server.mcp.call_tool("oalp_commit", {"agent_id": "a", "intent": "x", "branch": "../x"}))
    assert not (tmp_path / "x").exists()
