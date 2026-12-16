import json
from unittest.mock import patch

import pytest

from scripts import lab


def test_unowned_registry_is_rejected():
    with patch.object(lab, "docker_json", return_value=[{"Config": {"Labels": {}}}]):
        with pytest.raises(RuntimeError, match="ownership mismatch"):
            lab.labeled("container", lab.REGISTRY)


def test_foreign_cluster_without_record_is_rejected(tmp_path):
    with patch.object(lab, "STATE", tmp_path), patch.object(lab, "nodes", return_value=[{"Id": "foreign"}]):
        with pytest.raises(RuntimeError, match="without this project's ownership record"):
            lab.owned_nodes()


def test_replaced_cluster_node_is_rejected(tmp_path):
    (tmp_path / "owner.json").write_text(json.dumps({"root": str(lab.ROOT), "node_ids": ["original"]}))
    with patch.object(lab, "STATE", tmp_path), patch.object(lab, "nodes", return_value=[{"Id": "replacement"}]):
        with pytest.raises(RuntimeError, match="does not match"):
            lab.owned_nodes()


@pytest.mark.parametrize("context,server", [
    ("kind-unrelated", "https://127.0.0.1:16443"),
    (lab.CONTEXT, "https://external.example.invalid:6443"),
])
def test_wrong_context_or_server_prevents_mutation(context, server):
    config = {"current-context": context, "clusters": [{"cluster": {"server": server}}]}
    with patch.object(lab, "owned_nodes", return_value=[{}, {}]), \
         patch.object(lab, "tool", return_value="kubectl"), \
         patch.object(lab, "run", return_value=json.dumps(config)) as command:
        with pytest.raises(RuntimeError, match="unexpected"):
            lab.kube("delete", "namespace", "production")
        # Only a local config read was executed; no API mutation was attempted.
        assert command.call_count == 1
        assert "view" in command.call_args.args


def test_down_checks_context_before_deleting():
    with patch.object(lab, "owned_nodes", return_value=[{}, {}]), \
         patch.object(lab, "exists", return_value=False), \
         patch.object(lab, "verify_context", side_effect=RuntimeError("unexpected context")), \
         patch.object(lab, "run") as command:
        with pytest.raises(RuntimeError, match="unexpected context"):
            lab.down()
        command.assert_not_called()


def test_missing_docker_resource_is_absent():
    with patch.object(lab, "run", return_value="[]"):
        assert not lab.exists("container", "missing")
