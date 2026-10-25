"""The least privilege policy is published twice: as JSON for manual setup and inside the
CloudFormation template. They must grant exactly the same actions."""

from __future__ import annotations

import json
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


class _CfnLoader(yaml.SafeLoader):
    pass


def _tag(loader, suffix, node):
    return None


_CfnLoader.add_multi_constructor("!", _tag)


def _actions(statements) -> set[str]:
    return {a for s in statements for a in s["Action"]}


def test_policy_json_matches_cloudformation():
    standalone = json.loads((ROOT / "policy" / "cce-read-only-policy.json").read_text())
    # _CfnLoader extends SafeLoader and only discards CloudFormation tags such as !Ref.
    raw = (ROOT / "infra" / "cce-audit-role.yaml").read_text()
    template = yaml.load(raw, Loader=_CfnLoader)  # noqa: S506
    in_template = template["Resources"]["ReadOnlyPolicy"]["Properties"]["PolicyDocument"]
    assert _actions(standalone["Statement"]) == _actions(in_template["Statement"])


def test_policy_is_read_only():
    standalone = json.loads((ROOT / "policy" / "cce-read-only-policy.json").read_text())
    for action in _actions(standalone["Statement"]):
        verb = action.split(":")[1]
        assert verb.startswith(("Describe", "Get", "List", "GenerateCredentialReport")), action
        assert "*" not in action


def test_control_matrix_doc_matches_code():
    from cce.registry import all_controls
    from cce.report import control_matrix_markdown

    expected = control_matrix_markdown([c for c, _ in all_controls()], detailed=True)
    committed = (ROOT / "docs" / "control-matrix.md").read_text()
    assert committed == expected, "Regenerate with: cce controls --markdown --detailed"
