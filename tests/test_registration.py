"""Load the repository's entry point the way Binary Ninja does: as a package with an arbitrary name."""

from __future__ import annotations

import importlib.util
import sys
import uuid
from pathlib import Path

import binaryninja as bn
import pytest

ROOT = Path(__file__).resolve().parent.parent
MENU = "NDR Union Discriminant Auditor"
EXPECTED_COMMANDS = {
    f"{MENU}\\Audit NDR Unions": "view",
    f"{MENU}\\Comment Flagged Unions": "view",
    f"{MENU}\\Export Findings...": "view",
    f"{MENU}\\Remove [ndr-union-discriminant] Comments": "view",
}


def load_entry_point(name=None):
    name = name or f"installed_{uuid.uuid4().hex}"
    spec = importlib.util.spec_from_file_location(name, ROOT / "__init__.py", submodule_search_locations=[str(ROOT)])
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return name


@pytest.fixture
def unload():
    names = []
    yield names
    for name in names:
        for key in [k for k in sys.modules if k == name or k.startswith(name + ".")]:
            del sys.modules[key]


def test_commands_registered_under_a_random_package_name(unload):
    name = load_entry_point()
    unload.append(name)
    registered = {c["name"]: c["kind"] for c in bn.PluginCommand.registered}
    assert registered == EXPECTED_COMMANDS
    assert all(callable(c["action"]) and callable(c["is_valid"]) and c["description"]
               for c in bn.PluginCommand.registered)
    plugin = sys.modules[f"{name}.ndr_union_discriminant.plugin"]
    assert sys.modules[f"{name}.ndr_union_discriminant.bn_adapter"] is plugin.adapter
    assert f"{name}.ndr_union_discriminant.core.unions" in sys.modules  # relative imports resolved inside the package
    assert bn.Settings().contains("ndr_union_discriminant.scanAllSections")


def test_second_register_call_is_a_no_op(unload):
    name = load_entry_point()
    unload.append(name)
    plugin = sys.modules[f"{name}.ndr_union_discriminant.plugin"]
    before = list(bn.PluginCommand.registered)
    plugin.register()
    plugin.register()
    assert bn.PluginCommand.registered == before and len(before) == len(EXPECTED_COMMANDS)


def test_entry_point_is_silent_without_binary_ninja(unload, monkeypatch):
    monkeypatch.setitem(sys.modules, "binaryninja", None)  # "import binaryninja" now raises ImportError
    name = load_entry_point()
    unload.append(name)
    assert bn.PluginCommand.registered == []
    assert f"{name}.ndr_union_discriminant.plugin" not in sys.modules


def test_import_errors_inside_the_plugin_are_not_hidden(unload, monkeypatch):
    name = f"installed_{uuid.uuid4().hex}"
    unload.append(name)
    monkeypatch.setitem(sys.modules, f"{name}.ndr_union_discriminant.core.report", None)
    with pytest.raises(ImportError, match="core.report"):
        load_entry_point(name)
    assert bn.PluginCommand.registered == []


def test_entry_point_imported_as_a_plain_module_is_silent():
    spec = importlib.util.spec_from_file_location("__init__", ROOT / "__init__.py")
    module = importlib.util.module_from_spec(spec)
    assert not module.__package__
    spec.loader.exec_module(module)
    assert bn.PluginCommand.registered == []


def test_registered_actions_work_through_the_wrappers(unload):
    name = load_entry_point()
    unload.append(name)
    commands = {c["name"]: c for c in bn.PluginCommand.registered}
    audit = commands[f"{MENU}\\Audit NDR Unions"]
    bv = bn.BinaryView(b"\x90" * 64, start=0x1000)
    assert audit["is_valid"](bv) is True and audit["is_valid"](None) is False
    task = audit["action"](bv)
    assert task.completed and bn.REPORTS and "No NDR unions were flagged" in bn.REPORTS[-1][2]
    # a None view fails inside the task, which is logged rather than raised through the wrapper
    failed = audit["action"](None)
    assert failed is not None and not failed.completed
    assert any("AuditTask failed" in t for lvl, t, _g in bn.LOG if lvl == "error")
