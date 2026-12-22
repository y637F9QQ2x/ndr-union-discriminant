from __future__ import annotations

import json

import binaryninja as bn
import pytest

from ndr_union_discriminant import plugin

from pefixtures import FC_LONG, FC_UP, FormatString, empty, pointer, simple

BASE = 0x180001000


@pytest.fixture(autouse=True)
def _settings():
    plugin._register_settings()
    plugin._RUNNING.clear()
    yield
    plugin._RUNNING.clear()


def set_bool(name, value):
    bn.Settings().set_bool(plugin._key(name), value)


def view_with_unions(filename="rpcss.dll"):
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    fs.encapsulated_union(FC_LONG, [simple(FC_LONG), pointer(pd)], default=empty())
    blob = fs.finish()
    return bn.BinaryView(blob, start=BASE, sections=[bn.Section(".rdata", BASE, len(blob))], filename=filename)


def empty_view(filename="empty.bin"):
    return bn.BinaryView(b"\x00" * 64, start=BASE, filename=filename)


def test_options_from_settings(monkeypatch):
    assert plugin.Options.from_settings() == plugin.Options()
    set_bool("scanAllSections", True)
    set_bool("reportScalarUnions", True)
    options = plugin.Options.from_settings()
    assert options.scan_all_sections and options.report_scalar_unions
    audit_opts = options.audit_options()
    assert audit_opts.scan_all_sections and audit_opts.report_scalar_unions
    bn.Settings.reset()
    assert plugin.Options.from_settings() == plugin.Options()
    plugin._register_settings()
    monkeypatch.setattr(bn.Settings, "get_bool", lambda self, key, resource=None: 1 / 0)
    assert plugin.Options.from_settings() == plugin.Options()


def test_settings_registration_failure_is_logged(monkeypatch):
    bn.Settings.reset()
    monkeypatch.setattr(bn.Settings, "register_setting", lambda self, key, properties: False)
    plugin._register_settings()
    assert sum("could not be registered" in t for _l, t, _g in bn.LOG) == len(plugin.SETTINGS)


def test_audit_command_reports():
    view = view_with_unions()
    task = plugin.audit_unions(view)
    assert task.completed and task.audit.findings
    _v, title, markdown, _plain = bn.REPORTS[-1]
    assert title == "NDR Union Discriminant Auditor: rpcss.dll"
    assert "type-confusion-precondition" in markdown
    assert view.query_metadata(plugin.adapter.METADATA_KEY)["findings"] == len(task.audit.findings)


def test_audit_command_reports_even_with_show_report_off():
    view = view_with_unions()
    set_bool("showReport", False)
    task = plugin.audit_unions(view)  # the audit command forces the report on
    assert task.completed and bn.REPORTS


def test_audit_nothing_found():
    view = empty_view()
    bn.STATE["ui"] = True
    task = plugin.audit_unions(view)
    assert task.completed and not task.audit.findings
    assert "No NDR unions were flagged" in bn.REPORTS[-1][2]


def test_comment_command_writes_comments():
    view = view_with_unions()
    task = plugin.comment_unions(view)
    assert task.completed and task.commented == len(task.audit.findings)
    assert any(c.startswith("[ndr-union-discriminant]") for c in view.comments.values())


def test_comment_command_nothing_to_comment():
    view = empty_view()
    task = plugin.comment_unions(view)
    assert task.completed and task.commented == 0


def test_export_command_writes_json(tmp_path):
    view = view_with_unions()
    target = tmp_path / "out.json"
    bn.queue_response("get_save_filename_input", str(target))
    task = plugin.export_findings(view)
    assert task.completed
    data = json.loads(target.read_text(encoding="utf-8"))
    assert data["tool"] == "ndr-union-discriminant" and data["findings"]
    bn.queue_response("get_save_filename_input", None)
    assert plugin.export_findings(view) is None
    bn.queue_response("get_save_filename_input", str(tmp_path / "missing" / "x.json"))
    assert not plugin.export_findings(view).completed
    assert any("Could not write" in t for _l, t, _g in bn.LOG if _l == "error")


def test_analysis_is_cached_until_the_view_or_settings_change():
    view = view_with_unions()
    first = plugin.audit_unions(view).audit
    assert plugin.audit_unions(view).audit is first
    set_bool("reportScalarUnions", True)
    second = plugin.audit_unions(view).audit
    assert second is not first
    view._segments.append(bn.Segment(view.end, 0))
    assert plugin.audit_unions(view).audit is not second


def test_session_store_problems_are_tolerated(monkeypatch):
    view = view_with_unions()

    class Locked(dict):
        def __setitem__(self, key, value):
            raise RuntimeError("read only")

    monkeypatch.setattr(type(view), "session_data", property(lambda self: Locked()))
    task = plugin.audit_unions(view)
    assert task.completed and any("could not cache" in t for _l, t, _g in bn.LOG)


def test_remove_comments_command():
    view = view_with_unions()
    plugin.comment_unions(view)
    bn.STATE["ui"] = True
    bn.queue_response("show_message_box", bn.MessageBoxButtonResult.NoButton)
    assert plugin.remove_comments_command(view) is None
    task = plugin.remove_comments_command(view)
    assert task.count > 0 and "Removed the [ndr-union-discriminant] lines" in bn.MESSAGES[-1][1]
    assert plugin.remove_comments_command(view).count == 0
    assert "No [ndr-union-discriminant] comment lines" in bn.MESSAGES[-1][1]


def test_only_one_task_per_view():
    view = view_with_unions()
    plugin._RUNNING.add(plugin._view_key(view))
    assert plugin.audit_unions(view) is None
    assert any("already running" in t for _l, t, _g in bn.LOG)
    plugin._RUNNING.clear()
    assert plugin.audit_unions(view).completed and not plugin._RUNNING


def test_task_failures_are_logged(monkeypatch):
    view = view_with_unions()
    bn.STATE["ui"] = True
    monkeypatch.setattr(plugin, "scan_space", lambda *a, **k: 1 / 0)
    task = plugin.audit_unions(view)
    assert not task.completed and not plugin._RUNNING
    assert any("AuditTask failed" in t for _l, t, _g in bn.LOG if _l == "error")
    assert "The command failed" in bn.MESSAGES[-1][1]


def test_cancelled_task(monkeypatch):
    view = view_with_unions()
    task = plugin.CommentTask(view)
    task.cancel()
    plugin._launch(view, task)
    assert not task.completed and any(t == "cancelled" for _l, t, _g in bn.LOG)


def test_launch_failure_releases_the_guard(monkeypatch):
    view = view_with_unions()
    task = plugin.AuditTask(view)
    monkeypatch.setattr(task, "start", lambda: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        plugin._launch(view, task)
    assert not plugin._RUNNING


def test_commands_are_registered_even_when_the_settings_fail(monkeypatch):
    monkeypatch.setattr(bn.Settings, "register_group", lambda self, group, title: 1 / 0)
    plugin._REGISTERED = False
    try:
        plugin.register()
        assert len(bn.PluginCommand.registered) == len(plugin.COMMANDS)
        assert any("settings could not be registered" in t for _l, t, _g in bn.LOG if _l == "warn")
    finally:
        plugin._REGISTERED = False


def test_register_is_idempotent():
    plugin._REGISTERED = False
    try:
        plugin.register()
        count = len(bn.PluginCommand.registered)
        plugin.register()
        assert len(bn.PluginCommand.registered) == count == len(plugin.COMMANDS)
    finally:
        plugin._REGISTERED = False
    check = bn.PluginCommand.find("NDR Union Discriminant Auditor\\Audit NDR Unions")["is_valid"]
    assert check(object()) is True and check(None) is False


def test_wrappers_contain_failures():
    bn.STATE["ui"] = True

    def broken(bv):
        raise RuntimeError("bad")

    assert plugin._safe(broken)(None) is None and bn.MESSAGES[-1][1] == "bad"
    assert plugin._safe_check(lambda bv: 1 / 0)(None) is False
    assert plugin._safe_check(lambda bv: 1)(None) is True


def test_file_names_and_titles():
    assert plugin._file_name(bn.BinaryView(b"", filename="C:\\a\\b.dll")) == "b.dll"
    assert plugin._file_name(bn.BinaryView(b"", filename="/x/y.so")) == "y.so"
    assert plugin._file_name(bn.BinaryView(b"", filename="")) == "view"
    assert plugin._title(bn.BinaryView(b"", filename="/x/y.so")) == "NDR Union Discriminant Auditor: y.so"

    class NoFile:
        pass

    assert plugin._file_name(NoFile()) == "view" and plugin._view_key(NoFile())[0] == "object"


def test_file_name_falls_back_when_display_name_raises(monkeypatch):
    view = view_with_unions(filename="/x/app.dll")
    monkeypatch.setattr(type(view.file), "display_name", property(lambda self: 1 / 0))
    assert plugin._file_name(view) == "app.dll"


def test_cached_audit_is_dropped_when_the_view_bytes_are_written():
    view = view_with_unions()
    first = plugin.audit_unions(view).audit
    assert first.findings and plugin.audit_unions(view).audit is first  # cached
    view.write(first.findings[0].address, b"\x00")  # patch the union opcode away
    second = plugin.audit_unions(view).audit
    assert second is not first and not second.findings
    assert len(view.notifications) == 1  # the watch is registered once per view


def test_a_write_during_the_scan_keeps_the_result_out_of_the_cache(monkeypatch):
    view = view_with_unions()
    real_scan = plugin.scan_space

    def scan_then_write(*args, **kwargs):
        audit = real_scan(*args, **kwargs)
        view.write(BASE, b"\x00")
        return audit

    monkeypatch.setattr(plugin, "scan_space", scan_then_write)
    plugin.audit_unions(view)
    assert plugin.CACHE_KEY not in view.session_data


def test_view_that_cannot_report_byte_changes_is_not_cached(monkeypatch):
    view = view_with_unions()
    monkeypatch.setattr(type(view), "register_notification", property(lambda self: None))
    first = plugin.audit_unions(view).audit
    assert plugin.audit_unions(view).audit is not first and plugin.CACHE_KEY not in view.session_data


def test_skipped_segment_marks_the_audit_partial(monkeypatch):
    from ndr_union_discriminant import bn_adapter
    view = view_with_unions()
    monkeypatch.setattr(bn_adapter, "MAX_IMAGE_BYTES", 0)
    monkeypatch.setattr(bn_adapter.address_space_from_view, "__defaults__", (0, None))
    task = plugin.audit_unions(view)
    assert task.audit.coverage_capped and any("not scanned" in w for w in task.audit.warnings)
    assert "not scanned" in bn.REPORTS[-1][2]


def test_metadata_truncation_is_logged_at_warn(monkeypatch):
    from ndr_union_discriminant.core import report as report_mod
    monkeypatch.setattr(report_mod, "MAX_METADATA_FINDINGS", 0)
    view = view_with_unions()
    task = plugin.audit_unions(view)
    assert task.completed and task.audit.findings
    assert view.query_metadata(plugin.adapter.METADATA_KEY)["entries_truncated"] is True
    assert any(level == "warn" and "view metadata lists only the first 0" in text for level, text, _g in bn.LOG)
    _v, _title, markdown, plaintext = bn.REPORTS[-1]
    assert "view metadata lists only the first 0" in markdown and "view metadata lists only" in plaintext


def test_view_read_is_chunked_and_cancellable(monkeypatch):
    monkeypatch.setattr(plugin.adapter, "READ_CHUNK", 4)
    view = view_with_unions()
    reads = []
    original = type(view).read

    def counting(self, addr, length):
        reads.append(length)
        return original(self, addr, length)

    monkeypatch.setattr(type(view), "read", counting)
    task = plugin.audit_unions(view)
    assert task.completed and task.audit.findings and len(reads) > 1 and max(reads) <= 4

    view = view_with_unions()
    task = plugin.AuditTask(view)
    task.cancel()
    task.run()
    assert not task.completed and any(level == "warn" and text == "cancelled" for level, text, _g in bn.LOG)
