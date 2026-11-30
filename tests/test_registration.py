"""Load the repository's entry point the way Binary Ninja does: as a package with an arbitrary name."""

import importlib.util
import sys
import uuid
from pathlib import Path

import binaryninja as bn
import pytest

ROOT = Path(__file__).resolve().parent.parent
EXPECTED_COMMANDS = {
    "Main Finder\\Find main/WinMain/DllMain and Annotate": "view",
    "Main Finder\\Find main/WinMain/DllMain (Report Only)": "view",
    "Main Finder\\Find and Annotate From Current Function": "function",
    "Main Finder\\Find From Current Function (Report Only)": "function",
    "Main Finder\\Annotate Current Function As...": "function",
    "Main Finder\\Show Last Results": "view",
    "Main Finder\\Export Last Results as JSON...": "view",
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
    assert all(callable(c["action"]) and callable(c["is_valid"]) for c in bn.PluginCommand.registered)
    plugin = sys.modules[f"{name}.entry_finder.plugin"]
    assert sys.modules[f"{name}.entry_finder.bn_adapter"] is plugin.adapter
    assert f"{name}.entry_finder.core.matcher" in sys.modules  # relative imports resolved inside the package
    assert bn.Settings().contains("entry_finder.minConfidence")


def test_second_register_call_is_a_no_op(unload):
    name = load_entry_point()
    unload.append(name)
    plugin = sys.modules[f"{name}.entry_finder.plugin"]
    before = list(bn.PluginCommand.registered)
    plugin.register()
    plugin.register()
    assert bn.PluginCommand.registered == before and len(before) == len(EXPECTED_COMMANDS)


def test_two_installations_do_not_share_state(unload):
    first, second = load_entry_point(), load_entry_point()
    unload.extend([first, second])
    assert sys.modules[f"{first}.entry_finder.plugin"] is not sys.modules[f"{second}.entry_finder.plugin"]
    assert len(bn.PluginCommand.registered) == 2 * len(EXPECTED_COMMANDS)


def test_entry_point_is_silent_without_binary_ninja(unload, monkeypatch):
    monkeypatch.setitem(sys.modules, "binaryninja", None)  # "import binaryninja" now raises ImportError
    name = load_entry_point()
    unload.append(name)
    assert bn.PluginCommand.registered == []
    assert f"{name}.entry_finder.plugin" not in sys.modules


def test_import_errors_inside_the_plugin_are_not_hidden(unload, monkeypatch):
    # Inside Binary Ninja a broken plugin module must show up in the log, not silently drop the commands.
    name = f"installed_{uuid.uuid4().hex}"
    unload.append(name)
    monkeypatch.setitem(sys.modules, f"{name}.entry_finder.core.report", None)
    with pytest.raises(ImportError, match="core.report"):
        load_entry_point(name)
    assert bn.PluginCommand.registered == []


def test_entry_point_imported_as_a_plain_module_is_silent():
    # pytest (--import-mode=importlib) and linters may import the repository's __init__.py as a
    # top-level module without a parent package, where the relative import cannot work.
    spec = importlib.util.spec_from_file_location("__init__", ROOT / "__init__.py")
    module = importlib.util.module_from_spec(spec)
    assert not module.__package__
    spec.loader.exec_module(module)
    assert bn.PluginCommand.registered == []


def test_registered_actions_work_through_the_wrappers(unload, monkeypatch):
    import views

    name = load_entry_point()
    unload.append(name)
    commands = {c["name"]: c for c in bn.PluginCommand.registered}
    show = commands["Main Finder\\Show Last Results"]
    bv = views.elf_glibc_view()
    assert show["is_valid"](bv) is True and show["is_valid"](None) is False
    assert show["action"](bv) is None  # nothing stored yet; the wrapper returns the action's result
    task = commands["Main Finder\\Find main/WinMain/DllMain and Annotate"]["action"](bv)
    assert task.completed and bv.get_function_at(views.ELF_MAIN).name == "main"
    function_command = commands["Main Finder\\Find and Annotate From Current Function"]
    assert function_command["is_valid"](None, None) is False

    def refuse(*args, **kwargs):
        raise RuntimeError("task could not start")

    monkeypatch.setattr(sys.modules[f"{name}.entry_finder.plugin"], "FindTask", refuse)
    func = bv.get_function_at(views.ELF_START)
    assert function_command["action"](bv, func) is None  # the wrapper logs instead of raising
    assert any("task could not start" in e[1] for e in bn.LOG if e[0] == "error")
