"""Keep the fake Binary Ninja API honest: compare it with the real Python API sources.

The real sources are only parsed (``ast``), never imported, so no Binary Ninja
core or license is needed.  The test is skipped when no installation is found;
set ``BN_PYTHON_API`` to the directory that contains ``binaryninja/`` to point
it at a specific installation.
"""

import ast
import functools
import inspect
import os
from pathlib import Path

import binaryninja as fake
import pytest


def _candidates():
    if os.environ.get("BN_PYTHON_API"):
        yield Path(os.environ["BN_PYTHON_API"])
    local = os.environ.get("LOCALAPPDATA")
    if local:
        yield Path(local) / "Programs" / "Vector35" / "BinaryNinja" / "python"
    for env in ("ProgramFiles", "ProgramFiles(x86)"):
        if os.environ.get(env):
            yield Path(os.environ[env]) / "Vector35" / "BinaryNinja" / "python"
    yield Path("/Applications/Binary Ninja.app/Contents/Resources/python")
    yield Path.home() / "binaryninja" / "python"
    yield Path("/opt/binaryninja/python")


API = next((p / "binaryninja" for p in _candidates() if (p / "binaryninja" / "binaryview.py").is_file()), None)
pytestmark = pytest.mark.skipif(API is None, reason="no Binary Ninja Python API sources found")

MODULE_FUNCTIONS = {
    "log.py": ["log_debug", "log_info", "log_warn", "log_error"],
    "interaction.py": ["show_message_box", "show_markdown_report", "show_plain_text_report", "get_choice_input",
                       "get_text_line_input", "get_open_filename_input", "get_save_filename_input"],
    "__init__.py": ["core_ui_enabled"],
    "mainthread.py": ["execute_on_main_thread"],
}
CLASS_METHODS = {
    ("plugin.py", "PluginCommand"): ["register", "register_for_address", "register_for_function"],
    ("settings.py", "Settings"): ["register_group", "register_setting", "contains", "keys", "get_bool", "get_double",
                                  "get_integer", "get_string", "set_bool", "set_double", "set_integer", "set_string"],
    ("plugin.py", "BackgroundTask"): ["__init__", "finish", "cancel"],
    ("plugin.py", "BackgroundTaskThread"): ["__init__", "run", "start", "join"],
    ("binaryview.py", "BinaryView"): ["read", "write", "read_pointer", "is_offset_executable", "get_function_at",
                                      "get_sections_at",
                                      "get_functions_by_name", "get_symbol_at", "get_symbols_by_name",
                                      "define_user_symbol", "get_callees", "create_user_function",
                                      "parse_type_string", "get_comment_at", "set_comment_at", "store_metadata",
                                      "query_metadata", "remove_metadata", "undoable_transaction",
                                      "begin_undo_actions", "commit_undo_actions", "revert_undo_actions",
                                      "get_functions_containing", "show_markdown_report",
                                      "show_plain_text_report", "update_analysis_and_wait", "add_function",
                                      "create_tag_type", "get_tag_type", "navigate"],
    ("function.py", "Function"): ["get_comment_at", "set_comment_at", "set_user_type", "add_tag",
                                  "get_function_tags", "remove_user_function_tags_of_type"],
    ("platform.py", "Platform"): ["get_associated_platform_by_address"],
    ("architecture.py", "Architecture"): ["get_associated_arch_by_address"],
    ("types.py", "Symbol"): ["__init__"],
}
CLASS_ATTRIBUTES = {
    ("binaryview.py", "BinaryView"): ["start", "end", "length", "arch", "platform", "view_type", "file", "parent_view",
                                      "segments", "sections", "entry_point", "entry_function", "address_size",
                                      "analysis_progress", "view"],
    ("binaryview.py", "AnalysisProgress"): ["state", "count", "total"],
    ("filemetadata.py", "FileMetadata"): ["session_id"],
    ("binaryview.py", "TagType"): ["name", "icon"],
    ("binaryview.py", "Tag"): ["data"],
    ("basicblock.py", "BasicBlock"): ["start", "end", "outgoing_edges"],
    ("basicblock.py", "BasicBlockEdge"): ["source", "target"],
    ("variable.py", "CoreVariable"): ["source_type", "storage"],
    ("variable.py", "RegisterValue"): ["value", "offset", "type"],
    ("binaryview.py", "Section"): ["name", "type", "start", "end", "length", "__contains__"],
    ("binaryview.py", "Segment"): ["start", "end", "length", "executable"],
    ("function.py", "Function"): ["start", "name", "symbol", "arch", "view", "mlil", "medium_level_il",
                                  "parameter_vars", "call_sites", "has_user_type", "comment", "can_return"],
    ("types.py", "CoreSymbol"): ["name", "short_name", "full_name", "raw_name", "address", "auto", "type",
                                 "binding"],
    ("plugin.py", "BackgroundTask"): ["progress", "cancelled", "finished", "can_cancel"],
    ("mediumlevelil.py", "MediumLevelILInstruction"): ["operation", "address", "value", "instr_index"],
    ("mediumlevelil.py", "MediumLevelILFunction"): ["instructions", "source_function", "basic_blocks"],
    ("mediumlevelil.py", "MediumLevelILRet"): ["src"],
    ("mediumlevelil.py", "MediumLevelILJump"): ["dest"],
    ("mediumlevelil.py", "MediumLevelILBinaryBase"): ["left", "right"],
    ("mediumlevelil.py", "MediumLevelILSetVarField"): ["dest", "offset", "src"],
    ("mediumlevelil.py", "MediumLevelILCall"): ["dest", "params", "output"],
    ("mediumlevelil.py", "MediumLevelILTailcall"): ["dest", "params", "output"],
    ("mediumlevelil.py", "MediumLevelILConstPtr"): ["constant"],
    ("mediumlevelil.py", "MediumLevelILConst"): ["constant"],
    ("mediumlevelil.py", "MediumLevelILImport"): ["constant"],
    ("mediumlevelil.py", "MediumLevelILExternPtr"): ["constant", "offset"],
    ("mediumlevelil.py", "MediumLevelILVar"): ["src"],
    ("mediumlevelil.py", "MediumLevelILVarField"): ["src", "offset"],
    ("mediumlevelil.py", "MediumLevelILAddressOf"): ["src"],
    ("mediumlevelil.py", "MediumLevelILLoad"): ["src"],
    ("mediumlevelil.py", "MediumLevelILSetVar"): ["dest", "src"],
    ("mediumlevelil.py", "MediumLevelILUnaryBase"): ["src"],
    ("binaryview.py", "ReferenceSource"): [],
}
ENUMS = ["MessageBoxButtonSet", "MessageBoxIcon", "MessageBoxButtonResult", "SettingsScope", "SymbolType",
         "SymbolBinding", "SegmentFlag", "HighlightStandardColor", "MediumLevelILOperation", "RegisterValueType",
         "VariableSourceType", "AnalysisState"]


@functools.lru_cache(maxsize=None)
def _tree(name):
    return ast.parse((API / name).read_text(encoding="utf-8"))


def _real_params(node):
    args = node.args
    names = [a.arg for a in args.posonlyargs + args.args]
    if names and names[0] in ("self", "cls"):
        names = names[1:]
    return names + [a.arg for a in args.kwonlyargs]


def _fake_params(func):
    params = list(inspect.signature(func).parameters.values())
    return [p.name for p in params if p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)]


def _class(tree, name):
    return next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == name)


def _defined(cls_node):
    names = {n.name for n in cls_node.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    for node in cls_node.body:  # dataclass-style fields
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.add(node.target.id)
    return names


@pytest.mark.parametrize("module, name", [(m, n) for m, names in MODULE_FUNCTIONS.items() for n in names])
def test_module_functions(module, name):
    real = next(n for n in _tree(module).body if isinstance(n, ast.FunctionDef) and n.name == name)
    assert _fake_params(getattr(fake, name)) == _real_params(real)


@pytest.mark.parametrize("module, cls, name", [(m, c, n) for (m, c), names in CLASS_METHODS.items() for n in names])
def test_class_methods(module, cls, name):
    real = next(n for n in _class(_tree(module), cls).body if isinstance(n, ast.FunctionDef) and n.name == name)
    method = inspect.getattr_static(getattr(fake, cls), name)
    if isinstance(method, (classmethod, staticmethod)):
        method = method.__func__
    if hasattr(method, "__wrapped__"):  # contextmanager-decorated methods
        method = method.__wrapped__
    params = _fake_params(method)
    if params and params[0] in ("self", "cls"):
        params = params[1:]
    assert params == _real_params(real)


@pytest.mark.parametrize("module, cls, name",
                         [(m, c, n) for (m, c), names in CLASS_ATTRIBUTES.items() for n in names])
def test_attributes_used_by_the_plugin_exist(module, cls, name):
    assert name in _defined(_class(_tree(module), cls)), f"{cls}.{name} is not defined by the real API"


@pytest.mark.parametrize("name", ENUMS)
def test_enum_values(name):
    real = _class(_tree("enums.py"), name)
    values = {t.targets[0].id: ast.literal_eval(t.value) for t in real.body
              if isinstance(t, ast.Assign) and isinstance(t.targets[0], ast.Name)}
    assert {m.name: int(m.value) for m in getattr(fake, name)}.items() <= values.items()


def _star_exports(module):
    tree = _tree(f"{module}.py")
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "__all__" for t in node.targets):
            return set(ast.literal_eval(node.value))
    return {n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and not n.name.startswith("_")}


def _exported_names():
    names = set()
    for node in _tree("__init__.py").body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.ImportFrom) and node.level == 1 and (API / f"{node.module}.py").is_file():
            if any(alias.name == "*" for alias in node.names):
                names |= _star_exports(node.module)
            else:
                names.update(alias.asname or alias.name for alias in node.names)
    return names


def test_every_binaryninja_attribute_the_plugin_uses_is_exported():
    package = Path(__file__).resolve().parent.parent / "entry_finder"
    used = set()
    for source in (package / "bn_adapter.py", package / "plugin.py"):
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "bn":
                used.add(node.attr)
    assert used >= {"PluginCommand", "Settings", "BackgroundTaskThread", "log_info", "Symbol", "SymbolType"}
    assert used <= _exported_names()
    assert used <= set(dir(fake))


def test_mlil_operation_names_used_by_the_adapter_exist():
    from entry_finder import bn_adapter

    real = _class(_tree("enums.py"), "MediumLevelILOperation")
    names = {t.targets[0].id for t in real.body if isinstance(t, ast.Assign) and isinstance(t.targets[0], ast.Name)}
    used = set(bn_adapter._CALLS | bn_adapter._CONSTANTS | bn_adapter._WRAPPERS | bn_adapter._VARIABLES)
    used |= bn_adapter._ARITHMETIC | bn_adapter._NO_RETURN | bn_adapter._OTHER_OPERATIONS
    assert used <= names


def test_names_the_adapter_compares_exist():
    from entry_finder import bn_adapter

    enums = _tree("enums.py")
    states = {t.targets[0].id for t in _class(enums, "AnalysisState").body if isinstance(t, ast.Assign)}
    assert bn_adapter._BUSY_STATES <= states and {"InitialState", "HoldState", "IdleState"} <= states
    values = {t.targets[0].id for t in _class(enums, "RegisterValueType").body if isinstance(t, ast.Assign)}
    assert bn_adapter._DATAFLOW_CONSTANTS <= values
    sources = {t.targets[0].id for t in _class(enums, "VariableSourceType").body if isinstance(t, ast.Assign)}
    assert "StackVariableSourceType" in sources


def test_import_symbol_type_names_exist():
    from entry_finder import bn_adapter

    real = _class(_tree("enums.py"), "SymbolType")
    names = {t.targets[0].id for t in real.body if isinstance(t, ast.Assign) and isinstance(t.targets[0], ast.Name)}
    assert bn_adapter._IMPORT_SYMBOLS <= names
