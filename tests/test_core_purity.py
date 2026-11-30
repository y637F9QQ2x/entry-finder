"""Static policy checks over the plugin sources (no plugin code is executed)."""

import ast
import io
import tokenize
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "entry_finder"
SOURCES = sorted(PACKAGE.rglob("*.py"))
CORE = [p for p in SOURCES if "core" in p.relative_to(PACKAGE).parts]
ENTRY = ROOT / "__init__.py"
TESTS = sorted((ROOT / "tests").rglob("*.py"))
LOCAL_NAMES = {PACKAGE.name, "core"} | {p.stem for p in SOURCES if p.stem != "__init__"}
STDLIB_FOR_CORE = {"__future__", "collections", "dataclasses", "json", "math", "re", "types", "typing"}
FORBIDDEN_MODULES = {"subprocess", "socket", "urllib", "http", "ftplib", "smtplib", "telnetlib", "ctypes", "pickle",
                     "marshal", "shelve", "requests", "multiprocessing", "webbrowser", "tomllib", "asyncio"}
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint", "input"}
FORBIDDEN_TYPING = {"Self", "override", "TypeAliasType", "ReadOnly", "TypeIs", "Never", "LiteralString"}
POST_310_NODES = {"TryStar", "TypeAlias", "TypeVar", "ParamSpec", "TypeVarTuple"}


def parse(path):
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path), feature_version=(3, 10))


def imports(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield 0, alias.name
        elif isinstance(node, ast.ImportFrom):
            yield node.level, node.module or ""


@pytest.mark.parametrize("path", SOURCES + [ENTRY], ids=lambda p: str(p.relative_to(ROOT)))
def test_sources_parse_with_the_python_3_10_grammar(path):
    tree = parse(path)
    assert not [type(n).__name__ for n in ast.walk(tree) if type(n).__name__ in POST_310_NODES]


@pytest.mark.parametrize("path", [p for p in SOURCES if p != PACKAGE / "__init__.py"],
                         ids=lambda p: str(p.relative_to(ROOT)))
def test_future_annotations(path):
    tree = parse(path)
    assert any(isinstance(n, ast.ImportFrom) and n.module == "__future__" and
               any(a.name == "annotations" for a in n.names) for n in tree.body)


@pytest.mark.parametrize("path", CORE, ids=lambda p: p.name)
def test_core_is_binary_ninja_free_and_stdlib_only(path):
    for level, module in imports(parse(path)):
        top = module.split(".")[0]
        assert "binaryninja" not in module, f"{path.name} imports {module}"
        if level == 0:
            assert top in STDLIB_FOR_CORE, f"{path.name} imports {module}"


@pytest.mark.parametrize("path", SOURCES + [ENTRY], ids=lambda p: str(p.relative_to(ROOT)))
def test_package_internal_imports_are_relative(path):
    for level, module in imports(parse(path)):
        if level == 0:
            assert module.split(".")[0] not in LOCAL_NAMES, f"{path.name}: absolute import of {module}"


def test_only_the_adapter_and_plugin_import_binary_ninja():
    importers = {p.name for p in SOURCES if any("binaryninja" in m for _l, m in imports(parse(p)))}
    assert importers == {"bn_adapter.py", "plugin.py"}


def test_entry_point_shape():
    tree = parse(ENTRY)
    [try_node] = tree.body
    assert isinstance(try_node, ast.Try)
    [handler] = try_node.handlers
    assert isinstance(handler.type, ast.Name) and handler.type.id == "ImportError"
    first = try_node.body[0]
    assert isinstance(first, ast.ImportFrom) and first.level == 1 and first.module == "entry_finder.plugin"


@pytest.mark.parametrize("path", SOURCES + [ENTRY], ids=lambda p: str(p.relative_to(ROOT)))
def test_no_dangerous_code(path):
    tree = parse(path)
    for _level, module in imports(tree):
        assert module.split(".")[0] not in FORBIDDEN_MODULES, f"{path.name} imports {module}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in FORBIDDEN_CALLS, f"{path.name} calls {node.func.id}"
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and isinstance(node.func.value,
                                                                                            ast.Name):
            assert (node.func.value.id, node.func.attr) not in {("os", "system"), ("os", "popen"),
                                                                ("os", "startfile")}
        if isinstance(node, ast.ImportFrom) and node.module == "typing":
            assert not {a.name for a in node.names} & FORBIDDEN_TYPING
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            assert (node.value.id, node.attr) != ("datetime", "UTC")
        if isinstance(node, ast.Name):
            assert node.id not in {"ExceptionGroup", "BaseExceptionGroup", "StrEnum"}


@pytest.mark.parametrize("path", CORE, ids=lambda p: p.name)
def test_core_has_no_module_level_mutable_state(path):
    """Module-level assignments in the core must be immutable (tuples, frozensets, mapping proxies ...)."""
    tree = parse(path)
    for node in tree.body:
        targets = []
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        else:
            continue
        names = [t.id for t in targets if isinstance(t, ast.Name)]
        if names == ["__all__"]:
            continue
        assert not isinstance(value, (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)), \
            f"{path.name}: {names} is a mutable module-level value"
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Name):
            assert value.func.id not in {"dict", "list", "set", "bytearray", "defaultdict"}, \
                f"{path.name}: {names} is a mutable module-level value"
    for node in ast.walk(tree):
        assert not isinstance(node, ast.Global), f"{path.name} uses 'global'"


def _quote(token_text):
    return token_text.lstrip("rRbBuUfF")[:1]


@pytest.mark.skipif(not hasattr(tokenize, "FSTRING_START"),
                    reason="Python < 3.12 already refuses to compile PEP 701 f-strings")
@pytest.mark.parametrize("path", SOURCES + TESTS + [ENTRY], ids=lambda p: str(p.relative_to(ROOT)))
def test_fstrings_are_python_3_10_compatible(path):
    """No PEP 701 f-strings: no reused quote character or backslash inside a replacement field."""
    problems = []
    quotes = []
    for token in tokenize.generate_tokens(io.StringIO(path.read_text(encoding="utf-8")).readline):
        if token.type == tokenize.FSTRING_START:
            if quotes and _quote(token.string) == quotes[-1]:
                problems.append((token.start, token.string))
            quotes.append(_quote(token.string))
        elif token.type == tokenize.FSTRING_END and quotes:
            quotes.pop()
        elif quotes and token.type == tokenize.STRING:
            if _quote(token.string) == quotes[-1] or "\\" in token.string:
                problems.append((token.start, token.string))
    assert not problems, problems
