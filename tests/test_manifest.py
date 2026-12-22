"""plugin.json and the repository files must satisfy the Binary Ninja extension-repository rules."""

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
REQUIRED = {
    "pluginmetadataversion": int,
    "name": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "author": str,
    "minimumbinaryninjaversion": int,
}
VALID_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
FORBIDDEN_NAME_WORDS = ("binary ninja", "binaryninja", "binja", "plugin", "extension")
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)(\.(0|[1-9]\d*))?$")
MIT_TEXT = """MIT License

Copyright (c) 2026 Kazuma Matsumoto

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


def _no_duplicates(pairs):
    keys = [k for k, _v in pairs]
    assert len(keys) == len(set(keys)), f"duplicate keys: {keys}"
    return dict(pairs)


@pytest.fixture(scope="module")
def manifest():
    return json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"), object_pairs_hook=_no_duplicates)


def test_required_keys_and_types(manifest):
    for key, kind in REQUIRED.items():
        assert key in manifest, key
        assert isinstance(manifest[key], kind) and not isinstance(manifest[key], bool), key


def test_metadata_values(manifest):
    assert manifest["pluginmetadataversion"] == 2
    assert manifest["api"] == ["python3"]
    assert manifest["type"] == ["helper"] and set(manifest["type"]) <= VALID_TYPES
    assert manifest["platforms"] == ["Darwin", "Linux", "Windows"]
    assert set(manifest["installinstructions"]) == set(manifest["platforms"])
    assert all(isinstance(v, str) and v for v in manifest["installinstructions"].values())
    assert manifest["dependencies"] == {}
    long = manifest["longdescription"]
    assert 200 <= len(long) <= 4000 and "\n\n" in long  # shown by the Extension Manager
    from entry_finder import plugin

    for _method, name, _description, _action, _check in plugin.COMMANDS:
        assert name in long, name
    # Markdown the Extension Manager shows instead of the README (whose relative links would not resolve there)
    for needle in ("## Features", "## Usage", "Plugins > Main Finder", "Settings > Main Finder"):
        assert needle in long, needle
    assert "](" not in long  # no links
    assert manifest["minimumbinaryninjaversion"] == 10601
    assert manifest["author"] == "Kazuma Matsumoto"


def test_name_and_description(manifest):
    name = manifest["name"]
    assert name == "Main Finder" and 1 <= len(name) <= 64
    assert not [word for word in FORBIDDEN_NAME_WORDS if word in name.lower()]
    assert manifest["description"] == "Find main, WinMain, DllMain and DriverEntry"
    assert 0 < len(manifest["description"]) <= 50 and "\n" not in manifest["description"]


def test_version(manifest):
    version = manifest["version"]
    assert VERSION_RE.match(version) and version == "1.0.4"
    from entry_finder import __version__

    assert __version__ == version


def test_license(manifest):
    assert (ROOT / "LICENSE").read_text(encoding="utf-8") == MIT_TEXT
    assert (ROOT / "LICENSE").read_bytes() == MIT_TEXT.encode("utf-8")  # LF line endings, as published
    assert manifest["license"] == {"name": "MIT", "text": MIT_TEXT}


def test_repository_files():
    for name in ("README.md", "LICENSE", "plugin.json", "__init__.py", ".gitignore", "pyproject.toml"):
        assert (ROOT / name).is_file(), name
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8").split()
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage",
            "htmlcov/"} <= set(gitignore)
    assert (ROOT / ".gitattributes").read_bytes() == b"* text=auto eol=lf\n"
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert pyproject.splitlines()[0] == ("# Main Finder is a Binary Ninja plugin, not an installable Python "
                                         "distribution.")
    assert "[tool.pytest.ini_options]" in pyproject
    assert 'testpaths = ["tests"]' in pyproject and 'addopts = "--import-mode=importlib -q"' in pyproject
    assert 'include = ["entry_finder/core/*"]' in pyproject and "fail_under = 90" in pyproject
    assert (ROOT / "entry_finder" / "__init__.py").is_file() and (ROOT / "entry_finder" / "core").is_dir()
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    for needle in ("ubuntu-latest", "windows-latest", '"3.10"', '"3.11"', '"3.12"', '"3.13"',
                   "coverage report"):
        assert needle in ci, needle
    assert "macos" not in ci
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "Vector35/plugin_actions@v1" in release


def test_readme_mentions_every_command_and_setting():
    from entry_finder import plugin

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for _method, name, _description, _action, _check in plugin.COMMANDS:
        assert f"Plugins > {plugin.MENU} > {name}" in readme, name
    for key, props in plugin.SETTINGS:
        assert f"entry_finder.{key}" in readme, key
        assert props["title"] in readme, props["title"]
    for pattern in ("glibc", "MSVC", "MinGW", "Rust", "Go", "DllMain", "DriverEntry", "KMDF"):
        assert pattern in readme


def test_readme_sections_and_prior_art():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    headings = [line for line in readme.splitlines() if line.startswith("## ")]
    for heading in ("## Installation", "## Usage", "## Settings", "## Limitations", "## Prior art",
                    "## Development", "## License"):
        assert heading in headings, heading
    prior_art = readme.split("\n## Prior art\n", 1)[1].split("\n## ", 1)[0]
    for credited in ("IDA Pro", "Hex-Rays", "radare2", "Rizin", "LGPL-3.0", "Windows Driver Analyzer", "shareef12",
                     "bn-uefi-helper", "Brandon Miller", "Navigate to Programmer's Main", "EFI Resolver", "WARP",
                     "GoReSym", "Mandiant", "MIT License", "redress", "goretk", "AGPL-3.0", "Ghidra",
                     "National Security Agency", "Apache-2.0", "Golang Symbol Restore", "Daniel Weber",
                     "Golang Symbol Restore 1.18+", "Spencer Merrill", "GoLang binary parser", "Jacopo Ferrigno",
                     "GO Loader Assist", "Michael Rodler", "Add GoReSym Info", "Xusheng", "Go Metadata Recovery",
                     "Vector 35"):
        assert credited in prior_art, credited
    assert "No code from these projects is used" in prior_art and "not affiliated with or endorsed by" in prior_art
    for claim in ("the first", "the only", "best", "better", "faster", "superior", "unlike"):
        assert claim not in prior_art.lower(), claim
    assert "\u2014" not in readme and "\u2013" not in readme  # no em-dash or en-dash
    for variable in ("MAIN_FINDER_SAMPLES", "BN_PYTHON_API"):
        assert variable in readme, variable


def test_readme_license_and_metadata():
    from entry_finder import bn_adapter

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    license_section = readme.split("\n## License\n", 1)[1]
    assert readme.endswith("\n\nMIT, see [LICENSE](LICENSE).\n")
    # The one third-party file, Vector 35's release workflow, is credited and carries its MIT permission notice.
    assert "bundles no third-party code or data" in license_section and "sample_plugin" in license_section
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "https://github.com/Vector35/sample_plugin" in release and "Permission is hereby granted" in release
    assert "Matsumoto" not in readme  # the author's name is in LICENSE and plugin.json only
    assert f"`{bn_adapter.METADATA_KEY}`" in readme
    for key in bn_adapter.LEGACY_METADATA_KEYS:
        assert f"`{key}`" in readme, key
