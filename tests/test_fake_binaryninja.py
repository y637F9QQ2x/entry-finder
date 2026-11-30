"""The fake Binary Ninja API behaves like the parts of the real one the tests rely on."""

import binaryninja as bn
import pytest


def test_bytearray_backed_read_and_write():
    bv = bn.BinaryView(b"\x00" * 16, start=0x1000)
    assert bv.write(0x1004, b"\x01\x02\x03") == 3 and bv.read(0x1003, 5) == b"\x00\x01\x02\x03\x00"
    assert bv.write(0x100E, b"\xff\xff\xff\xff") == 2 and bv.read(0x100E, 4) == b"\xff\xff"
    assert bv.write(0x2000, b"\x01") == 0 and bv.write(0xFFF, b"\x01") == 0
    assert bv.read(0x0FFF, 2) == b"" and bv.read(0x2000, 1) == b""
    assert bv.read_pointer(0x1004, 2) == 0x0201
    with pytest.raises(ValueError):
        bv.read_pointer(0x100F)
    with pytest.raises(ValueError):
        bn.BinaryView(b"\x00" * 8, arch=None).read_pointer(0)
    assert (bv.start, bv.end, bv.length, len(bv), bv.address_size) == (0x1000, 0x1010, 16, 16, 8)


def test_sections_and_segments():
    bv = bn.BinaryView(b"\x00" * 0x100, start=0x1000)
    text = bv.add_fake_section(bn.Section(".text", 0x1000, 0x80, "PROGBITS"))
    assert bv.sections == {".text": text} and text.end == 0x1080
    assert bv.get_sections_at(0x1010) == [text] and bv.get_sections_at(0x1090) == []
    assert bv.is_offset_executable(0x1010) and not bv.is_offset_executable(0x2000)
    assert bn.Segment(0, 0x10, bn.SegmentFlag.SegmentReadable).length == 0x10


def test_symbols_functions_and_metadata():
    bv = bn.BinaryView(b"\x00" * 0x100, start=0x1000)
    func = bv.add_fake_function(0x1010)
    assert func.name == "sub_1010" and func.symbol.auto and bv.get_symbol_at(0x1010) is func.symbol
    func.name = "main"
    assert not func.symbol.auto and bv.get_functions_by_name("main") == [func]
    assert bv.get_symbols_by_name("main")[0].address == 0x1010
    bv.store_metadata("k", "v")
    assert bv.query_metadata("k") == "v"
    bv.remove_metadata("k")
    with pytest.raises(KeyError):
        bv.query_metadata("k")
    assert bv.entry_function is None and bv.get_callees(0x1010) == []
    with bv.undoable_transaction():
        assert bv.open_undo == "transaction"
    assert bv.undo_groups == 1 and bv.open_undo is None


def test_type_parsing_rules():
    bv = bn.BinaryView(b"")
    parsed, name = bv.parse_type_string("BOOL __stdcall DllMain(HINSTANCE h, DWORD r, LPVOID p)")
    assert str(parsed).startswith("BOOL") and str(name) == "DllMain"
    with pytest.raises(SyntaxError):
        bv.parse_type_string("MYTYPE f(int a)")
    with pytest.raises(ValueError):
        bv.parse_type_string(5)
    bv.reject_calling_conventions = True
    with pytest.raises(SyntaxError):
        bv.parse_type_string("int __stdcall f(int a)")
    bv.add_fake_function(0x0).set_user_type("int f(int a)")


def test_interaction_and_registration_stubs():
    bn.queue_response("get_choice_input", 1)
    assert bn.get_choice_input("p", "t", ["a", "b"]) == 1 and bn.get_choice_input("p", "t", []) is None
    bn.queue_response("get_text_line_input", "text")
    assert bn.get_text_line_input("p", "t") == "text"
    assert bn.get_open_filename_input("p") is None and bn.get_save_filename_input("p", "*.json", "a") is None
    assert bn.show_message_box("t", "x") == bn.MessageBoxButtonResult.OKButton
    bn.show_plain_text_report("t", "c")
    assert bn.REPORTS[-1] == (None, "t", "c", "c")
    bn.PluginCommand.register_for_address("A\\B", "d", lambda bv, a: None)
    assert bn.PluginCommand.find("A\\B")["kind"] == "address"
    with pytest.raises(KeyError):
        bn.PluginCommand.find("missing")
    with pytest.raises(TypeError):
        bn.PluginCommand.register(1, "d", print)
    with pytest.raises(TypeError):
        bn.PluginCommand.register("n", "d", print, is_valid=5)


def test_settings_behave_like_the_real_registry():
    settings = bn.Settings()
    assert settings.register_setting("nogroup.key", '{"title": "t", "type": "boolean", "description": "d"}') is False
    settings.register_group("g", "G")
    with pytest.raises(ValueError):
        settings.register_setting("g.a", '{"title": "t", "type": "boolean"}')
    with pytest.raises(ValueError):
        settings.register_setting("g.a", '{"title": "t", "type": "weird", "description": "d"}')
    assert settings.register_setting("g.n", '{"title": "t", "type": "number", "default": 3, "description": "d"}')
    assert settings.register_setting("g.s", '{"title": "t", "type": "string", "default": "x", "description": "d"}')
    assert settings.get_integer("g.n") == 3 and settings.get_string("g.s") == "x"
    settings.set_integer("g.n", 7)
    settings.set_string("g.s", "y", resource=settings)
    assert settings.get_integer("g.n") == 7 and settings.get_string("g.s", settings) == "y"
    assert settings.get_string("g.s") == "x"
    with pytest.raises(TypeError):
        settings.get_bool("g.n")
    with pytest.raises(TypeError):
        settings.set_bool("g.n", True)


def test_background_task_runs_once():
    task = bn.BackgroundTaskThread("text", True)
    task.start()
    assert task.finished and task.join() is None
    with pytest.raises(RuntimeError):
        task.start()
    assert repr(bn.Architecture("x86")) == "<arch: x86>"
    assert repr(bn.Variable("a")) == "<var a>" and bn.Variable("a") != "a"
    assert "MLIL_CONST" in repr(bn.mlil_const(1))
    assert str(bn.QualifiedName("x")) == "x" and "(auto)" in repr(bn.fake_auto_symbol(bn.SymbolType.DataSymbol, 1,
                                                                                         "d"))
