"""Reports and comments: content, escaping, links, run context and idempotent comment merging."""

from entry_finder.core.models import KINDS, BinaryInfo, EntryPoint
from entry_finder.core.report import (COMMENT_TAG, KIND_LABELS, MODE_ANNOTATE, MODE_REPORT, NOTHING_FOUND, RunContext,
                                      address_link, comment_text, describe_info, kind_label, markdown_report,
                                      merge_comment, plaintext_report, strip_comment, summary_line)

MAIN = EntryPoint(addr=0x401136, kind="MAIN", name="main", prototype="int main(int argc, char** argv, char** envp)",
                  confidence=0.98, crt="glibc", pattern="glibc", current_name="sub_401136",
                  evidence=("start: entry function _start (0x401040)", "_start calls __libc_start_main"),
                  alternatives=(0x401200,))
LOW = EntryPoint(addr=0x402000, kind="MAIN", name="main", prototype="", confidence=0.45, pattern="elf-start")
ODD = EntryPoint(addr=0x10, kind="GO_MAIN", name="main.main", prototype="void `x`(void)", confidence=0.5,
                 crt="go|*_[x]", evidence=("line\nwith  breaks",))
RUST = EntryPoint(addr=0x20, kind="RUST_MAIN", name="rust_main", prototype="", confidence=0.9, crt="rust")


def test_kind_labels_cover_every_kind():
    assert set(KIND_LABELS) == set(KINDS)
    assert kind_label("MAIN") == "console main" and kind_label("WWINMAIN") == "wide GUI WinMain (wWinMain)"
    assert kind_label("SOMETHING") == "SOMETHING"
    assert all(label and label != kind for kind, label in KIND_LABELS.items())


def test_comment_text_and_merge():
    text = comment_text(MAIN)
    lines = text.splitlines()
    assert all(line.startswith(COMMENT_TAG) for line in lines)
    assert "main: the console main, found by the glibc recognizer (glibc), confidence 0.98" in lines[0]
    assert "MAIN found" not in text  # no internal identifiers in the user-visible comment
    assert lines[-1].endswith("other candidates: 0x401200")
    merged = merge_comment("user note\n" + comment_text(LOW) + "\n", text)
    assert merged == "user note\n" + text
    assert merge_comment(merged, text) == merged  # idempotent
    assert merge_comment("", text) == text and merge_comment(None, text) == text
    assert strip_comment(merged) == "user note" and strip_comment(42) == ""
    assert "unknown runtime" in comment_text(LOW) and "unknown recognizer" not in comment_text(LOW)
    bare = EntryPoint(addr=1, kind="MAIN", name="main", prototype="", confidence=0.5)
    assert "unknown recognizer recognizer (unknown runtime)" in comment_text(bare)


def test_comment_evidence_is_bounded_and_single_line():
    many = EntryPoint(addr=1, kind="MAIN", name="main", prototype="", confidence=0.5,
                      evidence=tuple(f"line {i}\nsecond" for i in range(20)))
    lines = comment_text(many).splitlines()
    assert len(lines) == 1 + 6 and all("\n" not in line for line in lines)


def test_describe_info():
    assert describe_info(BinaryInfo()) == "unknown format"
    pe = BinaryInfo(format="pe", bits=64, machine="x86_64", image_type="dll", subsystem="gui", entry=0x180001000)
    assert describe_info(pe) == "PE 64-bit x86_64 dll (subsystem gui, header entry 0x180001000)"
    macho = BinaryInfo(format="macho", main=0x100003F50)
    assert describe_info(macho) == "Mach-O (LC_MAIN 0x100003f50)"
    elf = BinaryInfo(format="elf", interpreter="/lib/ld-musl-x86_64.so.1")
    assert describe_info(elf) == "ELF (interpreter /lib/ld-musl-x86_64.so.1)"
    assert describe_info(BinaryInfo(format="pe", image_type="exe", clr=True)) == "PE exe (.NET)"


def test_address_links():
    assert address_link(0x401000) == "[0x401000](binaryninja://?expr=0x401000)"
    assert address_link(0x401000, links=False) == "`0x401000`"


def test_markdown_report():
    text = markdown_report([MAIN, ODD], title="Main Finder: a|b", below=[LOW], info=BinaryInfo(format="elf"),
                           notes=["note *one*"], changes=["renamed sub_401136 to main"])
    assert text.startswith("# Main Finder: a\\|b\n")
    assert "| Name | Kind | Address | Confidence | Runtime | Name before |" in text
    assert "| main | console main | `0x401136` | 0.98 | glibc | sub\\_401136 |" in text
    assert "## main at `0x401136`" in text and "- Prototype: `int main(int argc, char** argv, char** envp)`" in text
    assert "- Other candidates: `0x401200`" in text
    assert "go\\|\\*\\_\\[x\\]" in text and "`void 'x'(void)`" in text and "line with breaks" in text
    assert "## Below the confidence threshold" in text and "`0x402000`" in text
    assert "Annotate Current Function As..." in text  # how to apply a below-threshold result
    assert "## Changes" in text and "renamed sub\\_401136 to main" in text
    assert "## Notes" in text and "note \\*one\\*" in text
    assert "Binary: ELF" in text and text.endswith("\n")
    assert "Mode:" not in text  # no run context given


def test_markdown_report_with_run_context_and_links():
    context = RunContext(mode=MODE_ANNOTATE, threshold=0.5, root="_start (0x401040), the entry function")
    text = markdown_report([MAIN, RUST], below=[LOW], info=BinaryInfo(format="elf"), context=context)
    assert "Mode: find and annotate \\(results with a confidence of at least 0.50 are annotated\\)" in text
    assert "Search started at \\_start \\(0x401040\\), the entry function" in text
    assert "[0x401136](binaryninja://?expr=0x401136)" in text  # clickable
    assert "## main at [0x401136](binaryninja://?expr=0x401136)" in text
    assert "- Other candidates: [0x401200](binaryninja://?expr=0x401200)" in text
    assert "## Below the confidence threshold \\(0.50\\)" in text
    assert "- Prototype: not applied" in text  # the Rust main keeps its own type
    assert "Program entry point: **main** (console main) at [0x401136]" in text  # RUST has no parent here: main is best
    child = EntryPoint(addr=0x20, kind="RUST_MAIN", name="rust_main", prototype="", confidence=0.9, parent=0x401136)
    assert "Program entry point: **rust\\_main** (Rust fn main)" in markdown_report([MAIN, child])
    assert "Program entry point: rust_main (Rust fn main) at 0x20" in plaintext_report([MAIN, child])
    assert "Program entry point" not in markdown_report([MAIN])
    report_only = markdown_report([MAIN], context=RunContext(mode=MODE_REPORT))
    assert "Mode: report only \\(nothing in the view was changed\\)" in report_only
    stored = markdown_report([MAIN], context=RunContext(stored="Stored by the search of today", mode=MODE_REPORT))
    assert stored.index("Stored by the search") < stored.index("Mode: report only")
    unknown_threshold = markdown_report([MAIN], context=RunContext(mode=MODE_ANNOTATE))
    assert "Mode: find and annotate\n" in unknown_threshold


def test_markdown_report_without_results():
    text = markdown_report([], title="t")
    assert NOTHING_FOUND in text and "## Notes" not in text and "Below" not in text
    assert "What to try" not in text
    hinted = markdown_report([], title="t", context=RunContext(mode=MODE_REPORT))
    assert "What to try:" in hinted and "Find From Current Function \\(Report Only\\)" in hinted
    assert "initial analysis" in hinted and "Limitations" in hinted
    quiet = markdown_report([], title="t", context=RunContext(hints=()))
    assert "What to try" not in quiet


def test_reports_explain_dotnet_images():
    info = BinaryInfo(format="pe", image_type="exe", clr=True, clr_entry=0x06000001)
    text = markdown_report([], info=info)
    assert ".NET assembly" in text and "token 0x06000001" in text and "managed method" in text
    assert "token" not in markdown_report([], info=BinaryInfo(format="pe", clr=True))
    assert ".NET assembly" in plaintext_report([], info=info)
    assert ".NET" not in markdown_report([MAIN], info=BinaryInfo(format="pe"))


def test_plaintext_report():
    text = plaintext_report([MAIN, RUST], title="Main Finder", below=[LOW], info=BinaryInfo(format="pe"),
                            notes=["n"], changes=["c"])
    assert text.startswith("Main Finder\n===========\nBinary: PE")
    assert summary_line(MAIN) in text and "  prototype: int main" in text
    assert "  prototype: not applied" in text
    assert "other candidates: 0x401200" in text and "Below the confidence threshold:" in text
    assert "Changes:\n  - c" in text and "Notes:\n  - n" in text
    assert NOTHING_FOUND in plaintext_report([], title="t")
    hinted = plaintext_report([], title="t", context=RunContext(mode=MODE_REPORT, threshold=0.5, root="x"))
    assert "Mode: report only" in hinted and "Search started at x" in hinted and "What to try:" in hinted
    below = plaintext_report([], below=[LOW], context=RunContext(threshold=0.6))
    assert "Below the confidence threshold (0.60):" in below


def test_summary_line():
    assert summary_line(MAIN) == "main (console main) at 0x401136, confidence 0.98, glibc"
