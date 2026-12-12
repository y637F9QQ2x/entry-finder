"""Build fake functions from a listing in the text form of Binary Ninja's MLIL view.

The tests write their listings by hand (see ``toolchain_views.flow``), one
instruction per line: ``address  text``, in MLIL instruction order.  The basic
blocks come from the listing itself -- the ``goto N`` / ``if (...) then A else B``
targets are instruction indices -- so the extractor sees an execution order as
Binary Ninja would show it.  Expressions are rebuilt as far as the extractor reads them:
constants, variables (stack variables when the caller says so), ``&var``,
loads, ``sx``/``zx``, ``+``/``-``, calls and returns; anything else (stores,
comparisons, ``gsbase->...``) becomes an operation the extractor ignores.

Call targets: a hex address is a constant pointer; a name is looked up in
``imports`` (an IAT slot: ``call [__imp_name]``) or among the view's functions.
"""

from __future__ import annotations

import re
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

import binaryninja as bn
from binaryninja import (MediumLevelILBasicBlock, MediumLevelILInstruction, MediumLevelILOperation, Variable,
                         VariableSourceType, mlil_add, mlil_address_of, mlil_call, mlil_const, mlil_const_ptr,
                         mlil_import, mlil_load, mlil_noret, mlil_ret, mlil_set_var, mlil_sx, mlil_var, mlil_var_field,
                         mlil_zx)

_LINE = re.compile(r"^\s*([0-9a-fA-F]+)\s+(.*?)\s*$")
_TARGET = r"(\d+)(?: @ 0x[0-9a-f]+)?"
_GOTO = re.compile(rf"^goto {_TARGET}$")
_IF = re.compile(rf"^if \(.*\) then {_TARGET} else {_TARGET}$")
_CALL = re.compile(r"^(?:(?P<out>[\w$.]+(?:, [\w$.]+)*) = )?(?P<noret>noreturn )?(?P<dest>[^\s(]+)\((?P<args>.*)\)"
                   r"(?P<tail> __tailcall)?$")
_SET = re.compile(r"^(?P<dest>[A-Za-z_][\w$]*) = (?P<src>.+)$")
_IDENT = re.compile(r"[A-Za-z_][\w$]*")
_NUMBER = re.compile(r"-?(?:0x[0-9a-fA-F]+|\d+)")
_FIELD = re.compile(r"([A-Za-z_][\w$]*):(\d+|0x[0-9a-fA-F]+)\.\w+")
_PART = re.compile(r"([A-Za-z_][\w$]*)\.([a-z][a-z0-9]*)")  # rax.eax: a sub-register, MLIL_VAR_FIELD
_SIZE = re.compile(r"^(?P<inner>.*?)(?:\.(?:b|w|d|q|o))?$")
_UNKNOWN = MediumLevelILOperation.MLIL_STORE
_INTRINSIC = re.compile(r"^[A-Z][A-Za-z]*Op_\w+$")  # architecture intrinsics (MLIL_INTRINSIC)
_WRAPPER = re.compile(r"^(?:sx|zx|low)\.\w+$")  # sx.q(argc) is an extension, not a call


def _split_args(text: str) -> List[str]:
    parts, depth, current = [], 0, ""
    for char in text:
        if char in "([":
            depth += 1
        elif char in ")]":
            depth -= 1
        if char == "," and depth == 0:
            parts.append(current.strip())
            current = ""
        else:
            current += char
    if current.strip():
        parts.append(current.strip())
    return parts


class Listing:
    """One function's MLIL listing turned into fake instructions and blocks."""

    def __init__(self, bv: bn.BinaryView, text: str, *, stack: Iterable[str] = (),
                 imports: Optional[Dict[str, int]] = None, params: Sequence[str] = ()) -> None:
        self.bv = bv
        self.stack = set(stack)
        self.imports = dict(imports or {})
        self.variables: Dict[str, Variable] = {}
        self.params = [self.var(name) for name in params]
        self.lines: List[Tuple[int, str]] = []
        for raw in text.strip("\n").splitlines():
            if not raw.strip():
                continue
            match = _LINE.match(raw)
            if match is None:
                raise ValueError(f"not a listing line: {raw!r}")
            self.lines.append((int(match.group(1), 16), match.group(2)))
        self.instructions = [self._instruction(address, line) for address, line in self.lines]
        self.blocks = self._blocks()

    # ------------------------------------------------------------------ expressions

    def var(self, name: str) -> Variable:
        if name not in self.variables:
            source = VariableSourceType.StackVariableSourceType if name in self.stack else \
                VariableSourceType.RegisterVariableSourceType
            self.variables[name] = Variable(name, source)
        return self.variables[name]

    def expr(self, text: str) -> MediumLevelILInstruction:
        text = text.strip()
        if text == "nullptr":
            return mlil_const_ptr(0)
        if text in ("true", "false"):
            return mlil_const(int(text == "true"))
        if _NUMBER.fullmatch(text):
            value = int(text, 0) & ((1 << 64) - 1)
            return mlil_const_ptr(value) if text.startswith("0x") else mlil_const(value)
        if text.startswith("&") and _IDENT.fullmatch(text[1:]):
            return mlil_address_of(self.var(text[1:]))
        field = _FIELD.fullmatch(text)
        if field is not None:  # __return_addr:0.d: a part of a variable
            return mlil_var_field(self.var(field.group(1)), int(field.group(2), 0))
        part = _PART.fullmatch(text)
        if part is not None:
            return mlil_var_field(self.var(part.group(1)), 0)
        for prefix, wrap in (("sx.", mlil_sx), ("zx.", mlil_zx)):
            if text.startswith(prefix) and text.endswith(")") and "(" in text:
                return wrap(self.expr(text[text.index("(") + 1:-1]))
        sized = _SIZE.match(text)
        body = sized.group("inner") if sized else text
        if body.startswith("[") and body.endswith("]") and _balanced(body[1:-1]):
            return mlil_load(self.expr(body[1:-1]))
        for operator, operation in ((" + ", mlil_add), (" - ", None)):
            left, sep, right = _top_level(text, operator)
            if sep:
                if operation is None:
                    return MediumLevelILInstruction(MediumLevelILOperation.MLIL_SUB, left=self.expr(left),
                                                    right=self.expr(right))
                return operation(self.expr(left), self.expr(right))
        if _IDENT.fullmatch(text):
            return mlil_var(self.var(text))
        return MediumLevelILInstruction(_UNKNOWN)  # gsbase->NtTib.Self, comparisons, ...

    def target(self, text: str) -> MediumLevelILInstruction:
        if _NUMBER.fullmatch(text):
            return mlil_const_ptr(int(text, 16))
        if text.startswith("["):  # [0x10007c84].d(...): a call through a pointer in memory
            return self.expr(text)
        if text in self.imports:
            return mlil_import(self.imports[text])
        functions = self.bv.get_functions_by_name(text)
        if functions:
            return mlil_const_ptr(functions[0].start)
        if _IDENT.fullmatch(text):
            return mlil_var(self.var(text))  # an indirect call through a variable
        raise ValueError(f"unknown call target {text!r}")

    # ------------------------------------------------------------------ instructions

    def _instruction(self, address: int, line: str) -> MediumLevelILInstruction:
        if line == "noreturn":
            return mlil_noret(address)
        if line.startswith("trap("):  # brk / int3 / __fastfail: the code does not continue
            return MediumLevelILInstruction(MediumLevelILOperation.MLIL_TRAP, address)
        if line == "breakpoint":  # int3 after a call that does not return (FreeBSD's _start)
            return MediumLevelILInstruction(MediumLevelILOperation.MLIL_BP, address)
        if line.startswith(("FORCE_VER(", "ASSERT(")):  # analysis bookkeeping, not calls
            return MediumLevelILInstruction(_UNKNOWN, address)
        if _GOTO.match(line):
            return MediumLevelILInstruction(MediumLevelILOperation.MLIL_GOTO, address)
        if _IF.match(line):
            return MediumLevelILInstruction(MediumLevelILOperation.MLIL_IF, address)
        if line.startswith("return ") and line.endswith(" __tailcall"):  # return f(...) __tailcall
            line = line[len("return "):]
        elif line == "return" or line.startswith("return "):
            values = _split_args(line[len("return"):].strip())
            return mlil_ret(address, [self.expr(v) for v in values])
        call = _CALL.match(line)  # (after the return case above, so line may be a tail call now)
        if call is not None and _INTRINSIC.match(call.group("dest")):  # SystemHintOp_BTI(): not a call
            return MediumLevelILInstruction(_UNKNOWN, address)
        if call is not None and _balanced(call.group("args")) and not _WRAPPER.match(call.group("dest")):
            outputs = [self.var(name) for name in (call.group("out") or "").split(", ") if name]
            args = [self.expr(a) for a in _split_args(call.group("args"))]
            return mlil_call(address, self.target(call.group("dest")), args, tail=bool(call.group("tail")),
                             output=outputs)
        assignment = _SET.match(line)
        if assignment is not None:
            return mlil_set_var(address, self.var(assignment.group("dest")), self.expr(assignment.group("src")))
        return MediumLevelILInstruction(_UNKNOWN, address)  # stores, field writes

    def _blocks(self) -> List[MediumLevelILBasicBlock]:
        count = len(self.lines)
        starts = {0}
        successors: Dict[int, List[int]] = {}
        for index, (_address, line) in enumerate(self.lines):
            goto, branch = _GOTO.match(line), _IF.match(line)
            targets = [int(goto.group(1))] if goto else [int(branch.group(1)), int(branch.group(2))] if branch else []
            ends = (bool(targets) or line in ("noreturn", "breakpoint") or line.startswith(("return", "trap("))
                    or "__tailcall" in line)
            starts.update(targets)
            if ends and index + 1 < count:
                starts.add(index + 1)
            successors[index] = targets if ends else [index + 1]
        ordered = sorted(s for s in starts if s < count)
        blocks = {}
        for position, start in enumerate(ordered):
            end = ordered[position + 1] if position + 1 < len(ordered) else count
            blocks[start] = MediumLevelILBasicBlock(start, end)
        for start, block in blocks.items():
            for following in successors[block.end - 1]:
                if following in blocks:
                    block.add_fake_successor(blocks[following])
        return [blocks[s] for s in ordered]

    def add_to(self, start: int, **kwargs) -> bn.Function:
        """Add the function to the view (``kwargs`` as for ``add_fake_function``)."""
        return self.bv.add_fake_function(start, instructions=self.instructions, blocks=self.blocks,
                                         params=self.params, **kwargs)


def _balanced(text: str) -> bool:
    depth = 0
    for char in text:
        depth += char in "(["
        depth -= char in ")]"
        if depth < 0:
            return False
    return depth == 0


def _top_level(text: str, operator: str) -> Tuple[str, str, str]:
    depth = 0
    for index in range(len(text) - len(operator), -1, -1):
        char = text[index]
        if char in ")]":
            depth += 1
        elif char in "([":
            depth -= 1
        elif depth == 0 and text.startswith(operator, index):
            return text[:index], operator, text[index + len(operator):]
    return text, "", ""


def function(bv: bn.BinaryView, start: int, text: str, *, stack: Iterable[str] = (),
             imports: Optional[Dict[str, int]] = None, params: Sequence[str] = (), **kwargs) -> bn.Function:
    """Add the function whose MLIL listing is ``text`` to ``bv`` (see the module documentation)."""
    return Listing(bv, text, stack=stack, imports=imports, params=params).add_to(start, **kwargs)
