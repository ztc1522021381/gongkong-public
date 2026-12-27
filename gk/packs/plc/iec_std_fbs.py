"""Deterministic IEC 61131-3 standard function blocks for RuSTy standalone simulation.

RuSTy ``plc.exe`` invoked without an external standard library fails with
``Unknown type: TON / TOF / TP / R_TRIG / F_TRIG / CTU / CTD / SR / RS``.
This module supplies pure, scan-cycle-accurate ST implementations compiled as a
separate companion ``.st`` file alongside user code — preserving user line numbers
in diagnostics and honoring any user-defined ``FUNCTION_BLOCK`` override.
"""

from __future__ import annotations

import re

STD_FB_NAMES = ("TON", "TOF", "TP", "R_TRIG", "F_TRIG", "CTU", "CTD", "SR", "RS")

_FB_DECL_RE = re.compile(r"\bFUNCTION_BLOCK\s+([A-Za-z_][A-Za-z0-9_]*)\b", re.I)
# Match type position (": TON", "OF TON") so plain variables named e.g. "rs" never trigger false injection.
_FB_REF_RE = re.compile(r"(?::|\bOF)\s*(" + "|".join(STD_FB_NAMES) + r")\b", re.I)


def _std_fb_templates(scan_ms: int) -> dict[str, str]:
    dt = max(1, int(scan_ms))
    return {
        "R_TRIG": """
FUNCTION_BLOCK R_TRIG
VAR_INPUT
    CLK : BOOL;
END_VAR
VAR_OUTPUT
    Q : BOOL;
END_VAR
VAR
    M : BOOL;
END_VAR
Q := CLK AND NOT M;
M := CLK;
END_FUNCTION_BLOCK
""",
        "F_TRIG": """
FUNCTION_BLOCK F_TRIG
VAR_INPUT
    CLK : BOOL;
END_VAR
VAR_OUTPUT
    Q : BOOL;
END_VAR
VAR
    M : BOOL;
END_VAR
Q := (NOT CLK) AND M;
M := CLK;
END_FUNCTION_BLOCK
""",
        "SR": """
FUNCTION_BLOCK SR
VAR_INPUT
    S1 : BOOL;
    R : BOOL;
END_VAR
VAR_OUTPUT
    Q1 : BOOL;
END_VAR
Q1 := S1 OR (NOT R AND Q1);
END_FUNCTION_BLOCK
""",
        "RS": """
FUNCTION_BLOCK RS
VAR_INPUT
    S : BOOL;
    R1 : BOOL;
END_VAR
VAR_OUTPUT
    Q1 : BOOL;
END_VAR
Q1 := (NOT R1) AND (S OR Q1);
END_FUNCTION_BLOCK
""",
        "CTU": """
FUNCTION_BLOCK CTU
VAR_INPUT
    CU : BOOL;
    R : BOOL;
    PV : INT;
END_VAR
VAR_OUTPUT
    Q : BOOL;
    CV : INT;
END_VAR
VAR
    CU_M : BOOL;
END_VAR
IF R THEN
    CV := 0;
ELSIF CU AND NOT CU_M THEN
    IF CV < 32767 THEN
        CV := CV + 1;
    END_IF;
END_IF;
CU_M := CU;
Q := CV >= PV;
END_FUNCTION_BLOCK
""",
        "CTD": """
FUNCTION_BLOCK CTD
VAR_INPUT
    CD : BOOL;
    LOAD : BOOL;
    PV : INT;
END_VAR
VAR_OUTPUT
    Q : BOOL;
    CV : INT;
END_VAR
VAR
    CD_M : BOOL;
END_VAR
IF LOAD THEN
    CV := PV;
ELSIF CD AND NOT CD_M THEN
    IF CV > -32768 THEN
        CV := CV - 1;
    END_IF;
END_IF;
CD_M := CD;
Q := CV <= 0;
END_FUNCTION_BLOCK
""",
        "TON": f"""
FUNCTION_BLOCK TON
VAR_INPUT
    IN : BOOL;
    PT : TIME;
END_VAR
VAR_OUTPUT
    Q : BOOL;
    ET : TIME;
END_VAR
VAR CONSTANT
    SCAN_DT : TIME := T#{dt}ms;
END_VAR
IF NOT IN THEN
    ET := T#0ms;
    Q := FALSE;
ELSE
    IF ET < PT THEN
        ET := ET + SCAN_DT;
        IF ET >= PT THEN
            ET := PT;
        END_IF;
    END_IF;
    Q := ET >= PT;
END_IF;
END_FUNCTION_BLOCK
""",
        "TOF": f"""
FUNCTION_BLOCK TOF
VAR_INPUT
    IN : BOOL;
    PT : TIME;
END_VAR
VAR_OUTPUT
    Q : BOOL;
    ET : TIME;
END_VAR
VAR
    STARTED : BOOL;
END_VAR
VAR CONSTANT
    SCAN_DT : TIME := T#{dt}ms;
END_VAR
IF IN THEN
    STARTED := TRUE;
    ET := T#0ms;
    Q := TRUE;
ELSIF NOT STARTED THEN
    ET := T#0ms;
    Q := FALSE;
ELSE
    IF ET < PT THEN
        ET := ET + SCAN_DT;
        IF ET >= PT THEN
            ET := PT;
        END_IF;
    END_IF;
    Q := ET < PT;
END_IF;
END_FUNCTION_BLOCK
""",
        "TP": f"""
FUNCTION_BLOCK TP
VAR_INPUT
    IN : BOOL;
    PT : TIME;
END_VAR
VAR_OUTPUT
    Q : BOOL;
    ET : TIME;
END_VAR
VAR
    PREV_IN : BOOL;
    RUNNING : BOOL;
END_VAR
VAR CONSTANT
    SCAN_DT : TIME := T#{dt}ms;
END_VAR
IF IN AND NOT PREV_IN AND NOT RUNNING THEN
    RUNNING := TRUE;
    ET := T#0ms;
END_IF;
PREV_IN := IN;
IF RUNNING THEN
    Q := TRUE;
    ET := ET + SCAN_DT;
    IF ET >= PT THEN
        ET := PT;
        RUNNING := FALSE;
    END_IF;
ELSE
    Q := FALSE;
    IF NOT IN THEN
        ET := T#0ms;
    END_IF;
END_IF;
END_FUNCTION_BLOCK
""",
    }


def needed_std_fbs(stripped_st: str) -> list[str]:
    """Return standard FB names referenced in ``stripped_st`` and not declared locally."""
    declared = {m.group(1).upper() for m in _FB_DECL_RE.finditer(stripped_st or "")}
    referenced = {m.group(1).upper() for m in _FB_REF_RE.finditer(stripped_st or "")}
    return [name for name in STD_FB_NAMES if name in referenced and name not in declared]


def build_std_fb_source(names: list[str], *, scan_ms: int = 10) -> str:
    """Concatenate pure ST declarations for the requested standard function blocks."""
    templates = _std_fb_templates(scan_ms)
    parts = [templates[n].strip() for n in names if n in templates]
    return ("\n\n".join(parts) + "\n") if parts else ""
