"""Normalize the pinned AsmJit and Intel XED data for DisasmStudio's x86 decoder."""

import argparse
import json
from pathlib import Path
import re

from import_xed_forms import extra_forms, replaced_by_xed

MAPS = {"0F": 1, "0F38": 2, "0F3A": 3, **{f"MAP{n:X}": n for n in range(16)}}
PREFIXES = {"66": 1, "F3": 2, "F2": 3}
FAMILIES = {"VEX": 1, "EVEX": 2, "XOP": 3}
FLAG_BITS = {"CF": 0, "PF": 2, "AF": 4, "ZF": 6, "SF": 7, "TF": 8, "IF": 9,
             "DF": 10, "OF": 11, "IOPL": 12, "NT": 14, "RF": 16, "AC": 18, "ID": 21}
NAMES = {"movabs": "mov", "pushw": "push", "fwait": "wait"}
CONDITIONS = {"nb": "ae", "nbe": "a", "nl": "ge", "nle": "g", "nz": "ne", "z": "e"}
X87_COMPARE = {"fcom", "fcomp", "fcomi", "fcomip", "fucom", "fucomp", "fucomi", "fucomip"}
X87_ARITHMETIC = {"fadd", "fmul", "fsub", "fsubr", "fdiv", "fdivr"}
DECODER_NAMES = """
cmpsb cmpsq cmpsw insb insd insw ja jae jcxz je jg jge jne jrcxz lodsb lodsd lodsq lodsw
movsb movsq movsw outsb outsd outsw scasb scasd scasq scasw stosb stosd stosq stosw jmpabs
""".split()


def instructions(database):
    for group in database["instructions"]:
        for row in group["instructions"]:
            for mode in ("any", "x86", "x64", "apx"):
                if mode in row:
                    yield group["category"], row, mode, row[mode]


def split_operands(text):
    return re.split(r",\s*(?![^()]*\)|[^\[\]]*\])", text) if text else []


def x87_register_operands(mnemonic, operands):
    if mnemonic.startswith("fcmov"):
        return ["f:c:st0", "t:d:sti"]
    if mnemonic in X87_COMPARE:
        return ["f:r:st0", "t:r:sti"]
    if mnemonic == "fxch":
        return ["f:x:st0", "t:x:sti"]
    if mnemonic.endswith("p") and mnemonic[:-1] in X87_ARITHMETIC:
        return ["t:x:sti", "f:r:st0"]
    if mnemonic in X87_ARITHMETIC:
        source, _, register = operands[0].split(":")
        return [f"{source}:x:{register}", operands[1]]
    if mnemonic in ("ffree", "ffreep"):
        return ["t:a:sti"]  # Change the register's tag. The value is not read or written.
    return operands


def normalize(category, row, mode, encoding):
    text = re.sub(r"^\[[^]]*\]\s*", "", row["inst"])
    mnemonic, _, operands = text.partition(" ")
    apx = mode == "apx"
    optional_nf = apx and mnemonic.endswith("{nf}")
    mnemonic = mnemonic.removesuffix("{nf}") if apx else mnemonic
    mnemonic = NAMES.get(mnemonic, mnemonic)
    for prefix_name in ("cfcmov", "cmov", "setzu", "set", "ccmp", "ctest"):
        if mnemonic.startswith(prefix_name):
            condition = mnemonic[len(prefix_name):]
            mnemonic = prefix_name + CONDITIONS.get(condition, condition)
    sources, opcode = (part.strip() for part in encoding.split(":", 1))
    tokens = opcode.upper().split()
    if apx and any(token.startswith("REX2.") for token in tokens):
        return None  # REX2 is handled by the legacy opcode maps and JMPABS.
    if tokens[0] == "NFX":
        tokens.pop(0)
    if mnemonic == "shrd" and tokens[:3] == ["66", "0F", "AC"]:
        tokens.pop(0)
    if mnemonic == "vmovupd" and tokens[0] == "VEX.LXY.NP.0F.WIG":
        tokens[0] = "VEX.LXY.66.0F.WIG"
    if mnemonic == "vmovups" and tokens[0] == "VEX.LXY.66.0F.WIG":
        tokens[0] = "VEX.LXY.NP.0F.WIG"
    if tokens[0].startswith("EVEX."):
        if mnemonic in ("vcvtps2pd", "vcvtudq2pd"):
            # Widening to double is exact. Only the float conversion supports SAE.
            operands = operands.replace("{er}", "{sae}" if mnemonic == "vcvtps2pd" else "")
        elif mnemonic in ("vgf2p8affineinvqb", "vgf2p8affineqb"):
            operands = operands.replace("/mxyz", "/mxyz/b64")
        elif mnemonic in ("vreducepd", "vreduceps", "vreducesd", "vreducess"):
            operands = operands.replace("imm8", "imm8 {sae}")
    if mnemonic == "fsqrt" and tokens == ["D9", "FE"]:
        tokens[1] = "FA"
    if tokens[0] == "9B" and len(tokens) > 1:
        return None  # WAIT is a separate instruction.
    if mnemonic in ("fldenv", "fnstenv", "frstor", "fnsave"):
        operands = operands.replace(":m", ":m14_28" if mnemonic.endswith("env") else ":m94_108")
    if mnemonic == "arpl":
        # The register fields follow the operand-size attribute, while selectors remain 16-bit.
        operands = "q:rv/m16, rv"
    if mnemonic.startswith("prefetch") or mnemonic == "cldemote":
        operands = "h:m8"
    if mnemonic.startswith("cmpxchg"):
        operands = re.sub(r"^[xX]:", "q:", operands)
    if mnemonic == "sha256rnds2":
        operands = "x:xmm, xmm/m128, <xmm0>"
    if apx and mnemonic in ("enqcmd", "enqcmds", "movdir64b"):
        operands = operands.replace("W:m512(es:r64)", "r:ra")
    if apx and mnemonic == "imulzu":
        operands = operands.replace("r16/m16", "rv/mv").replace("r16", "rv").replace("imm16", "immv")
    if apx and mnemonic.startswith("setzu"):
        operands = "w:r8/m8"
    if apx and mnemonic == "xor" and tokens[1] in ("38", "39", "3A", "3B"):
        tokens[1] = f"{int(tokens[1], 16) - 8:02X}"
    if apx and mnemonic == "movdiri":
        tokens[0] = tokens[0].removesuffix(".W0") + ".WY"
    family, opcode_map, prefix, width, lengths, size, address = 0, 0, -1, -1, 15, 0, 0
    nd = 0
    nf = 2 if optional_nf and mnemonic != "not" else 0
    scc = -1
    lock = "lock" in row["inst"].partition("]")[0] and row["inst"].startswith("[")
    if tokens[0].split(".")[0] in FAMILIES:
        names = tokens.pop(0).split(".")
        family = FAMILIES[names[0]]
        if not apx and ("APX" in row.get("ext", "") or any(name.startswith(("ND=", "NF=", "SCC=")) for name in names)):
            return None
        prefix = -2 if "PV" in names else next((PREFIXES[name] for name in names if name in PREFIXES), 0)
        opcode_map = next((MAPS[name] for name in names if name in MAPS), 1)
        if opcode_map == 4 and not apx:
            return None
        width = 1 if "W1" in names else 0 if "W0" in names else -1
        if apx:
            nd = int(next((name[3:] for name in names if name.startswith("ND=")), "0"))
            nf = int(next((name[3:] for name in names if name.startswith("NF=")), str(nf)))
            scc = int(next((name[4:] for name in names if name.startswith("SCC=")), "-1"), 16)
            if mnemonic in ("ccmpt", "ctestt"):
                scc = 10
            if mnemonic in ("ccmpf", "ctestf"):
                scc = 11
        for name, mask in [("128", 1), ("256", 2), ("512", 4), ("L0", 1), ("L1", 2),
                           ("LZ", 1), ("LLZ", 1), ("LXY", 3), ("XYZ", 7)]:
            if name in names:
                lengths = mask
    else:
        if mnemonic == "lea" and tokens[0] == "67":
            tokens[0] = "66"
        if tokens[0] == "REX.W":
            width = 1
            tokens.pop(0)
        if tokens[0] in ("NP", "NOREP"):
            prefix = 0 if tokens.pop(0) == "NP" else -1
        if tokens[0] == "67":
            address = 1
            tokens.pop(0)
        if tokens[0] in PREFIXES:
            first = tokens.pop(0)
            if first == "66" and category in ("GP", "FPU") and (
                    tokens[0] != "0F" or tokens[1] in ("A0", "A1", "A8", "A9") or
                    re.fullmatch(r"8[0-9A-F]", tokens[1])):
                size = 2
            else:
                prefix = PREFIXES[first]
        if tokens[0] == "REX.W":
            width = 1
            tokens.pop(0)
        if tokens[0] == "0F":
            tokens.pop(0)
            opcode_map = 1
            if tokens[0] in ("38", "3A"):
                opcode_map = MAPS["0F" + tokens.pop(0)]
    op = re.fullmatch(r"([0-9A-F]{2})(?:\+([RI]))?", tokens.pop(0))
    if not op:
        return None
    first = int(op[1], 16)
    opcode_mask = 248 if op[2] == "R" else 255
    tail_mask, tail_value, mod, modrm = 0, 0, 0, False
    constants = []
    for token in tokens:
        # CB and CD may be opcodes in the fixed 0F 01 group rather than relative fields.
        fixed_tail = family == 0 and opcode_map == 1 and first == 1 and token in ("CB", "CD")
        if not fixed_tail and token in ("IB", "IW", "ID", "IQ", "IV", "CB", "CW", "CD", "CP", "MOFF", "/IS4"):
            constants.append(token.lower())
        elif token == "/R":
            modrm = True
        elif re.fullmatch(r"/[0-7]", token):
            modrm, tail_mask, tail_value = True, 56, int(token[1]) << 3
        elif re.fullmatch(r"[A-F0-9]{2}(\+I)?", token):
            if tail_mask:
                return None
            modrm = True
            tail_mask, tail_value = (248 if token.endswith("+I") else 255), int(token[:2], 16)
        elif re.fullmatch(r"(?:11|!\(11\)):[01R]{3}:[01B]{3}", token):
            modrm = True
            fields = token.split(":")
            mod = 1 if fields[0] == "11" else 2
            bits = fields[1] + fields[2]
            tail_mask = int("".join("1" if bit in "01" else "0" for bit in bits), 2)
            tail_value = int("".join(bit if bit in "01" else "0" for bit in bits), 2)
        else:
            return None

    if modrm and sources == "op" and mnemonic in (
            "call", "dec", "rdrand", "rdseed", "rdsspd", "rdsspq", "sldt", "str", "verr", "verw"):
        sources = "m"
        if mnemonic in ("rdrand", "rdseed", "rdsspd", "rdsspq"):
            mod = 1
    if mnemonic in ("prefetchit0", "prefetchit1", "cldemote"):
        mod = 2  # These hints require a memory operand.
    if modrm and sources == "r" and tail_mask == 56:
        sources, mod = "m", 1
    if mnemonic == "xchg" and modrm and sources == "rm":
        return None  # Use ModR/M r/m followed by reg even when both operands are registers.

    output, implicit_writes, implicit_reads = [], [], []
    source_index = 0
    for operand in split_operands(operands):
        operand = operand.strip()
        access = "r"
        access_text, separator, spec = operand.partition(":")
        if separator and re.fullmatch(r"[rwxaRWXAqhdc]\??", access_text):
            access = access_text.lower()
            access = {"r?": "d", "w?": "c", "x?": "q"}.get(access, access)
            operand = spec
        operand, *decorators = operand.split()
        operand = re.sub(r"\[\d+:\d+\]", "", operand.lstrip("~"))
        if operand.startswith("<"):
            if operand == "<st0>":
                operand = "st0"
            else:
                register = operand[1:-1]
                if access in "rx":
                    implicit_reads.append(register)
                if access in "wx":
                    implicit_writes.append(register)
                continue
        source = "f"
        if operand == "dfv" and apx:
            source = "d"
        elif operand.startswith(("imm", "rel", "ptr")):
            source = "i"
        elif operand.endswith("_abs"):
            source = "a"
        elif operand == "sti":
            source = "t"
        elif operand == "xmm0":
            source = "f"
        elif operand == "1":
            source = "1"
        elif re.match(r"^(?:r\d+|[rm]v|r[ay]|[ds]reg|creg|[xyz]mm|mm|tmm|tmem|m|vm|k|xy|xyz|xxx|xxy|yyz)", operand):
            if source_index < len(sources) and sources != "op":
                source = sources[source_index]
                source_index += 1
            elif opcode_mask == 248:
                source = "o"
            elif modrm and operand.startswith(("m", "vm")):
                source = "m"
        if source not in "1dfirmavots" or source == "f" and operand not in (
                "1", "al", "ax", "eax", "rax", "axv", "cl", "dx", "es", "cs", "ss", "ds", "fs", "gs", "st0", "xmm0"):
            if "(" not in operand:
                return None
        if operand.startswith("vm") and "/" not in operand and mnemonic.startswith(
                ("vgather", "vscatter", "vpgather", "vpscatter")):
            # The VSIB index and the accessed element may have different widths.
            operand += "/m64" if mnemonic[-1] == "q" or mnemonic.endswith(("dpd", "qpd")) else "/m32"
        output.append(f"{source}:{access}:{operand}" + (":" + "".join(decorators) if decorators else ""))

    memory_operands = [
        i for i, operand in enumerate(output)
        if operand[0] not in ("a", "n") and "(" not in operand and
        any(part.startswith(("m", "vm", "tmem")) and part != "mm"
            for part in operand.split(":")[2].split("/"))
    ]
    if len(memory_operands) == 1:
        index = memory_operands[0]
        encoded = output[index][0]
        if encoded != "m":
            output = [f"{encoded}{op[1:]}" if op[0] == "m" else op for op in output]
            output[index] = f"m{output[index][1:]}"
    if any(operand[0] in "rm" and "(" not in operand for operand in output):
        modrm = True
    if mnemonic == "vandnps" and family == 2:
        prefix = 0
    if mnemonic in ("stac", "seamret") and modrm:
        mod = 1
    if mnemonic == "seamret" or family == 1 and mnemonic in ("vpextrq", "vpinsrq") or (
            family == 1 and mnemonic == "kmovq" and first in (0x92, 0x93)):
        mode = "x64"

    if category == "FPU":
        if modrm and tail_value >= 0xC0:
            output = x87_register_operands(mnemonic, output)
        elif mnemonic in X87_ARITHMETIC or mnemonic in ("fiadd", "fimul", "fisub", "fisubr", "fidiv", "fidivr"):
            implicit_reads.append("st0")
            implicit_writes.append("st0")
        if not output and mnemonic in ("f2xm1", "fabs", "fchs", "fcos", "fprem", "fprem1", "frndint",
                                       "fscale", "fsin", "fsqrt"):
            implicit_reads.append("st0")
            implicit_writes.append("st0")
        if mnemonic in ("fld", "fild", "fbld", "fld1", "fldl2t", "fldl2e", "fldpi", "fldlg2", "fldln2", "fldz"):
            implicit_writes.append("st0")
        if mnemonic in ("fst", "fstp", "fist", "fistp", "fisttp", "fbstp", "ftst", "fxam", "ficom", "ficomp"):
            implicit_reads.append("st0")
        if mnemonic in ("fcom", "fcomp") and tail_value < 0xC0:
            implicit_reads.append("st0")
        if mnemonic in ("fcompp", "fucompp", "fyl2x", "fyl2xp1", "fpatan"):
            implicit_reads.extend(["st0", "st1"])
            if mnemonic not in ("fcompp", "fucompp"):
                implicit_writes.append("st1")
        if mnemonic in ("fscale", "fprem", "fprem1"):
            implicit_reads.append("st1")
        if mnemonic in ("fsincos", "fptan", "fxtract"):
            implicit_reads.append("st0")
            implicit_writes.extend(["st0", "st1"])
    if opcode_map == 1 and first == 0x1F and mnemonic == "nop":
        output = [operand.replace(":r:", ":a:") for operand in output]
    if apx and mnemonic.startswith(("cmov", "cfcmov")):
        conditional_fault = mnemonic.startswith("cfcmov")
        # The false path writes zero to a register destination, preserves a memory destination,
        # or selects the fallback register when a new destination is encoded.
        access = ["w", "d", "d" if conditional_fault else "r"] if nd else [
            "c" if nf and output[0].split(":")[2] == "mv" else "w", "d"]
        output = [f"{operand[0]}:{kind}:{operand.split(':', 2)[2]}" for operand, kind in zip(output, access)]
    if not apx and mnemonic.startswith("cmov"):
        output[0] = output[0].replace(":x:", ":c:")
    if mnemonic in ("lar", "lsl"):
        output[0] = "r:c:rv"
        output[1] = "m:r:rv/m16" if mnemonic == "lar" else "m:r:rz/m16"
    if mnemonic in ("movzx", "movsx") and first in (0xB7, 0xBF):
        output[0] = "r:w:rv"
    if family == 0 and mnemonic == "crc32" and first == 0xF1 and width != 1:
        output[1] = "m:r:rv/mv"
    if mnemonic in ("fxsave", "fxrstor", "fxsave64", "fxrstor64"):
        output[0] += "4096"
    if mnemonic == "vpconflictq":
        output[1] = output[1].replace("/b32", "/b64")
    if mnemonic in ("vpermi2ps", "vpermi2pd"):
        output[0] = output[0].replace(":w:", ":x:")
    if mnemonic in ("vfcmulcph", "vfmulcph", "vfcmulcsh", "vfmulcsh"):
        output[0] = output[0].replace(":x:", ":w:")
    if mnemonic in ("mul", "imul") and first == 0xF6:
        implicit_reads = ["al"]
    if mnemonic == "arpl":
        output = ["m:q:r16/m16", "r:r:r16"]
    if mnemonic == "mov" and family == 0 and opcode_map == 0 and first == 0x8E:
        output[1] = "m:r:r16/m16"
    if mnemonic in ("movdir64b", "enqcmd", "enqcmds") and family == 0:
        output = ["r:r:ra", "m:r:m512"]
        mod = 2
    if mnemonic in ("lss", "lfs", "lgs", "les", "lds"):
        output[0] = output[0].replace(":x:", ":w:")
        implicit_writes.append(mnemonic[1:])
    if mnemonic in ("pusha", "pushad", "popa", "popad"):
        regs = ["ax", "cx", "dx", "bx", "bp", "si", "di"]
        if mnemonic.startswith("push"):
            regs.append("sp")  # The saved SP value differs from the live stack pointer.
        if mnemonic.endswith("d"):
            regs = ["e" + reg for reg in regs]
        if mnemonic.startswith("push"):
            implicit_reads.extend(regs)
        else:
            implicit_writes.extend(regs)
    if mnemonic in ("daa", "das", "aaa", "aas", "aad", "aam"):
        implicit_reads = ["al", "ah"] if mnemonic in ("aaa", "aas", "aad") else ["al"]
        implicit_writes = ["al"] if mnemonic in ("daa", "das") else ["al", "ah"]
    if mnemonic in ("vmaskmovps", "vmaskmovpd", "vpmaskmovd", "vpmaskmovq") and output[0].startswith("m:"):
        output[0] = output[0].replace(":x:", ":c:")
    if mnemonic == "clrssbsy":
        output[0] = "m:x:m64"  # Both comparison outcomes write the locked token back.
        implicit_writes.append("ssp")
    if mnemonic in ("xsave", "xsave64", "xsaveopt", "xsaveopt64"):
        output[0] = "m:x:m"  # Merge the previous XSTATE_BV header into the new one.
    if mnemonic == "pfrsqit1":
        output[0] = "r:x:mm"
    if family == 1 and mnemonic.startswith(("vgather", "vpgather")):
        output[0] = output[0].replace(":x:", ":u:")  # Inactive lanes consume the old destination.
    if mnemonic == "umonitor":
        output = ["m:r:ra"]
        mod = 1  # The memory form of F3 0F AE /6 is CLRSSBSY.
    if mnemonic in ("ud0", "ud1"):
        output = [op.replace(":r:", ":a:") for op in output]  # ModR/M is decoded; #UD does not access its operands.
    if mnemonic == "invlpg":
        output[0] = "m:h:m8"  # Address selects the translation; no data load.
    if mnemonic in ("clflush", "clflushopt", "clwb"):
        output[0] = "m:r:m8"  # The m8 operand addresses a cache line of CPU-dependent size.
    if mnemonic in ("cbw", "cwde", "cdqe"):
        implicit_reads = [{"cbw": "al", "cwde": "ax", "cdqe": "eax"}[mnemonic]]
    if mnemonic in ("monitor", "monitorx"):
        implicit_reads = ["zax", "ecx", "edx"]
    if mnemonic in ("maskmovq", "maskmovdqu", "vmaskmovdqu"):
        implicit_reads = ["zdi"]
        implicit_writes = []
    if mnemonic == "rstorssp":
        output[0] = "m:x:m64"
        implicit_writes.append("ssp")
    if mnemonic == "syscall":
        implicit_writes.extend(["rcx", "r11"])
    if mnemonic == "xbegin":
        implicit_writes.append("eax")
    if mnemonic in ("enter", "leave"):
        implicit_reads.append("bpv")
        implicit_writes.append("bpv")
    if mnemonic in ("vmovrsb", "vmovrsw", "vmovrsd", "vmovrsq"):
        output[0] = output[0].replace(":x:", ":w:")
    if family == 0 and mnemonic in (
            "movlpd", "movhpd", "movlps", "movhps", "movhlps", "movlhps", "sqrtss", "sqrtsd",
            "rsqrtss", "rcpss", "cvtsi2ss", "cvtsi2sd", "cvtpi2ps", "cvtss2sd", "cvtsd2ss",
            "roundsd", "roundss", "sha1msg1", "sha1msg2", "sha1nexte", "sha1rnds4", "sha256msg1",
            "sha256msg2", "sha256rnds2") and output[0].startswith("r:"):
        output[0] = output[0].replace(":w:", ":x:")
    if mnemonic in ("shld", "shrd"):
        output[0] = output[0].replace(":x:", ":q:")
    if mnemonic in ("bsf", "bsr"):
        output[0] = output[0].replace(":w:", ":c:")
    if mnemonic == "cmpxchg":
        implicit_writes.extend(implicit_reads)
    if mnemonic.lstrip("v") in ("pcmpestri", "pcmpestrm", "pcmpistri"):
        implicit_reads = [{"eax": "axy", "edx": "dxy"}.get(reg, reg) for reg in implicit_reads]
        implicit_writes = ["cxy" if reg == "ecx" else reg for reg in implicit_writes]
    if mnemonic in ("ins", "outs", "movs", "cmps", "scas", "stos", "lods"):
        pointers = [reg for reg in ("zsi", "zdi") if any(reg in operand for operand in output)]
        implicit_reads.extend(pointers)
        implicit_writes.extend(pointers)
    if mnemonic in ("rdsspd", "rdsspq"):
        implicit_reads.append("ssp")
    if mnemonic in ("sysret", "sysretq"):
        implicit_reads = ["rcx" if mnemonic == "sysretq" else "ecx", "r11"]
    if mnemonic in ("sysenter", "sysexit", "sysexitq"):
        implicit_writes = ["spv"]
        if mnemonic != "sysenter":
            implicit_reads = ["rcx", "rdx"] if mnemonic == "sysexitq" else ["ecx", "edx"]
    if mnemonic == "pconfig":
        # Leaf selector/status in EAX; other possible inputs/outputs depend on the leaf.
        implicit_reads = ["eax", "bxv", "cxv", "dxv"]
        implicit_writes = implicit_reads.copy()
    if mnemonic in ("hreset", "vmfunc", "getsec"):
        implicit_reads = ["eax", "ebx"] if mnemonic == "getsec" else ["eax"]
        if mnemonic == "hreset":
            implicit_writes = []
    if mnemonic == "xabort":
        implicit_writes = ["eax"]  # Abort status is produced on transactional rollback.
    if mnemonic in ("clzero", "vmrun", "vmload", "vmsave"):
        implicit_reads = ["zax"]
    if mnemonic == "invlpga":
        implicit_reads = ["zax", "ecx"]
    if mnemonic == "saveprevssp":
        implicit_reads = ["ssp"]
    if mnemonic in ("rdmsrlist", "wrmsrlist"):
        implicit_reads = ["rsi", "rdi", "rcx"]
        implicit_writes = ["rcx"]
    if mnemonic == "pbndkb":
        implicit_reads = ["rbx", "rcx"]
        implicit_writes = ["rax"]
    if mnemonic in ("seamcall", "seamops"):
        implicit_reads.append("rax")
        implicit_writes.append("rax")
    if mnemonic in ("pvalidate", "psmash", "rmpadjust", "rmpupdate"):
        implicit_reads = {"pvalidate": ["zax", "ecx", "edx"], "psmash": ["rax"],
                          "rmpadjust": ["zax", "rcx", "rdx"], "rmpupdate": ["rax", "rcx"]}[mnemonic]
        implicit_writes = ["eax"]
    if len(output) > 5 or mnemonic == "xchg" and opcode_mask == 248 and output[0].startswith("f:"):
        return None
    if mnemonic == "xbegin":
        tail_mask, tail_value = 255, 248
    if mnemonic == "xabort":
        tail_mask, tail_value = 255, 248
    flags = sum(1 << FLAG_BITS[flag] for flag, action in re.findall(r"(\w+)=([A-Z01])", row.get("io", ""))
                if flag in FLAG_BITS and action != "R")
    if mnemonic in ("fcomi", "fcomip", "fucomi", "fucomip"):
        flags |= (1 << FLAG_BITS["OF"]) | (1 << FLAG_BITS["SF"]) | (1 << FLAG_BITS["AF"])
    if mnemonic.startswith("prefetch"):
        flags = 0
    if scc >= 0 or row.get("ext") == "CMPCCXADD":
        flags = sum(1 << FLAG_BITS[flag] for flag in ("OF", "SF", "ZF", "AF", "CF", "PF"))
    if apx and mnemonic in ("push2", "push2p", "pop2", "pop2p"):
        implicit_reads.append("rsp")
        implicit_writes.append("rsp")
    form = (family, opcode_map, first, opcode_mask, {"any": 7, "x86": 3, "x64": 4, "apx": 4}[mode],
            prefix, width, lengths, size, address, tail_mask, tail_value, mod, int(modrm),
            int(lock), mnemonic, row.get("control", "-"), flags, ",".join(constants) or "-",
            row.get("tt", "-"), ",".join(output) or "-", ",".join(implicit_writes) or "-",
            ",".join(implicit_reads) or "-")
    return (*form, f"{nd},{nf},{scc}") if apx else form


def compatibility_forms(forms):
    """Add legacy aliases and documented forms absent from the input table."""
    yield (0, 0, 255, 255, 3, -1, -1, 15, 2, 0, 56, 32, 0, 1, 0,
           "jmp", "jump", 0, "-", "-", "m:r:r16/m16", "-", "-")
    for opcode, name, modes in [(0xF1, "int1", 7), (0xD6, "salc", 3)]:
        yield (0, 0, opcode, 255, modes, -1, -1, 15, 0, 0, 0, 0, 0, 0, 0,
               name, "-", 0, "-", "-", "-", "al" if name == "salc" else "-", "-")
    for opcode, prefix, w, dest, source in [(0x8B, -2, -1, "rv", "mv"), (0x8A, 0, 0, "r8", "m8")]:
        yield (2, 4, opcode, 255, 4, prefix, w, 1, 0, 0, 0, 0, 2, 1, 0,
               "movrs", "-", 0, "-", "-", f"r:w:{dest},m:r:{source}", "-", "-", "0,0,-1")
    yield (2, 4, 0xF1, 255, 4, 1, 1, 1, 0, 0, 0, 0, 0, 1, 0,
           "crc32", "-", 0, "-", "-", "r:x:r64,m:r:r64/m64", "-", "-", "0,0,-1")
    # These selectors fall back to a one-operand NOP when no defined memory hint matches.
    for group in (4, 5, 6, 7):
        yield (0, 1, 0x18, 255, 7, -1, -1, 15, 0, 0, 56, group << 3, 2, 1, 0,
               "reservednop", "-", 0, "-", "-", "m:a:rv/mv", "-", "-")
    # In register mode 0F 18 /digit is a one-operand NOP; reg is the hint selector.
    yield (0, 1, 0x18, 255, 7, -1, -1, 15, 0, 0, 0, 0, 1, 1, 0,
           "reservednop", "-", 0, "-", "-", "m:a:rv", "-", "-")
    for opcode in range(0x19, 0x1F):
        yield (0, 1, opcode, 255, 7, -1, -1, 15, 0, 0, 0, 0, 0, 1, 0,
               "reservednop", "-", 0, "-", "-", "m:a:rv/mv,r:a:rv", "-", "-")
    # AMD APM Volume 3 (RMPREAD), AMD 69201 (RMPOPT), and AMD 69203 (RMPCHKD).
    for prefix, tail, name, writes, flags in [
        (3, 0xFD, "rmpread", "eax", ("DF", "ZF", "AF", "PF", "CF")),
        (3, 0xFC, "rmpopt", "-", ("CF",)),
        (2, 0xFC, "rmpchkd", "rax,rcx", ("OF", "SF", "ZF", "AF", "PF", "CF")),
    ]:
        yield (0, 1, 1, 255, 4, prefix, -1, 15, 0, 0, 255, tail, 1, 1, 0, name, "-",
               sum(1 << FLAG_BITS[flag] for flag in flags), "-", "-", "-", writes, "rax,rcx")
    # AVX-512 sparse prefetch uses normal EVEX (including APX base-register extensions).
    for operation, extension in [("vgatherpf0", 1), ("vgatherpf1", 2), ("vscatterpf0", 5), ("vscatterpf1", 6)]:
        for opcode, w, suffix, index, width in [
            (0xC6, 0, "dps", "vm32z", 32), (0xC7, 0, "qps", "vm64z", 32),
            (0xC6, 1, "dpd", "vm32y", 64), (0xC7, 1, "qpd", "vm64z", 64),
        ]:
            yield (2, 2, opcode, 255, 6, 1, w, 4, 0, 0, 56, extension << 3, 2, 1, 0,
                   operation + suffix, "-", 0, "-", "-", f"m:h:{index}/m{width}:{{k}}", "-", "-")
    for opcode, tail, mnemonic, operands in [
        (0xDC, 0xD0, "fcom", "t:r:sti"), (0xDC, 0xD8, "fcomp", "t:r:sti"), (0xDE, 0xD0, "fcomp", "t:r:sti"),
        (0xDD, 0xC8, "fxch", "t:x:sti"), (0xDF, 0xC8, "fxch", "t:x:sti"), (0xDF, 0xC0, "ffreep", "t:a:sti"),
        (0xDF, 0xD0, "fstp", "t:w:sti"), (0xDF, 0xD8, "fstp", "t:w:sti"),
        (0xD9, 0xD8, "fstpnce", "t:w:sti"),
        (0xDB, 0xE0, "fneni", "-"), (0xDB, 0xE1, "fndisi", "-"), (0xDB, 0xE4, "fnsetpm", "-"),
    ]:
        yield (0, 0, opcode, 255, 7, -1, -1, 15, 0, 0, 255 if operands == "-" else 248, tail, 1, 1, 0,
               mnemonic, "-", 0, "-", "-", ",".join(x87_register_operands(mnemonic, operands.split(","))), "-",
               "st0" if mnemonic in ("fstp", "fstpnce") else "-")
    for form in forms:
        family, opcode_map, opcode, _, modes, pp, w, _, _, _, mask, tail = form[:12]
        if form[15] in ("syscall", "sysret") and modes == 4:
            # AMD legacy protected mode saves/restores EIP through ECX; R11 only exists in long mode.
            writes, reads = ("ecx", "-") if form[15] == "syscall" else ("-", "ecx")
            yield (*form[:4], 3, *form[5:21], writes, reads)
        if family == 1 and modes & 3 and w == 0 and (
                opcode_map == 3 and pp == 1 and opcode in (0x16, 0x22) or
                opcode_map == 1 and pp == 3 and opcode in (0x92, 0x93)):
            # These VEX instructions ignore W outside 64-bit mode.
            yield (*form[:4], modes & 3, pp, 1, *form[7:])
        if family != 0 or opcode_map != 0:
            continue
        if opcode == 0x80:
            yield (*form[:2], 0x82, form[3], 3, *form[5:])
        if opcode in (0xF6, 0xF7) and mask == 56 and tail == 0:
            yield (*form[:11], 8, *form[12:])
        if opcode in (0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3) and mask == 56 and tail == 32:
            yield (*form[:11], 48, *form[12:15], "sal", *form[16:])


def normalize_trailing_opcode(form):
    # AMD 3DNow! uses 0F 0F followed by ModR/M, optional addressing and a final opcode byte.
    family, opcode_map, opcode, _, _, _, _, _, _, _, tail_mask, tail = form[:12]
    if (family, opcode_map, opcode, tail_mask) == (0, 1, 0x0F, 255):
        return (0, 15, tail, 255, *form[4:10], 0, 0, *form[12:])
    return form


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("mnemonics", type=Path)
    parser.add_argument("--xed", type=Path, required=True, help="Pinned Intel XED metadata export for supplemental forms")
    args = parser.parse_args()
    database = json.loads(args.source.read_text(encoding="utf-8-sig"))
    forms = dict.fromkeys(normalize_trailing_opcode(form) for category, row, mode, encoding in instructions(database)
                          if (form := normalize(category, row, mode, encoding)) is not None)
    forms.update(dict.fromkeys(compatibility_forms(forms)))
    xed = json.loads(args.xed.read_text(encoding="utf-8"))
    registers = Path(__file__).resolve().parent.parent / "src/DisasmStudio.Core/Disasm/X86/Registers.cs"
    known_registers = set(re.findall(r"\b([A-Za-z0-9]+)\s*,", registers.read_text().split("public static class")[0].lower()))
    known = {form[15] for form in forms}
    additions = dict.fromkeys(extra_forms(xed, known, known_registers))
    forms = {form: None for form in forms if not replaced_by_xed(form)}
    forms.update(additions)
    with args.output.open("w", encoding="utf-8", newline="\n") as output:
        output.write("# Modified AsmJit and Intel XED instruction data. See X86Encodings.LICENSE.txt.\n")
        output.write("# family map opcode opcode_mask modes pp w vl size address tail_mask tail mod modrm lock "
                     "mnemonic flow flags constants tuple operands implicit_writes [implicit_reads] [apx_nd,nf,scc] [decode_constraints]\n")
        for form in forms:
            output.write("\t".join(map(str, form if form[-1] != "-" else form[:-1])) + "\n")
    names = set(DECODER_NAMES) | {form[15] for form in forms}
    with args.mnemonics.open("w", encoding="utf-8", newline="\n") as output:
        output.write("// Generated by tools/import-x86-encodings.py.\n"
                     "namespace DisasmStudio.Core.Disasm.X86;\n\n"
                     "public enum Mnemonic : ushort\n{\n    Invalid,\n")
        for name in sorted(names):
            output.write(f"    {name.title()},\n")
        output.write("}\n")
    print(f"Wrote {len(forms)} x86 encoding forms")


if __name__ == "__main__":
    main()
