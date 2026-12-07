"""Normalize supplemental encoding facts from Intel XED's xed_to_db.py export."""

import re


FAMILIES = {"legacy": 0, "vex": 1, "evex": 2}
MODE_BITS = {16: 1, 32: 2, 64: 4}
WIDTH_BITS = {128: 1, 256: 2, 512: 4}
WRITE_FLAGS = {"cf": 0, "pf": 2, "af": 4, "zf": 6, "sf": 7, "tf": 8, "if": 9,
               "df": 10, "of": 11, "iopl": 12, "nt": 14, "rf": 16, "ac": 18, "id": 21}
HARDWARE_GROUPS = ("AVX10", "ACE_", "AVX512_FP8_CONVERT", "AVX512_SAT_CVT", "AVX512_MINMAX")
REPLACE_LEGACY = set("lldt ltr lmsw smsw lgdt sgdt lidt sidt movntsd movntss movss rsm".split())
REPLACE_VEX = {"vpinsrb", "vpinsrw", "vpmovmskb", "rorx"}
REPLACE_EVEX = set("""
vcompressps vcompresspd vexpandps vexpandpd vpexpandb vpexpandw vpexpandd vpexpandq
vpcompressb vpcompressw vpcompressd vpcompressq vmovss vmovsd vmovsh vmovntps
vcomxsd vcomxsh vcomxss vucomxsd vucomxsh vucomxss
""".split())
VIA_NAMES = {
    "rep_xstore": "xstore", "rep_montmul": "montmul", "rep_xsha1": "xsha1", "rep_xsha256": "xsha256",
    "rep_xcryptecb": "xcryptecb", "rep_xcryptcbc": "xcryptcbc", "rep_xcryptctr": "xcryptctr",
    "rep_xcryptcfb": "xcryptcfb", "rep_xcryptofb": "xcryptofb",
}
SUPPLEMENTAL = set("""
bndmk bndcl bndcu bndcn bndmov bndldx bndstx vexp2pd vexp2ps vrcp28pd vrcp28ps
vrsqrt28pd vrsqrt28ps vgetexpsd vgetexpss vgetmantsd vgetmantss vrcp28sd vrcp28ss vrsqrt28sd
vrsqrt28ss aesdecwide128kl aesdecwide256kl aesencwide128kl aesencwide256kl v4fmaddps
v4fnmaddps v4fmaddss v4fnmaddss vp4dpwssd vp4dpwssds incsspd incsspq vp2intersectd
vp2intersectq encodekey128 encodekey256 tcvtrowps2bf16h tcvtrowps2bf16l vpshufbitqmb vgetexpsh
vgetmantsh erets eretu enclu encls enclv wrpkru lkgs ibhf umwait tpause xstore tilemovrow
prefetch_reserved prefetch_exclusive prefetchw udb
""".split())
REG_LOOKUP = re.compile(r"(XMM|YMM|ZMM|TMM|GPRv|GPR16|GPR32|GPR64|VGPR32|VGPR64|MASK|BND)_([RBN])3?(?:_ALIGN2)?$")
REG_TYPES = {"MASK": "k", "BND": "bnd", "GPRv": "rv", "GPR16": "r16", "GPR32": "r32", "VGPR32": "r32", "VGPR64": "r64", "GPR64": "r64"}
DEFAULT_MEMORY_SIZES = {"bnd32": 12, "bnd64": 24}
ACCESS = {"r": "r", "w": "w", "rw": "x", "rcw": "q", "crw": "u", "cw": "c", "cr": "d"}


def extra_forms(dump, known, known_registers):
    for row in dump["Instructions"]:
        name = row["iclass"].lower()
        family = row["encoding_space"]
        explicitly_selected = (name in SUPPLEMENTAL or name in VIA_NAMES
                               or family == "legacy" and (name in REPLACE_LEGACY or name == "movsd_xmm")
                               or family == "vex" and name in REPLACE_VEX
                               or family == "evex" and name in REPLACE_EVEX)
        if not explicitly_selected and (name in known or not row["isa_set"].startswith(HARDWARE_GROUPS)):
            continue
        yield convert(row, known_registers)


def replaced_by_xed(form):
    family, name = form[0], form[15]
    return (family == 0 and (name in REPLACE_LEGACY or name == "movsd" and form[1] == 1)
            or family == 1 and name in REPLACE_VEX or family == 2 and name in REPLACE_EVEX)


def convert(row, known_registers):
    pattern = row["pattern"]
    original = row["iclass"].lower()
    name = VIA_NAMES.get(original, original.removesuffix("_xmm"))
    family = FAMILIES[row["encoding_space"]]
    modes = sum(MODE_BITS[mode] for mode in row["mode_restriction"])
    address_modes = sum(MODE_BITS[mode] for mode in row["easz_list"] or MODE_BITS)
    if family == 0:
        prefix = 2 if row["f3_required"] else 3 if row["f2_required"] else 1 if row["osz_66_required"] else 0
    else:
        # XED numbers F2 before F3. Our table stores the prefix byte's pp bits.
        prefix = (0, 1, 3, 2)[row["evex_pp"] or 0]
    w = -1 if row["rexw_prefix"] is None else int(row["rexw_prefix"])
    lengths = WIDTH_BITS[row["vl"]] if row["vl"] else 7
    fixed_vector = re.search(r"FIX_ROUND_LEN(128|256|512)\(\)", pattern)
    effective_vl = {128: 0, 256: 1, 512: 2}[int(fixed_vector[1])] if fixed_vector else -1
    required_b = re.search(r"\bBCRC=([01])\b", pattern)
    b_bit = int(required_b[1]) if required_b else -1
    mod_mask = sum(1 << mod for mod in row["mod_required"]) or 15
    # Exact Mod values are carried separately from the base table's "register or memory" selector.
    mod = 1 if mod_mask == 8 else 2 if mod_mask & 8 == 0 else 0
    reg = row["reg_required"]
    rm = row["rm_required"]
    if len(reg) > 1 or isinstance(rm, list):
        raise ValueError(f"Unsupported register selector for {row['iform']}: {reg}, {rm}")
    tail_mask = (56 if reg else 0) | (7 if rm is not None else 0)
    tail = (reg[0] << 3 if reg else 0) | (rm if rm is not None else 0)

    constraints = 0
    if name in ("bndldx", "bndstx"):
        constraints |= 1  # MIB addressing requires a SIB byte.
    if "ZEROING=0" in pattern:
        constraints |= 2
    if "REXR=0" in pattern and "REXR4=0" in pattern:
        constraints |= 4  # A fixed ModR/M opcode extension with reserved extension bits.
    if "MULTIDEST2" in " ".join(row["operand_list"]):
        constraints |= 8  # The result is the aligned pair of mask registers containing the encoded k register.
    if "OSZ=0" in pattern and family == 0:
        constraints |= 16

    operands, fields, reads, writes = [], [], [], []
    if name in ("erets", "eretu"):
        reads.append("rsp")  # The saved return state is read from the current FRED stack frame.
    disp8_scale = 0
    for op in row["parsed_operands"]:
        register = (op["bits"] or "").removeprefix("XED_REG_").lower()
        access = ACCESS.get(op["rw"], "a")
        if op["visibility"] != "DEFAULT":
            lookup = op["lookupfn_name"]
            implicit = {"OrAX": "axv", "OrBX": "bxv", "OrCX": "cxv", "OrDX": "dxv",
                        "ArAX": "zax", "ArSI": "zsi", "ArDI": "zdi"}.get(lookup)
            if implicit or register in known_registers:
                register = implicit or register
                if "r" in op["rw"]:
                    reads.append(register)
                if "w" in op["rw"]:
                    writes.append(register)
            continue
        lookup = op["lookupfn_name"]
        if lookup == "MASK1":
            operands[-1] += ":{k}" if constraints & 2 else ":{k}{z}"
        elif lookup:
            match = REG_LOOKUP.fullmatch(lookup)
            if not match:
                raise ValueError(f"Unsupported operand in {row['iform']}: {lookup}")
            reg_type, encoded_field = match.groups()
            field = {"R": "r", "B": "m", "N": "v"}[encoded_field]
            operands.append(f"{field}:{access}:{REG_TYPES.get(reg_type, reg_type.lower())}")
        elif op["name"].startswith("MEM") or op["name"] == "AGEN":
            byte_width = memory_size(op, row)
            mem = "m" if byte_width == 0 else f"m{8 * byte_width}"
            if op["name"] == "AGEN" or name.startswith("prefetch"):
                access = "h"
            if row["broadcast_allowed"]:
                element = op["element_width"]["fixed"]
                mem += f"/_/b{element}"
            operands.append(f"m:{access}:{mem}")
            if family == 2 and op["element_width"] is not None:
                element = op["element_width"]["fixed"]
                if element and (row["avx512_tuple"] in ("SCALAR", "TUPLE1_4X")
                                or "DISP8_GSCAT" in row["attributes"]):
                    disp8_scale = (element // 8) * (4 if row["avx512_tuple"] == "TUPLE1_4X" else 1)
        elif op["name"].startswith("IMM") and op["oc2"] == "b":
            operands.append("i:r:imm8")
            fields.append("ib")
        elif register in known_registers:
            operands.append(f"f:{access}:{register}")
        else:
            raise ValueError(f"Unsupported operand in {row['iform']}: {op['name']}")
    if "SAE()" in pattern:
        operands[-1] += "{sae}" if operands[-1].count(":") == 3 else ":{sae}"
    elif "ROUND()" in pattern:
        operands[-1] += "{er}" if operands[-1].count(":") == 3 else ":{er}"

    flags = set(flag for flag, action in re.findall(r"\b([a-z]+)-([a-z0-9]+)\b", row["flags"] or "")
                if action != "tst" and flag in WRITE_FLAGS)
    flow = "return" if name in ("erets", "eretu", "rsm") else "-"
    return (family, row["map"], int(row["opcode_base16"], 16), 255, modes, prefix, w, lengths, 0, 0,
            tail_mask, tail, mod, int(row["has_modrm"]), 0, name, flow, sum(1 << WRITE_FLAGS[f] for f in flags),
            ",".join(fields) or "-", "-", ",".join(operands) or "-", ",".join(dict.fromkeys(writes)) or "-",
            ",".join(dict.fromkeys(reads)) or "-", "-",
            f"{mod_mask},{address_modes},{b_bit},{effective_vl},{constraints},{disp8_scale}")


def memory_size(operand, row):
    if operand["name"] == "AGEN":
        return 0
    if operand["oc2"] == "mprefetch" or row["iclass"].startswith("PREFETCH"):
        return 1
    if operand["oc2"] in DEFAULT_MEMORY_SIZES:
        return DEFAULT_MEMORY_SIZES[operand["oc2"]]
    widths = operand["op_widths"]
    bits = widths["fixed"]
    if bits is None:
        scalable = widths["scalable"]
        bits = scalable.get(str(row["vl"]))
        if bits is None:
            sizes = {scalable.get(f"eosz{mode}") for mode in row["mode_restriction"]}
            if len(sizes) == 1:
                bits = sizes.pop()
    if bits == 0 and operand["oc2"] == "vv" and row["vl"]:
        bits = row["vl"]
    if bits is None or bits % 8:
        raise ValueError(f"Unsupported memory width in {row['iform']}: {widths}")
    return bits // 8
