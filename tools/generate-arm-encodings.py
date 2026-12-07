#!/usr/bin/env python3
"""Generate the compact ARM encoding index from Arm's BSD AARCHMRS Instructions.json."""

import argparse
import json
import re
from pathlib import Path


def bit_pattern(node, start=0):
    text = node.get('value', '').strip("'")
    if not text or any(c not in '01x' for c in text):
        return None
    mask = int(''.join('1' if c in '01' else '0' for c in text), 2) << start
    return mask, int(text.replace('x', '0'), 2) << start


def product(left, right):
    if len(left) * len(right) > 64:
        return []
    return [a + b for a in left for b in right]


def condition(node, fields, invert=False):
    """Return alternatives of (bit mask, expected bits, negate) encoding checks."""
    if not node:
        return [[]]
    kind = node.get('_type')
    if kind == 'AST.Bool':
        return [[]] if bool(node['value']) != invert else []
    if kind == 'AST.Function':
        # Instruction availability and execution state are not part of the encoded word.
        return [[]]
    if kind == 'AST.UnaryOp' and node['op'] == '!':
        return condition(node['expr'], fields, not invert)
    if kind != 'AST.BinaryOp':
        return []
    left, right, op = node['left'], node['right'], node['op']
    if op in ('&&', '||'):
        a, b = condition(left, fields, invert), condition(right, fields, invert)
        return product(a, b) if (op == '&&') != invert else a + b
    name = left.get('value') if left.get('_type') == 'AST.Identifier' else None
    if name not in fields:
        return []
    start, width = fields[name]
    values = right.get('values', []) if op == 'IN' else [right]
    patterns = [bit_pattern(value, start) for value in values]
    if op not in ('==', '!=', 'IN') or not patterns or None in patterns:
        return []
    mask = ((1 << width) - 1) << start
    if any(pattern_mask & ~mask for pattern_mask, _ in patterns):
        return []
    negate = invert != (op == '!=')
    terms = [(pattern_mask, match, negate) for pattern_mask, match in patterns]
    return [terms] if negate else [[term] for term in terms]


def recipe(assembly, fields):
    symbols = (assembly or {}).get('symbols', [])
    if not symbols or symbols[0].get('_type') != 'Instruction.Symbols.Literal':
        return '', None
    mnemonic = symbols[0]['value'].lower()
    chunks = []
    for symbol in symbols[1:]:
        ref = symbol.get('rule_id')
        if ref in ('SPACE', 'COMMA', 'hash'):
            chunks.append({'SPACE': ' ', 'COMMA': ', ', 'hash': '#'}[ref])
        elif symbol['_type'] == 'Instruction.Symbols.Literal' and re.fullmatch(r'[a-zA-Z0-9 .,!\[\]+\-]+', symbol['value']):
            chunks.append(symbol['value'].lower())
        elif ref == 'cond_choice' and 'cond' in fields:
            start, width = fields['cond']
            chunks.append(f'{{c,{start},{width}}}')
        elif ref:
            register = re.fullmatch(r'([WXSDHQBR])([dmntas]2?)(Or[WX]ZR|SP_option|SP|_register)?(?:__\d+)?', ref)
            if not register:
                return mnemonic, None
            bank, index, modifier = register.groups()
            field = 'R' + index
            if field not in fields:
                return mnemonic, None
            start, width = fields[field]
            kind = ('p' if bank == 'X' else 'u') if modifier and modifier.startswith('SP') else bank.lower()
            chunks.append(f'{{{kind},{start},{width}}}')
        else:
            return mnemonic, None
    return mnemonic, ''.join(chunks)


def descend(node):
    if node['_type'] == 'Instruction.Instruction':
        yield node
    for child in node.get('children', []):
        if child['_type'] != 'Instruction.InstructionAlias':
            yield from descend(child)


def rows(source):
    result = set()
    for architecture in source['instructions']:
        for entry in descend(architecture):
            encoding = entry['encoding']
            mode = {'A64': 'A64', 'A32': 'A32', 'T32': f'T{encoding["width"]}'}[architecture['name']]
            fields = {}
            mask = value = 0
            for field in encoding['values']:
                location = field['range']
                start, width = location['start'], location['width']
                if field.get('name'):
                    fields[field['name']] = start, width
                pair = bit_pattern(field['value'], start)
                if pair is None:
                    raise ValueError(entry['name'])
                mask |= pair[0]
                value |= pair[1]
            if mask == 0:
                continue
            name, template = recipe(entry.get('assembly'), fields)
            if not re.fullmatch(r'[a-z0-9_.]+', name):
                continue
            for alternative in condition(entry.get('condition'), fields):
                positive = [(m, v) for m, v, negate in alternative if not negate]
                final_mask, final_value = mask, value
                for m, v in positive:
                    if (final_value ^ v) & final_mask & m:
                        break
                    final_mask |= m
                    final_value |= v
                else:
                    excluded = tuple(sorted((m, v) for m, v, negate in alternative if negate))
                    if any(final_mask & m == m and final_value & m == v for m, v in excluded):
                        continue
                    result.add((mode, final_mask, final_value, excluded, name, template))
    return sorted(result, key=lambda row: (row[0], -row[1].bit_count(), row[1], row[2], row[3], row[5] is None, row[4], row[5] or ''))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('instructions', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    source = json.loads(args.instructions.read_text(encoding='utf-8'))
    entries = rows(source)
    with args.output.open('w', encoding='utf-8', newline='\n') as output:
        output.write('# Generated from Arm AARCHMRS 2025-06. See ArmEncodings.LICENSE.txt.\n')
        for mode, mask, value, excluded, name, template in entries:
            extra = ','.join(f'{m:x}:{v:x}' for m, v in excluded)
            operand_text = '-' if template is None else template or '~'
            output.write(f'{mode}\t{mask:x}\t{value:x}\t{extra}\t{name}\t{operand_text}\n')
    print(f'Wrote {len(entries)} encodings ({sum(row[5] is not None for row in entries)} with operand templates).')


if __name__ == '__main__':
    main()
