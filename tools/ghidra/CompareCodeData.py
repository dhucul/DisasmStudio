"""Cross-check DisasmStudio review addresses against ExportCodeData.java output."""

import argparse
from bisect import bisect_left
from collections import Counter
import csv
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ghidra_listing', type=Path)
    parser.add_argument('address_review', type=Path, help='TSV with Address and optional Outcome columns')
    parser.add_argument('output', type=Path)
    args = parser.parse_args()

    with args.address_review.open(encoding='utf-8-sig', newline='') as source:
        entries = {
            int(row['Address'], 16): row for row in csv.DictReader(source, delimiter='\t')
            if 'Outcome' not in row or row['Outcome'] == 'Unresolved and retained'
        }
    addresses = sorted(entries)
    classifications = {}
    with args.ghidra_listing.open(encoding='utf-8-sig', newline='') as source:
        for row in csv.DictReader(source, delimiter='\t'):
            start = int(row['VA'], 16)
            length = int(row['Length'])
            if length <= 0 or row['Kind'] not in ('Code', 'Data'):
                raise ValueError(f'Invalid code unit at {start:X}')

            index = bisect_left(addresses, start)
            while index < len(addresses) and (address := addresses[index]) < start + length:
                kind = row['Kind']
                if kind == 'Code':
                    kind = 'Instruction start' if address == start else 'Instruction interior'
                elif address != start:
                    kind = 'Data interior'
                else:
                    kind = 'Defined data'
                if address in classifications:
                    raise ValueError(f'Overlapping Ghidra code units at {address:X}')
                classifications[address] = kind, f'{start:X}', length
                index += 1

    totals = Counter()
    with args.output.open('w', encoding='utf-8', newline='') as target:
        report = csv.writer(target, dialect='excel-tab')
        report.writerow(['Address', 'IDA listing', 'Prior DisasmStudio decode', 'Ghidra classification',
                         'Ghidra unit start', 'Ghidra unit length'])
        for address in addresses:
            row = entries[address]
            kind, start, length = classifications.get(address, ('Undefined', '', ''))
            totals[kind] += 1
            report.writerow([row['Address'], row.get('IDA listing', ''), row.get('Original decode', ''),
                             kind, start, length])
    print(f'{len(addresses)} addresses')
    for kind, count in sorted(totals.items()):
        print(f'{kind}\t{count}')


if __name__ == '__main__':
    main()
