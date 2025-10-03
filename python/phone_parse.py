#!/usr/bin/env python3
import sys
import phonenumbers as pn

DEFAULT_REGIONS = ["BR", "US", "TR", None]

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("uso: phone_parse.py <numero> [REG1,REG2,...]", file=sys.stderr)
        sys.exit(2)

    raw = sys.argv[1]
    regions = DEFAULT_REGIONS
    if len(sys.argv) >= 3:
        regions = [r if r != "None" else None for r in sys.argv[2].split(",")]

    for region in regions:
        try:
            num = pn.parse(raw, region if region else None)
            formatted = pn.format_number(num, pn.PhoneNumberFormat.INTERNATIONAL)
            print(f"region={region} valid={pn.is_valid_number(num)} formatted={formatted}")
        except Exception as e:
            print(f"region={region} error={e}")
