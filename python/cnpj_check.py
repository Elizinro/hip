#!/usr/bin/env python3
import sys
from typing import List

def clean(n: str) -> str:
    return ''.join(ch for ch in n if ch.isdigit())

def dv_calc(nums: str, pesos: List[int]) -> str:
    s = sum(int(n) * p for n, p in zip(nums, pesos))
    r = s % 11
    return '0' if r < 2 else str(11 - r)

def cnpj_valid(cnpj: str) -> bool:
    n = clean(cnpj)
    if len(n) != 14 or len(set(n)) == 1:
        return False
    p1 = [5,4,3,2,9,8,7,6,5,4,3,2]
    p2 = [6] + p1
    d1 = dv_calc(n[:12], p1)
    d2 = dv_calc(n[:12] + d1, p2)
    return n[-2:] == d1 + d2

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("uso: cnpj_check.py <cnpj>", file=sys.stderr)
        sys.exit(2)
    cnpj = sys.argv[1]
    ok = cnpj_valid(cnpj)
    print(f"CNPJ: {cnpj} -> {'VALID' if ok else 'INVALID'}")
    sys.exit(0 if ok else 1)