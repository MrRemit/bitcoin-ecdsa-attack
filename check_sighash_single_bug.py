#!/usr/bin/env python3
"""
CHECK FOR SIGHASH_SINGLE BUG
Analyzes transactions for the SIGHASH_SINGLE vulnerability
"""

import json
import requests
import time

BLOCKSTREAM_API = "https://blockstream.info/api"
SIGHASH_SINGLE_BUG_HASH = 0x0000000000000000000000000000000000000000000000000000000000000001

print("=" * 80)
print("SIGHASH_SINGLE BUG ANALYSIS")
print("=" * 80)

# Load our calculated z-values
with open('signatures_with_z_values.json', 'r') as f:
    data = json.load(f)

print(f"\nAnalyzing {data['total_signatures']} signatures...")
print("Looking for SIGHASH_SINGLE bug (z = 0x01)...\n")

vulnerable_sigs = []

for sig in data['signatures']:
    z_value = int(sig['z'], 16)

    if z_value == SIGHASH_SINGLE_BUG_HASH:
        vulnerable_sigs.append(sig)
        print(f"🚨 FOUND SIGHASH_SINGLE BUG!")
        print(f"   TX: {sig['txid']}")
        print(f"   Input: {sig['input_index']}")
        print(f"   Z: {sig['z']}")
        print()

if vulnerable_sigs:
    print("=" * 80)
    print(f"VULNERABILITY FOUND: {len(vulnerable_sigs)} signatures affected!")
    print("=" * 80)

    # Save vulnerable signatures
    with open('sighash_single_vulnerable.json', 'w') as f:
        json.dump({
            'vulnerability': 'SIGHASH_SINGLE_BUG',
            'count': len(vulnerable_sigs),
            'signatures': vulnerable_sigs
        }, f, indent=2)

    print("\n✓ Saved to: sighash_single_vulnerable.json")
else:
    print("=" * 80)
    print("✓ No SIGHASH_SINGLE bug found")
    print("  All signatures appear to use standard SIGHASH_ALL")
    print("=" * 80)

# Also check for other interesting z-value patterns
print("\n" + "=" * 80)
print("Z-VALUE STATISTICAL ANALYSIS")
print("=" * 80)

z_values = [int(sig['z'], 16) for sig in data['signatures']]

# Check for small z-values (potential weakness)
small_z = [z for z in z_values if z < 2**200]  # Very small compared to 256-bit
print(f"\nSmall z-values (< 2^200): {len(small_z)}")

# Check for high z-values (should be around 2^255 average)
high_z = [z for z in z_values if z > 2**255]
print(f"High z-values (> 2^255): {len(high_z)}")

# Check for duplicate z-values (same message signed twice)
from collections import Counter
z_counter = Counter(z_values)
duplicates = {z: count for z, count in z_counter.items() if count > 1}

print(f"\nDuplicate z-values: {len(duplicates)}")
if duplicates:
    print("  🎯 Same message signed multiple times!")
    for z, count in list(duplicates.items())[:5]:
        print(f"    z={hex(z)[:20]}... appears {count} times")

print("\n" + "=" * 80)
