#!/usr/bin/env python3
"""
ANALYZE ALL TRANSACTIONS - COMPLETE DATASET
Fetches and analyzes ALL 8 known transactions for nonce reuse
"""

import requests
import json
import time
from collections import Counter

TARGET_ADDRESS = "1NNC1yzan2AMwEhUQD6UR3zeMcHVudUfDN"
BLOCKSTREAM_API = "https://blockstream.info/api"
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

# ALL known transaction IDs
ALL_TXIDS = [
    "dd9202b7e06e90eee494466d86df7656929e8d46e6c87a25d72885d1c48a026a",  # 14 inputs!
    "aa146f23177410b1d675f26eae6290316497742a7485bd6f4ffbd463867bd360",
    "dcbe5c00ac3a0b01dbf894cafbb6269bde510449c72ebf6162491d7ec8b4c383",
    "d494674356658d388b202028cd361d2cfc594ade4e9892843d8ab35a45df61e3",
    "e0ece96cb0be15256478ca3b1f111b8d2ecda8b2aea92db67ba8b9f21f49f6a2",
    "1e1eb2f76a75aba7f011a054b60c6d9e93f3122b024748e2b25086e785a05983",
    "9c7af61ed5bba34f208adc528694785d7fb7a49991bef752d1e18e5e2e9e6002",
    "2019ab57e4e3b5f1894e7fd2321b3d77f86c6e39271d10dbf6f0ef06db593a90"
]

def parse_der_signature(der_bytes):
    """Parse (r, s) from DER signature"""
    try:
        data = der_bytes
        idx = 0
        while idx < len(data) and data[idx] != 0x30:
            idx += 1
        if idx >= len(data):
            return None

        data = data[idx:]
        if len(data) < 4 or data[0] != 0x30 or data[2] != 0x02:
            return None

        r_len = data[3]
        if r_len > 33 or 4 + r_len > len(data):
            return None
        r = int.from_bytes(data[4:4 + r_len], 'big')

        s_pos = 4 + r_len
        if s_pos + 2 > len(data) or data[s_pos] != 0x02:
            return None
        s_len = data[s_pos + 1]
        if s_len > 33 or s_pos + 2 + s_len > len(data):
            return None
        s = int.from_bytes(data[s_pos + 2:s_pos + 2 + s_len], 'big')

        if s > SECP256K1_N // 2:
            s = SECP256K1_N - s

        if 1 < r < SECP256K1_N and 1 < s < SECP256K1_N:
            return r, s
    except:
        pass
    return None

def extract_signatures(raw_hex):
    """Extract all signatures from raw hex"""
    signatures = []
    try:
        data = bytes.fromhex(raw_hex.strip())
    except:
        return signatures

    i = 0
    while i < len(data) - 10:
        if data[i] == 0x30:
            result = parse_der_signature(data[i:min(i+150, len(data))])
            if result:
                r, s = result
                duplicate = any(sig['r'] == r and sig['s'] == s for sig in signatures)
                if not duplicate:
                    signatures.append({'r': r, 's': s})
                    i += 70
                    continue
        i += 1
    return signatures

print("=" * 80)
print("COMPLETE ANALYSIS - ALL 8 TRANSACTIONS")
print("=" * 80)
print(f"Target: {TARGET_ADDRESS}")
print(f"Transactions to analyze: {len(ALL_TXIDS)}")
print("=" * 80)

all_signatures = []
all_tx_data = []

for idx, txid in enumerate(ALL_TXIDS, 1):
    print(f"\n[{idx}/{len(ALL_TXIDS)}] {txid}")

    # Fetch transaction metadata
    time.sleep(0.25)
    response = requests.get(f"{BLOCKSTREAM_API}/tx/{txid}")
    if response.status_code != 200:
        print(f"  ✗ Failed to fetch metadata: HTTP {response.status_code}")
        continue

    tx_data = response.json()
    n_inputs = len(tx_data.get('vin', []))
    print(f"  Total inputs: {n_inputs}")

    # Fetch raw hex
    time.sleep(0.25)
    hex_response = requests.get(f"{BLOCKSTREAM_API}/tx/{txid}/hex")
    if hex_response.status_code != 200:
        print(f"  ✗ Failed to fetch hex: HTTP {hex_response.status_code}")
        continue

    raw_hex = hex_response.text.strip()
    print(f"  Raw hex length: {len(raw_hex)} chars")

    # Extract signatures
    sigs = extract_signatures(raw_hex)
    print(f"  ✓ Extracted {len(sigs)} signatures")

    for sig in sigs:
        sig['txid'] = txid
        all_signatures.append(sig)

    all_tx_data.append({
        'txid': txid,
        'inputs': n_inputs,
        'signatures': len(sigs),
        'raw_hex': raw_hex
    })

print("\n" + "=" * 80)
print("COMPLETE NONCE REUSE ANALYSIS - ALL TRANSACTIONS")
print("=" * 80)

print(f"\nTransactions processed: {len(all_tx_data)}")
print(f"Total signatures extracted: {len(all_signatures)}")

# Analyze for nonce reuse
r_values = [sig['r'] for sig in all_signatures]
r_counter = Counter(r_values)
duplicates = {r: count for r, count in r_counter.items() if count > 1}

print(f"Unique r-values: {len(set(r_values))}")
print(f"Duplicate r-values (NONCE REUSE): {len(duplicates)}")

if duplicates:
    print("\n" + "🎯" * 40)
    print("NONCE REUSE DETECTED - WALLET IS VULNERABLE!")
    print("🎯" * 40)

    for i, (r, count) in enumerate(list(duplicates.items())[:20], 1):
        print(f"\n[{i}] r = {hex(r)}")
        print(f"    Appears {count} times")

        # Get signatures with this r
        sigs_with_r = [s for s in all_signatures if s['r'] == r]

        # Show which transactions
        txids = list(set(s['txid'] for s in sigs_with_r))
        print(f"    Found in {len(txids)} transaction(s):")
        for txid in txids[:3]:
            print(f"      - {txid[:16]}...")

        # Check if exploitable
        s_values = [s['s'] for s in sigs_with_r]
        unique_s = len(set(s_values))
        if unique_s > 1:
            print(f"    ✓ EXPLOITABLE! ({unique_s} different s values)")
        else:
            print(f"    ✗ Not exploitable (same s value)")

    # Save detailed results
    exploit_data = {
        'target_address': TARGET_ADDRESS,
        'total_transactions': len(all_tx_data),
        'total_signatures': len(all_signatures),
        'unique_r_values': len(set(r_values)),
        'duplicate_r_count': len(duplicates),
        'VULNERABLE': True,
        'duplicates': [
            {
                'r': hex(r),
                'count': count,
                'signatures': [
                    {
                        'r': hex(s['r']),
                        's': hex(s['s']),
                        'txid': s['txid']
                    }
                    for s in all_signatures if s['r'] == r
                ]
            }
            for r, count in list(duplicates.items())[:10]
        ]
    }

    with open('NONCE_REUSE_FOUND.json', 'w') as f:
        json.dump(exploit_data, f, indent=2)

    print("\n✓ Detailed exploit data saved to: NONCE_REUSE_FOUND.json")
    print("\n" + "=" * 80)
    print("NEXT STEP: EXPLOIT THE VULNERABILITY")
    print("=" * 80)
    print("""
1. Select a reused r-value with different s values
2. Calculate z-values for those signatures
3. Use nonce reuse formula to recover private key:
   k = (z1 - z2) / (s1 - s2) mod n
   d = (s*k - z) / r mod n
4. Verify the recovered private key
""")

else:
    print("\n✗ No nonce reuse found")
    print("   Wallet appears secure")

print("\n" + "=" * 80)
