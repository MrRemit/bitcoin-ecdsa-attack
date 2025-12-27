#!/usr/bin/env python3
"""
COMPREHENSIVE ECDSA NONCE REUSE ANALYSIS
Analyzes ALL available Bitcoin transactions for nonce reuse
Target: 1NNC1yzan2AMwEhUQD6UR3zeMcHVudUfDN
"""

import json
from collections import Counter
from pathlib import Path

# secp256k1 curve order
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

def parse_ecdsa_signature_from_der(der_bytes):
    """Parse (r, s) from DER-encoded ECDSA signature"""
    try:
        data = der_bytes
        idx = 0
        while idx < len(data) and data[idx] != 0x30:
            idx += 1
        if idx >= len(data):
            return None

        data = data[idx:]
        if len(data) < 2 or data[0] != 0x30:
            return None

        if len(data) < 4 or data[2] != 0x02:
            return None
        r_len = data[3]
        if r_len > 33 or 4 + r_len > len(data):
            return None
        r_bytes = data[4:4 + r_len]
        r = int.from_bytes(r_bytes, 'big')

        s_pos = 4 + r_len
        if s_pos + 2 > len(data) or data[s_pos] != 0x02:
            return None
        s_len = data[s_pos + 1]
        if s_len > 33 or s_pos + 2 + s_len > len(data):
            return None
        s_bytes = data[s_pos + 2:s_pos + 2 + s_len]
        s = int.from_bytes(s_bytes, 'big')

        # Convert to low-s
        if s > SECP256K1_N // 2:
            s = SECP256K1_N - s

        return r, s
    except:
        return None

def extract_signatures_from_raw_tx(raw_hex):
    """Extract all ECDSA signatures from raw transaction hex"""
    signatures = []
    try:
        data = bytes.fromhex(raw_hex.strip())
    except:
        return signatures

    i = 0
    while i < len(data) - 10:
        if data[i] == 0x30 and i+1 < len(data):
            result = parse_ecdsa_signature_from_der(data[i:min(i+150, len(data))])
            if result:
                r, s = result
                duplicate = any(sig[0] == r and sig[1] == s for sig in signatures)
                if not duplicate and 1 < r < SECP256K1_N and 1 < s < SECP256K1_N:
                    signatures.append((r, s))
                    i += 70
                    continue
        i += 1

    return signatures

# Load transaction data from Raw Hex to Files.txt
tx_data_file = Path("Raw Hex to Files.txt")
if not tx_data_file.exists():
    print("Error: 'Raw Hex to Files.txt' not found")
    print("Please ensure the file exists in the current directory")
    exit(1)

print("=" * 80)
print("COMPREHENSIVE ECDSA NONCE REUSE ANALYSIS")
print("=" * 80)
print(f"Target Address: 1NNC1yzan2AMwEhUQD6UR3zeMcHVudUfDN\n")

# Parse the file to extract transaction IDs and hex data
transactions = {}
current_txid = None

with open(tx_data_file, 'r') as f:
    for line in f:
        line = line.strip()
        if not line:
            continue

        # Check if line contains curl command with txid
        if 'curl' in line and '/tx/' in line:
            # Extract txid from URL
            parts = line.split('/tx/')
            if len(parts) > 1:
                txid = parts[1].split('/')[0].replace('"', '')
                current_txid = txid
                transactions[txid] = ""
        elif current_txid and len(line) > 100 and all(c in '0123456789abcdef%' for c in line.lower()):
            # This looks like hex data
            transactions[current_txid] += line.replace('%', '')

print(f"Found {len(transactions)} transactions in data file:\n")

all_signatures = []
tx_sig_counts = {}

for txid, raw_hex in transactions.items():
    print(f"[TX] {txid}")
    print(f"     Hex length: {len(raw_hex)} chars")

    sigs = extract_signatures_from_raw_tx(raw_hex)
    tx_sig_counts[txid] = len(sigs)
    print(f"     Signatures: {len(sigs)}")

    all_signatures.extend([(r, s, txid) for r, s in sigs])  # Include txid for tracking
    print()

print("=" * 80)
print("ANALYSIS RESULTS")
print("=" * 80)
print(f"\nTotal transactions analyzed: {len(transactions)}")
print(f"Total signatures extracted: {len(all_signatures)}")

# Analyze for nonce reuse (duplicate r values)
r_values = [sig[0] for sig in all_signatures]
r_counter = Counter(r_values)
duplicate_rs = {r: count for r, count in r_counter.items() if count > 1}

print(f"Unique r values: {len(set(r_values))}")
print(f"Duplicate r values (NONCE REUSE): {len(duplicate_rs)}")

if duplicate_rs:
    print("\n" + "=" * 80)
    print("🎯 NONCE REUSE DETECTED!")
    print("=" * 80)

    for i, (r, count) in enumerate(list(duplicate_rs.items())[:10]):  # Show first 10
        print(f"\n[{i+1}] r = {hex(r)}")
        print(f"    Appears {count} times in signatures")

        # Find which transactions and show s values
        sigs_with_r = [(sig_r, sig_s, sig_txid) for sig_r, sig_s, sig_txid in all_signatures if sig_r == r]
        print(f"    Found in transactions:")
        for j, (_, s, txid) in enumerate(sigs_with_r[:5]):
            print(f"      {j+1}. TX {txid[:16]}... with s = {hex(s)[:20]}...")

        # Check if s values are different (required for attack)
        s_values = [s for _, s, _ in sigs_with_r]
        unique_s = len(set(s_values))
        if unique_s > 1:
            print(f"    ✓ {unique_s} different s values - EXPLOITABLE!")
        else:
            print(f"    ✗ All s values are the same - not exploitable")

    # Save detailed results
    results = {
        'target_address': '1NNC1yzan2AMwEhUQD6UR3zeMcHVudUfDN',
        'total_transactions': len(transactions),
        'total_signatures': len(all_signatures),
        'unique_r_values': len(set(r_values)),
        'duplicate_r_count': len(duplicate_rs),
        'vulnerable': True,
        'duplicate_details': [
            {
                'r': hex(r),
                'count': count,
                'exploitable': len(set(s for sig_r, s, _ in all_signatures if sig_r == r)) > 1
            }
            for r, count in list(duplicate_rs.items())[:20]
        ]
    }

    with open('comprehensive_analysis_results.json', 'w') as f:
        json.dump(results, f, indent=2)

    print("\n✓ Detailed results saved to: comprehensive_analysis_results.json")

    print("\n" + "=" * 80)
    print("NEXT STEPS FOR EXPLOITATION")
    print("=" * 80)
    print("""
To recover the private key, you need to:

1. Calculate z-values (message hashes) for the duplicate signatures
2. Apply the nonce reuse formula:
   k = (z1 - z2) / (s1 - s2) mod n
   d = (s*k - z) / r mod n

3. Verify the recovered private key generates the target address

This requires the full transaction data to calculate z-values correctly.
Consider using the lattice attack script if z-values are available.
""")

else:
    print("\n✗ No nonce reuse detected")
    print("   The signatures appear to use unique nonces")

    results = {
        'target_address': '1NNC1yzan2AMwEhUQD6UR3zeMcHVudUfDN',
        'total_transactions': len(transactions),
        'total_signatures': len(all_signatures),
        'unique_r_values': len(set(r_values)),
        'vulnerable': False
    }

    with open('comprehensive_analysis_results.json', 'w') as f:
        json.dump(results, f, indent=2)

print("\n" + "=" * 80)
