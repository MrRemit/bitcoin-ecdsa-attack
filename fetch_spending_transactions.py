#!/usr/bin/env python3
"""
FETCH SPENDING TRANSACTIONS
Focuses on the 4 transactions where target address is SPENDING
These contain the signatures we need for the attack!
"""

import requests
import json
import time
from collections import Counter

TARGET_ADDRESS = "1NNC1yzan2AMwEhUQD6UR3zeMcHVudUfDN"
BLOCKCYPHER_BASE = "https://api.blockcypher.com/v1/btc/main"
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

# Get your token from: https://accounts.blockcypher.com/
# Set as environment variable or paste here:
import os
API_TOKEN = os.environ.get('BLOCKCYPHER_TOKEN', '')

# The 4 spending transactions we found
SPENDING_TXIDS = [
    "aa146f23177410b1d675f26eae6290316497742a7485bd6f4ffbd463867bd360",
    "d494674356658d388b202028cd361d2cfc594ade4e9892843d8ab35a45df61e3",
    "2019ab57e4e3b5f1894e7fd2321b3d77f86c6e39271d10dbf6f0ef06db593a90",
    "b2b43b6ab2ca06dceaf90385f5adbe9e094e45ad1a7e5d2da7a8e8fe6e29c57e"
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
    """Extract signatures from raw transaction hex"""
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
print("FETCH SPENDING TRANSACTIONS - TARGET ADDRESS SIGNATURES")
print("=" * 80)
print(f"Target: {TARGET_ADDRESS}")
print(f"Spending TXs: {len(SPENDING_TXIDS)}")
if API_TOKEN:
    print(f"API Token: {API_TOKEN[:10]}...{API_TOKEN[-4:]}")
    print("Rate limit: 3000/hour")
else:
    print("No API token (using free tier: 200/hour)")
    print("Get token at: https://accounts.blockcypher.com/")
print("=" * 80)

all_data = []
all_signatures = []

for idx, txid in enumerate(SPENDING_TXIDS, 1):
    print(f"\n[{idx}/{len(SPENDING_TXIDS)}] {txid}")

    # Build URL with token if available
    url = f"{BLOCKCYPHER_BASE}/txs/{txid}?includeHex=true"
    if API_TOKEN:
        url += f"&token={API_TOKEN}"

    time.sleep(0.35)  # Rate limiting
    response = requests.get(url)

    if response.status_code != 200:
        print(f"  ✗ Failed: HTTP {response.status_code}")
        continue

    tx_data = response.json()

    # Get transaction details
    confirmations = tx_data.get('confirmations', 0)
    block_height = tx_data.get('block_height', 0)
    total_inputs = len(tx_data.get('inputs', []))
    hex_data = tx_data.get('hex', '')

    print(f"  Block: {block_height}, Confirmations: {confirmations}")
    print(f"  Total inputs: {total_inputs}")

    # Find inputs from target
    target_inputs = []
    for inp_idx, inp in enumerate(tx_data.get('inputs', [])):
        addrs = inp.get('addresses', [])
        if TARGET_ADDRESS in addrs:
            target_inputs.append({
                'input_index': inp_idx,
                'value': inp.get('output_value', 0),
                'prev_hash': inp.get('prev_hash', ''),
                'output_index': inp.get('output_index', 0),
                'script': inp.get('script', ''),
                'script_type': inp.get('script_type', '')
            })

    print(f"  Inputs from target: {len(target_inputs)}")

    # Extract signatures
    if hex_data:
        sigs = extract_signatures(hex_data)
        print(f"  Signatures extracted: {len(sigs)}")

        for sig in sigs:
            sig['txid'] = txid
            sig['block_height'] = block_height
            all_signatures.append(sig)

        all_data.append({
            'txid': txid,
            'block_height': block_height,
            'confirmations': confirmations,
            'hex': hex_data,
            'target_inputs': target_inputs,
            'all_inputs': tx_data.get('inputs', []),
            'outputs': tx_data.get('outputs', []),
            'signatures': sigs
        })
    else:
        print(f"  ✗ No hex data in response")

# Analysis
print("\n" + "=" * 80)
print("ANALYSIS RESULTS")
print("=" * 80)

print(f"\nTransactions processed: {len(all_data)}")
print(f"Total signatures: {len(all_signatures)}")

# Check for nonce reuse
r_values = [sig['r'] for sig in all_signatures]
r_counter = Counter(r_values)
duplicates = {r: count for r, count in r_counter.items() if count > 1}

print(f"Unique r-values: {len(set(r_values))}")
print(f"Duplicate r-values: {len(duplicates)}")

if duplicates:
    print("\n🎯 NONCE REUSE DETECTED!")
    for r, count in list(duplicates.items())[:5]:
        print(f"  r = {hex(r)[:24]}... appears {count} times")
        sigs_with_r = [s for s in all_signatures if s['r'] == r]
        s_values = [s['s'] for s in sigs_with_r]
        if len(set(s_values)) > 1:
            print(f"  ✓ Different s values - EXPLOITABLE!")
        else:
            print(f"  ✗ Same s values - not exploitable")

# Save results
print("\n[SAVING RESULTS]")

with open('spending_transactions_complete.json', 'w') as f:
    json.dump({
        'target_address': TARGET_ADDRESS,
        'transactions': all_data,
        'total_signatures': len(all_signatures),
        'unique_r_values': len(set(r_values)),
        'nonce_reuse_detected': len(duplicates) > 0
    }, f, indent=2)
print("✓ Complete data: spending_transactions_complete.json")

# Create signatures export
sigs_export = {
    'target_address': TARGET_ADDRESS,
    'curve': 'secp256k1',
    'total_signatures': len(all_signatures),
    'signatures': [
        {
            'r': hex(sig['r']),
            's': hex(sig['s']),
            'z': '0x0000000000000000000000000000000000000000000000000000000000000000',
            'txid': sig['txid'],
            'block_height': sig.get('block_height', 0),
            'note': 'Z-value placeholder - needs calculation'
        }
        for sig in all_signatures
    ]
}

with open('spending_signatures.json', 'w') as f:
    json.dump(sigs_export, f, indent=2)
print("✓ Signatures: spending_signatures.json")

print("\n" + "=" * 80)
print("NEXT STEP: Calculate Z-values")
print("=" * 80)
print("""
We now have all signatures from spending transactions.
To complete the attack, we need to calculate z-values (message hashes).

Run: python3 calculate_z_values_from_spending.py
""")
print("=" * 80)
