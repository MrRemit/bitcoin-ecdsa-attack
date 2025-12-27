#!/usr/bin/env python3
"""
FIXED BLOCKSTREAM API CLIENT
Properly handles both JSON and plain text hex responses
NO API KEY REQUIRED
"""

import requests
import json
import time
import hashlib
from pathlib import Path

# Configuration
TARGET_ADDRESS = "1NNC1yzan2AMwEhUQD6UR3zeMcHVudUfDN"
BLOCKSTREAM_API = "https://blockstream.info/api"

# Known transaction IDs
KNOWN_TXIDS = [
    "aa146f23177410b1d675f26eae6290316497742a7485bd6f4ffbd463867bd360",
    "dcbe5c00ac3a0b01dbf894cafbb6269bde510449c72ebf6162491d7ec8b4c383",
    "d494674356658d388b202028cd361d2cfc594ade4e9892843d8ab35a45df61e3",
    "dd9202b7e06e90eee494466d86df7656929e8d46e6c87a25d72885d1c48a026a",
]

secp256k1_n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

def get_json(url):
    """Fetch JSON data from URL"""
    try:
        time.sleep(0.2)  # Rate limiting
        response = requests.get(url, timeout=15)
        if response.status_code == 200:
            return response.json()
    except Exception as e:
        print(f"    Error fetching {url}: {e}")
    return None

def get_text(url):
    """Fetch plain text from URL"""
    try:
        time.sleep(0.2)  # Rate limiting
        response = requests.get(url, timeout=15)
        if response.status_code == 200:
            return response.text.strip()
    except Exception as e:
        print(f"    Error fetching {url}: {e}")
    return None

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

        # Low-s normalization
        if s > secp256k1_n // 2:
            s = secp256k1_n - s

        return r, s
    except:
        return None

def extract_signatures(raw_hex):
    """Extract all signatures from raw transaction hex"""
    signatures = []
    try:
        data = bytes.fromhex(raw_hex)
    except:
        return signatures

    i = 0
    while i < len(data) - 10:
        if data[i] == 0x30:
            result = parse_der_signature(data[i:min(i+150, len(data))])
            if result:
                r, s = result
                if 1 < r < secp256k1_n and 1 < s < secp256k1_n:
                    duplicate = any(sig['r'] == r and sig['s'] == s for sig in signatures)
                    if not duplicate:
                        signatures.append({'r': r, 's': s})
                        i += 70
                        continue
        i += 1

    return signatures

print("=" * 80)
print("FIXED BLOCKSTREAM API - TRANSACTION FETCHER")
print("=" * 80)
print(f"Target Address: {TARGET_ADDRESS}")
print(f"Known TXIDs: {len(KNOWN_TXIDS)}")
print("=" * 80)

all_data = []

for idx, txid in enumerate(KNOWN_TXIDS):
    print(f"\n[{idx+1}/{len(KNOWN_TXIDS)}] Processing: {txid}")

    # Fetch JSON metadata
    print("  [1] Fetching TX metadata...")
    tx_url = f"{BLOCKSTREAM_API}/tx/{txid}"
    tx_data = get_json(tx_url)

    if not tx_data:
        print("  ✗ Failed to fetch metadata")
        continue

    print(f"  ✓ Inputs: {len(tx_data.get('vin', []))}, Outputs: {len(tx_data.get('vout', []))}")

    # Fetch raw hex (FIXED: use get_text instead of get_json)
    print("  [2] Fetching raw hex...")
    hex_url = f"{BLOCKSTREAM_API}/tx/{txid}/hex"
    raw_hex = get_text(hex_url)  # ← FIXED: Was trying to parse as JSON

    if not raw_hex:
        print("  ✗ Failed to fetch raw hex")
        continue

    print(f"  ✓ Raw hex: {len(raw_hex)} chars")

    # Extract signatures
    print("  [3] Extracting signatures...")
    signatures = extract_signatures(raw_hex)
    print(f"  ✓ Found {len(signatures)} signatures")

    # Find inputs from target address
    target_inputs = []
    for i, vin in enumerate(tx_data.get('vin', [])):
        if 'prevout' in vin:
            addr = vin['prevout'].get('scriptpubkey_address', '')
            if addr == TARGET_ADDRESS:
                target_inputs.append({
                    'index': i,
                    'prev_txid': vin.get('txid'),
                    'prev_vout': vin.get('vout'),
                    'value': vin['prevout'].get('value'),
                    'scriptpubkey': vin['prevout'].get('scriptpubkey')
                })

    print(f"  ✓ Target inputs: {len(target_inputs)}")

    # Store data
    all_data.append({
        'txid': txid,
        'metadata': tx_data,
        'raw_hex': raw_hex,
        'signatures': signatures,
        'target_inputs': target_inputs
    })

# Save all collected data
output_file = 'blockstream_complete_data.json'
with open(output_file, 'w') as f:
    # Convert large integers to hex for JSON compatibility
    json_data = []
    for tx in all_data:
        json_data.append({
            'txid': tx['txid'],
            'signatures': [
                {'r': hex(sig['r']), 's': hex(sig['s'])}
                for sig in tx['signatures']
            ],
            'target_inputs': tx['target_inputs'],
            'raw_hex_length': len(tx['raw_hex'])
        })

    json.dump(json_data, f, indent=2)

print("\n" + "=" * 80)
print("RESULTS")
print("=" * 80)
print(f"Processed: {len(all_data)} transactions")
total_sigs = sum(len(tx['signatures']) for tx in all_data)
total_inputs = sum(len(tx['target_inputs']) for tx in all_data)
print(f"Total signatures: {total_sigs}")
print(f"Total target inputs: {total_inputs}")
print(f"\n✓ Data saved to: {output_file}")

# Create signatures JSON for lattice attack (without z-values yet)
lattice_template = {
    'target_address': TARGET_ADDRESS,
    'total_signatures': total_sigs,
    'note': 'Z-values still need to be calculated from transaction data',
    'signatures': []
}

for tx in all_data[:1]:  # First transaction only for template
    for sig in tx['signatures'][:10]:  # First 10 signatures
        lattice_template['signatures'].append({
            'r': hex(sig['r']),
            's': hex(sig['s']),
            'z': '0x0000000000000000000000000000000000000000000000000000000000000000',  # Placeholder
            'note': 'Z-value needs calculation'
        })

with open('lattice_input_template_blockstream.json', 'w') as f:
    json.dump(lattice_template, f, indent=2)

print(f"✓ Lattice template: lattice_input_template_blockstream.json")

print("\n" + "=" * 80)
print("NEXT STEPS")
print("=" * 80)
print("""
1. ✓ Signatures extracted
2. ✗ Z-values NOT calculated yet (requires complex transaction parsing)
3. Need to calculate z-values for lattice attack

To calculate z-values:
  - Requires Bitcoin transaction serialization
  - Must include scriptPubKey, sequence numbers, etc.
  - Complex implementation needed

RECOMMENDATION:
  Use a Bitcoin library like python-bitcoinlib or bitcoinutils
  to properly serialize transactions for signing
""")

print("=" * 80)
