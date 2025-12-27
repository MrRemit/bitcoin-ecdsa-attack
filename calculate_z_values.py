#!/usr/bin/env python3
"""
CALCULATE Z-VALUES FOR ALL SIGNATURES
Computes message hashes (z-values) for Bitcoin ECDSA signatures
Required for lattice attack analysis
"""

import requests
import json
import time
import hashlib
from collections import Counter

TARGET_ADDRESS = "1NNC1yzan2AMwEhUQD6UR3zeMcHVudUfDN"
BLOCKSTREAM_API = "https://blockstream.info/api"
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

def double_sha256(data):
    """Bitcoin's double SHA256 hash"""
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()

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

def extract_signatures_with_positions(raw_hex):
    """Extract signatures and their byte positions in raw hex"""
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
                    signatures.append({
                        'r': r,
                        's': s,
                        'position': i
                    })
                    i += 70
                    continue
        i += 1
    return signatures

def parse_varint(data, offset):
    """Parse Bitcoin variable integer"""
    first = data[offset]
    if first < 0xfd:
        return first, offset + 1
    elif first == 0xfd:
        return int.from_bytes(data[offset+1:offset+3], 'little'), offset + 3
    elif first == 0xfe:
        return int.from_bytes(data[offset+1:offset+5], 'little'), offset + 5
    else:
        return int.from_bytes(data[offset+1:offset+9], 'little'), offset + 9

def extract_pubkey_script_from_prevtx(prev_txid, vout_index):
    """Extract scriptPubKey from previous transaction output"""
    try:
        time.sleep(0.3)
        response = requests.get(f"{BLOCKSTREAM_API}/tx/{prev_txid}")
        if response.status_code != 200:
            return None

        tx_data = response.json()
        if vout_index >= len(tx_data['vout']):
            return None

        scriptpubkey_hex = tx_data['vout'][vout_index]['scriptpubkey']
        return bytes.fromhex(scriptpubkey_hex)
    except:
        return None

def calculate_z_value_for_input(raw_tx_bytes, input_index, prev_txid, prev_vout):
    """Calculate z-value (message hash) for a specific input"""

    # Get the scriptPubKey from previous transaction
    script_pubkey = extract_pubkey_script_from_prevtx(prev_txid, prev_vout)
    if not script_pubkey:
        return None

    # Parse transaction to create signing version
    try:
        # Version (4 bytes)
        version = raw_tx_bytes[0:4]
        offset = 4

        # Input count
        input_count, offset = parse_varint(raw_tx_bytes, offset)

        # Build modified transaction for signing
        signing_tx = version
        signing_tx += raw_tx_bytes[4:5]  # input count varint

        # Track current position in original tx
        current_offset = offset

        for i in range(input_count):
            # Previous output (32 + 4 bytes)
            prev_out_hash = raw_tx_bytes[current_offset:current_offset + 32]
            prev_out_index = raw_tx_bytes[current_offset + 32:current_offset + 36]
            signing_tx += prev_out_hash + prev_out_index
            current_offset += 36

            # ScriptSig length and data
            script_len, next_offset = parse_varint(raw_tx_bytes, current_offset)

            if i == input_index:
                # For the input we're signing: use scriptPubKey from previous output
                signing_tx += bytes([len(script_pubkey)]) + script_pubkey
            else:
                # For other inputs: empty script
                signing_tx += b'\x00'

            current_offset = next_offset + script_len

            # Sequence (4 bytes)
            sequence = raw_tx_bytes[current_offset:current_offset + 4]
            signing_tx += sequence
            current_offset += 4

        # Add outputs and locktime from original transaction
        signing_tx += raw_tx_bytes[current_offset:]

        # Add SIGHASH_ALL (0x01000000)
        signing_tx += b'\x01\x00\x00\x00'

        # Calculate double SHA256
        z_hash = double_sha256(signing_tx)
        z_value = int.from_bytes(z_hash, 'big')

        return z_value

    except Exception as e:
        print(f"    Error calculating z-value: {e}")
        return None

print("=" * 80)
print("CALCULATING Z-VALUES FOR ALL SIGNATURES")
print("=" * 80)
print(f"Target: {TARGET_ADDRESS}")
print("=" * 80)

# Load existing signature data if available
try:
    with open('spending_signatures.json', 'r') as f:
        existing_data = json.load(f)
        print(f"\nFound existing signature file with {existing_data['total_signatures']} signatures")
        print("Will recalculate with proper z-values...\n")
except:
    print("\nNo existing signature file found, starting fresh...\n")

# Fetch all transaction IDs
print("Step 1: Fetching transaction list...")
all_txids = []
last_seen_txid = None

while True:
    url = f"{BLOCKSTREAM_API}/address/{TARGET_ADDRESS}/txs"
    if last_seen_txid:
        url += f"/chain/{last_seen_txid}"

    time.sleep(0.5)
    response = requests.get(url)
    if response.status_code != 200:
        break

    txs = response.json()
    if not txs:
        break

    for tx in txs:
        all_txids.append(tx['txid'])

    if len(txs) < 25:
        break

    last_seen_txid = txs[-1]['txid']

print(f"✓ Found {len(all_txids)} transactions\n")

# Process transactions with inputs (spending transactions)
print("=" * 80)
print("Step 2: Calculating z-values for all signatures")
print("=" * 80)

all_signatures_with_z = []
processed_count = 0

for idx, txid in enumerate(all_txids, 1):
    print(f"\n[{idx}/{len(all_txids)}] {txid}")

    # Get transaction data
    time.sleep(0.3)
    response = requests.get(f"{BLOCKSTREAM_API}/tx/{txid}")
    if response.status_code != 200:
        print(f"  ✗ Failed to fetch: HTTP {response.status_code}")
        continue

    tx_data = response.json()
    inputs = tx_data.get('vin', [])

    if len(inputs) == 0:
        print(f"  ⊘ Coinbase/no inputs - skipping")
        continue

    print(f"  Inputs: {len(inputs)}")

    # Get raw hex
    time.sleep(0.3)
    hex_response = requests.get(f"{BLOCKSTREAM_API}/tx/{txid}/hex")
    if hex_response.status_code != 200:
        print(f"  ✗ Failed to fetch hex")
        continue

    raw_hex = hex_response.text.strip()
    raw_bytes = bytes.fromhex(raw_hex)

    # Extract signatures
    sigs = extract_signatures_with_positions(raw_hex)
    print(f"  Signatures: {len(sigs)}")

    if len(sigs) == 0:
        continue

    # Calculate z-value for each input
    for input_idx, vin in enumerate(inputs):
        if 'txid' not in vin:  # Coinbase
            continue

        prev_txid = vin['txid']
        prev_vout = vin['vout']

        # Calculate z-value
        z_value = calculate_z_value_for_input(raw_bytes, input_idx, prev_txid, prev_vout)

        if z_value and input_idx < len(sigs):
            sig = sigs[input_idx]
            all_signatures_with_z.append({
                'r': hex(sig['r']),
                's': hex(sig['s']),
                'z': hex(z_value),
                'txid': txid,
                'input_index': input_idx,
                'prev_txid': prev_txid,
                'prev_vout': prev_vout
            })

    processed_count += 1
    print(f"  ✓ Processed {len(sigs)} signatures with z-values")

print("\n" + "=" * 80)
print("SUMMARY")
print("=" * 80)
print(f"Transactions processed: {processed_count}/{len(all_txids)}")
print(f"Total signatures with z-values: {len(all_signatures_with_z)}")

# Save to file
output_data = {
    'target_address': TARGET_ADDRESS,
    'curve': 'secp256k1',
    'total_signatures': len(all_signatures_with_z),
    'signatures': all_signatures_with_z
}

with open('signatures_with_z_values.json', 'w') as f:
    json.dump(output_data, f, indent=2)

print(f"\n✓ Saved to: signatures_with_z_values.json")
print("\n" + "=" * 80)
print("Ready for lattice attack analysis!")
print("=" * 80)
