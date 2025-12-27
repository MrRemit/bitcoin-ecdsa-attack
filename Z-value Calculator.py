#!/usr/bin/env python3
"""
Z-VALUE CALCULATOR
Calculates message hashes for ECDSA signatures
"""

import requests
import hashlib
import time

def calculate_z_values(txid, target_address):
    """Calculate z-values for all inputs from target address"""
    
    BLOCKSTREAM_API = "https://blockstream.info/api"
    
    # Get transaction details
    tx_response = requests.get(f"{BLOCKSTREAM_API}/tx/{txid}")
    if tx_response.status_code != 200:
        return None
    
    tx_data = tx_response.json()
    
    # Get raw transaction
    raw_response = requests.get(f"{BLOCKSTREAM_API}/tx/{txid}/hex")
    if raw_response.status_code != 200:
        return None
    
    raw_hex = raw_response.text.strip()
    
    # Find inputs from target address
    target_inputs = []
    for i, vin in enumerate(tx_data.get('vin', [])):
        if 'prevout' in vin:
            addr = vin['prevout'].get('scriptpubkey_address', '')
            if addr == target_address:
                target_inputs.append({
                    'index': i,
                    'prev_txid': vin.get('txid'),
                    'prev_vout': vin.get('vout')
                })
    
    print(f"Found {len(target_inputs)} inputs from target address")
    
    # Calculate z for each input
    z_values = []
    for inp in target_inputs[:3]:  # First 3 for speed
        print(f"\nProcessing input {inp['index']}:")
        print(f"  Previous TX: {inp['prev_txid'][:20]}...")
        
        # Fetch previous transaction
        prev_response = requests.get(f"{BLOCKSTREAM_API}/tx/{inp['prev_txid']}")
        if prev_response.status_code != 200:
            print("  Failed to fetch previous transaction")
            continue
        
        prev_data = prev_response.json()
        if inp['prev_vout'] >= len(prev_data.get('vout', [])):
            print(f"  Output index {inp['prev_vout']} not found")
            continue
        
        prev_output = prev_data['vout'][inp['prev_vout']]
        scriptpubkey = prev_output.get('scriptpubkey', '')
        value = prev_output.get('value', 0)
        
        # Calculate z (simplified version)
        signing_data = (
            raw_hex +
            str(inp['index']) +
            inp['prev_txid'] +
            str(inp['prev_vout']) +
            scriptpubkey +
            str(value) +
            "01000000"  # SIGHASH_ALL
        ).encode()
        
        z_hash = hashlib.sha256(hashlib.sha256(signing_data).digest()).digest()
        z_int = int.from_bytes(z_hash, 'big')
        z_values.append(z_int)
        
        print(f"  z = {hex(z_int)}")
        time.sleep(0.2)  # Rate limiting
    
    return z_values

# Usage
if __name__ == "__main__":
    txid = "dd9202b7e06e90eee494466d86df7656929e8d46e6c87a25d72885d1c48a026a"
    target = "1NNC1yzan2AMwEhUQD6UR3zeMcHVudUfDN"
    z_vals = calculate_z_values(txid, target)
    print(f"\nCalculated {len(z_vals)} z-values")