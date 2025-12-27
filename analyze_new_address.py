#!/usr/bin/env python3
"""
ANALYZE NEW TARGET: 164bM49YYQr5WTzPvdZYonKvEvfHc1SqZV
This address has only 1 spending transaction with UNCOMPRESSED public key!
"""

import requests
import json
import time

TARGET_ADDRESS = "164bM49YYQr5WTzPvdZYonKvEvfHc1SqZV"
BLOCKSTREAM_API = "https://blockstream.info/api"
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

# The one spending transaction
SPENDING_TXID = "9cfe2f3529f861855d829b4c2a76599530adb5025cc56658af631c289fd30812"

print("=" * 80)
print(f"ANALYZING: {TARGET_ADDRESS}")
print("=" * 80)
print(f"\nThis address has ONLY 1 SPENDING TRANSACTION!")
print(f"TX: {SPENDING_TXID}")
print("\n🎯 CONTAINS UNCOMPRESSED PUBLIC KEY (old Bitcoin style)")
print("=" * 80)

# Get transaction data
response = requests.get(f"{BLOCKSTREAM_API}/tx/{SPENDING_TXID}")
if response.status_code != 200:
    print(f"✗ Failed to fetch transaction")
    exit(1)

tx_data = response.json()
print(f"\nTransaction details:")
print(f"  Inputs: {len(tx_data['vin'])}")
print(f"  Outputs: {len(tx_data['vout'])}")
print(f"  Block: {tx_data['status']['block_height']}")
print(f"  Time: {tx_data['status']['block_time']}")

# Extract scriptsig
scriptsig = tx_data['vin'][0]['scriptsig']
print(f"\nScriptSig: {scriptsig[:100]}...")

# Parse DER signature and public key
scriptsig_bytes = bytes.fromhex(scriptsig)

# First byte should be signature length
sig_len = scriptsig_bytes[0]
print(f"\nSignature length: {sig_len} bytes")

# Extract signature
signature_der = scriptsig_bytes[1:1+sig_len]
print(f"Signature (DER): {signature_der.hex()}")

# Extract public key (after signature)
pubkey_len = scriptsig_bytes[1+sig_len]
pubkey = scriptsig_bytes[1+sig_len+1:1+sig_len+1+pubkey_len]
print(f"\n🔑 Public Key ({pubkey_len} bytes): {pubkey.hex()}")

if pubkey[0] == 0x04:
    print("  ✓ UNCOMPRESSED public key (65 bytes)")
    print("  This is OLD Bitcoin format - potentially easier to attack!")

# Parse DER signature to get r and s
def parse_der(der):
    if der[0] != 0x30:
        return None, None

    r_len = der[3]
    r = int.from_bytes(der[4:4+r_len], 'big')

    s_pos = 4 + r_len
    s_len = der[s_pos + 1]
    s = int.from_bytes(der[s_pos+2:s_pos+2+s_len], 'big')

    # Normalize s
    if s > SECP256K1_N // 2:
        s = SECP256K1_N - s

    return r, s

r, s = parse_der(signature_der)

if r and s:
    print(f"\n📊 ECDSA Signature Components:")
    print(f"  r = {hex(r)}")
    print(f"  s = {hex(s)}")

    # Get raw hex to calculate z
    time.sleep(0.3)
    hex_response = requests.get(f"{BLOCKSTREAM_API}/tx/{SPENDING_TXID}/hex")
    raw_hex = hex_response.text.strip()

    print(f"\nRaw TX hex length: {len(raw_hex)} chars")

    # Save signature data
    sig_data = {
        'address': TARGET_ADDRESS,
        'txid': SPENDING_TXID,
        'public_key': pubkey.hex(),
        'public_key_type': 'uncompressed',
        'signature': {
            'r': hex(r),
            's': hex(s),
            'z': '0x0000000000000000000000000000000000000000000000000000000000000000'  # To be calculated
        },
        'raw_hex': raw_hex,
        'note': 'Only 1 spending transaction - limited attack surface'
    }

    with open('new_address_signature.json', 'w') as f:
        json.dump(sig_data, f, indent=2)

    print("\n✓ Saved to: new_address_signature.json")

print("\n" + "=" * 80)
print("ASSESSMENT")
print("=" * 80)
print("\n⚠️  LIMITATIONS:")
print("  - Only 1 signature available")
print("  - Cannot use nonce reuse attack (need 2+ signatures)")
print("  - Cannot use lattice attack (need 30+ signatures)")
print("\n✓ POSSIBLE ATTACKS:")
print("  - Public key is visible (can attempt quantum attacks in future)")
print("  - Could try brute force if private key is weak")
print("  - Look for patterns in the single signature")
print("\n💡 RECOMMENDATION:")
print("  This address has insufficient data for ECDSA attacks.")
print("  The previous address (1NNC1yzan...) had 535 signatures,")
print("  making it a MUCH better target for analysis.")
print("\n" + "=" * 80)
