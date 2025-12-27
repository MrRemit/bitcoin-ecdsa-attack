#!/usr/bin/env python3
"""
CREATE LATTICE ATTACK INPUT JSON
Generates properly formatted JSON file for lattice attack
"""

import json
import sys

# Import our comprehensive analysis results
from pathlib import Path

print("=" * 80)
print("LATTICE ATTACK INPUT GENERATOR")
print("=" * 80)

# Check if we have extracted signatures
results_file = Path("comprehensive_analysis_results.json")
if results_file.exists():
    with open(results_file, 'r') as f:
        results = json.load(f)
    print(f"\n✓ Found analysis results: {results['total_signatures']} signatures")
else:
    print("\n✗ No analysis results found")
    print("  Run: python3 comprehensive_analysis.py first")
    sys.exit(1)

# For lattice attack, we need (r, s, z) tuples
# Problem: We don't have z-values yet!
print("\n⚠️  MISSING Z-VALUES (Message Hashes)")
print("-" * 80)
print("""
The lattice attack requires:
  - r: signature component (we have this)
  - s: signature component (we have this)
  - z: message hash (WE DON'T HAVE THIS YET)

To calculate z-values, we need:
  1. The full raw transaction data
  2. The scriptPubKey from the previous output being spent
  3. The input index being signed
  4. Proper transaction serialization

OPTIONS:
""")

print("\n[OPTION 1] Use CryptoAPIs (Requires API key)")
print("-" * 80)
print("CryptoAPIs provides structured transaction data.")
print("Endpoint: https://rest.cryptoapis.io/v2/blockchain-data/bitcoin/mainnet/addresses/1NNC1yzan2AMwEhUQD6UR3zeMcHVudUfDN")
print("\nTo use this:")
print("  1. Sign up at https://cryptoapis.io")
print("  2. Get your API key")
print("  3. Set environment variable: export CRYPTOAPIS_KEY='your-key'")

print("\n[OPTION 2] Use Blockstream API (Free, but limited)")
print("-" * 80)
print("Already implemented in real_attack_pipeline.py")
print("Currently having issues with hex endpoint parsing")

print("\n[OPTION 3] Manual z-value calculation")
print("-" * 80)
print("If you have the raw transaction hex, we can calculate z-values")
print("But this requires proper Bitcoin transaction serialization")

# Generate template JSON file for when we have z-values
template = {
    "target_address": "1NNC1yzan2AMwEhUQD6UR3zeMcHVudUfDN",
    "curve": "secp256k1",
    "note": "Z-values must be calculated from transaction message hashes",
    "signatures": [
        {
            "r": "0x0000000000000000000000000000000000000000000000000000000000000000",
            "s": "0x0000000000000000000000000000000000000000000000000000000000000000",
            "z": "0x0000000000000000000000000000000000000000000000000000000000000000",
            "note": "Replace with real values"
        }
    ]
}

with open('lattice_attack_input_template.json', 'w') as f:
    json.dump(template, f, indent=2)

print("\n✓ Created template: lattice_attack_input_template.json")
print("\n" + "=" * 80)
print("RECOMMENDATION")
print("=" * 80)
print("""
Since we extracted 127 signatures but are missing z-values:

1. Use CryptoAPIs or another API to fetch FULL transaction details
2. For each signature, calculate the z-value (message hash)
3. Create JSON file with complete (r, s, z) tuples
4. Run lattice attack

Would you like me to create:
  A) CryptoAPIs integration script?
  B) Fixed Blockstream API client?
  C) Manual z-value calculator from raw hex?
""")

print("=" * 80)
