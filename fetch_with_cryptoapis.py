#!/usr/bin/env python3
"""
FETCH TRANSACTION DATA USING CRYPTOAPIS
Fetches complete transaction data including signatures and z-values
Requires: CRYPTOAPIS_KEY environment variable
"""

import os
import sys
import json
import requests
import time
from pathlib import Path

# Configuration
TARGET_ADDRESS = "1NNC1yzan2AMwEhUQD6UR3zeMcHVudUfDN"
CRYPTOAPIS_BASE = "https://rest.cryptoapis.io/v2"

# Get API key from environment
API_KEY = os.environ.get('CRYPTOAPIS_KEY', '')

if not API_KEY:
    print("=" * 80)
    print("ERROR: CRYPTOAPIS_KEY not set")
    print("=" * 80)
    print("""
To use CryptoAPIs:

1. Sign up at: https://cryptoapis.io
2. Get your API key from the dashboard
3. Set environment variable:

   export CRYPTOAPIS_KEY='your-api-key-here'

4. Run this script again

Alternative: Pass key directly
   python3 fetch_with_cryptoapis.py YOUR_API_KEY
""")

    if len(sys.argv) > 1:
        API_KEY = sys.argv[1]
        print(f"\n✓ Using API key from command line argument")
    else:
        sys.exit(1)

print("=" * 80)
print("FETCH TRANSACTION DATA - CRYPTOAPIS")
print("=" * 80)
print(f"Target Address: {TARGET_ADDRESS}")
print(f"API Key: {API_KEY[:10]}...{API_KEY[-4:]}")
print("=" * 80)

headers = {
    'Content-Type': 'application/json',
    'X-API-Key': API_KEY
}

# Fetch address transactions
print("\n[1] Fetching transaction list for address...")
url = f"{CRYPTOAPIS_BASE}/blockchain-data/bitcoin/mainnet/addresses/{TARGET_ADDRESS}/transactions"

try:
    response = requests.get(url, headers=headers)
    print(f"Status: {response.status_code}")

    if response.status_code == 200:
        data = response.json()

        # Save raw response
        with open('cryptoapis_address_response.json', 'w') as f:
            json.dump(data, f, indent=2)

        print(f"✓ Response saved to: cryptoapis_address_response.json")

        # Parse transactions
        if 'data' in data and 'items' in data['data']:
            transactions = data['data']['items']
            print(f"✓ Found {len(transactions)} transactions")

            # Show first few
            print("\nTransaction IDs:")
            for i, tx in enumerate(transactions[:10]):
                txid = tx.get('transactionId', 'N/A')
                print(f"  {i+1}. {txid}")

            if len(transactions) > 10:
                print(f"  ... and {len(transactions) - 10} more")

            # Fetch detailed data for each transaction
            print("\n[2] Fetching detailed transaction data...")

            detailed_txs = []
            for i, tx in enumerate(transactions[:5]):  # Limit to first 5 for now
                txid = tx.get('transactionId')
                print(f"\n  [{i+1}/5] {txid}")

                tx_url = f"{CRYPTOAPIS_BASE}/blockchain-data/bitcoin/mainnet/transactions/{txid}"

                time.sleep(0.3)  # Rate limiting
                tx_response = requests.get(tx_url, headers=headers)

                if tx_response.status_code == 200:
                    tx_detail = tx_response.json()
                    detailed_txs.append(tx_detail)
                    print(f"      ✓ Fetched details")
                else:
                    print(f"      ✗ Failed: {tx_response.status_code}")

            # Save detailed transactions
            with open('cryptoapis_detailed_transactions.json', 'w') as f:
                json.dump(detailed_txs, f, indent=2)

            print(f"\n✓ Detailed transactions saved to: cryptoapis_detailed_transactions.json")

            print("\n" + "=" * 80)
            print("NEXT STEPS")
            print("=" * 80)
            print("""
1. Review the JSON files to find transaction inputs
2. Extract signatures (r, s) from scriptSig
3. Calculate z-values from transaction data
4. Create lattice attack input file

Run: python3 parse_cryptoapis_data.py
""")

        else:
            print("✗ Unexpected response format")
            print(json.dumps(data, indent=2))

    elif response.status_code == 401:
        print("✗ AUTHENTICATION FAILED")
        print("  Check your API key is correct")

    elif response.status_code == 402:
        print("✗ PAYMENT REQUIRED")
        print("  Your CryptoAPIs plan may need upgrading")

    else:
        print(f"✗ Request failed: {response.status_code}")
        print(response.text)

except requests.exceptions.RequestException as e:
    print(f"✗ Network error: {e}")
    sys.exit(1)

print("\n" + "=" * 80)
