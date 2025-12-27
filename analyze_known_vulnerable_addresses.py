#!/usr/bin/env python3
"""
ANALYZE KNOWN VULNERABLE BITCOIN ADDRESSES
Testing our tools against historically compromised wallets
"""

import requests
import time
import json

BLOCKSTREAM_API = "https://blockstream.info/api"

# Known vulnerable addresses from research
VULNERABLE_ADDRESSES = {
    "2013_android_bug_attacker": {
        "address": "1HKywxiL4JziqXrzLKhmB6a74ma6kxbSDj",
        "description": "Blockchain.info Android bug (2013) - Attacker's address",
        "vulnerability": "Weak Android RNG caused nonce reuse",
        "amount_stolen": "55.8 BTC",
        "source": "https://bitcoin.org/en/alert/2013-08-11-android"
    }
}

print("=" * 80)
print("ANALYZING KNOWN VULNERABLE BITCOIN ADDRESSES")
print("=" * 80)

for name, info in VULNERABLE_ADDRESSES.items():
    print(f"\n{'=' * 80}")
    print(f"Target: {info['description']}")
    print(f"{'=' * 80}")
    print(f"Address: {info['address']}")
    print(f"Vulnerability: {info['vulnerability']}")
    print(f"Amount: {info['amount_stolen']}")
    print(f"\nFetching transaction data...\n")

    # Get address stats
    response = requests.get(f"{BLOCKSTREAM_API}/address/{info['address']}")
    if response.status_code != 200:
        print(f"✗ Failed to fetch address data")
        continue

    addr_data = response.json()

    total_received = addr_data['chain_stats']['funded_txo_sum'] / 100000000
    total_spent = addr_data['chain_stats']['spent_txo_sum'] / 100000000
    tx_count = addr_data['chain_stats']['tx_count']

    print(f"Statistics:")
    print(f"  Total received: {total_received:.8f} BTC")
    print(f"  Total spent: {total_spent:.8f} BTC")
    print(f"  Transactions: {tx_count}")

    # Get transactions
    time.sleep(0.5)
    tx_response = requests.get(f"{BLOCKSTREAM_API}/address/{info['address']}/txs")
    if tx_response.status_code != 200:
        print(f"✗ Failed to fetch transactions")
        continue

    transactions = tx_response.json()
    print(f"\n  First {min(5, len(transactions))} transactions:")

    for i, tx in enumerate(transactions[:5], 1):
        print(f"    [{i}] {tx['txid']}")
        print(f"        Block: {tx['status'].get('block_height', 'unconfirmed')}")
        print(f"        Inputs: {len(tx.get('vin', []))}")

    print(f"\n{'=' * 80}")

print("\n" + "=" * 80)
print("SEARCHING FOR VICTIM ADDRESSES")
print("=" * 80)
print("\nLooking for addresses that were drained by the attacker...")
print("(These would be the vulnerable wallets with nonce reuse)")

# The attacker address received funds FROM vulnerable addresses
# Let's check the inputs to find victim addresses

victim_addresses = set()

for name, info in VULNERABLE_ADDRESSES.items():
    response = requests.get(f"{BLOCKSTREAM_API}/address/{info['address']}/txs")
    if response.status_code != 200:
        continue

    transactions = response.json()

    for tx in transactions[:10]:  # Check first 10 transactions
        for vin in tx.get('vin', []):
            if 'prevout' in vin and 'scriptpubkey_address' in vin['prevout']:
                victim_addr = vin['prevout']['scriptpubkey_address']
                if victim_addr != info['address']:
                    victim_addresses.add(victim_addr)

    time.sleep(0.5)

print(f"\nFound {len(victim_addresses)} potential victim addresses:")
for i, addr in enumerate(list(victim_addresses)[:10], 1):
    print(f"  [{i}] {addr}")

# Save victim addresses for further analysis
if victim_addresses:
    victim_data = {
        "vulnerability": "2013_android_blockchain_info_bug",
        "attacker_address": VULNERABLE_ADDRESSES["2013_android_bug_attacker"]["address"],
        "victim_addresses": list(victim_addresses),
        "count": len(victim_addresses)
    }

    with open('android_bug_victim_addresses.json', 'w') as f:
        json.dump(victim_data, f, indent=2)

    print(f"\n✓ Saved to: android_bug_victim_addresses.json")

print("\n" + "=" * 80)
print("NEXT STEPS")
print("=" * 80)
print("""
To test our nonce reuse detection:
1. Pick a victim address from the list above
2. Fetch all their spending transactions (before being drained)
3. Extract signatures and look for duplicate r-values
4. These signatures SHOULD show nonce reuse
5. Our tools should successfully recover the private key

This would prove our attack framework works on real vulnerabilities!
""")

print("=" * 80)
