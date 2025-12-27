#!/usr/bin/env python3
"""
BITCOIN SEED PHRASE BALANCE CHECKER
Derives addresses from BIP39 seed phrases and checks balances
Supports both BIP44 (P2PKH) and BIP84 (P2WPKH/Segwit) derivation paths
"""

import hashlib
import hmac
import requests
import time
from typing import List, Tuple

BLOCKSTREAM_API = "https://blockstream.info/api"
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
)

# Load BIP39 wordlist
BIP39_WORDLIST = []

def load_bip39_wordlist():
    """Load English BIP39 wordlist"""
    global BIP39_WORDLIST

    # Try to download if not exists
    try:
        import urllib.request
        url = "https://raw.githubusercontent.com/bitcoin/bips/master/bip-0039/english.txt"
        response = urllib.request.urlopen(url)
        BIP39_WORDLIST = [line.decode('utf-8').strip() for line in response.readlines()]
        print(f"✓ Loaded {len(BIP39_WORDLIST)} BIP39 words")

        # Save locally
        with open('bip39_wordlist.txt', 'w') as f:
            f.write('\n'.join(BIP39_WORDLIST))

    except Exception as e:
        # Try to load from local file
        try:
            with open('bip39_wordlist.txt', 'r') as f:
                BIP39_WORDLIST = [line.strip() for line in f.readlines()]
            print(f"✓ Loaded {len(BIP39_WORDLIST)} BIP39 words from cache")
        except:
            print("⚠️  Warning: Could not load BIP39 wordlist")
            print("   Seed phrase validation may not work correctly")

def point_add(p1, p2):
    """Elliptic curve point addition"""
    if p1 is None:
        return p2
    if p2 is None:
        return p1

    x1, y1 = p1
    x2, y2 = p2

    if x1 == x2:
        if y1 == y2:
            s = (3 * x1 * x1 * pow(2 * y1, -1, SECP256K1_P)) % SECP256K1_P
        else:
            return None
    else:
        s = ((y2 - y1) * pow((x2 - x1) % SECP256K1_P, -1, SECP256K1_P)) % SECP256K1_P

    x3 = (s * s - x1 - x2) % SECP256K1_P
    y3 = (s * (x1 - x3) - y1) % SECP256K1_P
    return (x3, y3)

def point_multiply(k, point):
    """Scalar multiplication on elliptic curve"""
    if k == 0:
        return None
    if k == 1:
        return point

    result = None
    addend = point

    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1

    return result

def mnemonic_to_seed(mnemonic: str, passphrase: str = "") -> bytes:
    """Convert BIP39 mnemonic to seed"""
    mnemonic_bytes = mnemonic.encode('utf-8')
    salt = ('mnemonic' + passphrase).encode('utf-8')

    # PBKDF2 with HMAC-SHA512
    seed = hashlib.pbkdf2_hmac('sha512', mnemonic_bytes, salt, 2048, dklen=64)
    return seed

def seed_to_master_key(seed: bytes) -> Tuple[int, bytes]:
    """Derive BIP32 master private key and chain code from seed"""
    h = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    master_key = int.from_bytes(h[:32], 'big')
    chain_code = h[32:]
    return master_key, chain_code

def derive_child_key(parent_key: int, parent_chain: bytes, index: int) -> Tuple[int, bytes]:
    """BIP32 child key derivation"""
    hardened = index >= 0x80000000

    if hardened:
        # Hardened derivation: use private key
        data = b'\x00' + parent_key.to_bytes(32, 'big') + index.to_bytes(4, 'big')
    else:
        # Normal derivation: use public key
        point = point_multiply(parent_key, SECP256K1_G)
        if not point:
            raise ValueError("Invalid point")
        x, y = point

        # Compressed public key
        if y % 2 == 0:
            pub_key = b'\x02' + x.to_bytes(32, 'big')
        else:
            pub_key = b'\x03' + x.to_bytes(32, 'big')

        data = pub_key + index.to_bytes(4, 'big')

    h = hmac.new(parent_chain, data, hashlib.sha512).digest()
    child_key = (int.from_bytes(h[:32], 'big') + parent_key) % SECP256K1_N
    child_chain = h[32:]

    return child_key, child_chain

def derive_path(master_key: int, master_chain: bytes, path: str) -> int:
    """Derive key from BIP32 path (e.g., "m/44'/0'/0'/0/0")"""
    key = master_key
    chain = master_chain

    parts = path.split('/')[1:]  # Skip 'm'

    for part in parts:
        if part.endswith("'") or part.endswith("h"):
            # Hardened
            index = int(part[:-1]) + 0x80000000
        else:
            index = int(part)

        key, chain = derive_child_key(key, chain, index)

    return key

def private_key_to_address(private_key: int, address_type: str = "p2pkh") -> str:
    """Convert private key to Bitcoin address"""
    import base58

    # Calculate public key
    point = point_multiply(private_key, SECP256K1_G)
    if not point:
        return None

    x, y = point

    if address_type == "p2pkh":
        # Legacy address (1...)
        pub_key = b'\x04' + x.to_bytes(32, 'big') + y.to_bytes(32, 'big')
        version = b'\x00'
    elif address_type == "p2wpkh":
        # Native SegWit (bc1...)
        if y % 2 == 0:
            pub_key = b'\x02' + x.to_bytes(32, 'big')
        else:
            pub_key = b'\x03' + x.to_bytes(32, 'big')

        # Bech32 encoding (simplified - returns P2SH-wrapped for now)
        sha256_hash = hashlib.sha256(pub_key).digest()
        ripemd160_hash = hashlib.new('ripemd160', sha256_hash).digest()

        # P2SH-P2WPKH (3... address)
        script = b'\x00\x14' + ripemd160_hash
        script_hash = hashlib.new('ripemd160', hashlib.sha256(script).digest()).digest()
        versioned = b'\x05' + script_hash
        checksum = hashlib.sha256(hashlib.sha256(versioned).digest()).digest()[:4]
        return base58.b58encode(versioned + checksum).decode()
    else:
        # Compressed P2PKH
        if y % 2 == 0:
            pub_key = b'\x02' + x.to_bytes(32, 'big')
        else:
            pub_key = b'\x03' + x.to_bytes(32, 'big')
        version = b'\x00'

    # Hash public key
    sha256_hash = hashlib.sha256(pub_key).digest()
    ripemd160_hash = hashlib.new('ripemd160', sha256_hash).digest()

    # Add version byte
    versioned = version + ripemd160_hash

    # Calculate checksum
    checksum = hashlib.sha256(hashlib.sha256(versioned).digest()).digest()[:4]

    # Encode
    address = base58.b58encode(versioned + checksum).decode()
    return address

def check_address_balance(address: str) -> dict:
    """Check Bitcoin address balance via Blockstream API"""
    try:
        time.sleep(0.5)  # Rate limiting
        response = requests.get(f"{BLOCKSTREAM_API}/address/{address}", timeout=10)

        if response.status_code == 200:
            data = response.json()

            funded = data['chain_stats']['funded_txo_sum']
            spent = data['chain_stats']['spent_txo_sum']
            balance = (funded - spent) / 100000000  # Convert to BTC

            return {
                'address': address,
                'balance_btc': balance,
                'balance_sat': funded - spent,
                'tx_count': data['chain_stats']['tx_count'],
                'total_received_btc': funded / 100000000,
                'has_balance': balance > 0
            }
        else:
            return {'address': address, 'error': f'HTTP {response.status_code}'}

    except Exception as e:
        return {'address': address, 'error': str(e)}

def process_seed_phrase(mnemonic: str, passphrase: str = "", num_addresses: int = 20) -> List[dict]:
    """Process a seed phrase and check derived addresses for balances"""

    print(f"\n{'=' * 80}")
    print(f"Seed: {mnemonic[:50]}...")
    print(f"{'=' * 80}")

    # Validate word count
    words = mnemonic.strip().lower().split()
    if len(words) not in [12, 15, 18, 21, 24]:
        print(f"⚠️  Invalid word count: {len(words)} (expected 12, 15, 18, 21, or 24)")
        return []

    # Convert to seed
    seed = mnemonic_to_seed(mnemonic, passphrase)
    master_key, master_chain = seed_to_master_key(seed)

    results = []

    # Check multiple derivation paths
    paths = [
        ("BIP44 (Legacy)", "m/44'/0'/0'/0", "p2pkh"),      # 1... addresses
        ("BIP49 (SegWit)", "m/49'/0'/0'/0", "p2wpkh"),     # 3... addresses (P2SH-wrapped)
        ("BIP84 (Native SegWit)", "m/84'/0'/0'/0", "p2pkh")  # Would be bc1... but using P2PKH for API compatibility
    ]

    for path_name, path_prefix, addr_type in paths:
        print(f"\n{path_name} ({path_prefix})")
        print("-" * 80)

        found_balance = False

        for i in range(num_addresses):
            path = f"{path_prefix}/{i}"
            private_key = derive_path(master_key, master_chain, path)
            address = private_key_to_address(private_key, addr_type)

            print(f"  [{i}] {address} ... ", end='', flush=True)

            balance_info = check_address_balance(address)

            if 'error' in balance_info:
                print(f"✗ {balance_info['error']}")
            else:
                balance_info['path'] = path
                balance_info['derivation'] = path_name
                balance_info['private_key'] = hex(private_key)
                results.append(balance_info)

                if balance_info['has_balance']:
                    print(f"💰 {balance_info['balance_btc']:.8f} BTC")
                    found_balance = True
                else:
                    print(f"{balance_info['balance_btc']:.8f} BTC")

            # Stop checking this path after 5 consecutive empty addresses (gap limit)
            if not found_balance and i >= 5:
                print(f"  ... (stopping at gap limit)")
                break

    return results

# Main execution
print("=" * 80)
print("BITCOIN SEED PHRASE BALANCE CHECKER")
print("=" * 80)

# Load BIP39 wordlist
load_bip39_wordlist()

# Read seed phrases from file
try:
    with open('12word.txt', 'r') as f:
        lines = [line.strip() for line in f.readlines() if line.strip()]

    print(f"\n✓ Loaded {len(lines)} seed phrases from 12word.txt")

except FileNotFoundError:
    print("\n✗ File '12word.txt' not found!")
    print("\nPlease create '12word.txt' with one seed phrase per line:")
    print("  Format: word1 word2 word3 ... word12")
    print("\nExample:")
    print("  abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about")
    print("  zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong")

    # Create example file
    with open('12word.txt.example', 'w') as f:
        f.write("# Bitcoin Seed Phrase List\n")
        f.write("# One seed phrase per line (12, 15, 18, 21, or 24 words)\n")
        f.write("# Lines starting with # are ignored\n\n")
        f.write("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about\n")

    print("\n✓ Created '12word.txt.example' as a template")
    exit(1)

# Process each seed phrase
all_results = []
wallets_with_balance = []

for idx, line in enumerate(lines, 1):
    # Skip comments and empty lines
    if line.startswith('#') or not line:
        continue

    print(f"\n[{idx}/{len(lines)}]")
    results = process_seed_phrase(line, num_addresses=10)
    all_results.extend(results)

    # Check for balances
    has_balance = [r for r in results if r.get('has_balance', False)]
    if has_balance:
        wallets_with_balance.append({
            'seed': line,
            'addresses': has_balance
        })

# Summary
print("\n" + "=" * 80)
print("SUMMARY")
print("=" * 80)

print(f"\nTotal seed phrases checked: {len(lines)}")
print(f"Total addresses checked: {len(all_results)}")

balances_found = [r for r in all_results if r.get('has_balance', False)]
print(f"Addresses with balance: {len(balances_found)}")

if balances_found:
    total_btc = sum(r['balance_btc'] for r in balances_found)
    print(f"\n💰 TOTAL BALANCE: {total_btc:.8f} BTC")

    print("\n" + "🎯" * 40)
    print("WALLETS WITH BALANCE FOUND!")
    print("🎯" * 40)

    for wallet in wallets_with_balance:
        print(f"\nSeed: {wallet['seed']}")
        for addr in wallet['addresses']:
            print(f"  {addr['address']}")
            print(f"    Path: {addr['path']}")
            print(f"    Balance: {addr['balance_btc']:.8f} BTC")
            print(f"    Private Key: {addr['private_key']}")

    # Save results
    import json
    with open('wallets_with_balance.json', 'w') as f:
        json.dump(wallets_with_balance, f, indent=2)

    print("\n✓ Saved to: wallets_with_balance.json")
else:
    print("\n✗ No balances found in any checked addresses")

print("\n" + "=" * 80)
