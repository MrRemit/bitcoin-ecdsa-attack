# Bitcoin Seed Phrase Balance Checker

## Quick Start

### 1. Create your seed phrase list

Create a file called `12word.txt` with your seed phrases:

```bash
nano 12word.txt
```

Or copy the example:
```bash
cp 12word.txt.example 12word.txt
```

### 2. Format

One seed phrase per line:
```
word1 word2 word3 word4 word5 word6 word7 word8 word9 word10 word11 word12
another seed phrase with twelve words here for checking balance
```

Supports:
- 12 words (most common)
- 15 words
- 18 words
- 21 words
- 24 words

Lines starting with `#` are ignored (comments)

### 3. Run the checker

```bash
python3 check_seed_balances.py
```

## What It Does

For each seed phrase, the tool:

1. **Derives addresses** using standard BIP32/BIP39/BIP44 paths:
   - BIP44 (Legacy): `m/44'/0'/0'/0/0-9` → 1... addresses
   - BIP49 (SegWit): `m/49'/0'/0'/0/0-9` → 3... addresses
   - BIP84 (Native): `m/84'/0'/0'/0/0-9` → bc1... addresses

2. **Checks balances** via Blockstream API (no API key needed)

3. **Finds funds** automatically across multiple derivation paths

4. **Exports results** with private keys for any addresses with balance

## Output

If balances are found:
```
💰 TOTAL BALANCE: 0.12345678 BTC

Seed: your twelve word seed phrase here...
  Address: 1ABC...
    Path: m/44'/0'/0'/0/0
    Balance: 0.12345678 BTC
    Private Key: 0x...

✓ Saved to: wallets_with_balance.json
```

## Features

- ✅ Checks 10 addresses per derivation path per seed
- ✅ Multiple derivation paths (BIP44/49/84)
- ✅ Gap limit detection (stops after 5 empty addresses)
- ✅ Rate limiting (0.5s between requests)
- ✅ Exports private keys for recovery
- ✅ Works with any BIP39-compliant seed phrase

## Privacy & Security

⚠️ **IMPORTANT:**
- Your seed phrases never leave your computer
- API calls only send addresses (not seeds)
- Keep `12word.txt` secure - it contains your seed phrases
- Delete `wallets_with_balance.json` after use (contains private keys!)

## Example Output

```
================================================================================
BITCOIN SEED PHRASE BALANCE CHECKER
================================================================================
✓ Loaded 1851 BIP39 words

✓ Loaded 3 seed phrases from 12word.txt

[1/3]
================================================================================
Seed: abandon abandon abandon abandon abandon abandon...
================================================================================

BIP44 (Legacy) (m/44'/0'/0'/0)
--------------------------------------------------------------------------------
  [0] 1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA ... 0.00000000 BTC
  [1] 1Ak8PffB2meyfYnbXZR9EGfLfFZVpzJvQP ... 0.00000000 BTC
  ... (stopping at gap limit)

BIP49 (SegWit) (m/49'/0'/0'/0)
--------------------------------------------------------------------------------
  [0] 37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf ... 0.00000000 BTC
  ...

SUMMARY
================================================================================
Total seed phrases checked: 3
Total addresses checked: 30
Addresses with balance: 0

✗ No balances found in any checked addresses
```

## Advanced Usage

Edit `check_seed_balances.py` to:
- Check more addresses: change `num_addresses=10` to higher number
- Add custom derivation paths
- Use different APIs (BlockCypher, Blockchain.info, etc.)
- Check testnet addresses

## Dependencies

Automatically installed if missing:
- `requests` - API calls
- `base58` - Address encoding

No external libraries needed for BIP39/BIP32 derivation (pure Python implementation)!
