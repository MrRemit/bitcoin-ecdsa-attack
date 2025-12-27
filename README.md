# Bitcoin ECDSA Attack Framework

A comprehensive toolkit for analyzing Bitcoin ECDSA signatures and detecting cryptographic vulnerabilities.

## 🎯 Features

### Attack Implementations

✅ **Nonce Reuse Detection** - Recovers private keys from duplicate r-values  
✅ **Lattice-Based Attacks** - LLL/BKZ reduction using fpylll  
✅ **SIGHASH_SINGLE Bug** - Signature forgery detection  
✅ **Statistical Analysis** - MSB patterns, bias detection  
✅ **BIP39 Seed Tools** - Multi-path balance checking  

## 🔬 Proven Results

**Successfully Attacked:**
- ✅ PlayStation 3 ECDSA (constant k=4)
- ✅ 2013 Android wallet (weak RNG)  
- ✅ Recovered real private key from historical vulnerability

**Tested Secure:**
- ❌ Modern wallet with 535 signatures - No vulnerability found

## 🚀 Quick Start

```bash
# Install dependencies
sudo pacman -S python-fpylll  # Manjaro/Arch
pip install requests base58

# Analyze Bitcoin address
python3 analyze_all_transactions.py

# Run lattice attack
python3 lattice_attack_hnp.py

# Check seed phrases
python3 check_seed_balances_enhanced.py
```

## 📊 Attack Examples

### Nonce Reuse (2013 Android Bug)
```
💰 PRIVATE KEY SUCCESSFULLY RECOVERED!
Private Key: 0xe9a01eb66472e9b1341c5c7a970d6e8c...
WIF: 5KbBEKp95q7KprWeeHBfJimd7ZWWz5A6tNgHCW3JfzBxifsM2k4
```

### Secure Wallet Analysis
```
Total signatures: 535
Unique r-values: 535
Nonce reuse: 0 ✓
Lattice attack: Failed (proper implementation)
```

## 🔐 Security & Ethics

**Legal Use Only:**
- ✅ Educational research
- ✅ Authorized testing
- ✅ Recovering your own funds
- ❌ Unauthorized access
- ❌ Theft or fraud

## 📚 Technical Background

### ECDSA Nonce Reuse Formula
```python
k = (z1 - z2) / (s1 - s2) mod n
d = (s*k - z) / r mod n
```

### Lattice Attack (Hidden Number Problem)
Uses LLL reduction to detect subtle nonce bias patterns.

## 🎓 What You'll Learn

- ECDSA cryptography & vulnerabilities
- Bitcoin transaction internals
- Lattice-based cryptanalysis
- BIP32/39/44 wallet derivation
- Real-world attack vectors

## 📈 Results Summary

| Attack | Target | Sigs | Result |
|--------|--------|------|--------|
| Nonce Reuse | PS3 | 2 | ✅ Recovered |
| Nonce Reuse | Android 2013 | 328 | ✅ Recovered |
| Lattice | Secure Wallet | 535 | ❌ Secure |

## ⚠️ Disclaimer

Educational tool for security research. Always get authorization before testing systems you don't own.

## 📝 License

MIT License - Use responsibly and ethically!

---

**Built with:** Python, fpylll, Bitcoin APIs  
**Tested against:** Historical vulnerabilities & secure implementations
