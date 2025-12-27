#!/usr/bin/env python3
"""
PRIVATE KEY VERIFIER
Verify if recovered private key generates target address
"""

import hashlib
import base58

def verify_private_key(private_key_hex, target_address):
    """
    Verify if private key generates target Bitcoin address
    
    Args:
        private_key_hex: Private key in hex format (with or without 0x)
        target_address: Expected Bitcoin address
    
    Returns:
        (generated_address, is_match)
    """
    
    try:
        # Convert hex to int
        if private_key_hex.startswith('0x'):
            private_key_hex = private_key_hex[2:]
        
        private_key_int = int(private_key_hex, 16)
        
        # secp256k1 curve parameters
        from ecdsa import SECP256k1, SigningKey
        
        # Generate public key
        sk = SigningKey.from_secret_exponent(private_key_int, curve=SECP256k1)
        vk = sk.get_verifying_key()
        pubkey = vk.to_string("compressed")  # 33 bytes
        
        # Generate Bitcoin address
        # 1. SHA256 + RIPEMD160
        sha256 = hashlib.sha256(pubkey).digest()
        ripemd160 = hashlib.new('ripemd160', sha256).digest()
        
        # 2. Add version byte (0x00 for mainnet)
        versioned = b'\x00' + ripemd160
        
        # 3. Add checksum
        checksum = hashlib.sha256(hashlib.sha256(versioned).digest()).digest()[:4]
        
        # 4. Base58 encode
        address = base58.b58encode(versioned + checksum).decode()
        
        # Compare
        match = address == target_address
        
        return address, match
        
    except ImportError:
        print("Error: Install required packages:")
        print("  pip install ecdsa base58")
        return None, False
    except Exception as e:
        print(f"Verification error: {e}")
        return None, False

# Usage
if __name__ == "__main__":
    # Example - replace with your private key candidate
    test_key = "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
    target = "1NNC1yzan2AMwEhUQD6UR3zeMcHVudUfDN"
    
    address, match = verify_private_key(test_key, target)
    
    if address:
        print(f"Generated address: {address}")
        print(f"Target address:    {target}")
        print(f"Match: {'✅ YES' if match else '❌ NO'}")
        
        if match:
            print("\n🎉 SUCCESS! Private key is correct!")
            print("You can import this key into any Bitcoin wallet.")
    else:
        print("Failed to generate address from private key")