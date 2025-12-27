#!/usr/bin/env python3
"""
ECDSA SIGNATURE EXTRACTOR
Extracts (r, s) values from Bitcoin transactions
"""

import requests
import hashlib

def extract_signatures(txid):
    """Extract ECDSA signatures from Bitcoin transaction"""
    
    BLOCKSTREAM_API = "https://blockstream.info/api"
    
    # Fetch raw transaction
    response = requests.get(f"{BLOCKSTREAM_API}/tx/{txid}/hex")
    if response.status_code != 200:
        return None
    
    raw_hex = response.text.strip().lower()
    
    def parse_signature(sig_hex):
        """Parse DER-encoded ECDSA signature"""
        try:
            data = bytes.fromhex(sig_hex)
            
            # Find DER sequence (0x30)
            idx = 0
            while idx < len(data) and data[idx] != 0x30:
                idx += 1
            if idx >= len(data):
                return None
            
            data = data[idx:]
            if len(data) < 2 or data[0] != 0x30:
                return None
            
            total_len = data[1]
            
            # Parse r
            if len(data) < 4 or data[2] != 0x02:
                return None
            r_len = data[3]
            r_bytes = data[4:4+r_len]
            r = int.from_bytes(r_bytes, 'big')
            
            # Parse s
            s_start = 4 + r_len
            if len(data) < s_start + 2 or data[s_start] != 0x02:
                return None
            s_len = data[s_start+1]
            s_bytes = data[s_start+2:s_start+2+s_len]
            s = int.from_bytes(s_bytes, 'big')
            
            # Convert to low-s (Bitcoin standard)
            SECP256K1_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
            if s > SECP256K1_ORDER // 2:
                s = SECP256K1_ORDER - s
            
            return {'r': r, 's': s}
        except:
            return None
    
    # Extract signatures
    signatures = []
    hex_lower = raw_hex.lower()
    
    patterns = ['30440220', '30450220']
    for pattern in patterns:
        pos = 0
        while True:
            pos = hex_lower.find(pattern, pos)
            if pos == -1:
                break
            
            for sig_len in [140, 142, 144]:
                end_pos = pos + sig_len
                if end_pos <= len(hex_lower):
                    sig_hex = hex_lower[pos:end_pos]
                    sig_data = parse_signature(sig_hex)
                    if sig_data:
                        signatures.append(sig_data)
                        pos = end_pos
                        break
            pos += 2
    
    return signatures

# Usage
if __name__ == "__main__":
    txid = "dd9202b7e06e90eee494466d86df7656929e8d46e6c87a25d72885d1c48a026a"
    sigs = extract_signatures(txid)
    print(f"Extracted {len(sigs)} signatures")
    for i, sig in enumerate(sigs[:5]):
        print(f"Signature {i+1}: r={hex(sig['r'])[:20]}..., s={hex(sig['s'])[:20]}...")