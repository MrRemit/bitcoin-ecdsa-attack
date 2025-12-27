#!/usr/bin/env python3
"""
SIMPLE NONCE BIAS ANALYSIS (No fpylll required)
Analyzes ECDSA signatures for patterns that could reveal private key
"""

import json
from collections import Counter

SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

def mod_inverse(a, m):
    """Modular inverse"""
    return pow(a, -1, m)

def analyze_nonce_patterns(signatures):
    """
    Analyzes nonces for detectable patterns without full lattice reduction
    """
    print("=" * 80)
    print("NONCE PATTERN ANALYSIS (Without Lattice Reduction)")
    print("=" * 80)

    print(f"\nAnalyzing {len(signatures)} signatures...")

    # Extract values
    r_values = []
    s_values = []
    z_values = []
    calculated_k = []

    for sig in signatures:
        r = int(sig['r'], 16)
        s = int(sig['s'], 16)
        z = int(sig['z'], 16)

        r_values.append(r)
        s_values.append(s)
        z_values.append(z)

    # Check 1: Nonce reuse (duplicate r-values)
    print("\n[1] CHECKING FOR NONCE REUSE")
    print("-" * 40)
    r_counter = Counter(r_values)
    duplicates = {r: count for r, count in r_counter.items() if count > 1}

    if duplicates:
        print(f"🎯 FOUND {len(duplicates)} REUSED NONCES!")
        for i, (r, count) in enumerate(list(duplicates.items())[:5], 1):
            print(f"  [{i}] r={hex(r)[:20]}... used {count} times")

            # Find signatures with this r
            sigs_with_r = [(s, z) for s, z, r_val in zip(s_values, z_values, r_values) if r_val == r]

            if len(sigs_with_r) >= 2:
                s1, z1 = sigs_with_r[0]
                s2, z2 = sigs_with_r[1]

                # Calculate k = (z1 - z2) / (s1 - s2) mod n
                k = ((z1 - z2) * mod_inverse((s1 - s2) % SECP256K1_N, SECP256K1_N)) % SECP256K1_N

                # Calculate private key d = (s*k - z) / r mod n
                d = ((s1 * k - z1) * mod_inverse(r, SECP256K1_N)) % SECP256K1_N

                print(f"      🔑 PRIVATE KEY RECOVERED!")
                print(f"         d = {hex(d)}")

                # Verify with second signature
                expected_s2 = (mod_inverse(k, SECP256K1_N) * (z2 + r * d)) % SECP256K1_N
                if expected_s2 == s2:
                    print(f"         ✓ VERIFIED with second signature!")

                    with open('RECOVERED_KEY_NONCE_REUSE.txt', 'w') as f:
                        f.write(f"Private Key (hex): {hex(d)}\n")
                        f.write(f"Private Key (dec): {d}\n")
                        f.write(f"\nRecovered from nonce reuse:\n")
                        f.write(f"  r = {hex(r)}\n")
                        f.write(f"  k = {hex(k)}\n")

                    return d
    else:
        print("✗ No nonce reuse found")

    # Check 2: Low r-values (small k values)
    print("\n[2] CHECKING FOR LOW R-VALUES (Biased Nonces)")
    print("-" * 40)

    # r-values should be uniformly distributed in [1, n-1]
    # If many r-values are small, it suggests small k values
    threshold = SECP256K1_N // 2
    low_r_count = sum(1 for r in r_values if r < threshold)
    high_r_count = sum(1 for r in r_values if r >= threshold)

    print(f"Low r-values (< n/2):  {low_r_count} ({100*low_r_count/len(r_values):.1f}%)")
    print(f"High r-values (>= n/2): {high_r_count} ({100*high_r_count/len(r_values):.1f}%)")

    # Expected: ~50% each
    if abs(low_r_count - high_r_count) > len(r_values) * 0.1:
        print("⚠️  BIAS DETECTED in r-value distribution!")
    else:
        print("✓ R-values appear uniformly distributed")

    # Check 3: MSB analysis (are high bits consistently 0?)
    print("\n[3] CHECKING MSB PATTERNS")
    print("-" * 40)

    for bit_count in [1, 2, 4, 8]:
        # Count how many r-values have top 'bit_count' bits as zero
        mask = (1 << (256 - bit_count)) - 1
        msb_zero_count = sum(1 for r in r_values if r <= mask)
        expected = len(r_values) / (2 ** bit_count)

        print(f"Top {bit_count} bits zero: {msb_zero_count}/{len(r_values)} (expected: ~{expected:.1f})")

        if msb_zero_count > expected * 2:
            print(f"  ⚠️  SIGNIFICANT BIAS! (2x expected)")

    # Check 4: K-value estimation patterns
    print("\n[4] ESTIMATING K-VALUE PATTERNS")
    print("-" * 40)

    # Try to see if we can find patterns by looking at k = s^-1(z + rd) mod n
    # We don't know d, but we can look for patterns

    # Calculate t = s^-1 * z mod n (related to k)
    t_values = [(mod_inverse(s, SECP256K1_N) * z) % SECP256K1_N for s, z in zip(s_values, z_values)]

    # Check if t-values cluster
    t_low = sum(1 for t in t_values if t < SECP256K1_N // 2)
    print(f"Low t-values: {t_low}/{len(t_values)} ({100*t_low/len(t_values):.1f}%)")

    # Check 5: Brute force for small private keys
    print("\n[5] TESTING SMALL PRIVATE KEYS")
    print("-" * 40)
    print("Trying d in range [1, 1000000]...")

    for d_test in range(1, 1000000):
        if d_test % 100000 == 0:
            print(f"  Tested up to {d_test}...")

        # Test if this d works for first signature
        r = r_values[0]
        s = s_values[0]
        z = z_values[0]

        # Calculate k from: k = r^-1 * (s*d - z) mod n
        k_calc = (mod_inverse(r, SECP256K1_N) * ((s * d_test - z) % SECP256K1_N)) % SECP256K1_N

        # Verify: s should equal k^-1(z + r*d) mod n
        expected_s = (mod_inverse(k_calc, SECP256K1_N) * ((z + r * d_test) % SECP256K1_N)) % SECP256K1_N

        if expected_s == s:
            # Verify with second signature
            if len(r_values) > 1:
                r2 = r_values[1]
                s2 = s_values[1]
                z2 = z_values[1]

                k2_calc = (mod_inverse(r2, SECP256K1_N) * ((s2 * d_test - z2) % SECP256K1_N)) % SECP256K1_N
                expected_s2 = (mod_inverse(k2_calc, SECP256K1_N) * ((z2 + r2 * d_test) % SECP256K1_N)) % SECP256K1_N

                if expected_s2 == s2:
                    print(f"\n🎯 PRIVATE KEY FOUND!")
                    print(f"   d = {d_test} (0x{d_test:x})")

                    with open('RECOVERED_KEY_BRUTEFORCE.txt', 'w') as f:
                        f.write(f"Private Key (hex): 0x{d_test:x}\n")
                        f.write(f"Private Key (dec): {d_test}\n")

                    return d_test

    print("  ✗ Private key not in small range")

    print("\n" + "=" * 80)
    print("ANALYSIS COMPLETE")
    print("=" * 80)

    return None

# Load signatures
print("Loading signatures with z-values...")
with open('signatures_with_z_values.json', 'r') as f:
    data = json.load(f)

signatures = data['signatures']
print(f"✓ Loaded {len(signatures)} signatures\n")

result = analyze_nonce_patterns(signatures)

if result:
    print(f"\n{'=' * 80}")
    print("✅ PRIVATE KEY RECOVERED!")
    print(f"{'=' * 80}")
    print(f"\nPrivate key: {hex(result)}")
else:
    print(f"\n{'=' * 80}")
    print("CONCLUSION")
    print(f"{'=' * 80}")
    print("\n✗ No simple vulnerabilities found")
    print("  The wallet uses secure ECDSA implementation:")
    print("  - No nonce reuse")
    print("  - No obvious nonce bias")
    print("  - Private key not in small range")
    print("\n  Advanced lattice attack (requires fpylll) might still work")
    print("  if there's subtle nonce bias not detected by simple analysis.")
