#!/usr/bin/env python3
"""
DIRECT SIGNATURE ANALYSIS FROM RAW HEX
Analyzes signatures extracted directly from raw transaction hex
NO API calls - uses pre-fetched data
"""

import sys
import json
from pathlib import Path
from collections import Counter

# secp256k1 curve order
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

def parse_ecdsa_signature_from_der(der_bytes):
    """Parse (r, s) from DER-encoded ECDSA signature"""
    try:
        data = der_bytes

        # Find DER sequence tag (0x30)
        idx = 0
        while idx < len(data) and data[idx] != 0x30:
            idx += 1
        if idx >= len(data):
            return None

        data = data[idx:]
        if len(data) < 2 or data[0] != 0x30:
            return None

        # Parse r
        if len(data) < 4 or data[2] != 0x02:
            return None
        r_len = data[3]
        if r_len > 32 or 4 + r_len > len(data):
            return None
        r_bytes = data[4:4 + r_len]
        r = int.from_bytes(r_bytes, 'big')

        # Parse s
        s_pos = 4 + r_len
        if s_pos + 2 > len(data) or data[s_pos] != 0x02:
            return None
        s_len = data[s_pos + 1]
        if s_len > 32 or s_pos + 2 + s_len > len(data):
            return None
        s_bytes = data[s_pos + 2:s_pos + 2 + s_len]
        s = int.from_bytes(s_bytes, 'big')

        # Convert to low-s (Bitcoin standard)
        if s > SECP256K1_N // 2:
            s = SECP256K1_N - s

        return r, s
    except:
        return None

def extract_signatures_from_raw_tx(raw_hex):
    """Extract all ECDSA signatures from raw transaction hex"""
    signatures = []
    data = bytes.fromhex(raw_hex)

    i = 0
    while i < len(data) - 10:
        if data[i] == 0x30 and i+1 < len(data):
            result = parse_ecdsa_signature_from_der(data[i:min(i+150, len(data))])
            if result:
                r, s = result
                # Check for duplicates
                duplicate = any(sig[0] == r and sig[1] == s for sig in signatures)
                if not duplicate:
                    signatures.append((r, s))
                    i += 70
                    continue
        i += 1

    return signatures

def analyze_for_nonce_reuse(signatures):
    """Analyze signatures for nonce reuse (duplicate r values)"""
    print(f"\n[ANALYSIS] Analyzing {len(signatures)} signatures for nonce reuse...")
    print("=" * 80)

    # Extract r values
    r_values = [sig[0] for sig in signatures]
    r_counter = Counter(r_values)

    # Find duplicates
    duplicate_rs = {r: count for r, count in r_counter.items() if count > 1}

    print(f"\nTotal signatures: {len(signatures)}")
    print(f"Unique r values: {len(set(r_values))}")
    print(f"Duplicate r values: {len(duplicate_rs)}")

    if duplicate_rs:
        print("\n🎯 NONCE REUSE DETECTED!")
        print("=" * 80)

        for r, count in list(duplicate_rs.items())[:5]:  # Show first 5
            print(f"\nr = {hex(r)}")
            print(f"Appears {count} times")

            # Get all signatures with this r
            sigs_with_r = [(sig_r, sig_s) for sig_r, sig_s in signatures if sig_r == r]
            print(f"Corresponding s values:")
            for i, (_, s) in enumerate(sigs_with_r[:3]):
                print(f"  s{i+1} = {hex(s)}")

        return True, duplicate_rs
    else:
        print("\n✗ No nonce reuse detected")
        return False, {}

# Raw transaction hex data (from your files)
RAW_TX_DATA = {
    "aa146f23177410b1d675f26eae6290316497742a7485bd6f4ffbd463867bd360": """010000001bfceb0dd9ee938f743255de550b011629ce038cfa97f35b2d62adbc978dd87f04120000006a473044022006ab458da93bc3df968224e54a3d1ffd52e6ed262794fd8c0eeab07bec57d5d7022071e23e645d3d6ca592f555fa1047bd3525b3251305fc9796e8d2cf4ccb08f7f0012103479c8569ec1e9b73c62d6b4c4f99798d1a23fe6af2c99be0a210ec8c02b2782affffffffd1abbbf7d1fddbbdef223e2aa3cabe295a22773e64ae1f0c82d8aa58e037690f000000006b48304502210099f3c799477c86f6124fc25ae0385f2d87fdd229576899d5d40e010938c0de5302206a58664eec6f0dca93c392eb3fe098f3ab256a806d50a44863aeb6859b9a9c22012103dc2ddc3479877cd74b41b072bddfb414b5e97293c492fd46faffc7a9d97b65beffffffff20735405aa10ed75eb63299ffa7cfc8770859052ed43d38c714686bd5a5efa13010000006a473044022015a13d6b06c5a6032f1070392d4b9a4b11beb425bc23b297868ae73119009e4e02204785943ad89ac5cf2accd277b6d0002f947b886a957540c8ca822e96149f1b11012102382dda127861f3aba91cd69ac81bee64861eed2aea0eb8908370b35a08af73e0ffffffff5ff0b7bd983f03da2b3755049d0b0603b474656fea539dd61dd2586f3bf2c01a010000006a473044022039561094298d020384159ec9dd19b59dd29752866caf8c3d4fcd5bd369ba84d202205276fa8952a7d3af75f28f4861610d65c415c0101f70522ac529ca0010db23fa012103e83576c592f1ea4a27eb21d045d8f8366ae3fd1cd1f674d261b95bb899703857ffffffff91cc3e81f4b6d24f5893548c355569147e3927a4e8cf06b061974ec939753a21170000006b483045022100e18df2e03acb43714a15fab5cedc64e0975ce5aef7609eb25fe81ee81f5bd44702201971c0a5ca31da746746d8cba0e2b5ea71f6377950cf0c3f37986a40fabce9af012102382dda127861f3aba91cd69ac81bee64861eed2aea0eb8908370b35a08af73e0ffffffffe39097a7681af6acfacb7c4f50218f4d3c042f8125a2556e0c5b861650d81f24000000006a47304402200bda422ae3b1c55463797c89ff2bf05c4b5039f427d961194ea8c8680435b0eb02205485531e765da858956d5be716f3a4eb825641f492fb458d28ebe11ba0412a1601210321103d0067c41f9316ff3627984c514cbaa72bcfdb1e49d5d56f917a422af852ffffffff1025b41dc7f058770b908a10a3628ff44ca51a2b6a88ae53a794a9137794f52b000000006b4830450221008c3a2ac30de3506e98b3e108847cf3058a85f5758f4bc0dda399014e400fdb3a0220493ae69924151ee5e5f11ebf18b03b611a328b2f284f1db1feb76b98e25555620121023fed07c6f23b6dec07ca4530c67875e4285f5551d817ae07e388562db2e455d0ffffffff1418bdcc2166a23b909475f06750adac35913156c112449a862be73f835e553c130000006b483045022100935871d487edeac4daf5ca940c7990843774d6627b183c155161132b3921f81a022017765135f3f06f72185ce86f0aa06ef4ff13fbd7241e364de0e54c359a38baf6012103479c8569ec1e9b73c62d6b4c4f99798d1a23fe6af2c99be0a210ec8c02b2782affffffff3196fd6a03b2559427c8e1bc8e6c15e1e143d360dee1c9b1f87229977dc59743000000006b483045022100b6702120dfc763f8f8be51f6d8b7d40ac4b92f8ac49855a5746fa9b78bab91f802200faba71dcec0a4fe3cf18f56ebcb88687d9c96575742ad3ff7059f22dcbcd57001210258f986d5d187b8bb777e447d138569c244cf4f90b289a4244564e89deed861f7ffffffffcc0eaa3d6d6a141326f3c081dfd3d4add79a621244e370f1dcde193de9d19c43000000006b483045022100c6deabcb91d0a01212c46693a09e9a1dd40ca945a1c6f627dbff0d1d5089dca8022003ea767c9953ff340ead2f40ec034d54fcac1335fe9d1802d49a23439cf08646012102b4472d902d3322cc611af7527d74b5a6afa099acd267cd344647328a5587536bffffffff9fb4498e96b9d1d96121b759d41d29d174faeb448469ace2f76253380c544d50000000006a4730440220492f5b3d9d1cff142e107e266ba46cea5a2662ab4c65eebcbefc241d44370d2e0220132386f8a637927271475cfd4ead9929934f08ad04a579dfaa29e345e74dbed8012102e03b5aad423644e6b28b9b580f07ce7dd4ef70a0f78983fc8f330a8d2c2af912ffffffffee91803f8642c1ad36a2c6b8370d1ed0a6c097056544020c6cb690f14875e855000000006a47304402204837e38c7ae5c23a53cc12b817899746a3d6ad4fd8b742b349aeb207ad1fcec002201c0bc9543d18526ce86c1f5a37684a3db3a0cf2af76f1b13b916e8b55ba548e1012102382dda127861f3aba91cd69ac81bee64861eed2aea0eb8908370b35a08af73e0ffffffff49203a1e4fa186e7d694193fb74e81865f4488a22fcd5be3d1337e3c602fe865000000006b48304502210097ebfc6c79bde257880a62576d9c91e582194cc98e55518484345465ee0d350b022043b5b4861e44d459e8c2b03c4cd06b78067b576e23d5d978edbd8dfba47f540701210393302bb4d5c94fe83919c5481e21499dbff20dbe356ec865352e83cbd632abbdffffffff53370c3798be9e70fd575955d6235c47056db77d449d0e76c8628d1924bce66e000000006b483045022100c5503e863cb5831e071120200339bd6bb1e579d0b23dae1546028c58a4292a8c022037466de0a4f006409ce9d10a957c622a0fd9e16175ce54d3055dbcedf17f5d3f012102b4472d902d3322cc611af7527d74b5a6afa099acd267cd344647328a5587536bffffffffd7c4baa7f408a2cea957cc4386a1ccd5579c278828daa5896f7038ed21443e74010000006b483045022100d9e027a4399e4f28243272bb42fb1f406a703807accc5bf6f670638ab08cd4ce022069dbb57326ba1cdc4609166616bd5a8c3b553dc1e812bbed1d8b4f6faff100dc012103af3f459ae13d1f1f77cc5863d4333176efd4df08de89626f1ed8f89a48038a14ffffffff09266ace7b8e6cdf5922f5e5df4fc9fc5f89a60e915df977a87f411627094877000000006b483045022100cac85917ed58f5016f0097cf17aeeb0a1635a43bc117664bfa2b836fab19fa2e022078bd150cd18359cbb937284f17c9e4b8e620d21452e05631b3f5f0163e76a5750121022ee88d6e1206ca65bcd4842017daed3557dce2a5c25ba1e41d81c7bfef425c10ffffffff700961769294b131d7216e2623943665aa027612890c38ffdaa9001b5a98087e070000006b483045022100cccf1fab165c239404d25247f2841cdf338911e6ddad77bcc3f2522781134b9102205d259f34cc7e073cfb18eb1e5da0cd46eda7e8176aeefd5ad30520c84241f3d4012102f9df1a8a844c1c9566c18339ea96b72f1c9dfb6745ee7dab017affe933440f93ffffffffd62680b0120ff22896c847fb2a9f8a7ef71a701f57f14d073d409cb080ffb97e000000006b483045022100e55e23a359a1c19c6273ec98e9e05fe54b28741c808b4b11dfad4a247f89517a022061bb2fddbb580812a19a9765d114eed0e6d93d5f4a889e308d4c2230b22a8a1001210258f986d5d187b8bb777e447d138569c244cf4f90b289a4244564e89deed861f7ffffffff921208f5a021cac7dce0c15ce10acca0bec2f9838d7bbbfcbb55cdc8c004ff7e010000006b48304502210092e5a4010ef20b50d0c4d4962353a04e49f71f070ac003ee48129d3dafb83ce9022069ae55f3c3bcef659cf32a5e38e9a8fbb7fafd7aacc65c47e7aa471e7915ce78012102382dda127861f3aba91cd69ac81bee64861eed2aea0eb8908370b35a08af73e0fffffffff3f5f534a5f3e1dde3300c0baac425dc5ea75c09c8f4ad799dadd3679d93dd95000000006a47304402201aa4831831d889b8e06f6dc201ef3c4d1881853f28471ce15ee76e8f47ea147f022029c199da1c398d769f54caaadb6e1f552032232a1f23790d7be5bbf073d248f0012102382dda127861f3aba91cd69ac81bee64861eed2aea0eb8908370b35a08af73e0ffffffff05b2150d14b348759368ec18f38f240136bd87adc1e6b4eb7680e9bcdb545a99490000006a47304402201a5bae3d9c68b22f69e8e9d816514b47068d7d886b7f52eacc6419d3272e89b102204559b7efde8542ca64662c13c50eced3484e1ea41620d046443793904469e4d0012102a6835d4b29820c3d2575edd43f58339842446beded7122146ba83b9c4f2abf72ffffffff4a0adfb715f146c54236c78d212f60e4b91f58fdd5f14423fe0d4c05556d4ba80a0000006a4730440220465627305a21f676ee46bc6ec6203a5df6157e5e6e9e3e90f7a1a5ce7027a679022020255aa1c8c925276696f8bce91bcf756e498aa058b08cea92f8512d8e0cfe13012103da0fd1d8b792ac4122ef20dafd39e542e234fc58f618e2a76a5d053e6493242affffffff921df1c0d2920097cc81f9b8a86b3ff26e935804e62f308f10b177a69fe09eac000000006b483045022100903b047ac8ac2df9e3887983269930ec197da8da94af56a4c8b803e6405405b2022009bdaa0654aa1608d7bae8ffc06437789f75ca89ec892e6d0f78295b7c9ac89e012103da0fd1d8b792ac4122ef20dafd39e542e234fc58f618e2a76a5d053e6493242affffffff5a0cfdb2b73ddd3ca43588c1dff436a56c272d05d70710b99ddc4535163000c5000000006b4830450221009810cf26c83b4cb55f6c1fb1e4897c70bea003aabba88476289352602f50daf402202d48d39c5cd7289d078159e26f5a2541207f85c8c441b42d6b0bf67986a1ba1a012102b4472d902d3322cc611af7527d74b5a6afa099acd267cd344647328a5587536bffffffff21549e08e2b7a670f0384ca8313e306a501026d50723ac145c775d2da26e02dd010000006a47304402201cb6ec5b641669cbe58f24be1572029e081d20a55fdcceedecb4eb1881615ae10220709ecbf99deb8f4dbdd3dc19b744e7024af7149247982b2ff462d3fee79795dc012103a6d1b8e2af14c709f88d3c7e74768fe89af4366f6379cfa793e437dabab007d7ffffffff784da5db12eb5d8239c35800248aeec892bd03bd2b30e8459efe9566a6c8cbec000000006b483045022100e4df1f17d3205b9d6fc670c32dad1fee47f19967d35aabde3f70e8e9773b0472022055d9da4d803a84c51cd5656cf9c1d6e4911eed4f2397c021ec912fcf67f45deb01210393302bb4d5c94fe83919c5481e21499dbff20dbe356ec865352e83cbd632abbdffffffff5028836337ef330e0a9c996da83e34edc2a0830d9811bb2ddef5d60120c2bff4000000006b4830450221009d84144b0cc6646f0d31a669afdc5f5924fcdbcea07f9559011228b514ac252902206d26150735816a8c821e2f4db99b55eb3a16d05a8b349402d81e4348aa565174012102a6835d4b29820c3d2575edd43f58339842446beded7122146ba83b9c4f2abf72ffffffff02ec4e2400000000001976a9141240be295a29958582a87aeaab5fd87219b4b9af88ac00ca9a3b000000001976a914ae5d0a9a54bf0c3e7f9cc738dba7aa3b4b41b23e88ac00000000""".replace('\n', ''),
}

print("=" * 80)
print("DIRECT SIGNATURE ANALYSIS - REAL BITCOIN TRANSACTION DATA")
print("=" * 80)
print(f"Target Address: 1NNC1yzan2AMwEhUQD6UR3zeMcHVudUfDN")
print(f"Analyzing {len(RAW_TX_DATA)} transaction(s)")
print("=" * 80)

all_signatures = []

for txid, raw_hex in RAW_TX_DATA.items():
    print(f"\n[TX] {txid[:16]}...")
    print(f"     Raw hex length: {len(raw_hex)} characters")

    # Extract signatures
    sigs = extract_signatures_from_raw_tx(raw_hex)
    print(f"     Found {len(sigs)} signatures")

    all_signatures.extend(sigs)

print(f"\n[SUMMARY] Total signatures extracted: {len(all_signatures)}")

# Analyze for nonce reuse
vulnerable, duplicate_rs = analyze_for_nonce_reuse(all_signatures)

# Save results
results = {
    'total_signatures': len(all_signatures),
    'unique_r_values': len(set(sig[0] for sig in all_signatures)),
    'vulnerable': vulnerable,
    'duplicate_r_count': len(duplicate_rs),
    'signatures': [{'r': hex(r), 's': hex(s)} for r, s in all_signatures[:10]]  # First 10
}

with open('direct_analysis_results.json', 'w') as f:
    json.dump(results, f, indent=2)

print(f"\n✓ Results saved to: direct_analysis_results.json")

if vulnerable:
    print("\n" + "=" * 80)
    print("⚠️  VULNERABILITY CONFIRMED - NONCE REUSE DETECTED")
    print("=" * 80)
    print("\nNext steps:")
    print("1. Calculate z-values for the reused signatures")
    print("2. Apply nonce reuse attack formula to recover private key")
    print("3. Verify the recovered key generates the target address")
else:
    print("\n✓ No immediate nonce reuse detected with simple analysis")
