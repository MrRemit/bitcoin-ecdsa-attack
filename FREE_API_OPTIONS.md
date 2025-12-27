# Free Bitcoin API Options

Choose which FREE API you want to use:

## Option A: Blockchain.com API ⭐ POPULAR
**Base URL:** `https://blockchain.info/`

**Pros:**
- Very popular and reliable
- Good documentation
- Free for reasonable usage
- Returns detailed transaction data

**Endpoints:**
```bash
# Get address transactions
https://blockchain.info/rawaddr/1NNC1yzan2AMwEhUQD6UR3zeMcHVudUfDN

# Get raw transaction
https://blockchain.info/rawtx/[TXID]?format=hex

# Get transaction details (JSON)
https://blockchain.info/rawtx/[TXID]
```

**Rate Limits:** ~1 request/10 seconds (be nice to the API)

---

## Option B: BlockCypher API ⭐ RECOMMENDED
**Base URL:** `https://api.blockcypher.com/v1/btc/main`

**Pros:**
- Modern API with great documentation
- 200 requests/hour free (no registration)
- 3 requests/second with token (free)
- Clean JSON responses
- May include decoded signatures

**Endpoints:**
```bash
# Get address details
https://api.blockcypher.com/v1/btc/main/addrs/1NNC1yzan2AMwEhUQD6UR3zeMcHVudUfDN/full

# Get transaction details
https://api.blockcypher.com/v1/btc/main/txs/[TXID]?includeHex=true
```

**Rate Limits:** 200/hour (free), 3000/hour with token

---

## Option C: Mempool.space API 🆕 MODERN
**Base URL:** `https://mempool.space/api`

**Pros:**
- Modern, open-source
- Fast and reliable
- No rate limits (reasonable use)
- Clean API

**Endpoints:**
```bash
# Get address transactions
https://mempool.space/api/address/1NNC1yzan2AMwEhUQD6UR3zeMcHVudUfDN/txs

# Get transaction hex
https://mempool.space/api/tx/[TXID]/hex

# Get transaction details
https://mempool.space/api/tx/[TXID]
```

**Rate Limits:** None specified (be reasonable)

---

## Option D: BlockchainExplorer (Multiple Options)

**BTC.com:**
- https://chain.api.btc.com/v3/address/1NNC1yzan2AMwEhUQD6UR3zeMcHVudUfDN

**Blocknomics:**
- https://www.blocknomics.com/api/address/1NNC1yzan2AMwEhUQD6UR3zeMcHVudUfDN

---

## MY RECOMMENDATION: BlockCypher ⭐

**Why?**
1. Best documentation
2. 200 requests/hour free (enough for our needs)
3. Modern JSON API
4. May provide signature data directly
5. Can get free token for 3000/hour

**Quick test:**
```bash
curl "https://api.blockcypher.com/v1/btc/main/addrs/1NNC1yzan2AMwEhUQD6UR3zeMcHVudUfDN/full?limit=5"
```

---

## Quick Decision Matrix

| API | Rate Limit | Documentation | Ease of Use | My Rating |
|-----|------------|---------------|-------------|-----------|
| BlockCypher | 200/hr free | ⭐⭐⭐⭐⭐ | ⭐⭐⭐⭐⭐ | ⭐⭐⭐⭐⭐ |
| Mempool.space | Unlimited* | ⭐⭐⭐⭐ | ⭐⭐⭐⭐⭐ | ⭐⭐⭐⭐ |
| Blockchain.com | ~1/10sec | ⭐⭐⭐ | ⭐⭐⭐ | ⭐⭐⭐ |
| Others | Varies | ⭐⭐ | ⭐⭐ | ⭐⭐ |

---

## What I'll Build For You

Once you choose, I'll create:

1. **API Integration Script**
   - Fetches all transaction data
   - Extracts signatures (r, s)
   - Calculates z-values
   - Creates lattice attack JSON

2. **Complete Pipeline**
   - Automated fetching
   - Signature extraction
   - Z-value calculation
   - JSON generation for lattice attack

---

## Your Choice?

**Reply with:**
- `"BlockCypher"` (my recommendation)
- `"Mempool.space"` (modern, unlimited)
- `"Blockchain.com"` (popular, classic)
- Or tell me another API you prefer

I'll have the integration script ready in 10 minutes!
