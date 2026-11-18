"""
Bompay — Bank Pattern Recognition Engine
=========================================
Analyses 10-digit Nigerian account numbers and suggests the three most likely
institutions using three signal layers ranked in priority order:

  1. USER_HISTORY   – this user has previously sent to this exact account / prefix
  2. NUBAN_MATCH    – the NUBAN check-digit validates for a commercial bank's
                      3-digit CBN sort code (mathematical, zero DB lookups)
  3. PREFIX_HISTORY – prefix→bank frequency learned from every successful
                      name-enquiry across the platform
  4. POPULARITY     – fallback: highest-volume institutions in the system

Learning rule: only verified name-enquiry results (account_name returned by
the provider) contribute to the prefix pattern store.  Unverified or failed
enquiries are never stored.  Raw account numbers are NOT persisted in the
pattern collection; only the prefix (≤5 digits) and aggregated bank counts.
"""

from __future__ import annotations
import logging
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Request

from database import db
from core import get_current_user

logger = logging.getLogger(__name__)
router = APIRouter()


# ── Institution master database ───────────────────────────────────────────────
# Keys are the NIBSS 6-digit routing codes that the transfer system actually uses.
# `cbn` is the 3-digit CBN NCC sort code required for NUBAN check-digit maths;
#       None for institutions that don't follow the classic NUBAN scheme (MFBs,
#       fintechs, PSBs).
# `seed_prefixes` are manually verified starting-digit patterns for institutions
#       without classic NUBAN — used only to cold-start the pattern store before
#       enough live data accumulates.

INSTITUTIONS_DB: dict[str, dict] = {
    # ── Commercial Banks (NUBAN-capable) ──────────────────────────────────────
    "000001": {"name": "Sterling Bank",            "cbn": "232", "type": "commercial"},
    "000002": {"name": "Keystone Bank",            "cbn": "082", "type": "commercial"},
    "000003": {"name": "FCMB",                     "cbn": "214", "type": "commercial"},
    "000004": {"name": "United Bank for Africa",   "cbn": "033", "type": "commercial"},
    "000006": {"name": "Jaiz Bank",                "cbn": "301", "type": "commercial"},
    "000007": {"name": "Fidelity Bank",            "cbn": "070", "type": "commercial"},
    "000008": {"name": "Polaris Bank",             "cbn": "076", "type": "commercial"},
    "000009": {"name": "Citibank Nigeria",         "cbn": "023", "type": "commercial"},
    "000010": {"name": "Ecobank Nigeria",          "cbn": "050", "type": "commercial"},
    "000011": {"name": "Unity Bank",               "cbn": "215", "type": "commercial"},
    "000012": {"name": "Stanbic IBTC Bank",        "cbn": "039", "type": "commercial"},
    "000013": {"name": "GTBank",                   "cbn": "058", "type": "commercial"},
    "000014": {"name": "Access Bank",              "cbn": "044", "type": "commercial"},
    "000015": {"name": "Zenith Bank",              "cbn": "057", "type": "commercial"},
    "000016": {"name": "First Bank of Nigeria",    "cbn": "011", "type": "commercial"},
    "000017": {"name": "Wema Bank",                "cbn": "035", "type": "commercial"},
    "000018": {"name": "Union Bank",               "cbn": "032", "type": "commercial"},
    "000020": {"name": "Heritage Bank",            "cbn": "030", "type": "commercial"},
    "000021": {"name": "Standard Chartered Bank",  "cbn": "068", "type": "commercial"},
    "000023": {"name": "Providus Bank",            "cbn": "101", "type": "commercial"},
    "000025": {"name": "Titan Trust Bank",         "cbn": "102", "type": "commercial"},
    "000026": {"name": "Taj Bank",                 "cbn": "302", "type": "commercial"},
    "000027": {"name": "Globus Bank",              "cbn": "103", "type": "commercial"},
    "000029": {"name": "Lotus Bank",               "cbn": "303", "type": "commercial"},
    "000031": {"name": "PremiumTrust Bank",        "cbn": "105", "type": "commercial"},
    # ── Microfinance Banks ─────────────────────────────────────────────────────
    "090267": {"name": "Kuda Microfinance Bank",   "cbn": None, "type": "mfb",
               "seed_prefixes": ["110", "120", "1100", "1200"]},
    "090286": {"name": "SafeHaven MFB",            "cbn": None, "type": "mfb",
               "seed_prefixes": ["501", "601", "0113", "5014", "5015", "5017", "5018", "6010", "6011"]},
    "090405": {"name": "Moniepoint MFB",           "cbn": None, "type": "mfb",
               "seed_prefixes": ["528", "702", "704", "802", "510", "530",
                                  "5107", "5274", "5287", "5289", "5303", "5574",
                                  "7046", "8025", "8068", "8242", "8250", "1062"]},
    "090110": {"name": "VFD Microfinance Bank",    "cbn": None, "type": "mfb"},
    "090325": {"name": "Rubies Microfinance Bank", "cbn": None, "type": "mfb",
               "seed_prefixes": ["1003"]},
    # ── Digital / Mobile Money / PSBs ─────────────────────────────────────────
    "100004": {"name": "OPay Digital Services",   "cbn": None, "type": "fintech",
               "seed_prefixes": ["611", "706", "806", "816", "813", "901",
                                  "6100", "6110", "6420", "7068", "8038",
                                  "8060", "8067", "8131", "9017"]},
    "100033": {"name": "PalmPay",                 "cbn": None, "type": "fintech",
               "seed_prefixes": ["803", "801", "810", "814",
                                  "8034", "8101"]},
    "100039": {"name": "Sparkle MFB",             "cbn": None, "type": "mfb",
               "seed_prefixes": ["962", "990", "911", "999", "989", "998",
                                  "9622", "9995"]},
    "120001": {"name": "9PSB",                    "cbn": None, "type": "psb"},
    "120002": {"name": "Hope PSB",                "cbn": None, "type": "psb"},
    "120003": {"name": "MTN MoMo PSB",            "cbn": None, "type": "psb"},
}

# Popularity fallback order — highest-volume banks in the BOMPAY ecosystem
POPULAR_ORDER = [
    "100033", "090405", "100004", "090286", "000003",
    "000016", "000001", "000013", "000017", "000004",
    "000014", "000015", "000012", "000008", "090267",
]

# Minimum verified records needed before a prefix→bank mapping is trusted
_MIN_SAMPLE = 3
# Minimum confidence (fractional) to report a PREFIX_HISTORY match
_MIN_CONFIDENCE = 0.60


# ── NUBAN check-digit algorithm ───────────────────────────────────────────────

def _nuban_expected(cbn_sort: str, account_9: str) -> int:
    """Compute the expected NUBAN check digit.

    CBN NUBAN spec: weights [3,7,3] applied to the 3-digit sort code, then
    weights [3,7,3,3,7,3,3,7,3] applied to the first 9 digits of the account.
    check = (10 − (Σ mod 10)) mod 10.
    """
    w9 = [3, 7, 3, 3, 7, 3, 3, 7, 3]
    w3 = [3, 7, 3]
    total = sum(int(c) * w3[i] for i, c in enumerate(cbn_sort[:3]))
    total += sum(int(c) * w9[i] for i, c in enumerate(account_9[:9]))
    return (10 - (total % 10)) % 10


def _nuban_valid(account_10: str, cbn_sort: str) -> bool:
    """Return True when account_10 is a valid NUBAN for the given CBN sort code."""
    if len(account_10) != 10 or not account_10.isdigit():
        return False
    if not cbn_sort or len(cbn_sort) != 3 or not cbn_sort.isdigit():
        return False
    expected = _nuban_expected(cbn_sort, account_10[:9])
    return int(account_10[9]) == expected


# ── Learning ──────────────────────────────────────────────────────────────────

async def learn_from_verified_enquiry(account_number: str, bank_code: str) -> None:
    """
    Called in the background after every successful name-enquiry.
    Updates aggregated prefix→bank counts for prefix lengths 3, 4, and 5.
    Never stores the full account number.
    """
    if not account_number or len(account_number) != 10 or not account_number.isdigit():
        return
    if not bank_code:
        return
    now = datetime.now(timezone.utc).isoformat()
    for plen in [3, 4, 5]:
        prefix = account_number[:plen]
        await db.bank_account_patterns.update_one(
            {"prefix_len": plen, "prefix_plain": prefix},
            {
                "$inc": {f"bank_counts.{bank_code}": 1, "total_count": 1},
                "$set":  {"last_seen": now},
                "$setOnInsert": {"first_seen": now},
            },
            upsert=True,
        )
    logger.debug(f"[BankPattern] Learned {account_number[:3]}xxx → {bank_code}")


# ── Startup seeder ────────────────────────────────────────────────────────────

async def seed_patterns_from_history() -> None:
    """
    One-time startup task.
    1. Seed seed_prefixes from INSTITUTIONS_DB (manual cold-start rules).
    2. Mine all verified name_enquiries already in the DB.
    After this runs, every future successful enquiry feeds the engine live.
    """
    # 1 — Hard-coded seed prefixes
    seeded_manual = 0
    for nibss_code, inst in INSTITUTIONS_DB.items():
        for pfx in inst.get("seed_prefixes", []):
            plen = len(pfx)
            existing = await db.bank_account_patterns.find_one(
                {"prefix_len": plen, "prefix_plain": pfx}
            )
            if existing:
                continue  # already populated; don't overwrite live-learned data
            await db.bank_account_patterns.update_one(
                {"prefix_len": plen, "prefix_plain": pfx},
                {
                    "$inc": {f"bank_counts.{nibss_code}": 10, "total_count": 10},
                    "$set":  {"seeded": True, "last_seen": datetime.now(timezone.utc).isoformat()},
                    "$setOnInsert": {"first_seen": datetime.now(timezone.utc).isoformat()},
                },
                upsert=True,
            )
            seeded_manual += 1

    # 2 — Mine existing name_enquiries
    mined = 0
    cursor = db.name_enquiries.find(
        {"account_name": {"$exists": True, "$ne": ""},
         "account_number": {"$exists": True},
         "bank_code":      {"$exists": True}},
        {"account_number": 1, "bank_code": 1},
    )
    async for doc in cursor:
        acct = doc.get("account_number", "")
        bank = doc.get("bank_code", "")
        if len(acct) == 10 and acct.isdigit() and bank:
            await learn_from_verified_enquiry(acct, bank)
            mined += 1

    logger.info(
        f"[BankPattern] Seed complete — {seeded_manual} manual prefix rules, "
        f"{mined} records mined from name_enquiries history"
    )


# ── Suggestion endpoint ───────────────────────────────────────────────────────

@router.get("/transfers/suggest-bank")
async def suggest_bank(account: str, request: Request):
    """
    Return up to 3 ranked institution suggestions for a 10-digit account number.

    Response per suggestion:
      bank_code   — NIBSS 6-digit routing code used for transfers
      name        — human-readable institution name
      match_type  — USER_HISTORY | NUBAN_MATCH | PREFIX_HISTORY | POPULARITY
      confidence  — 0.0–1.0 (1.0 = certain)
    """
    user = await get_current_user(request)
    account = account.strip()
    if not account.isdigit() or len(account) != 10:
        raise HTTPException(400, "Account must be exactly 10 digits")

    candidates: dict[str, dict] = {}

    # ── Signal 1: User's own exact transfer history ────────────────────────────
    # Check saved beneficiaries first (fastest / most direct signal)
    ben = await db.user_beneficiaries.find_one(
        {"user_id": str(user["_id"]), "account_number": account}
    )
    if ben and ben.get("bank_code"):
        bc = ben["bank_code"]
        name = ben.get("bank_name") or INSTITUTIONS_DB.get(bc, {}).get("name", bc)
        candidates[bc] = {
            "score": 0.995, "match_type": "USER_HISTORY",
            "name": name, "code": bc,
        }

    # Then check completed transfers
    if not candidates:
        past = await db.transactions.find_one(
            {
                "user_id": user["_id"],
                "type": {"$in": ["BANK_TRANSFER"]},
                "status": "COMPLETED",
                "metadata.account_number": account,
            },
            sort=[("created_at", -1)],
        )
        if past:
            bc = past["metadata"]["bank_code"]
            name = past["metadata"].get("bank_name") or \
                   INSTITUTIONS_DB.get(bc, {}).get("name", bc)
            candidates[bc] = {
                "score": 0.99, "match_type": "USER_HISTORY",
                "name": name, "code": bc,
            }

    # ── Signal 2: NUBAN check-digit validation ─────────────────────────────────
    # Multiple banks can pass the NUBAN check for any account number, so NUBAN
    # is used as a tiebreaker / gap-filler — it scores BELOW PREFIX_HISTORY to
    # avoid overriding learned evidence from verified enquiries.
    # Only add NUBAN candidates when we have fewer than 3 confident candidates.
    nuban_matches: set[str] = set()
    for nibss_code, inst in INSTITUTIONS_DB.items():
        cbn = inst.get("cbn")
        if cbn and _nuban_valid(account, cbn):
            nuban_matches.add(nibss_code)
            # Boost any candidate already found in USER_HISTORY if NUBAN agrees
            if nibss_code in candidates:
                candidates[nibss_code]["score"] = min(0.999, candidates[nibss_code]["score"] + 0.02)

    # ── Signal 3: Learned prefix patterns (4-digit, then 3-digit) ─────────────
    for plen in [4, 3]:
        if len(candidates) >= 5:
            break
        prefix = account[:plen]
        pattern = await db.bank_account_patterns.find_one(
            {"prefix_len": plen, "prefix_plain": prefix}
        )
        if not pattern:
            continue
        bank_counts = pattern.get("bank_counts", {})
        total = pattern.get("total_count") or sum(bank_counts.values())
        if total < _MIN_SAMPLE:
            continue
        for bc, cnt in sorted(bank_counts.items(), key=lambda x: -x[1])[:3]:
            confidence = cnt / total
            if confidence < _MIN_CONFIDENCE:
                continue
            # Scale to 0.60–0.89; NUBAN agreement adds small bonus + badge upgrade
            score = 0.60 + (confidence * 0.29)
            if bc in nuban_matches:
                score = min(0.93, score + 0.05)
                match_type = "NUBAN_MATCH"
            else:
                match_type = "PREFIX_HISTORY"
            if bc not in candidates or candidates[bc]["score"] < score:
                inst = INSTITUTIONS_DB.get(bc, {})
                candidates[bc] = {
                    "score": score, "match_type": match_type,
                    "name": inst.get("name", bc), "code": bc,
                }

    # ── Signal 2b: NUBAN-only candidates — fill remaining slots ───────────────
    # Added AFTER prefix to ensure learned history always beats pure NUBAN
    if len(candidates) < 3:
        for nibss_code in list(nuban_matches):
            if nibss_code not in candidates:
                inst = INSTITUTIONS_DB.get(nibss_code, {})
                candidates[nibss_code] = {
                    "score": 0.35, "match_type": "NUBAN_MATCH",
                    "name": inst.get("name", nibss_code), "code": nibss_code,
                }
            if len(candidates) >= 3:
                break

    # ── Signal 4: Popularity fallback ─────────────────────────────────────────
    for bc in POPULAR_ORDER:
        if len(candidates) >= 5:
            break
        if bc not in candidates:
            inst = INSTITUTIONS_DB.get(bc, {})
            candidates[bc] = {
                "score": 0.05, "match_type": "POPULARITY",
                "name": inst.get("name", bc), "code": bc,
            }

    # Rank, deduplicate, return top 3
    ranked = sorted(candidates.values(), key=lambda x: -x["score"])[:3]
    # Strip internal score key before returning
    result = [
        {
            "bank_code":   r["code"],
            "name":        r["name"],
            "match_type":  r["match_type"],
            "confidence":  round(min(r["score"], 1.0), 3),
        }
        for r in ranked
    ]
    return {"suggestions": result, "account": account}
