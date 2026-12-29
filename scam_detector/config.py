"""Configuration data: word lists, brand lists, blacklists and rule tables.

All heuristics are offline (no network calls). The blacklist is a curated
sample of commonly seen scam-domain patterns; extend it as needed.
"""

# ---------------------------------------------------------------------------
# URL analysis
# ---------------------------------------------------------------------------

# TLDs heavily abused by phishing / scam sites
SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "loan", "work",
    "stream", "download", "link", "icu", "cc", "pw", "su", "rest", "review",
    "date", "faith", "cricket", "accounting", "men", "party", "monster",
    "trade", "gq", "qc", "ws", "uno", "kim", "win", "bid", "loan", "help",
    "ceo", "men", "mobi", "tel", "asia", "science", "tips", "property",
}

# TLDs that are only mildly suspicious
MILDLY_SUSPICIOUS_TLDS = {"info", "biz", "online", "site", "store", "tech", "space", "website"}

# URL shorteners — legitimate tool, but often used to hide the real destination
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "rb.gy", "shorturl.at", "is.gd",
    "cutt.ly", "rebrand.ly", "s.id", "shorte.st", "adf.ly", "ouo.to",
    "tiny.cc", "bit.do", "clck.ru", "short.cm", "short.gy", "t.ly",
    "gg.gg", "bl.ink", "ulvis.net", "shrtco.de",
}

# Keywords in the path/query that are common in phishing URLs
URL_PATH_KEYWORDS = {
    "verify", "verification", "confirm", "confirmation", "validate",
    "account", "update", "security", "secure", "login", "log-in",
    "password", "passwd", "bank", "billing", "invoice", "payment",
    "unlock", "claim", "audit", "refund", "alert", "notice", "support",
    "official", "profile", "registration", "reactivate", "suspend",
    "free", "gift", "bonus", "prize", "lottery", "crypto", "bitcoin",
    "wallet", "transfer", "fee", "charge", "limit", "upgrade",
}

# Well-known company domains — an exact match (or subdomain) is trusted
TRUSTED_DOMAINS = {
    "google.com", "youtube.com", "gmail.com", "amazon.com", "paypal.com",
    "apple.com", "microsoft.com", "github.com", "facebook.com",
    "instagram.com", "whatsapp.com", "linkedin.com", "twitter.com",
    "netflix.com", "spotify.com", "reddit.com", "icicibank.com",
    "hdfcbank.com", "sbi.com", "axisbank.com", "kotak.com",
    "paytm.com", "phonepe.com", "bhashini.com", "irctc.co.in",
    "gov.in", "nic.in", "bharat.gov.in", "sbi.co.in",
}

# Brands that scammers commonly impersonate
BRANDS = [
    "paypal", "amazon", "apple", "google", "microsoft", "facebook",
    "whatsapp", "instagram", "netflix", "spotify", "linkedin",
    "twitter", "icici", "hdfc", "sbi", "axisbank", "kotak", "paytm",
    "phonepe", "irctc", "ubi", "kotakmahindra", "yahoo", "ebay",
    "samsung", "flipkart", "swiggy", "zomato", "dominos", "uber",
]

# Curated sample of known scam domain patterns (expand as needed)
BLACKLIST_DOMAINS = {
    "secure-paypal-login.com",
    "paypal-account-update.com",
    "paypal-security-verify.com",
    "amazon-verify-account.com",
    "amazon-security-alert.com",
    "apple-id-confirmation.com",
    "apple-security-alert.com",
    "itunes-billing-alert.com",
    "facebook-secure-login.net",
    "google-account-verify.com",
    "whatsapp-web-login.com",
    "bank-alert-verify.com",
    "icici-bank-security.com",
    "hdfc-bank-update.com",
    "paytm-refund-alert.com",
}

# Second-level TLDs that form part of the registrable domain
MULTI_PART_TLDS = {"co", "com", "org", "net", "gov", "ac", "edu"}

# Leetspeak reverse mapping (normalize lookalikes back to letters)
LEET_REVERSE = {
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t",
    "8": "b", "6": "g", "2": "z", "@": "a", "$": "s",
}

# ---------------------------------------------------------------------------
# Message analysis
# ---------------------------------------------------------------------------

# (regex, weight) — each matched pattern adds its weight once
CATEGORY_RULES = {
    "phishing": [
        (r"\baccount\b.*\b(suspend|block|lock|close|deactivat)", 14),
        (r"\b(suspend|block|lock|close|deactivate).*\baccount\b", 14),
        (r"\b(locked|blocked|suspended|closed)\b.*\b(account|access|profile|login)", 12),
        (r"\b(account|access|profile).{0,40}\b(deleted|removed|terminated)", 10),
        (r"\byour\s+(apple|google|amazon|microsoft|paypal|bank|whatsapp)\s+(account|id|profile|details)", 12),
        (r"\b(verify|confirm|validate)\b.*\b(account|password|login|details)", 10),
        (r"\bsecurity\s+(team|alert|issue|update)", 10),
        (r"\b(your|the)\s+(account|password|login)\s+(has been|will be|is about to)", 10),
        (r"\bupdate\s+(your\s+)?(account|details|information|profile)", 8),
        (r"\b(click|tap)\s+(the\s+)?(link|button|here|below)\b", 8),
        (r"\b(tap|click|open|visit)\s+(https?://|www\.)", 10),
        (r"\blog\s*in\s+to\s+(your|verify|confirm)", 8),
        (r"\bunlock\s+(your\s+)?(account|device|profile|access)", 12),
        (r"\bexpired\s+(account|password|login|session)", 9),
        (r"\b(dear|hello|hi)\s+(dear\s+)?(customer|user|friend|sir|madam)", 5),
    ],
    "impersonation": [
        (r"\byour\s+(bank|official|customer\s+care)", 10),
        (r"\b(we\s+are|i\s+am)\s+(from|with)\s+(the\s+)?(bank|team|support)", 9),
        (r"\b(bank|company|team|support)\s+(representative|official|executive|agent)\b", 8),
        (r"\bfrom\s+(apple|google|amazon|microsoft|paypal|whatsapp|bank)", 8),
        (r"\b(apple|google|amazon|microsoft)\s+(support|security|team|official)", 9),
        (r"\b(official|verified)\s+(account|team|representative)", 8),
    ],
    "crypto / investment scam": [
        (r"\b(bitcoin|btc|usdt|tether|ethereum|eth|crypto|cryptocurrency)\b", 10),
        (r"\b(double|triple|multiply)\s+(your\s+)?(money|funds|investment)", 12),
        (r"\b(guaranteed|risk[- ]?free)\s+(returns?|profit|income)", 12),
        (r"\binvest\s+(a\s+)?(small|little|minimum)\s+(amount|sum|money)", 10),
        (r"\b(mining|trading)\s+(platform|bot|app|system)", 8),
        (r"\b(fast|easy|quick)\s+(money|profit|returns|cash)\b|\b(money|profit|returns|cash)\s+(fast|easy|quick)\b", 9),
    ],
    "lottery / prize / advance-fee scam": [
        (r"\b(you\s+have\s+)?(won|win)\b.*\b(lottery|prize|award|reward|jackpot)\b", 16),
        (r"\b(lottery|jackpot|prize|award)\b", 8),
        (r"\bcongratulations\b", 8),
        (r"\bclaim\s+(your\s+)?(prize|award|reward|funds|money)", 14),
        (r"\b(pay|send|transfer)\s+(a\s+)?(small\s+)?(fee|charge|amount|tax)\s+to\s+(claim|release|process)", 15),
        (r"\bunclaimed\s+(funds|prize|money|award)", 12),
        (r"\binheritance\s+(funds|money|estate)", 12),
        (r"\bfree\s+(money|cash|funds|gift)\b", 9),
    ],
    "payment / gift card scam": [
        (r"\b(google\s+play|itunes|amazon)\s+(gift\s+)?card\b", 18),
        (r"\bgift\s+card\b", 14),
        (r"\bbuy\s+(a\s+)?gift\s+card\b", 12),
        (r"\bbuy\s+(a\s+)?(gift\s+card|card)\s+(and\s+)?(send|give|share)", 10),
        (r"\bsend\s+(the\s+)?(code|number)\b", 8),
        (r"\b(wire\s+transfer|western\s+union|money\s+transfer|rtgs|neft)\b", 12),
        (r"\b(send|transfer|wire)\s+(the\s+)?(money|funds|amount)\s+(to|via)", 10),
        (r"\b(urgent|immediate)\s+(payment|transfer|remittance)", 10),
    ],
    "tech support scam": [
        (r"\b(your\s+)?(computer|device|laptop)\s+(has\s+been|is)\s+(infected|compromised|blocked)", 12),
        (r"\b(virus|malware|spyware)\b", 8),
        (r"\b(technical|tech)\s+support\b", 8),
        (r"\b(remote\s+access|screen\s+sharing|teamviewer|anydesk)\b", 10),
        (r"\bcall\s+(us|the|our)\s+(support|helpline|help\s+desk|number)", 8),
        (r"\b(call|contact)\s+(us|our|the)\s+(?:\w+\s+){0,2}(support|helpline|help\s+desk|technician|expert)", 8),
    ],
    "job / work-from-home scam": [
        (r"\bwork\s+from\s+home\b", 6),
        (r"\bearn\s+(money|rs\.?|₹|rs|cash)\s+(fast|easily|quickly|daily)", 10),
        (r"\b(no\s+)?(experience|skill)\s*(needed|required|necessary)", 8),
        (r"\b(part[- ]?time|full[- ]?time)\s+job\s+(opportunity|offer)", 8),
        (r"\b(daily|weekly)\s+(payout|payment|income|salary)", 9),
    ],
    "romance scam": [
        (r"\b(my\s+love|darling|dear\s+(love|heart)|prince\s+(charming)?|sweetheart)\b", 8),
        (r"\b(met|meet)\s+(you|on)\s+(a|the)\s+(dating|chat|app|site|platform)", 8),
        (r"\bsend\s+(me\s+)?(money|card|funds|gift)\s+(for|to\s+help)", 9),
    ],
    "urgency / pressure": [
        (r"\burgent(ly)?\b", 8),
        (r"\b(act|respond|do)\s+(now|immediately|right away|today)", 7),
        (r"\b(limited|short)\s+(time|period|offer)", 6),
        (r"\bdeadline\b", 5),
        (r"\bwithin\s+(24|48|12|2)\s+hours\b", 6),
        (r"\btoday\s+only\b", 5),
        (r"\b(by|before|until)\s+(today|eod|end\s+of\s+(day|business))\b", 6),
        (r"\b(now|immediately)\s+or\s+(lose|forfeit|be\s+blocked)", 8),
    ],
    "sensitive data request": [
        (r"\b(otp|one[- ]?time\s+(password|pin)|cvv|cvv2)\b", 14),
        (r"\bsend\s+(your\s+)?(otp|pin|password|cvv|code)\b", 10),
        (r"\bunblock\s+(your\s+)?(account|card|device|access)", 10),
        (r"\b(password|passcode|pin)\b.*\b(send|share|give|provide|reply)", 12),
        (r"\b(card|credit|debit)\s*(number|details|information)\b", 12),
        (r"\b(bank\s+(account|details|information)|account\s+number)\b", 12),
        (r"\b(aadhaar|pan\s+card|ssn|social\s+security)\b", 12),
        (r"\b(full\s+)?(name|address|dob|date\s+of\s+birth)\s*(and|with|,)?\s*(phone|mobile|number)", 8),
    ],
}

# Plain keyword hits (each adds its weight once if present)
KEYWORD_RULES = [
    (r"\b(bitcoin|btc|usdt|tether|ethereum|crypto)\b", 4, "cryptocurrency mentioned"),
    (r"\b(bank|banking)\b", 2, "banking topic"),
]

SENSITIVE_SENTENCE_PATTERNS = [
    (r"\b(send|share|provide|give|enter|submit)\b.*\b(otp|pin|password|cvv|card\s+details|bank\s+details)\b", 10),
    (r"\b(click|tap|open|visit)\b.*\b(link|url|here|button)\b", 8),
]

STRUCTURAL_RULES = {
    "all_caps_ratio": 6,       # mostly uppercase text
    "excessive_exclamation": 6,  # 5+ exclamation marks
    "generic_greeting": 4,     # "Dear customer/user"
}
