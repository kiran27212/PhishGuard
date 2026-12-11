
from urllib.parse import urlsplit
import ipaddress
import re


# ==========================================
# PHISHGUARD URL DETECTION ENGINE
# ==========================================

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "rb.gy",
    "shorturl.at"
}

SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "account",
    "password",
    "update",
    "banking",
    "secure",
    "signin",
    "confirm",
    "wallet",
    "payment"
]

SUSPICIOUS_EXTENSIONS = (
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq"
)


# ==========================================
# URL VALIDATION
# ==========================================

def validate_url(url):

    if not isinstance(url, str):
        raise ValueError("URL must be entered as text.")

    url = url.strip()

    if not url:
        raise ValueError("Please enter a URL.")

    if any(character.isspace() for character in url):
        raise ValueError("URL must not contain spaces.")

    # Reject unsupported explicit protocols.
    if "://" in url and not url.lower().startswith(
        ("http://", "https://")
    ):
        raise ValueError(
            "Only HTTP and HTTPS URLs are supported."
        )

    # Add HTTPS if protocol is missing.
    if not url.lower().startswith(("http://", "https://")):
        url = "https://" + url

    try:
        parsed = urlsplit(url)
        domain = parsed.hostname

        # Validate port number.
        _ = parsed.port

    except ValueError:
        raise ValueError(
            "Invalid URL format or port number."
        )

    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError(
            "Only HTTP and HTTPS URLs are supported."
        )

    if not domain:
        raise ValueError(
            "The URL must contain a valid hostname."
        )

    # Validate IP address or domain.
    try:
        ipaddress.ip_address(domain)
        is_ip = True

    except ValueError:

        is_ip = False

        try:
            ascii_domain = (
                domain.encode("idna")
                .decode("ascii")
                .lower()
            )

        except UnicodeError:
            raise ValueError(
                "Invalid internationalized domain name."
            )

        if len(ascii_domain) > 253:
            raise ValueError("Domain name is too long.")

        labels = ascii_domain.split(".")

        for label in labels:

            if (
                not label
                or len(label) > 63
                or not re.fullmatch(
                    r"[a-z0-9-]+",
                    label
                )
                or label.startswith("-")
                or label.endswith("-")
            ):
                raise ValueError(
                    "The hostname contains an invalid domain label."
                )

    return url, parsed, domain, is_ip


# ==========================================
# MAIN URL ANALYSIS FUNCTION
# ==========================================

def analyze_url(url):

    # Validate URL.
    url, parsed_url, domain, is_ip = validate_url(url)

    risk_score = 0
    reasons = []
    detection_details = []

    # Add detection points.
    def add_detection(points, message):

        nonlocal risk_score

        risk_score += points

        reasons.append(message)

        detection_details.append({
            "reason": message,
            "points": points
        })

    lower_url = url.lower()
    lower_domain = domain.lower()
    lower_path = parsed_url.path.lower()

    # ======================================
    # RULE 1: IP ADDRESS
    # ======================================

    if is_ip:

        add_detection(
            25,
            "The hostname is an IP address rather than a conventional domain name."
        )

    # ======================================
    # RULE 2: URL LENGTH
    # ======================================

    if len(url) > 75:

        add_detection(
            10,
            "URL is unusually long."
        )

    # ======================================
    # RULE 3: @ IN NETWORK LOCATION
    # ======================================

    if "@" in parsed_url.netloc:

        add_detection(
            20,
            "The network location contains @, which can make the real destination difficult to recognize."
        )

    # ======================================
    # RULE 4: @ IN URL PATH
    # ======================================

    if "@" in lower_path:

        add_detection(
            15,
            "The URL path contains @. The text after it is part of the path, not the actual website hostname."
        )

    # ======================================
    # RULE 5: URL SHORTENER
    # ======================================

    if any(
        lower_domain == shortener
        or lower_domain.endswith("." + shortener)
        for shortener in URL_SHORTENERS
    ):

        add_detection(
            15,
            "URL uses a URL-shortening service, which hides the final destination."
        )

    # ======================================
    # RULE 6: SUSPICIOUS KEYWORDS
    # ======================================

    matched_keywords = [
        keyword
        for keyword in SUSPICIOUS_KEYWORDS
        if keyword in lower_url
    ]

    if matched_keywords:

        add_detection(
            10,
            "URL contains security-sensitive or account-related words: "
            + ", ".join(matched_keywords)
            + "."
        )

    # ======================================
    # RULE 7: EXCESSIVE HYPHENS
    # ======================================

    if not is_ip and lower_domain.count("-") >= 3:

        add_detection(
            10,
            "The hostname contains three or more hyphens."
        )

    # ======================================
    # RULE 8: SUSPICIOUS EXTENSION
    # ======================================

    if (
        not is_ip
        and lower_domain.endswith(SUSPICIOUS_EXTENSIONS)
    ):

        add_detection(
            10,
            "The hostname uses an extension that deserves extra caution."
        )

    # ======================================
    # RULE 9: PUNYCODE
    # ======================================

    if not is_ip and "xn--" in lower_domain:

        add_detection(
            15,
            "The hostname contains Punycode, which can be used in deceptive internationalized domain names."
        )

    # ======================================
    # RULE 10: EXCESSIVE SUBDOMAINS
    # ======================================

    if not is_ip:

        domain_parts = lower_domain.split(".")

        if len(domain_parts) >= 5:

            add_detection(
                10,
                "The hostname contains an unusually high number of subdomain levels."
            )

    # ======================================
    # RULE 11: HTTP PROTOCOL
    # ======================================

    if parsed_url.scheme.lower() == "http":

        add_detection(
            5,
            "URL uses HTTP rather than encrypted HTTPS."
        )

    # ======================================
    # FINAL RISK SCORE
    # ======================================

    risk_score = min(risk_score, 100)

    if risk_score <= 20:

        risk_level = "Low Risk"

    elif risk_score <= 50:

        risk_level = "Medium Risk"

    else:

        risk_level = "High Risk"

    # ======================================
    # RETURN RESULTS
    # ======================================

    return {
        "original_url": url,
        "protocol": parsed_url.scheme.lower(),
        "domain": domain,
        "path": parsed_url.path,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "reasons": reasons,
        "detection_details": detection_details
    }
