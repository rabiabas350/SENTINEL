import re, ipaddress
from urllib.parse import urlparse
SHORT = {"bit.ly","tinyurl.com","t.co","goo.gl","is.gd","ow.ly","cutt.ly","rb.gy","shorturl.at"}
BRANDS = ["paypal","google","microsoft","apple","amazon","facebook","netflix","bank","instagram","whatsapp"]
BAD_TLD = {"zip","xyz","top","tk","ml","ga","cf","gq","click","work","support"}
def lookalike(host):
    h = host.lower().replace("0","o").replace("1","l").replace("3","e").replace("5","s").replace("rn","m")
    for b in BRANDS:
        root = ".".join(host.lower().split(".")[-2:])
        if (b in h) and root.split(".")[0] != b: return b
    return None
def analyze(url):
    """Rule-based scoring. Never fetches/opens the URL. HTTPS never lowers the score to 'safe' by itself."""
    score, why = 0, []
    u = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", u): u = "http://" + u; why.append("No scheme given; assumed http")
    p = urlparse(u); host = (p.hostname or "").lower()
    if p.scheme not in ("http","https"): score += 60; why.append("Non-web scheme: " + p.scheme)
    if p.scheme == "http": score += 20; why.append("Not encrypted (HTTP)")
    else: why.append("Uses HTTPS (this alone does NOT prove the site is safe)")
    try: ipaddress.ip_address(host); score += 35; why.append("IP address instead of domain")
    except ValueError: pass
    if host in SHORT: score += 25; why.append("URL shortener hides the real destination")
    if host.startswith("xn--") or "xn--" in host: score += 30; why.append("Punycode/homograph domain")
    if host.count(".") >= 4: score += 15; why.append("Many subdomains")
    if "@" in u: score += 30; why.append("'@' in URL can disguise the real host")
    if "-" in host and host.count("-") >= 3: score += 10; why.append("Many hyphens in domain")
    if host.split(".")[-1] in BAD_TLD: score += 15; why.append("High-abuse TLD")
    b = lookalike(host)
    if b: score += 40; why.append("Possible lookalike of brand '%s'" % b)
    if len(u) > 120: score += 10; why.append("Very long URL")
    if re.search(r"(redirect|url|next|goto)=https?", u, re.I): score += 20; why.append("Redirect parameter to another site")
    if re.search(r"(login|verify|update|secure|account|password)", p.path, re.I): score += 10; why.append("Sensitive keywords in path")
    score = min(score, 100)
    verdict = "safe" if score < 20 else "suspicious" if score < 50 else "phishing"
    if verdict == "safe": why.append("No rule matched; still verify the source (rule-based check only)")
    return host, score, verdict, why
