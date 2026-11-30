"""Rule-based text humanizer: simpler words, natural connectors, contractions, shorter sentences. Deterministic per input."""
import re, random, difflib, hashlib

SWAP = [  # (regex, [choices])  applied case-preserving
 (r"\bmoreover\b", ["also", "plus"]), (r"\bfurthermore\b", ["also", "on top of that"]), (r"\badditionally\b", ["also", "and"]),
 (r"\bconsequently\b", ["so", "because of this"]), (r"\bnevertheless\b|\bnonetheless\b", ["still", "even so"]), (r"\bthus\b|\bhence\b", ["so"]),
 (r"\butili[sz]e[sd]?\b|\butili[sz]ing\b", ["use"]), (r"\bleverag(e|es|ing)\b", ["use"]), (r"\bdelv(e|es|ing) into\b", ["look into"]),
 (r"\bcrucial\b|\bpivotal\b|\bparamount\b", ["important", "key"]), (r"\bcomprehensive\b", ["complete", "full"]), (r"\brobust\b", ["strong"]),
 (r"\bseamless(ly)?\b", ["smooth"]), (r"\bmultifaceted\b", ["complex"]), (r"\bmyriad of\b|\bplethora of\b", ["many"]), (r"\bfoster(s|ing)?\b", ["build"]),
 (r"\bfacilitat(e|es|ing)\b", ["help with"]), (r"\bstreamlin(e|es|ing)\b", ["simplify"]), (r"\bendeavou?rs?\b", ["efforts"]), (r"\bin order to\b", ["to"]),
 (r"\bdue to the fact that\b", ["because"]), (r"\bit is important to note that\b|\bit is worth noting that\b", ["note that", "keep in mind that"]),
 (r"\bplays an? (crucial|vital|important|key) role in\b", ["matters for", "is a big part of"]), (r"\bin today's (digital )?(world|age|landscape)\b", ["today", "these days"]),
 (r"\bin conclusion,?\b|\bin summary,?\b", ["Overall,", "To sum up,"]), (r"\ba wide range of\b|\ba variety of\b", ["many", "different"]),
 (r"\bwhen it comes to\b", ["for", "with"]), (r"\bever-evolving\b", ["changing"]), (r"\bcutting-edge\b", ["modern"]), (r"\bsignificantly\b", ["a lot"]),
 (r"\bnumerous\b", ["many"]), (r"\bassist(s|ing)?\b", ["help"]), (r"\bobtain\b", ["get"]), (r"\bpurchase\b", ["buy"]), (r"\bcommence\b", ["start"]),
 (r"\bin addition,?\b", ["Also,"]), (r"\bas a result,?\b", ["So,"]), (r"\bhowever,\b", ["But"]),
]
CONTR = [(r"\bdo not\b", "don't"), (r"\bdoes not\b", "doesn't"), (r"\bdid not\b", "didn't"), (r"\bcannot\b", "can't"), (r"\bcan not\b", "can't"), (r"\bwill not\b", "won't"),
 (r"\bis not\b", "isn't"), (r"\bare not\b", "aren't"), (r"\bwas not\b", "wasn't"), (r"\bit is\b", "it's"), (r"\bthat is\b", "that's"), (r"\bthere is\b", "there's"),
 (r"\bwe are\b", "we're"), (r"\bthey are\b", "they're"), (r"\byou are\b", "you're"), (r"\bI am\b", "I'm"), (r"\bwould not\b", "wouldn't"), (r"\bshould not\b", "shouldn't"),
 (r"\bhave not\b", "haven't"), (r"\blet us\b", "let's")]

def _case(src, rep):
    if src[:1].isupper(): return rep[:1].upper() + rep[1:]
    return rep
def _sub(text, pat, choices, rng):
    return re.sub(pat, lambda m: _case(m.group(0), rng.choice(choices)), text, flags=re.I)

def humanize(text, strength="standard"):
    """strength: light | standard | strong. Returns (new_text, change_count)."""
    rng = random.Random(int(hashlib.sha256(text.encode()).hexdigest()[:8], 16)); t = text; before = t
    for pat, ch in SWAP: t = _sub(t, pat, ch, rng)
    if strength in ("standard", "strong"):
        for pat, rep in CONTR: t = re.sub(pat, lambda m, r=rep: _case(m.group(0), r), t, flags=re.I)
        t = re.sub(r"\s*—\s*|\s+–\s+", ", ", t)
        t = re.sub(r"(?<=[a-z]),\s*(and|but|so)\s+(?=\w)", lambda m: ". " + m.group(1).capitalize() + " ", t) if strength == "strong" else t
    if strength == "strong":
        out = []
        for s in re.split(r"(?<=[.!?])\s+", t):                                    # break very long sentences at a comma
            if len(s.split()) > 28 and "," in s:
                i = s.find(",", len(s) // 3)
                if i > 0 and i < len(s) - 12: s = s[:i] + "." + " " + s[i + 1:].strip()[:1].upper() + s[i + 1:].strip()[1:]
            out.append(s)
        t = " ".join(out)
    t = re.sub(r"[ \t]{2,}", " ", t); t = re.sub(r"\s+([,.!?;:])", r"\1", t)
    t = re.sub(r"(^|[.!?]\s+)([a-z])", lambda m: m.group(1) + m.group(2).upper(), t)   # re-capitalise sentence starts
    t = re.sub(r"\.\.(?!\.)", ".", t).strip()
    changes = sum(1 for a, b in zip(before.split(), t.split()) if a != b) + abs(len(before.split()) - len(t.split()))
    return t, changes

def humanize_part(text, start, end, strength):
    """Rewrite only text[start:end] (user's selection); returns (full_new_text, changes)."""
    if 0 <= start < end <= len(text) and end - start >= 10:
        mid, n = humanize(text[start:end], strength); return text[:start] + mid + text[end:], n
    return humanize(text, strength)

def diff_ops(a, b):
    """Word-level diff -> list of (kind, text) with kind in eq/del/ins, for coloured rendering."""
    x, y = re.findall(r"\S+|\s+", a), re.findall(r"\S+|\s+", b); ops = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, x, y, autojunk=False).get_opcodes():
        if tag == "equal": ops.append(("eq", "".join(x[i1:i2])))
        else:
            if i2 > i1: ops.append(("del", "".join(x[i1:i2])))
            if j2 > j1: ops.append(("ins", "".join(y[j1:j2])))
    return ops
