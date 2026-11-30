"""AI-text estimator (NLP features, optional scikit-learn TF-IDF model). Output is an ESTIMATE, never proof of authorship."""
import re, os, statistics, pickle

AI_WORDS = {"moreover","furthermore","additionally","consequently","nevertheless","nonetheless","thus","hence","utilize","utilizes","utilizing","leverage","leveraging",
 "delve","delves","crucial","pivotal","paramount","comprehensive","robust","seamless","seamlessly","holistic","multifaceted","myriad","plethora","realm","tapestry","landscape",
 "foster","fosters","fostering","underscore","underscores","navigate","navigating","streamline","enhance","enhances","facilitate","facilitates","paradigm","synergy",
 "cutting-edge","game-changer","ever-evolving","testament","endeavor","endeavors","intricate","bolster","empower","empowers","optimal","significant","pertinent"}
AI_PHRASES = ["it is important to note","it is worth noting","plays a crucial role","plays a vital role","in today's","in the realm of","in conclusion","in summary","overall,",
 "a wide range of","a variety of","when it comes to","on the other hand","not only","but also","serves as","stands as","it is essential","as a result,","in order to","due to the fact",
 "with that said","by leveraging","the importance of","has become increasingly","continues to evolve","at the end of the day","a testament to"]
HUMAN_MARK = re.compile(r"\b(i|i'm|i've|i'd|i'll|my|me|we|we're|lol|honestly|kinda|gonna|wanna|yeah|nope|ok|okay|actually|maybe|guess|really|pretty|stuff|thing|things|got)\b", re.I)
CONTRACT = re.compile(r"\b\w+'(s|t|re|ve|ll|d|m)\b", re.I)
MODEL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "instance", "ai_model.pkl")
_model = None
def _load_model():
    global _model
    if _model is None:
        try:
            with open(MODEL_PATH, "rb") as f: _model = pickle.load(f)       # trained locally by train_ai_model.py
        except Exception: _model = False
    return _model

def split_sentences(text):
    parts = re.split(r"(?<=[.!?])\s+|\n+", text.strip())
    return [p.strip() for p in parts if len(p.strip()) > 1]

def _sent_score(s):
    """0..1 = how AI-like one sentence looks (heuristic)."""
    w = re.findall(r"[A-Za-z']+", s); n = len(w); low = s.lower()
    if n == 0: return 0.5, []
    why = []; sc = 0.45
    hits = [x for x in w if x.lower() in AI_WORDS]; ph = [p for p in AI_PHRASES if p in low]
    if hits: sc += min(0.30, 0.12 * len(hits)); why.append("formal/AI-typical words: " + ", ".join(sorted(set(h.lower() for h in hits))[:4]))
    if ph: sc += min(0.25, 0.12 * len(ph)); why.append("stock phrase: " + ph[0])
    if 17 <= n <= 32: sc += 0.06
    elif n <= 6: sc -= 0.18; why.append("very short sentence (human-like)")
    elif n > 45: sc -= 0.05
    if CONTRACT.search(s): sc -= 0.14; why.append("uses contractions")
    if HUMAN_MARK.search(s): sc -= 0.12; why.append("personal/informal wording")
    if re.search(r"[!?]|\.\.\.", s): sc -= 0.10
    if "—" in s or " – " in s: sc += 0.05
    if re.search(r"\bi\b", s): sc -= 0.10                                  # lowercase "i" = casual typing
    avg = sum(len(x) for x in w) / n
    if avg > 5.6: sc += 0.08
    elif avg < 4.2: sc -= 0.06
    return max(0.02, min(0.98, sc)), why

def analyze(text):
    text = (text or "").strip()[:6000]
    sents = split_sentences(text)
    if len(re.findall(r"\w+", text)) < 15 or not sents: return None
    model = _load_model(); rows = []
    for s in sents:
        h, why = _sent_score(s)
        if model:
            try: h = 0.5 * h + 0.5 * float(model.predict_proba([s])[0][1])
            except Exception: pass
        rows.append([s, h, why])
    lens = [len(re.findall(r"\w+", r[0])) for r in rows]
    base = sum(r[1] for r in rows) / len(rows)
    burst = (statistics.pstdev(lens) / (statistics.mean(lens) or 1)) if len(lens) > 2 else 0.5
    words = [x.lower() for x in re.findall(r"[A-Za-z']+", text)]
    ttr = len(set(words)) / max(1, len(words))
    adj = 0
    if len(lens) > 2:
        adj += 0.08 if burst < 0.30 else (-0.08 if burst > 0.65 else 0)       # uniform sentence length = AI-like
    if len(words) > 120: adj += 0.04 if ttr < 0.5 else 0
    ai = max(0.03, min(0.97, base + adj))
    out = []
    for s, h, why in rows:
        p = max(0.01, min(0.99, h + adj / 2))
        out.append(dict(text=s, ai=round(p * 100), level="red" if p >= 0.62 else "yellow" if p >= 0.45 else "green", why=why))
    return dict(ai=round(ai * 100), human=100 - round(ai * 100), sentences=out, words=len(words), burstiness=round(burst, 2), ttr=round(ttr, 2),
                verdict="Likely AI-generated" if ai >= 0.62 else "Mixed / uncertain" if ai >= 0.45 else "Likely human-written",
                note="Estimate only. Not proof of who wrote the text.")
