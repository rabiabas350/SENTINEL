"""Optional: train a TF-IDF + Logistic Regression model on YOUR labelled data.
Usage:  python train_ai_model.py data.csv        (CSV columns: text,label   label: 1 = AI-generated, 0 = human)
The model is saved to instance/ai_model.pkl and is blended with the rule-based scorer automatically."""
import sys, csv, os, pickle
from sklearn.pipeline import make_pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from ai_text import MODEL_PATH, split_sentences
rows = list(csv.DictReader(open(sys.argv[1], encoding="utf-8-sig")))
X, y = [], []
for r in rows:
    for s in split_sentences(r["text"]):
        if len(s.split()) >= 5: X.append(s); y.append(int(r["label"]))
Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
m = make_pipeline(TfidfVectorizer(ngram_range=(1, 2), min_df=2, sublinear_tf=True), LogisticRegression(max_iter=1000, class_weight="balanced"))
m.fit(Xtr, ytr); print("Held-out accuracy: %.3f on %d sentences" % (m.score(Xte, yte), len(yte)))
os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True); pickle.dump(m, open(MODEL_PATH, "wb")); print("Saved", MODEL_PATH)
