import os
import pickle
import threading
from utils.feature_extractor import clean_email_text

# =====================================================================
# Shared Thread-Safe Singleton ML Model & Vectorizer Cache
# Ensures phishing_detector_model.pkl (1.16 MB) & tfidf_vectorizer.pkl (182 KB)
# are loaded ONCE per process — critical for AWS EC2 t3.micro (1 GiB RAM).
# =====================================================================

_lock = threading.Lock()
_ml_model = None
_tfidf_vectorizer = None


def get_model_and_vectorizer():
    """
    Load and cache the serialized champion Linear SVM model and TF-IDF vectorizer.
    Thread-safe singleton shared across detection, evaluation, forensics, and API blueprints.
    """
    global _ml_model, _tfidf_vectorizer

    if _ml_model is not None and _tfidf_vectorizer is not None:
        return _ml_model, _tfidf_vectorizer

    with _lock:
        if _ml_model is None or _tfidf_vectorizer is None:
            base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
            model_path = os.path.join(base_dir, 'ml_models', 'phishing_detector_model.pkl')
            vec_path = os.path.join(base_dir, 'ml_models', 'tfidf_vectorizer.pkl')

            if not os.path.exists(model_path) or not os.path.exists(vec_path):
                raise FileNotFoundError(
                    "ML model or TF-IDF vectorizer not found in ml_models/."
                )

            with open(model_path, 'rb') as f_m:
                _ml_model = pickle.load(f_m)
            with open(vec_path, 'rb') as f_v:
                _tfidf_vectorizer = pickle.load(f_v)

    return _ml_model, _tfidf_vectorizer


def predict_text_phishing_probability(raw_body_text):
    """
    Clean raw email text using NLTK pipeline, transform via cached TF-IDF vectorizer,
    and return (phishing_probability: float 0..1, cleaned_tokens: list, feature_nnz: int).
    """
    model, vectorizer = get_model_and_vectorizer()
    tokens = clean_email_text(raw_body_text or "")
    cleaned_str = " ".join(tokens)
    tfidf_features = vectorizer.transform([cleaned_str])

    if hasattr(model, 'predict_proba'):
        phishing_prob = float(model.predict_proba(tfidf_features)[0][1])
    else:
        phishing_prob = 1.0 if int(model.predict(tfidf_features)[0]) == 1 else 0.0

    return phishing_prob, tokens, int(tfidf_features.nnz)
