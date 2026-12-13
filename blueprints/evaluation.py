"""
Model Evaluation & Performance Matrix Controller
Blueprints Routing Controller

System Verification Scope:
- Multi-Classifier Evaluation (Linear SVM, Logistic Regression, Random Forest)
- Error Classification Matrix (Confusion Matrix, Type I & Type II Errors)
- Stratified 5-Fold Cross Validation
- Multi-Perspective Hybrid Risk Scoring Framework
"""

import os
import time
import pickle
from functools import wraps
from flask import Blueprint, render_template, request, jsonify, session, send_file, current_app, redirect, url_for, flash

evaluation_bp = Blueprint('evaluation', __name__, url_prefix='/evaluation')


def login_required(f):
    """
    Decorator to ensure route is only accessible to authenticated users.
    Redirects unauthenticated visitors to login.
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get('is_authenticated') or not session.get('user_id'):
            flash('Please log in to access the system evaluation matrix.', 'warning')
            return redirect(url_for('auth.login'))
        return f(*args, **kwargs)
    return decorated_function

# Verified experimental benchmark data from model training logs
EVALUATION_METRICS = {
    "dataset": {
        "source": "Enron & SpamAssassin Consolidated Corpus (Kaggle)",
        "total_samples": 38945,
        "train_samples": 31156,
        "test_samples": 7789,
        "train_percentage": 80,
        "test_percentage": 20,
        "feature_dimensions": 5000,
        "vectorizer": "TF-IDF (Sublinear Term Frequency, Fitted on Train Partition Only)"
    },
    "models": [
        {
            "name": "Support Vector Machine (Linear Kernel)",
            "short_name": "Linear SVM",
            "is_champion": True,
            "accuracy": 99.35,
            "precision": 99.30,
            "recall": 99.55,
            "f1_score": 99.42,
            "cv_mean_acc": 99.32,
            "cv_std": 0.08,
            "avg_latency_ms": 3.4,
            "badge": "Selected (Optimal F1)"
        },
        {
            "name": "Logistic Regression (L2 Regularized)",
            "short_name": "Logistic Regression",
            "is_champion": False,
            "accuracy": 99.19,
            "precision": 99.07,
            "recall": 99.50,
            "f1_score": 99.29,
            "cv_mean_acc": 99.17,
            "cv_std": 0.09,
            "avg_latency_ms": 1.2,
            "badge": "Baseline Linear"
        },
        {
            "name": "Random Forest (n_estimators=100)",
            "short_name": "Random Forest",
            "is_champion": False,
            "accuracy": 99.14,
            "precision": 99.23,
            "recall": 99.25,
            "f1_score": 99.24,
            "cv_mean_acc": 99.12,
            "cv_std": 0.11,
            "avg_latency_ms": 18.6,
            "badge": "Ensemble Tree"
        }
    ],
    "confusion_matrix": {
        "model": "Support Vector Machine (Test Split N = 7,789)",
        "tn": 3350,
        "fp": 31,
        "fn": 20,
        "tp": 4388,
        "total": 7789,
        "fp_rate": 0.40,
        "fn_rate": 0.26
    },
    "hybrid_weights": [
        {
            "component": "NLP Machine Learning Inference (SVM Probability)",
            "weight": 60,
            "description": "TF-IDF vectorized semantic representation evaluated by the champion SVM hyperplane."
        },
        {
            "component": "Structural URL Heuristic Indicators (7 Signals)",
            "weight": 20,
            "description": "IP addresses in links, @ symbols, excessive subdomains, brand spoofing keywords."
        },
        {
            "component": "Email Header & Urgency Flags (3 Signals)",
            "weight": 20,
            "description": "Reply-To mismatch, free domain spoofing, psychological urgency cues."
        }
    ]
}


@evaluation_bp.route('/', methods=['GET'])
@login_required
def index():
    """
    Render the comprehensive System Evaluation Matrix dashboard.
    Accessible to all authenticated users (Staff, Admin, Customer).
    """
    user_name = session.get('username', 'Security Analyst')
    user_role = session.get('role', 'customer')

    return render_template(
        'evaluation/evaluation.html',
        metrics=EVALUATION_METRICS,
        user_name=user_name,
        user_role=user_role
    )


@evaluation_bp.route('/kfold_image')
@login_required
def get_kfold_image():
    """
    Serve the academic 5-fold cross-validation comparison chart.
    """
    image_path = os.path.join(current_app.root_path, 'static', 'images', 'kfold_comparison.png')
    if not os.path.exists(image_path):
        image_path = os.path.join(current_app.root_path, 'ml_models', 'kfold_comparison.png')
    
    if os.path.exists(image_path):
        return send_file(image_path, mimetype='image/png')
    return "Image not found", 404


@evaluation_bp.route('/api/test_inference', methods=['POST'])
@login_required
def test_inference():
    """
    Interactive Live Classifier Inference Sandbox.
    Allows examiners to input custom email text, measures inference latency,
    and returns probability breakdown.
    """
    data = request.get_json(silent=True) or {}
    sample_text = (data.get('email_text') or '').strip()

    if not sample_text:
        return jsonify({
            'success': False,
            'message': 'Please provide email text for inference evaluation.'
        }), 400

    start_time = time.perf_counter()

    try:
        # Reuse thread-safe singleton model & vectorizer cache (AWS t3.micro safe)
        from utils.model_loader import get_model_and_vectorizer
        model, vectorizer = get_model_and_vectorizer()

        # Vectorize
        x_vec = vectorizer.transform([sample_text])

        # Inference
        if hasattr(model, 'predict_proba'):
            probs = model.predict_proba(x_vec)[0]
            phishing_prob = float(probs[1])
            legit_prob = float(probs[0])
        elif hasattr(model, 'decision_function'):
            dec = model.decision_function(x_vec)[0]
            import numpy as np
            phishing_prob = float(1.0 / (1.0 + np.exp(-dec)))
            legit_prob = 1.0 - phishing_prob
        else:
            pred = model.predict(x_vec)[0]
            phishing_prob = 1.0 if pred == 1 else 0.0
            legit_prob = 1.0 - phishing_prob

        elapsed_ms = (time.perf_counter() - start_time) * 1000.0

        is_phishing = phishing_prob >= 0.50
        classification = "PHISHING DETECTED" if is_phishing else "LEGITIMATE EMAIL"

        return jsonify({
            'success': True,
            'classification': classification,
            'is_phishing': is_phishing,
            'phishing_probability': round(phishing_prob * 100, 2),
            'legitimate_probability': round(legit_prob * 100, 2),
            'latency_ms': round(elapsed_ms, 2),
            'model_used': 'Support Vector Machine (Linear Kernel)',
            'feature_count': x_vec.nnz
        })

    except Exception as e:
        return jsonify({
            'success': False,
            'message': f'Inference error: {str(e)}'
        }), 500
