import os
import pickle
import sys
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.svm import SVC
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score

if __name__ == "__main__":
    # Configure stdout encoding to prevent console crashes across environments
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except Exception:
        pass

    print("=" * 80)
    print("PHISHGUARD ML ENGINE - MODEL TRAINING TOURNAMENT")
    print("=" * 80)

    # 1. Define paths for the preprocessed data and model output
    current_dir = os.path.dirname(os.path.abspath(__file__))
    data_input_path = os.path.join(current_dir, 'ml_models', 'processed_data.pkl')
    model_output_dir = os.path.join(current_dir, 'ml_models')

    # 2. Load the preprocessed dataset
    print(f"Loading preprocessed dataset from: {data_input_path}")
    if not os.path.exists(data_input_path):
        print("[Error] Preprocessed data file not found! Please run the preprocessing script first.")
        sys.exit(1)

    with open(data_input_path, 'rb') as f_data:
        processed_data = pickle.load(f_data)

    # Extract matrices from processed data
    x_train = processed_data['x_train']
    x_test = processed_data['x_test']
    y_train = processed_data['y_train']
    y_test = processed_data['y_test']

    print("[Success] Preprocessed data components successfully loaded into memory.")
    print(f" -> Training features shape: {x_train.shape}")
    print(f" -> Testing features shape : {x_test.shape}")

    # 3. Initialize the 3 required student-level classifiers
    classifiers = {
        'Logistic Regression': LogisticRegression(max_iter=1000, random_state=42),
        'Random Forest': RandomForestClassifier(n_estimators=100, random_state=42),
        'Support Vector Machine (SVM)': SVC(kernel='linear', probability=True, random_state=42)
    }

    # 4. Train and evaluate each classifier sequentially using basic explicit loops
    print("\nStarting sequential model training and evaluation...")
    print("-" * 80)

    best_accuracy = 0.0
    best_model_name = ""
    best_model_object = None

    for model_name, clf in classifiers.items():
        print(f"\n⚡ Training {model_name}...")
        # Fit model on the training matrices
        clf.fit(x_train, y_train)
        
        # Predict labels on the test matrices
        y_pred = clf.predict(x_test)
        
        # Compute standard evaluation metrics explicitly
        acc = accuracy_score(y_test, y_pred)
        prec = precision_score(y_test, y_pred)
        rec = recall_score(y_test, y_pred)
        f1 = f1_score(y_test, y_pred)
        
        # Output evaluation report
        print(f" -> Performance Report for {model_name}:")
        print(f"    * Accuracy  : {acc:.4f} ({acc * 100:.2f}%)")
        print(f"    * Precision : {prec:.4f}")
        print(f"    * Recall    : {rec:.4f}")
        print(f"    * F1-Score  : {f1:.4f}")
        
        # Track the champion model based on validation accuracy
        if acc > best_accuracy:
            best_accuracy = acc
            best_model_name = model_name
            best_model_object = clf

    print("\n" + "=" * 80)
    print("FINAL MODEL PERFORMANCE SUMMARY")
    print("=" * 80)
    print(f"🏆 Champion Classifier: {best_model_name}")
    print(f"📈 Top Validation Accuracy: {best_accuracy * 100:.2f}%")

    # 5. Serialize and export the champion classifier for Flask application integration
    champion_save_path = os.path.join(model_output_dir, 'phishing_detector_model.pkl')
    with open(champion_save_path, 'wb') as f_model:
        pickle.dump(best_model_object, f_model)
        
    print(f"\n[Success] Exported binary file for {best_model_name} successfully!")
    print(f"          Target destination: {champion_save_path}")
    print("=" * 80)