import os
import pickle
import sys
import numpy as np
from scipy.sparse import vstack
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.svm import SVC
from sklearn.model_selection import StratifiedKFold
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score

# Try to import matplotlib for visual plotting (optional thesis helper)
try:
    import matplotlib.pyplot as plt
    HAS_MATPLOTLIB = True
except ImportError:
    HAS_MATPLOTLIB = False

# =====================================================================
# Rigorous 5-Fold Stratified Cross-Validation Engine
# Purpose: Reconstruct full dataset, perform 5-Fold Stratified 
#          Cross-Validation, compute averages, and generate evaluation plots.
# =====================================================================

def run_kfold_validation():
    model_dir = "ml_models"
    data_path = os.path.join(model_dir, "processed_data.pkl")

    print("=" * 80)
    print("PHISHGUARD RIGOROUS 5-FOLD CROSS-VALIDATION SUITE")
    print("=" * 80)

    # 1. Load the preprocessed dataset components
    print(f"Loading preprocessed features from: {data_path}")
    if not os.path.exists(data_path):
        print("[Error] Preprocessed data not found. Please run preprocess_data.py first.")
        return

    try:
        with open(data_path, "rb") as f_data:
            processed_dataset = pickle.load(f_data)
    except Exception as e:
        print(f"[Error] Failed to load data: {e}")
        return

    x_train = processed_dataset["x_train"]
    x_test = processed_dataset["x_test"]
    y_train = processed_dataset["y_train"]
    y_test = processed_dataset["y_test"]

    # 2. Reconstruct the full dataset using standard SciPy sparse vertical stacking
    print("Reconstructing full dataset from train/test splits for cross-validation...")
    X = vstack([x_train, x_test])
    
    # Ensure y is reconstructed as a single numpy array
    y_train_arr = np.array(y_train)
    y_test_arr = np.array(y_test)
    y = np.concatenate([y_train_arr, y_test_arr])

    total_samples = X.shape[0]
    total_features = X.shape[1]
    print(f" -> Reconstructed dataset size: {total_samples} samples")
    print(f" -> Feature dimensions: {total_features} dimensions (TF-IDF keys)")

    # 3. Setup Stratified 5-Fold Cross-Validation splits
    # Stratified split ensures equal category distribution in each fold (Highly valued in thesis)
    n_splits = 5
    skf = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=42)

    # 4. Initialize classifiers
    classifiers = {
        'Logistic Regression': LogisticRegression(max_iter=1000, random_state=42),
        'Random Forest': RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1),
        'Support Vector Machine (SVM)': SVC(kernel='linear', probability=True, random_state=42)
    }

    # Dictionary to log results of each model
    results_summary = {}

    print(f"\nStarting rigorous {n_splits}-Fold Stratified Cross-Validation...")
    print("-" * 80)

    # 5. Perform cross-validation manually using explicit loops (easy to explain to examiners)
    for model_name, clf in classifiers.items():
        print(f"\n⚡ Performing 5-Fold CV for: {model_name}...")
        
        fold_accuracies = []
        fold_precisions = []
        fold_recalls = []
        fold_f1_scores = []

        fold_index = 1
        for train_idx, test_idx in skf.split(X, y):
            # Split data for the current fold
            X_fold_train = X[train_idx]
            y_fold_train = y[train_idx]
            X_fold_test = X[test_idx]
            y_fold_test = y[test_idx]

            # Fit model on the fold training set
            clf.fit(X_fold_train, y_fold_train)

            # Predict labels on the fold test set
            y_fold_pred = clf.predict(X_fold_test)

            # Compute fold metrics
            acc = accuracy_score(y_fold_test, y_fold_pred)
            prec = precision_score(y_fold_test, y_fold_pred)
            rec = recall_score(y_fold_test, y_fold_pred)
            f1 = f1_score(y_fold_test, y_fold_pred)

            print(f"   -> Fold {fold_index} - Accuracy: {acc * 100:.2f}% | F1-Score: {f1:.4f}")

            fold_accuracies.append(acc)
            fold_precisions.append(prec)
            fold_recalls.append(rec)
            fold_f1_scores.append(f1)

            fold_index = fold_index + 1

        # Calculate means and standard deviations (high-scoring research logging)
        mean_acc = np.mean(fold_accuracies)
        mean_prec = np.mean(fold_precisions)
        mean_rec = np.mean(fold_recalls)
        mean_f1 = np.mean(fold_f1_scores)
        std_acc = np.std(fold_accuracies)

        results_summary[model_name] = {
            "accuracy": mean_acc,
            "precision": mean_prec,
            "recall": mean_rec,
            "f1_score": mean_f1,
            "std_acc": std_acc
        }

        print(f" >> Finished {model_name}!")
        print(f"    Average Accuracy : {mean_acc * 100:.2f}% (Std Dev: ±{std_acc * 100:.2f}%)")
        print(f"    Average F1-Score : {mean_f1:.4f}")

    # 6. Display consolidated academic comparison table
    print("\n" + "=" * 80)
    print("CONSOLIDATED 5-FOLD STRATIFIED CROSS-VALIDATION SUMMARY TABLE")
    print("=" * 80)
    print(f"{'Model Name':<30} | {'Mean Accuracy':<15} | {'Std Dev':<10} | {'Mean F1-Score':<13}")
    print("-" * 80)
    for model_name, metrics in results_summary.items():
        print(f"{model_name:<30} | {metrics['accuracy'] * 100:<13.2f}% | ±{metrics['std_acc'] * 100:<8.2f}% | {metrics['f1_score']:<13.4f}")
    print("=" * 80)

    # 7. Generate Thesis Comparative Chart (MATPLOTLIB)
    if HAS_MATPLOTLIB:
        print("\nMatplotlib detected! Generating comparative bar chart...")
        
        # Prepare plot data
        model_labels = []
        accuracy_scores = []
        f1_scores = []
        
        for name, metrics in results_summary.items():
            model_labels.append(name)
            accuracy_scores.append(metrics['accuracy'] * 100)
            f1_scores.append(metrics['f1_score'])

        # Set up coordinates
        x_indices = np.arange(len(model_labels))
        width = 0.35

        fig, ax1 = plt.subplots(figsize=(10, 6))

        # Plot Accuracy bars on left y-axis
        color_acc = '#1f77b4'
        ax1.set_xlabel('Machine Learning Models', fontweight='bold', labelpad=12)
        ax1.set_ylabel('Mean Validation Accuracy (%)', color=color_acc, fontweight='bold')
        bars_acc = ax1.bar(x_indices - width/2, accuracy_scores, width, label='Mean Accuracy (%)', color=color_acc, alpha=0.85)
        ax1.tick_params(axis='y', labelcolor=color_acc)
        ax1.set_ylim(min(accuracy_scores) - 1.0, 100)

        # Plot F1-Score bars on right y-axis
        ax2 = ax1.twinx()
        color_f1 = '#ff7f0e'
        ax2.set_ylabel('Mean F1-Score', color=color_f1, fontweight='bold')
        bars_f1 = ax2.bar(x_indices + width/2, f1_scores, width, label='Mean F1-Score', color=color_f1, alpha=0.85)
        ax2.tick_params(axis='y', labelcolor=color_f1)
        ax2.set_ylim(min(f1_scores) - 0.02, 1.01)

        plt.title('Rigorous 5-Fold Stratified Cross-Validation Comparison', fontsize=14, fontweight='bold', pad=15)
        ax1.set_xticks(x_indices)
        ax1.set_xticklabels(model_labels, fontweight='bold')

        # Add data labels on top of bars
        for bar in bars_acc:
            height = bar.get_height()
            ax1.annotate(f'{height:.2f}%',
                        xy=(bar.get_x() + bar.get_width() / 2, height),
                        xytext=(0, 3),  # 3 points vertical offset
                        textcoords="offset points",
                        ha='center', va='bottom', fontsize=9, fontweight='bold')

        for bar in bars_f1:
            height = bar.get_height()
            ax2.annotate(f'{height:.4f}',
                        xy=(bar.get_x() + bar.get_width() / 2, height),
                        xytext=(0, 3),
                        textcoords="offset points",
                        ha='center', va='bottom', fontsize=9, fontweight='bold')

        fig.tight_layout()
        
        # Save output image
        chart_save_path = os.path.join(model_dir, "kfold_comparison.png")
        plt.savefig(chart_save_path, dpi=300)
        plt.close()
        print(f"[Success] Exported comparative chart PNG successfully!")
        print(f"          Target destination: {chart_save_path}")
    else:
        print("\n[Note] Matplotlib not installed. Standard output tables generated above are sufficient.")
        print("       To generate beautiful bar charts, install matplotlib by running: pip install matplotlib")

    print("\n" + "=" * 80)
    print("PHISHGUARD ACADEMIC K-FOLD VALIDATION ENGINE COMPLETED!")
    print("=" * 80)

if __name__ == "__main__":
    run_kfold_validation()
