import os
import pandas as pd
import pickle
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import train_test_split

from utils.feature_extractor import clean_email_text

# =====================================================================
# Preprocessing and TF-IDF Generation Script (Shared Component)
# Purpose: Clean raw email text, extract TF-IDF matrices, split sets,
#          and serialize data objects for model training.
# =====================================================================

def run_preprocessing():
    # File paths for dataset and saved models
    dataset_path = "datasets/FYP dataset.csv"
    model_dir = "ml_models"
    
    if not os.path.exists(model_dir):
        os.makedirs(model_dir)

    print("=" * 80)
    print("PHISHGUARD PREPROCESSING & FEATURE ENCODING SYSTEM")
    print("=" * 80)

    print(f"Loading raw dataset from: {dataset_path}")
    try:
        # Load raw dataset into pandas dataframe
        data_frame = pd.read_csv(dataset_path)
    except FileNotFoundError:
        print(f"[Error] Dataset file not found at: {dataset_path}")
        return
    except Exception as e:
        print(f"[Error] Failed to load dataset: {e}")
        return

    # Academic Improvement: Drop rows with missing 'body' or 'label' to prevent NaN errors
    initial_rows = len(data_frame)
    data_frame = data_frame.dropna(subset=['body', 'label'])
    cleaned_rows = len(data_frame)
    
    if initial_rows != cleaned_rows:
        print(f"[Info] Dropped {initial_rows - cleaned_rows} rows containing null/NaN values.")

    # Force cast label to integer
    data_frame['label'] = data_frame['label'].astype(int)

    # Academic Detail: Print dataset distribution summaries for final thesis analysis
    print("\n--- Dataset Distribution Summary ---")
    label_counts = data_frame['label'].value_counts()
    for category, count in label_counts.items():
        label_name = "Phishing (1)" if category == 1 else "Legitimate (0)"
        print(f" * {label_name}: {count} samples")
    print("------------------------------------")

    email_bodies = list(data_frame['body'])
    labels = list(data_frame['label'])

    # ---------------------------------------------------------------
    # Step 1: Split RAW TEXT into 80% training and 20% testing first.
    # This ensures TF-IDF vocabulary is built ONLY from training data,
    # preventing data leakage from the test set into the feature space.
    # ---------------------------------------------------------------
    print("\nSplitting raw dataset into 80% training and 20% testing sets (before TF-IDF)...")
    train_texts, test_texts, y_train, y_test = train_test_split(
        email_bodies,
        labels,
        test_size=0.2,
        random_state=42
    )
    print(f" -> Training set size: {len(train_texts)} samples")
    print(f" -> Testing set size : {len(test_texts)} samples")

    # ---------------------------------------------------------------
    # Step 2: Clean training texts only (then clean test texts separately)
    # ---------------------------------------------------------------
    print(f"\nCleaning training email texts ({len(train_texts)} rows)... Please wait (This may take a minute)...")
    cleaned_train_list = []
    row_index = 0
    for raw_text in train_texts:
        word_tokens = clean_email_text(raw_text)
        clean_text_string = " ".join(word_tokens)
        cleaned_train_list.append(clean_text_string)
        row_index = row_index + 1
        if row_index % 5000 == 0:
            print(f" -> Processed {row_index} / {len(train_texts)} training emails...")

    print(f"\nCleaning testing email texts ({len(test_texts)} rows)...")
    cleaned_test_list = []
    row_index = 0
    for raw_text in test_texts:
        word_tokens = clean_email_text(raw_text)
        clean_text_string = " ".join(word_tokens)
        cleaned_test_list.append(clean_text_string)
        row_index = row_index + 1
        if row_index % 2000 == 0:
            print(f" -> Processed {row_index} / {len(test_texts)} testing emails...")

    print("All email texts successfully preprocessed!")

    # ---------------------------------------------------------------
    # Step 3: Fit TF-IDF ONLY on training data, then transform both.
    # The test set is NEVER used to build the vocabulary or IDF weights.
    # This is the methodologically correct approach to avoid data leakage.
    # ---------------------------------------------------------------
    print("\nFitting TF-IDF Vectorizer on TRAINING data only (Max Vocabulary Size = 5000)...")
    vectorizer = TfidfVectorizer(max_features=5000)
    x_train = vectorizer.fit_transform(cleaned_train_list)   # fit + transform on train
    x_test  = vectorizer.transform(cleaned_test_list)        # transform only on test

    print(f" -> Training TF-IDF matrix shape: {x_train.shape}")
    print(f" -> Testing  TF-IDF matrix shape: {x_test.shape}")

    # Save the fitted vectorizer for live prediction in the Flask web app
    vectorizer_save_path = os.path.join(model_dir, "tfidf_vectorizer.pkl")
    print(f"\nSaving TF-IDF Vectorizer (fitted on training data) to: {vectorizer_save_path}")
    with open(vectorizer_save_path, "wb") as f_vec:
        pickle.dump(vectorizer, f_vec)

    print(f" -> Training set size: {x_train.shape[0]} samples")
    print(f" -> Testing  set size: {x_test.shape[0]} samples")

    # Package split matrices into a single serializable dictionary
    processed_dataset = {
        "x_train": x_train,
        "x_test": x_test,
        "y_train": y_train,
        "y_test": y_test
    }

    # Save training/testing subsets as a serialized .pkl file
    data_save_path = os.path.join(model_dir, "processed_data.pkl")
    print(f"Saving processed datasets to: {data_save_path}")
    with open(data_save_path, "wb") as f_data:
        pickle.dump(processed_dataset, f_data)
        
    print("\nPreprocessed features saved successfully!")
    print("=" * 80)

if __name__ == "__main__":
    run_preprocessing()
