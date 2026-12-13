import re
import string
from datetime import datetime

# =============================================
# Data Cleaning & Preprocessing Utilities
# =============================================

# Import NLTK libraries
import nltk

# Automatically download NLTK resource packages (using try-except checks)
try:
    nltk.data.find('tokenizers/punkt')
except LookupError:
    try:
        nltk.download('punkt', quiet=True)
    except Exception:
        pass

try:
    nltk.data.find('corpora/stopwords')
except LookupError:
    try:
        nltk.download('stopwords', quiet=True)
    except Exception:
        pass

# Import specific NLTK tokenization and stopword tools
try:
    from nltk.tokenize import word_tokenize
    from nltk.corpus import stopwords
except ImportError:
    # If import fails, provide a fallback basic split tokenization
    def word_tokenize(text):
        return text.split()
    stopwords = None


def clean_email_text(raw_text):
    """
    Clean raw email text, perform tokenization and stopword filtering.
    Parameters: raw_text (str) - The raw email body text
    Returns: list of tokens (list of str) - Cleaned word list
    """
    # If input is empty, return empty list
    if raw_text is None:
        return []

    # Make sure the input is string type
    if not isinstance(raw_text, str):
        raw_text = str(raw_text)

    # 1. Remove HTML tag noise using regular expressions (e.g., <p>, <br>, <a>)
    html_tag_pattern = re.compile('<.*?>')
    text_no_html = re.sub(html_tag_pattern, ' ', raw_text)

    # 2. Convert all letters to lowercase
    text_lower = text_no_html.lower()

    # 3. Filter punctuation, keeping only letters, numbers, and spaces
    # Strict rule: Use explicit for loops, no list comprehensions or lambdas
    cleaned_chars = []
    for char in text_lower:
        # Check if character is alphanumeric or whitespace
        if char.isalnum() or char.isspace():
            cleaned_chars.append(char)
        else:
            # Replace punctuation with space to avoid word sticking
            cleaned_chars.append(' ')

    # Join character list back into a single string
    cleaned_text = ''.join(cleaned_chars)

    # 4. Tokenize using NLTK word_tokenize
    try:
        tokens = word_tokenize(cleaned_text)
    except Exception:
        # Fallback to basic space split if tokenization fails
        tokens = cleaned_text.split()

    # 5. Filter out English stopwords
    # Fetch official NLTK stopwords set first
    try:
        stop_words_set = set(stopwords.words('english'))
    except Exception:
        # Fallback list of common English stopwords if NLTK load fails
        stop_words_set = set([
            'i', 'me', 'my', 'myself', 'we', 'our', 'ours', 'ourselves', 'you', "you're", 
            "you've", "you'll", "you'd", 'your', 'yours', 'yourself', 'yourselves', 'he', 
            'him', 'his', 'himself', 'she', "she's", 'her', 'hers', 'herself', 'it', 
            "it's", 'its', 'itself', 'they', 'them', 'their', 'theirs', 'themselves', 
            'what', 'which', 'who', 'whom', 'this', 'that', "that'll", 'these', 'those', 
            'am', 'is', 'are', 'was', 'were', 'be', 'been', 'being', 'have', 'has', 
            'had', 'having', 'do', 'does', 'did', 'doing', 'a', 'an', 'the', 'and', 
            'but', 'if', 'or', 'because', 'as', 'until', 'while', 'of', 'at', 'by', 
            'for', 'with', 'about', 'against', 'between', 'into', 'through', 'during', 
            'before', 'after', 'above', 'below', 'to', 'from', 'up', 'down', 'in', 
            'out', 'on', 'off', 'over', 'under', 'again', 'further', 'then', 'once', 
            'here', 'there', 'when', 'where', 'why', 'how', 'all', 'any', 'both', 
            'each', 'few', 'more', 'most', 'other', 'some', 'such', 'no', 'nor', 
            'not', 'only', 'own', 'same', 'so', 'than', 'too', 'very', 's', 't', 
            'can', 'will', 'just', 'don', "don't", 'should', "should've", 'now', 
            'd', 'll', 'm', 'o', 're', 've', 'y', 'ain', 'aren', "aren't", 'couldn', 
            "couldn't", 'didn', "didn't", 'doesn', "doesn't", 'hadn', "hadn't", 
            'hasn', "hasn't", 'haven', "haven't", 'isn', "isn't", 'ma', 'mightn', 
            "mightn't", 'mustn', "mustn't", 'needn', "needn't", 'shan', "shan't", 
            'shouldn', "shouldn't", 'wasn', "wasn't", 'weren', "weren't", 'won', 
            "won't", 'wouldn', "wouldn't"
        ])

    filtered_tokens = []
    for token in tokens:
        # Strip any surrounding whitespace
        token = token.strip()
        # Keep tokens not in stop words list and length greater than 1
        if token not in stop_words_set and len(token) > 1:
            filtered_tokens.append(token)

    return filtered_tokens


def remove_stopwords(word_list, stopwords_set):
    """
    Remove stopwords from a list of words (legacy/helper function).
    Parameters: word_list (list) - List of tokens, stopwords_set (set) - Set of stopwords
    """
    filtered_words = []
    for word in word_list:
        # Keep words not in stop words set with length greater than 1
        if word not in stopwords_set and len(word) > 1:
            filtered_words.append(word)
    return filtered_words


def tokenize_text(text):
    """
    Simple tokenization by splitting on spaces (legacy/compatibility function).
    """
    tokens = text.split(' ')
    result = []
    for token in tokens:
        token = token.strip()
        if token != '':
            result.append(token)
    return result


def preprocess_email(raw_text, stopwords_set=None):
    """
    Full preprocessing pipeline: clean -> tokenize -> remove stopwords
    """
    # Call clean_email_text which handles cleaning, tokenization, and stopword removal
    tokens = clean_email_text(raw_text)

    # If an external stopword set is provided, filter the tokens further
    if stopwords_set is not None:
        tokens = remove_stopwords(tokens, stopwords_set)

    return tokens


# =============================================
# URL Feature Extraction
# =============================================

def extract_url_features(url):
    """
    Extract features from a URL.
    Returns a dictionary containing feature values.
    """
    features = {}

    if url is None or url == '':
        # If no URL is provided, set all features to 0
        features['url_length'] = 0
        features['dot_count'] = 0
        features['has_https'] = 0
        features['has_at_symbol'] = 0
        features['has_ip_address'] = 0
        features['hyphen_count'] = 0
        features['subdomain_count'] = 0
        return features

    # Feature 1: URL length
    features['url_length'] = len(url)

    # Feature 2: Number of dots
    dot_count = 0
    for char in url:
        if char == '.':
            dot_count = dot_count + 1
    features['dot_count'] = dot_count

    # Feature 3: HTTPS usage check
    if url.startswith('https://'):
        features['has_https'] = 1
    else:
        features['has_https'] = 0

    # Feature 4: Check if URL contains @ symbol (common phishing trick)
    if '@' in url:
        features['has_at_symbol'] = 1
    else:
        features['has_at_symbol'] = 0

    # Feature 5: Check if URL directly uses an IP address
    ip_pattern = re.compile(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}')
    if ip_pattern.search(url):
        features['has_ip_address'] = 1
    else:
        features['has_ip_address'] = 0

    # Feature 6: Hyphen count
    hyphen_count = 0
    for char in url:
        if char == '-':
            hyphen_count = hyphen_count + 1
    features['hyphen_count'] = hyphen_count

    # Feature 7: Subdomain level count
    # Strip protocol prefix
    domain_part = url.replace('https://', '').replace('http://', '')
    # Extract domain part before first slash
    if '/' in domain_part:
        domain_part = domain_part.split('/')[0]
    subdomain_count = domain_part.count('.')
    features['subdomain_count'] = subdomain_count

    return features


def extract_header_features(sender_email, reply_to_email, subject):
    """
    Extract features from email headers.
    """
    features = {}

    # Feature 1: Check sender and reply-to email address mismatch
    if sender_email is None:
        sender_email = ''
    if reply_to_email is None:
        reply_to_email = ''

    if sender_email != '' and reply_to_email != '' and sender_email != reply_to_email:
        features['sender_reply_mismatch'] = 1  # Mismatch detected - suspicious
    else:
        features['sender_reply_mismatch'] = 0

    # Feature 2: Check if email subject contains urgent keywords
    urgent_keywords = ['urgent', 'verify', 'account', 'suspended', 'click', 'confirm',
                       'winner', 'prize', 'free', 'limited', 'expire', 'alert']
    subject_lower = subject.lower() if subject else ''
    has_urgent = 0
    for keyword in urgent_keywords:
        if keyword in subject_lower:
            has_urgent = 1
            break
    features['has_urgent_keyword'] = has_urgent

    # Feature 3: Check if sender domain looks suspicious
    suspicious_domains = ['.xyz', '.tk', '.ml', '.ga', '.cf', '.gq']
    has_suspicious_domain = 0
    for domain in suspicious_domains:
        if sender_email.endswith(domain):
            has_suspicious_domain = 1
            break
    features['suspicious_sender_domain'] = has_suspicious_domain

    return features


# =============================================
# Test Entry Point
# =============================================
if __name__ == "__main__":
    import os
    import csv
    import sys

    # Configure stdout encoding to UTF-8 to prevent console encoding crashes on various environments
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except Exception:
        pass

    print("=" * 80)
    print("FEATURE EXTRACTION & DATA CLEANING TEST RUNNER")
    print("=" * 80)

    # [Test 1]: Clean test on independent text samples
    print("\n--- [Test 1] Independent Sample Cleaning Test ---")
    test_samples = [
        "Dear Customer, <br>Your account has been SUSPENDED! Please click <a href='http://phish-link.com'>here</a> to verify now!!!",
        "Hello, <p>Winner of $1,000,000 lottery! Reply urgent or your prize will expire.</p>",
        "Urgent: verify your login details immediately. Go to http://192.168.1.1/login."
    ]

    for i, sample in enumerate(test_samples):
        print(f"\n[Sample {i + 1} Raw Text]:")
        print(sample)
        cleaned = clean_email_text(sample)
        print(f"[Sample {i + 1} Cleaned Tokens (List)]:")
        print(cleaned)

    # [Test 2]: Try to read local CSV dataset
    print("\n--- [Test 2] Reading Local CSV Dataset (First 3 Rows) ---")
    current_dir = os.path.dirname(os.path.abspath(__file__))
    dataset_path = os.path.abspath(os.path.join(current_dir, '..', 'datasets', 'FYP dataset.csv'))

    print(f"Target dataset path: {dataset_path}")

    # Step 1: Format check - Check if CSV file is actually an Excel binary file (ZIP)
    is_fake_csv = False
    if os.path.exists(dataset_path):
        try:
            with open(dataset_path, 'rb') as f_binary:
                header_bytes = f_binary.read(4)
                # 'PK\x03\x04' is the signature header of ZIP/Office Open XML files
                if header_bytes == b'PK\x03\x04':
                    is_fake_csv = True
        except Exception as e:
            print(f"[Warning] Failed to read file header signature: {e}")

    # Step 2: Test reading and display warnings if format mismatch is detected
    if is_fake_csv:
        print("\n" + "!" * 80)
        print("[⚠️ CRITICAL FORMAT WARNING]:")
        print("The file 'FYP dataset.csv' is actually an Excel (.xlsx) file, but renamed as .csv!")
        print("The built-in Python 'csv' library is text-based and cannot read binary Excel sheets.")
        print("\n[💡 HOW TO FIX AND RUN THIS TEST]:")
        print("1. Open 'datasets/FYP dataset.csv' using Microsoft Excel or WPS Office.")
        print("2. Click 'File' -> 'Save As'.")
        print("3. In the file format type selection, select 'CSV (Comma delimited) (*.csv)'.")
        print("4. Overwrite and save as 'FYP dataset.csv', then run this test script again!")
        print("!" * 80)
    else:
        # If it is a real text CSV, read the first 3 rows using built-in csv module
        try:
            # Open with utf-8-sig for BOM compatibility, ignore encoding errors to prevent crashes
            with open(dataset_path, mode='r', encoding='utf-8-sig', errors='ignore') as csv_file:
                csv_reader = csv.reader(csv_file)
                
                row_count = 0
                for row in csv_reader:
                    if row_count >= 3:
                        break
                      
                    print(f"\n[CSV Row {row_count + 1} Raw Data]:")
                    print(row)
                    
                    # Try to clean fields with text characteristics
                    for col_idx, field in enumerate(row):
                        if len(field) > 15:
                            print(f"  -> Testing cleaning on column [{col_idx}]:")
                            print(f"     Before (first 80 chars): {field[:80]}...")
                            cleaned_tokens = clean_email_text(field)
                            print(f"     After (first 10 tokens): {cleaned_tokens[:10]}")
                      
                    row_count = row_count + 1
                    
        except FileNotFoundError:
            print(f"[Error] Dataset file not found at: {dataset_path}")
        except Exception as e:
            print(f"[Error] Failed to read CSV dataset: {e}")
