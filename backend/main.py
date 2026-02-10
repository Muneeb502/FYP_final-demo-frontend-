import argparse
import os
import numpy as np
import pandas as pd
import json
import sys
from sklearn.model_selection import train_test_split

from pyapktool.dataset import prepare_cve_features, load_apk_features_csv
from pyapktool.model import build_compact_mobilenet
from pyapktool.features import features_to_vector
import tensorflow as tf
from tensorflow.keras import layers, Model, Input

# -----------------------------
# AUTO-DETECT CVE CSV IF NOT PROVIDED
# -----------------------------
def auto_find_cve_csv():
    candidate_paths = [
        "cve.csv",
        "cve_data.csv",
        "./pyapktool_project/cve_example.csv",
    ]
    for p in candidate_paths:
        if os.path.exists(p):
            print(f"[AUTO] Found CVE dataset at: {p}")
            return p
    print("\n❌ ERROR: No CVE CSV file found.")
    print("Please provide --cve-data <path> OR place cve.csv in the project folder.\n")
    sys.exit(1)

# -----------------------------
# VECTORIZE APK DATAFRAME
# -----------------------------
def vectorize_apk_dataframe(df):
    drop_cols = ['apk_path', 'label']
    cols = [c for c in df.columns if c not in drop_cols]

    # Ensure label column is numeric and drop invalid rows first
    df['label'] = pd.to_numeric(df['label'], errors='coerce')
    df = df.dropna(subset=['label'])
    df['label'] = df['label'].astype(int)

    # Now select only valid rows for X
    X = df[cols].apply(pd.to_numeric, errors='coerce').fillna(0.0).values
    y = df['label'].values

    return X, y, cols

# -----------------------------
# MAIN TRAINING FUNCTION
# -----------------------------
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--cve-data', required=False, help='Path to CVE CSV (id,description,label)')
    parser.add_argument('--apk-data', required=True, help='Path to APK features CSV (apk_path,<features>,label)')
    parser.add_argument('--out-dir', default='saved', help='Output directory for models and vector spec')
    args = parser.parse_args()

    # Auto-detect CVE path if not supplied
    if args.cve_data:
        cve_path = args.cve_data
        print("Using user-supplied CVE path:", cve_path)
    else:
        cve_path = auto_find_cve_csv()

    os.makedirs(args.out_dir, exist_ok=True)

    # -----------------------------
    # PREPARE CVE DATASET
    # -----------------------------
    print('Preparing CVE features from:', cve_path)
    cve_df, tf_vectorizer = prepare_cve_features(cve_path, max_features=256)

    if 'label' not in cve_df.columns:
        raise ValueError(f"'label' column not found in {cve_path}")

    cve_df['label'] = pd.to_numeric(cve_df['label'], errors='coerce')
    cve_df = cve_df.dropna(subset=['label'])
    cve_df['label'] = cve_df['label'].astype(int)

    X_cve = cve_df[[c for c in cve_df.columns if c.startswith('tfidf_')]].values
    y_cve = cve_df['label'].values

    # -----------------------------
    # BUILD AND PRETRAIN MODEL
    # -----------------------------
    print('Building model...')
    model = build_compact_mobilenet(X_cve.shape[1])

    print('Pretraining on CVE dataset...')
    val_split = 0.1 if X_cve.shape[0] >= 10 else 0.0
    model.fit(X_cve, y_cve, epochs=6, batch_size=32, validation_split=val_split)
    model.save(os.path.join(args.out_dir, 'model_pretrained.h5'))

    # -----------------------------
    # LOAD APK DATASET
    # -----------------------------
    print('Loading APK dataset from:', args.apk_data)
    apk_df = load_apk_features_csv(args.apk_data)
    X_apk, y_apk, cols = vectorize_apk_dataframe(apk_df)

    if X_apk.shape[0] < 2:
        print("⚠ WARNING: APK dataset too small for meaningful training. Skipping validation split.")
    val_split_apk = 0.1 if X_apk.shape[0] >= 10 else 0.0

    # -----------------------------
    # ALIGN FEATURE SPACE
    # -----------------------------
    if X_apk.shape[1] != X_cve.shape[1]:
        print('Feature dimensions differ. Training adapter...')
        adapter_in = Input(shape=(X_apk.shape[1],))
        adapter_out = layers.Dense(X_cve.shape[1], activation='relu')(adapter_in)
        adapter = Model(adapter_in, adapter_out)
        adapter.compile(optimizer='adam', loss='mse')

        y_adapter = np.tile(X_cve.mean(axis=0), (X_apk.shape[0], 1))
        adapter.fit(X_apk, y_adapter, epochs=10, batch_size=32)

        pretrained = tf.keras.models.load_model(os.path.join(args.out_dir, 'model_pretrained.h5'))
        inp = adapter.input
        out = pretrained(adapter.output)
        composed = Model(inp, out)
        composed.compile(optimizer='adam', loss='binary_crossentropy', metrics=['accuracy'])

        print('Fine-tuning composed model on APK data...')
        composed.fit(X_apk, y_apk, epochs=8, batch_size=16, validation_split=val_split_apk)
        composed.save(os.path.join(args.out_dir, 'model_finetuned.h5'))
    else:
        print('Fine-tuning directly on APK features...')
        model.fit(X_apk, y_apk, epochs=8, batch_size=16, validation_split=val_split_apk)
        model.save(os.path.join(args.out_dir, 'model_finetuned.h5'))

    # -----------------------------
    # SAVE FEATURE ORDER
    # -----------------------------
    vector_spec = cols
    with open(os.path.join(args.out_dir, 'vector_spec.json'), 'w') as f:
        json.dump(vector_spec, f)

    print('Training complete. Models and vector spec saved in', args.out_dir)

# -----------------------------
if __name__ == '__main__':
    main()
