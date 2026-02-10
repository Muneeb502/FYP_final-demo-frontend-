import pandas as pd
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer

def prepare_cve_features(cve_csv, text_column='description', max_features=1024):
    df = pd.read_csv(cve_csv)
    tf = TfidfVectorizer(max_features=max_features, stop_words='english')
    X = tf.fit_transform(df[text_column].fillna(''))
    Xdf = pd.DataFrame(X.toarray(), columns=[f'tfidf_{i}' for i in range(X.shape[1])])
    out = pd.concat([df.reset_index(drop=True), Xdf], axis=1)
    return out, tf

def load_apk_features_csv(apk_csv):
    df = pd.read_csv(apk_csv)
    return df
