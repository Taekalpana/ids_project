# preprocess_train.py
import pandas as pd
import numpy as np
from sklearn.preprocessing import OneHotEncoder, StandardScaler
import joblib

# Column list for NSL-KDD (42 features + label + difficulty) — simplified mapping to your desired_columns
desired_columns = ['duration','protocol_type','service','flag','src_bytes','dst_bytes','land','wrong_fragment','urgent',
                   'hot','num_failed_logins','logged_in','num_compromised','root_shell','su_attempted','num_root',
                   'num_file_creations','num_shells','num_access_files','num_outbound_cmds','is_host_login',
                   'is_guest_login','count','srv_count','serror_rate','srv_serror_rate','rerror_rate','srv_rerror_rate',
                   'same_srv_rate','diff_srv_rate','srv_diff_host_rate','dst_host_count','dst_host_srv_count',
                   'dst_host_same_srv_rate','dst_host_diff_srv_rate','dst_host_same_src_port_rate',
                   'dst_host_srv_diff_host_rate','dst_host_serror_rate','dst_host_srv_serror_rate',
                   'dst_host_rerror_rate','dst_host_srv_rerror_rate']

def load_kdd(path):
    df = pd.read_csv(path, header=None)
    # KDDTrain+.txt often has 42 feature columns then label and difficulty (index accordingly)
    cols = desired_columns + ['label','difficulty']
    df = df.iloc[:, :len(cols)]
    df.columns = cols
    return df

def fit_and_save_encoders(df):
    # encode protocol_type, service, flag
    protocol_enc = OneHotEncoder(handle_unknown='ignore', sparse_output=False)
    service_enc = OneHotEncoder(handle_unknown='ignore', sparse_output=False)
    flag_enc = OneHotEncoder(handle_unknown='ignore', sparse_output=False)

    protocol_enc.fit(df[['protocol_type']])
    service_enc.fit(df[['service']])
    flag_enc.fit(df[['flag']])

    joblib.dump(protocol_enc, 'models/protocol_encoder.pkl')
    joblib.dump(service_enc, 'models/service_encoder.pkl')
    joblib.dump(flag_enc, 'models/flag_encoder.pkl')
    print("Saved encoders to models/*.pkl")

def main():
    import os
    os.makedirs('models', exist_ok=True)
    train = load_kdd('KDDTrain+.txt')
    fit_and_save_encoders(train)

if __name__ == "__main__":
    main()
