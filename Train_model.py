# train_model.py
import pandas as pd
import numpy as np
from tensorflow.keras.models import Sequential
from tensorflow.keras.layers import Conv1D, Dense, Flatten, Dropout
from tensorflow.keras.utils import to_categorical
from sklearn.preprocessing import StandardScaler
import joblib
from sklearn.model_selection import train_test_split
from preprocess_train import desired_columns, load_kdd
from sklearn.preprocessing import OneHotEncoder

# Load encoders we saved earlier
protocol_enc = joblib.load('models/protocol_encoder.pkl')
service_enc  = joblib.load('models/service_encoder.pkl')
flag_enc     = joblib.load('models/flag_encoder.pkl')

def prepare_X_y(df):
    # keep a copy
    labels = df['label'].apply(lambda s: 0 if 'normal' in str(s) else 1).values  # binary for simplicity
    X = df[desired_columns].copy()

    # transform categorical
    p = protocol_enc.transform(X[['protocol_type']])
    s = service_enc.transform(X[['service']])
    f = flag_enc.transform(X[['flag']])

  
    p_df = pd.DataFrame(p, columns=protocol_enc.get_feature_names_out(['protocol_type']))
    s_df = pd.DataFrame(s, columns=service_enc.get_feature_names_out(['service']))
    f_df = pd.DataFrame(f, columns=flag_enc.get_feature_names_out(['flag']))

    X = X.reset_index(drop=True)
    X = pd.concat([X.drop(['protocol_type','service','flag'], axis=1).reset_index(drop=True),
                   p_df.reset_index(drop=True), s_df.reset_index(drop=True), f_df.reset_index(drop=True)], axis=1)

    X = X.replace('?', 0).astype(float)
    scaler = StandardScaler()
    Xs = scaler.fit_transform(X)
    joblib.dump(scaler, 'models/scaler.pkl')
    return Xs, labels

def build_model(input_shape):
    model = Sequential([
        Conv1D(32, kernel_size=3, activation='relu', input_shape=input_shape),
        Dropout(0.2),
        Conv1D(64, kernel_size=3, activation='relu'),
        Flatten(),
        Dense(64, activation='relu'),
        Dense(2, activation='softmax')
    ])
    model.compile(optimizer='adam', loss='sparse_categorical_crossentropy', metrics=['accuracy'])
    return model

def main():
    df = load_kdd('KDDTrain+.txt')
    X, y = prepare_X_y(df)
    X = X.reshape(X.shape[0], X.shape[1], 1)
    X_train, X_val, y_train, y_val = train_test_split(X,y,test_size=0.2,random_state=42)
    model = build_model((X.shape[1],1))
    model.fit(X_train,y_train, epochs=8, batch_size=256, validation_data=(X_val,y_val))
    model.save('models/cnn_model.h5')
    print("Saved CNN model to models/cnn_model.h5")

if __name__ == "__main__":
    main()
