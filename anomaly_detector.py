import numpy as np
from sklearn.ensemble import IsolationForest

# Sample network activity features:
# [connections, bytes_sent, bytes_received]

training_data = np.array([
    [10, 1000, 2000],
    [12, 1100, 2100],
    [11, 1050, 2050],
    [9, 900, 1900],
    [13, 1200, 2200],
    [10, 980, 1980],
    [12, 1150, 2150],
    [8, 850, 1800],
    [11, 1020, 2020],
    [14, 1250, 2300]
])

model = IsolationForest(
    contamination=0.1,
    random_state=42
)

model.fit(training_data)

def detect_anomaly(connections, sent, received):

    data = np.array([[connections, sent, received]])

    prediction = model.predict(data)

    if prediction[0] == -1:
        return "ANOMALY DETECTED"

    return "NORMAL ACTIVITY"

if __name__ == "__main__":

    print("SentinelX AI Anomaly Detector")
    print("----------------------------")

    result = detect_anomaly(100, 50000, 90000)

    print("Result:", result)
