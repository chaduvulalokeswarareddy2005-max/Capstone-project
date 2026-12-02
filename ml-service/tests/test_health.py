from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health_is_up_and_does_not_execute_queries():
    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "UP"
    assert body["queryExecution"] == "disabled"
    assert body["enforcementEnabled"] is False


def test_train_and_infer_on_numeric_features_only():
    train = client.post("/v1/model/train", json={"samples": []})
    assert train.status_code == 200
    infer = client.post(
        "/v1/model/infer",
        json={"features": [0.9, 0.8, 0.7, 0.9, 0.85, 0.8], "query_text": "SELECT 1 OR 1=1"},
    )
    assert infer.status_code == 200
    body = infer.json()
    assert body["queryExecuted"] is False
    assert 0.0 <= body["anomalyScore"] <= 1.0
