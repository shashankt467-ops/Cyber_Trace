"""Offline Round 3 demonstrations. Use only disposable cases and inert test data."""
import csv
import io

from fastapi.testclient import TestClient

from backend.app.report import sanitize_csv_cell


def test_api_access_controls(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERTRACE_HOME", str(tmp_path / "isolated"))
    from backend.app.main import create_app

    app = create_app(tmp_path / "case", "round3-test")
    paths = [(method, route.path) for route in app.routes for method in route.methods]
    assert len(paths) >= 14
    auth = {"Authorization": "Bearer round3-test"}
    with TestClient(app, base_url="http://localhost") as client:
        for method, template in paths:
            path = template.format(case_id="default", event_id="00000000-0000-4000-8000-000000000001")
            for headers, status, code in [
                ({}, 401, "BEARER_REQUIRED"),
                (auth | {"Origin": "https://untrusted.invalid"}, 403, "INVALID_ORIGIN"),
            ]:
                response = client.request(method, path, headers=headers)
                assert response.status_code == status, (method, path, response.status_code)
                assert response.json()["error"]["code"] == code
                assert response.headers["cache-control"] == "no-store"
                assert response.headers["x-content-type-options"] == "nosniff"
        assert client.get("/cases/default/triage", headers=auth).json()["total"] == 0
    print(f"{len(paths)} FastAPI routes rejected missing credentials and foreign origins")


def test_csv_prefix_matrix():
    prefixes = "=+-@\t\r\n\0\uff1d\uff0b\uff0d\uff20"
    samples = [pad + prefix + '1,"sample"' for prefix in prefixes for pad in ("", " \ufeff")]
    stream = io.StringIO(newline="")
    writer = csv.writer(stream, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    for sample in samples:
        writer.writerow([sanitize_csv_cell(sample), sanitize_csv_cell("ordinary")])
    stream.seek(0)
    rows = list(csv.reader(stream, strict=True))
    assert len(rows) == len(samples)
    for cell, neighbor in rows:
        assert cell.startswith("'") and cell.endswith('1,"sample"')
        assert not any(ch in cell for ch in "\t\r\n\0")
        assert neighbor == "ordinary"
    print(f"{len(samples)} CSV samples neutralized and reparsed with intact columns")
