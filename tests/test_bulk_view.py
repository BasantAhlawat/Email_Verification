from pathlib import Path

import pytest
from test_api import app_for, client_for

from email_intelligence.exports import parse_csv, preview_csv
from email_intelligence.models import Status, VerificationResult
from email_intelligence.repository import VerificationRepository


def test_selected_column_and_preview() -> None:
    content = b'Company,Work email,Other\nShop,john@shop.com,hello\nStore,sales@store.com,world\n'
    preview = preview_csv(content, 10)
    assert preview["total"] == 2
    assert preview["columns"][1] == {"index": 1, "name": "Work email", "samples": ["john@shop.com", "sales@store.com"]}
    assert parse_csv(content, 10, 1) == ["john@shop.com", "sales@store.com"]
    with pytest.raises(ValueError):
        parse_csv(content, 10, 3)
    with pytest.raises(ValueError):
        parse_csv(content, 10)


def test_duplicate_headers_select_by_position() -> None:
    assert parse_csv(b'Email,Email\nwrong,right@shop.com\n', 10, 1) == ["right@shop.com"]


@pytest.mark.parametrize("content", [b'Company,Email\nShop\n', b'Company,Email\nShop,a,b\n', b'Email\n'])
def test_malformed_preview(content: bytes) -> None:
    with pytest.raises(ValueError):
        preview_csv(content, 10)


def test_all_row_states_and_duplicate_order(tmp_path: Path) -> None:
    repository = VerificationRepository(tmp_path / "rows.sqlite3")
    job = repository.create_job(["same@shop.com"] * 4, "Rows")
    first = repository.claim()
    repository.complete(first["id"], VerificationResult(email=first["email"], status=Status.INVALID))
    second = repository.claim()
    repository.fail(second["id"], "Worker failed")
    repository.claim()
    items = repository.job_items(job)
    assert [item["state"] for item in items] == ["done", "failed", "running", "queued"]
    assert [item["row_number"] for item in items] == [1, 2, 3, 4]
    assert items[0]["result"]["status"] == "INVALID"
    assert all(item["result"] is None for item in items[1:])


def test_preview_upload_and_items_api(tmp_path: Path) -> None:
    with client_for(app_for(tmp_path)) as client:
        content = b'Name,Business email\nJohn,john@shop.com\n'
        preview = client.post("/api/csv/preview", files={"file": ("leads.csv", content)})
        assert preview.status_code == 200 and preview.json()["columns"][1]["name"] == "Business email"
        assert client.get("/api/jobs").json() == []
        response = client.post("/api/jobs/csv", data={"column_index": "1"}, files={"file": ("leads.csv", content)})
        assert response.status_code == 202
        items = client.get(f"/api/jobs/{response.json()['id']}/items").json()
        assert len(items) == 1 and items[0]["email"] == "john@shop.com"
        assert client.get("/api/jobs/missing/items").status_code == 404