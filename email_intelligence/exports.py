import csv
import io
import json
from typing import Any

from openpyxl import Workbook

from .models import VerificationResult


def safe_cell(value: Any) -> Any:
    if isinstance(value, str):
        value = "".join(character for character in value if ord(character) >= 32 or character in "\t\n\r")
        if value.lstrip().startswith(("=", "+", "-", "@")) or value.startswith(("\t", "\r", "\n")):
            return "'" + value
    return value


def export_results(results: list[VerificationResult], kind: str) -> bytes:
    headers = list(VerificationResult.model_fields)
    rows = []
    for result in results:
        data = result.model_dump(mode="json")
        rows.append([safe_cell(json.dumps(data[key]) if isinstance(data[key], (dict, list)) else data[key])
                     for key in headers])
    if kind == "csv":
        text = io.StringIO(newline="")
        writer = csv.writer(text)
        writer.writerow(headers)
        writer.writerows(rows)
        return text.getvalue().encode("utf-8-sig")
    workbook = Workbook(write_only=True)
    sheet = workbook.create_sheet("Verifications")
    sheet.append(headers)
    for row in rows:
        sheet.append(row)
    buffer = io.BytesIO()
    workbook.save(buffer)
    return buffer.getvalue()


def csv_rows(content: bytes, limit: int) -> tuple[list[str], list[list[str]]]:
    try:
        reader = csv.reader(io.StringIO(content.decode("utf-8-sig"), newline=""), strict=True)
        headers = next(reader, [])
        if not headers or not any(header.strip() for header in headers):
            raise ValueError("CSV must include a header row")
        rows = []
        for row in reader:
            if not row:
                continue
            if len(row) != len(headers):
                raise ValueError("Every CSV row must match the number of header columns")
            rows.append(row)
            if len(rows) > limit:
                raise ValueError(f"CSV exceeds the {limit} row limit")
        if not rows:
            raise ValueError("CSV has no data rows")
        return headers, rows
    except (UnicodeError, csv.Error) as error:
        raise ValueError("Provide a well-formed UTF-8 CSV") from error


def preview_csv(content: bytes, limit: int) -> dict[str, Any]:
    headers, rows = csv_rows(content, limit)
    return {"columns": [{"index": index, "name": name, "samples": [row[index] for row in rows[:3]]}
                        for index, name in enumerate(headers)], "total": len(rows)}


def parse_csv(content: bytes, limit: int, column_index: int | None = None) -> list[str]:
    headers, rows = csv_rows(content, limit)
    if column_index is None:
        columns = [index for index, name in enumerate(headers) if name.strip().lower() == "email"]
        if len(columns) != 1:
            raise ValueError("Select an email column or provide exactly one email header")
        column_index = columns[0]
    if not 0 <= column_index < len(headers):
        raise ValueError("Selected email column does not exist")
    emails = [row[column_index].strip() for row in rows]
    if any(len(address) > 320 for address in emails):
        raise ValueError("An address in the selected column exceeds 320 characters")
    return emails