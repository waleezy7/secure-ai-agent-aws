"""Risk exceptions as code: CI fails when an exception is incomplete, too long, or expired."""
import json
from datetime import date
from pathlib import Path

import pytest

EXCEPTIONS = json.loads((Path(__file__).resolve().parent.parent / "governance" / "exceptions.json").read_text())
REQUIRED = {"id", "finding", "risk_rating", "scope", "justification", "compensating_controls",
            "owner", "approved_by", "approved", "expires"}
MAX_DAYS = {"High": 45, "Medium": 90, "Low": 180}  # higher risk, shorter exception


@pytest.mark.parametrize("exc", EXCEPTIONS, ids=[e["id"] for e in EXCEPTIONS])
def test_exception_is_complete(exc):
    assert REQUIRED <= exc.keys(), f"missing: {REQUIRED - exc.keys()}"
    assert exc["compensating_controls"], "every exception needs at least one compensating control"


@pytest.mark.parametrize("exc", EXCEPTIONS, ids=[e["id"] for e in EXCEPTIONS])
def test_exception_duration_fits_its_risk(exc):
    days = (date.fromisoformat(exc["expires"]) - date.fromisoformat(exc["approved"])).days
    assert 0 < days <= MAX_DAYS[exc["risk_rating"]], f"{days} days is too long for {exc['risk_rating']} risk"


@pytest.mark.parametrize("exc", EXCEPTIONS, ids=[e["id"] for e in EXCEPTIONS])
def test_exception_not_expired(exc):
    assert date.fromisoformat(exc["expires"]) >= date.today(), (
        f"{exc['id']} expired on {exc['expires']}: fix the finding, or re-approve the exception")