
import pandas as pd
from pathlib import Path
from datetime import datetime


# Keep the history file in the project folder.
HISTORY_FILE = Path(__file__).resolve().parent / "scan_history.csv"

COLUMNS = [
    "timestamp",
    "url",
    "domain",
    "risk_score",
    "risk_level",
    "reasons"
]


def save_scan(result):

    scan_record = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "url": result["original_url"],
        "domain": result["domain"],
        "risk_score": result["risk_score"],
        "risk_level": result["risk_level"],
        "reasons": ", ".join(result["reasons"])
    }

    new_record = pd.DataFrame([scan_record], columns=COLUMNS)

    if HISTORY_FILE.exists():

        new_record.to_csv(
            HISTORY_FILE,
            mode="a",
            header=False,
            index=False
        )

    else:

        new_record.to_csv(
            HISTORY_FILE,
            index=False
        )


def load_history():

    if not HISTORY_FILE.exists():
        return pd.DataFrame(columns=COLUMNS)

    try:
        history = pd.read_csv(HISTORY_FILE)

        # Support older history files with the same basic structure.
        for column in COLUMNS:
            if column not in history.columns:
                history[column] = ""

        history = history[COLUMNS]

        return history

    except (pd.errors.EmptyDataError, pd.errors.ParserError):
        return pd.DataFrame(columns=COLUMNS)


def clear_history():

    if HISTORY_FILE.exists():
        HISTORY_FILE.unlink()
