#!/usr/bin/env python3
"""Extract a synthetic closing balance from one Digital Type 1 PDF. No answer key access."""
import json
import re
import subprocess
import sys
from decimal import Decimal
from pathlib import Path


def read_statement(pdf_path):
    raw = subprocess.check_output(["pdftotext", "-raw", str(pdf_path), "-"]).decode("utf-8")
    currencies = re.findall(r"^Account Currency ([A-Z]{3})\s*$", raw, flags=re.MULTILINE)
    balances = re.findall(r"^Closing Balance Rs\. ([\d,]+\.\d{2})\s*$", raw, flags=re.MULTILINE)
    if len(currencies) != 1 or len(balances) != 1:
        raise ValueError("Expected a single unambiguous currency and closing balance")
    return {
        "document": pdf_path.name,
        "currency": currencies[0],
        "closing_balance": str(Decimal(balances[0].replace(",", ""))),
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: statement_read.py /path/to/statement.pdf")
    print(json.dumps(read_statement(Path(sys.argv[1])), sort_keys=True))
