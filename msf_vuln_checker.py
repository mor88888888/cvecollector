#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import sys
import csv
import json
import time
import argparse
from datetime import datetime, timedelta, timezone
from typing import Iterator, Dict, Any, List, Optional
import requests
import urllib3

# Disable messages "InsecureRequestWarning: Unverified HTTPS request is being made to host..."
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# API URL
DEFAULT_START_URL = "https://api.msrc.microsoft.com/sug/v2.0/sugodata/v2.0/en-US/vulnerability"
#DISCARDED_PRODUCTS = ["Mariner"]

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Downloads all vulnerabilities published by Microsoft and filter them by Update Date and CVSS."
    )
    p.add_argument(
        "--url",
        default=DEFAULT_START_URL,
        help=f"Microsoft feed URL (Default: {DEFAULT_START_URL})"
    )
    p.add_argument(
        "--from-day",
        default=(datetime.now() - timedelta(days=7)).strftime("%Y-%m-%d"),
        help="Format required YYYY-MM-DD. Defult 7 days before."
    )
    p.add_argument(
        "--sleep",
        type=float,
        default=0.0,
        help="Pause (seconds) between pages to be API-friendly. Default: 0.0"
    )
    p.add_argument(
        "--out-json",
        default="",
        help="Path to save results in JSON (optional)."
    )
    p.add_argument(
        "--out-csv",
        default="",
        help="Path to save results in CSV (optional)."
    )
    p.add_argument(
        "--only-high",
        action="store_true",
        help="Boolean to show only high or critical vulnerabilities."
    )
    return p.parse_args()

def fetch_pages(start_url: str, api_key: Optional[str], pause: float = 0.0) -> Iterator[Dict[str, Any]]:
    """
    Iterate over all pages in the feed. Return each JSON payload as is.
    """
    session = requests.Session()
    headers = {"Accept": "application/json"}
    if api_key:
        headers["api-key"] = api_key

    url = start_url
    while url:
        resp = session.get(url, headers=headers, timeout=60, verify=False)
        resp.raise_for_status()
        data = resp.json()
        yield data
        url = data.get("@odata.nextLink")
        if pause and url:
            time.sleep(pause)

def flatten_matches(page: Dict[str, Any], day: int, only_high: bool) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    end = False
    for item in page.get("value", []):
        isUnderScope=True
        notes=""
        if only_high:
            if item.get("baseScore") is None or float(item.get("baseScore")) < 7:
                isUnderScope=False
        if item.get("isMariner"):
            isUnderScope=False
        if item.get("exploited") == "Yes":
            notes="Exploited in the wild"

        if item.get("latestRevisionDate").split("T")[0] >= day and isUnderScope:
            print("Hit: "+item.get("cveNumber"))
            out.append({
                "cveNumber": item.get("cveNumber"),
                "latestRevisionDate": item.get("latestRevisionDate").split("T")[0],
                "Product": item.get("tag"),
                "cveTitle": item.get("cveTitle"),
                "baseScore": item.get("baseScore"),
                "status": "ToDo",
                "vectorString": item.get("vectorString"),
                "impact": "ToDo",
                "affected": "ToDo",
                "versions": "ToDo",
                "workaround": "ToDo",
                "link": f"https://msrc.microsoft.com/update-guide/vulnerability/{item.get('cveNumber')}",
                "VR": "",
                "Notes": notes
            })
        else:
            end = True
    return out,end

def write_json(path: str, rows: List[Dict[str, Any]]) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(rows, f, ensure_ascii=False, indent=2)

def write_csv(path: str, rows: List[Dict[str, Any]]) -> None:
    fieldnames = list(rows[0].keys())
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)

def main() -> None:
    args = parse_args()
    api_key = os.getenv("MSRC_API_KEY")
    end = False
    all_rows: List[Dict[str, Any]] = []
    try:
        for page in fetch_pages(args.url, api_key, pause=args.sleep):
            if end:
                print("[INFO] End of list for the period given")
                break
            rows,end = flatten_matches(page, args.from_day, args.only_high)
            all_rows.extend(rows)
    except requests.HTTPError as e:
        print(f"[ERROR] HTTP {e.response.status_code}: {e.response.text}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        sys.exit(1)

    # Salidas opcionales a fichero
    if len(all_rows) != 0:
        if args.out_json:
            write_json(args.out_json, all_rows)
            print (f"[INFO] Results saved as: {args.out_json}")
            print (f"[INFO] Number of results found: {len(all_rows)}")
        if args.out_csv:
            write_csv(args.out_csv, all_rows)
            print (f"[INFO] Results saved as: {args.out_csv}")
            print (f"[INFO] Number of results found: {len(all_rows)}")
        if not args.out_json and not args.out_csv:
            print(f"[INFO] Showing only stats: {len(all_rows)} results found")
            #print(json.dumps(all_rows, ensure_ascii=False, indent=2))
            #print(json.dumps({"data": all_rows}, ensure_ascii=False, indent=2))
    else:
        print(f"[INFO] No results found from {args.from_day}")

if __name__ == "__main__":
    main()
