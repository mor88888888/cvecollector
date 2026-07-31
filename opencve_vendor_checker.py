#!/usr/bin/env python3
import argparse
import datetime as dt
import os
import sys
from datetime import datetime, timedelta, timezone
from typing import Iterator, Dict, Any, List, Optional
import requests
import urllib3
import json
import csv

# https://docs.opencve.io/api/

# Disable messages "InsecureRequestWarning: Unverified HTTPS request is being made to host..."
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Example of some common vendors in companies.
API_BASE = "https://app.opencve.io/api"
VENDOR_LIST = ['cisco', 'checkpoint', 'hpe', 'tenable']

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Downloads all vulnerabilities updated in OpenCVE in the last days from different vendors."
    )
    p.add_argument(
        "--from-date",
        default=(datetime.now() - timedelta(days=7)).strftime("%Y-%m-%d"),
        help="Format required YYYY-MM-DD. Defult 7 days before."
    )
    p.add_argument(
        "--username",
        default="",
        help="",
        required=True
    )
    p.add_argument(
        "--password",
        default="",
        help="",
        required=True
    )
    p.add_argument(
        "--only-high",
        action="store_true",
        help="Boolean to show only high or critical vulnerabilities."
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

    return p.parse_args()

def fetch_pages(creds, day, only_high) -> Iterator[Dict[str, Any]]:
    """
    Iterate over all pages in the feed. Return each JSON payload as is.
    """
    session = requests.Session()
    headers = {"Accept": "application/json"}
    session.auth = (creds[0],creds[1])
    
    cve_list: List[Dict[str, Any]] = []
    for vendor in VENDOR_LIST:
        url = API_BASE+"/vendors/"+vendor+"/cve"
        end = False
        
        while url:
            print(url)
            resp = session.get(url, headers=headers, timeout=60, verify=False)
            resp.raise_for_status()
            data = resp.json()
            
            for item in data.get("results", []):
                if item.get("updated_at").split("T")[0] >= day:
                    print("Hit: "+item.get("cve_id"))
                    cve_list.append([item.get("cve_id"),vendor])
                else:
                    end = True
            if not end:
                url = data.get("next")
            else:
                url = False
    
    out: List[Dict[str, Any]] = []
    
    for cve in cve_list:
        url = API_BASE+"/cve/"+cve[0]
        resp = session.get(url, headers=headers, timeout=60, verify=False)
        resp.raise_for_status()
        data = resp.json()
        notes=""
        
        if data.get("metrics").get("cvss4_0") is not None:
            score = data.get("metrics").get("cvss4_0").get("data").get("score")
            vector = data.get("metrics").get("cvss4_0").get("data").get("vector")
        elif data.get("metrics").get("cvssV3_1") is not None:
            score = data.get("metrics").get("cvssV3_1").get("data").get("score")
            vector = data.get("metrics").get("cvssV3_1").get("data").get("vector")
        elif data.get("metrics").get("cvssV3_0") is not None:
            score = data.get("metrics").get("cvssV3_0").get("data").get("score")
            vector = data.get("metrics").get("cvssV3_0").get("data").get("vector")
        elif data.get("metrics").get("cvssV2_0") is not None:
            score = data.get("metrics").get("cvssV2_0").get("data").get("score")
            vector = data.get("metrics").get("cvssV2_0").get("data").get("vector")
        else:
            score = ""
            vector = ""
        
        products: List[Dict[str, Any]] = []
        for product_vendor_code in data.get("vendors"):
            if "$PRODUCT$" in product_vendor_code:
                products.append(product_vendor_code.split("$PRODUCT$")[1])
        if len(products) > 10:
            products = "Multiple products"
        else:
            products = ", ".join(products)
        
        if data.get("metrics").get("ssvc").get("data").get("options") is not None:
            if data.get("metrics").get("ssvc").get("data").get("options").get("Exploitation") == "active":
                notes = "Exploited in the wild"
        
        isUnderScope=True
        if only_high:
            if score is None or score == "" or score < 7:
                isUnderScope=False
        
        if isUnderScope:
            out.append({
                "vendor": cve[1],
                "cveNumber": cve[0],
                "latestRevisionDate": data.get("updated_at").split("T")[0],
                "Product": products,
                "Description": data.get("description").replace("\n", "").replace("\r", "").replace("&nbsp;", "").replace(";", ","),
                "baseScore": score,
                "status": "ToDo",
                "vectorString": vector,
                "impact": "ToDo",
                "affected": "ToDo",
                "versions": "ToDo",
                "workaround": "ToDo",
                "link": "https://app.opencve.io/cve/"+cve[0],
                "Notes": notes
            })
        
    return out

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
    creds = [args.username,args.password]
    all_rows: List[Dict[str, Any]] = []
    try:
        all_rows = fetch_pages(creds, args.from_date, args.only_high)
    except requests.HTTPError as e:
        print(f"[ERROR] HTTP {e.response.status_code}: {e.response.text}", file=sys.stderr)
        sys.exit(1)
    #except Exception as e:
    #    print(f"[ERROR] {e}", file=sys.stderr)
    #    sys.exit(1)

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
    else:
        print(f"[INFO] No results found from {args.from_date}")

if __name__ == "__main__":
    main()
