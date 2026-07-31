#!/usr/bin/env python3
import nvdlib
import argparse
import os
import json
import csv
import re
from datetime import datetime, timedelta, timezone
from typing import Iterator, Dict, Any, List, Optional

# Example of a tech stack in a company.
CPE_LIST = [
    ['cpe:2.3:o:microsoft:windows_server_2019:-:*:*:*:*:*:*:*', 'cpe:2.3:o:microsoft:windows_server_2016:-:*:*:*:*:*:*:*', 'cpe:2.3:a:microsoft:office_online_server:2016:*:*:*:*:*:*:*'],
    ['cpe:2.3:o:cisco:ios_xe:-:*:*:*:*:*:*:*', 'cpe:2.3:o:cisco:nx-os:-:*:*:*:*:*:*:*'],
    ['cpe:2.3:o:checkpoint:gaia_os:-:*:*:*:*:*:*:*'],
    ['cpe:2.3:a:tenable:nessus:-:*:*:*:*:*:*:*'],
    ['cpe:2.3:a:splunk:universal_forwarder:-:*:*:*:*:*:*:*']]


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Downloads all vulnerabilities published by NVD and filter them by Update Date and CVSS."
    )
    p.add_argument(
        "--from-date",
        default=(datetime.now() - timedelta(days=7)).strftime("%Y-%m-%d %H:%M"),
        help="Format required YYYY-MM-DD HH:MM. Defult 7 days before."
    )
    p.add_argument(
        "--only-high",
        action="store_true",
        help="Boolean to show only high or critical vulnerabilities."
    )
    p.add_argument(
        "--api-key",
        default="",
        help="Faster response with API KEY from NVD.",
        required=True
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
    out: List[Dict[str, Any]] = []

    for cpe_vendor in CPE_LIST:
        vendor = cpe_vendor[0].split(":")[3]
        for cpe in cpe_vendor:
            r = nvdlib.searchCVE(cpeName = cpe, lastModStartDate = args.from_date, lastModEndDate = datetime.now().strftime("%Y-%m-%d %H:%M"), key=args.api_key, delay=1)

            for cve in r:
                for item in cve.descriptions:
                    if item.lang == 'en':
                        # Normalize results (prevent doble)
                        description = item.value.replace("\n", " ").replace("\r", " ").replace("&nbsp;", " ").replace(";", ",")
                        description = re.sub(' +', ' ',description)
                        break
                if cve.score[0] == "V31":
                    vector = cve.v31vector
                elif cve.score[0] == "V30":
                    vector = cve.v30vector
                else:
                    vector = ""
                if hasattr(cve, 'cisaRequiredAction'):
                    action = cve.cisaRequiredAction
                else:
                    action = ""
                if not args.only_high or (args.only_high and cve.score[1] >=7):
                    out.append({
                        "vendor": vendor,
                        "cveNumber": cve.id,
                        "latestRevisionDate": cve.lastModified.split("T")[0],
                        # [{'vulnerable': True, 'criteria': 'cpe:2.3:...', 'matchCriteriaId': 'EF...'}]
                        "Product": cve.cpe[0].criteria,
                        "cveTitle": description,
                        "baseScore": cve.score[1], # cve.score = ['V31', 8.8, 'HIGH']
                        "status": "ToDo",
                        "vectorString": vector,
                        "impact": "ToDo",
                        "affected": "ToDo",
                        "versions": "ToDo",
                        "workaround": action,
                        "link": cve.url
                    })

    # Salidas opcionales a fichero
    if len(out) != 0:
        if args.out_json:
            write_json(args.out_json, out)
            print (f"[INFO] Results saved as: {args.out_json}")
            print (f"[INFO] Number of results found: {len(out)}")
        if args.out_csv:
            write_csv(args.out_csv, out)
            print (f"[INFO] Results saved as: {args.out_csv}")
            print (f"[INFO] Number of results found: {len(out)}")
        if not args.out_json and not args.out_csv:
            print(f"[INFO] Showing only stats: {len(out)} results found")
            #print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(f"[INFO] No results found from {args.from_date}")

if __name__ == "__main__":
    main()
