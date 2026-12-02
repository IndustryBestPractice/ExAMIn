# Import libraries
#!pip3 install requests
import csv
import time
import zipfile
import gzip
import glob
import os
import shutil
import json
import ijson
from io import StringIO
import sys
from typing import Any, Dict, List, Optional, Tuple
from collections import deque
import xml.etree.ElementTree as ET
import re
import sqlite3
import pandas as pd
import requests
from pathlib import Path
import global_variables as gv


#cwd = os.getcwd()
cwd = gv.cwd
gv.folder_create(gv.tmp_dir)

gv.logger.info("############################")
gv.logger.info("# Pulling datasource files #")
gv.logger.info("############################")

"""
Now we download the vulncheck kev list
"""
##########################
# Download VULNCHECK KEV #
##########################

#gv.vulncheck_kev_list = "https://api.vulncheck.com/v3/backup/vulncheck-kev"

headers = {
"Accept": "application/json",
"Authorization": f"Bearer {gv.vulncheck_api_key}"}

gv.logger.info(f"vulncheck token length is: {len(gv.vulncheck_api_key)}")

#############################
# Downloading vulncheck KEV #
#############################
gv.logger.info("Processing vulncheck KEV")
tmp_dir = gv.tmp_dir
vulncheck_kev = os.path.join(tmp_dir, "vulncheck_kev")
vulncheck_kev_db_load_path = os.path.join(vulncheck_kev, "vulnrichment_kev_data.csv")
gv.folder_create(vulncheck_kev)

local_filename = os.path.join(vulncheck_kev, "vulncheck_kev_data.zip")
gv.logger.info(f"\tDownloading file {local_filename}")
response = requests.get(gv.vulncheck_kev_list, headers=headers, stream=True)
zip_file = requests.get(json.loads(response.content.decode('utf-8')).get("data")[0].get("url"), stream=True)
with open(local_filename, 'wb') as f:
    for chunk in zip_file.iter_content(chunk_size=8192):
        f.write(chunk)
gv.logger.info(f"\tFile downloaded to: {local_filename}")

# Step 3: Extract the ZIP contents
gv.logger.info(f"\tExtracting zip to {vulncheck_kev}")
with zipfile.ZipFile(local_filename, 'r') as zip_file:
    zip_file.extractall(vulncheck_kev)  # Change to your desired directory\
gv.logger.info(f"\tDone...")

# Now we parse to find the exploitable CVE's
# Don't need to get more granular than "is this exploitable" at present. Future iterations maybe.
gv.logger.info(f"Processing file {gv.tmp_dir}/vulncheck_kev/vulncheck_known_exploited_vulnerabilities.json")
with open(f'{gv.tmp_dir}/vulncheck_kev/vulncheck_known_exploited_vulnerabilities.json', "r") as json_file:
    vulncheck_kev_data = json.load(json_file)

# Cleaning up after ourselves
Path(f'{gv.tmp_dir}/vulncheck_kev/vulncheck_known_exploited_vulnerabilities.json').unlink(missing_ok=True)

vulncheck_kev_dict = {}

rows = []

for cve_record in vulncheck_kev_data:
    cve_id = cve_record['cve'][0]
    cwes = ";".join(list(set(vulncheck_kev_data[2]['cwes'])))
    row = {}
    row['cve_id'] = cve_id
    row['cwes']= cwes
    rows.append(row)

#gv.logger.info(rows)
# Write out to CSV
fieldnames = ["cve_id","cwes"]

gv.logger.info(f"\tWriting processed data to {vulncheck_kev_db_load_path}")
with open(vulncheck_kev_db_load_path, "w", newline="", encoding="utf-8") as out_f:
    writer = csv.DictWriter(out_f, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(rows)

##########################################################################
# Now we download the CISA KEV catalogue and process it to it's end file #
##########################################################################

gv.logger.info("Processing CISA KEV")
# Download the data either as a file or directly to a variable where available
# Fetch the CSV content
gv.logger.info(f"\tDownloading {gv.cisa_kev_list}")
response = requests.get(gv.cisa_kev_list)

# Decode and parse CSV
csv_text = response.text
reader = csv.DictReader(StringIO(csv_text))

# Convert to list of dictionaries
kevs = list(reader)

gv.logger.info(f"\tProcessing CVEs.")
# Select desired columns
selected_columns = ['cveID', 'cwes', 'dateAdded', 'dueDate', 'knownRansomwareCampaignUse', 'product', 'vendorProject', 'vulnerabilityName']
filtered_kevs = [{col: row[col] for col in selected_columns} for row in kevs]
# Make sure temp folders exist
kev_dir = f"{gv.tmp_dir}/cisa_kev"
tmp_dir = gv.tmp_dir
gv.folder_create(kev_dir)

output_path = f"{kev_dir}/cisa_kevs.csv"
gv.logger.info(f"\tWriting processed CVEs to {output_path}")
cisa_kev_db_load_path = output_path
# Write output
with open(output_path, mode='w', newline='', encoding='utf-8') as f:
    writer = csv.DictWriter(f, fieldnames=selected_columns)
    writer.writeheader()
    writer.writerows(filtered_kevs)

###################################################################################
# Now we download the CISA Vulnrichment catalogue and process it to it's end file #
###################################################################################

# Make sure temp folders exist
gv.logger.info(f"Downloading CISA Vulnrichment data")
vulnrichment_dir = f"{gv.tmp_dir}/cisa_vulnrichment"
tmp_dir = gv.tmp_dir
local_filename = os.path.join(tmp_dir, "cisa_vulnrichment.zip")

gv.logger.info(f"\tDownloading vulnrichment from {gv.cisa_vulnrichment_list}")
response = requests.get(gv.cisa_vulnrichment_list, stream=True)
with open(local_filename, 'wb') as f:
    for chunk in response.iter_content(chunk_size=8192):
        f.write(chunk)
gv.logger.info(f"\tFile downloaded to: {local_filename}")

# Step 3: Extract the ZIP contents
gv.logger.info(f"\tExtracting zip to {gv.tmp_dir}/cisa_vulnrichment/vulnrichment-develop")
with zipfile.ZipFile(local_filename, 'r') as zip_file:
    zip_file.extractall(vulnrichment_dir)  # Change to your desired directory\
gv.logger.info(f"\tDone...")

# Define the root directory to search
# This was generated with AI assistance for json and XML search
gv.logger.info("\tProcessing vulnrichment files...")
root_dir = os.path.join(vulnrichment_dir, "vulnrichment-develop")
output_csv = os.path.join(vulnrichment_dir, "parsed_data.csv")
vulnrichment_db_load_path = output_csv
CVSS_VERSIONS = ["cvssV3_1"]

def find_adp_container(cve_record):
    """Return the CISA ADP Vulnrichment container or None."""
    for container in cve_record.get("containers", {}).get("adp", []):
        if container.get("title") == "CISA ADP Vulnrichment":
            return container
    return None

def find_cna_container(cve_record):
    """Return the CISA CNA Vulnrichment container or None."""
    for container in cve_record.get("containers", {}).get("cna", []).get("problemTypes", {}).get("descriptions", {}):
        if container.get("description", ""):
            return container
    return None

def extract_cvss_fields(container):
    """Return a dict of baseScore and vectorString for each CVSS version."""
    retval = {}
    for metric in container.get("metrics", []):
        for ver in CVSS_VERSIONS:
            if metric.get(ver, {}):
                block = metric.get(ver, {})
                retval[f"{ver}_baseScore"]    = block.get("baseScore", "")
                retval[f"{ver}_vectorString"] = block.get("vectorString", "")
                retval[f"{ver}_scope"]    = block.get("scope", "")
                retval[f"{ver}_attackVector"] = block.get("attackVector", "")
                retval[f"{ver}_baseSeverity"]    = block.get("baseSeverity", "")
                retval[f"{ver}_integrityImpact"] = block.get("integrityImpact", "")
                retval[f"{ver}_userInteraction"]    = block.get("userInteraction", "")
                retval[f"{ver}_attackComplexity"] = block.get("attackComplexity", "")
                retval[f"{ver}_availabilityImpact"]    = block.get("availabilityImpact", "")
                retval[f"{ver}_privilegesRequired"] = block.get("privilegesRequired", "")
                retval[f"{ver}_confidentialityImpact"]    = block.get("confidentialityImpact", "")
    return retval

def extract_ssvc(container):
    """Return Exploitation, Automatability, Technical Impact if present."""
    for metric in container.get("metrics", []):
        other = metric.get("other", {})
        if other.get("type") == "ssvc":
            opts = other.get("content", {}).get("options", [])
            #return {
            #    "ssvc_exploitation":    next((o.get("Exploitation")    for o in opts), ""),
            #    "ssvc_automatable":     next((o.get("Automatable")     for o in opts), ""),
            #    "ssvc_technicalImpact": next((o.get("Technical Impact") for o in opts), ""),
            #}
            retval = {
                "ssvc_exploitation":    opts[0]['Exploitation'],
                "ssvc_automatable":     opts[1]['Automatable'],
                "ssvc_technicalImpact": opts[2]['Technical Impact'],
            }
            return retval
    # setting defaults to lowest because we have no information, but it will be needed in in teh fial 
    retval = {"ssvc_exploitation": "none", "ssvc_automatable": "no", "ssvc_technicalImpact": "partial"}
    return retval

def extract_kev(container):
    """Return KEV dateAdded and reference if present."""
    for metric in container.get("metrics", []):
        other = metric.get("other", {})
        if other.get("type") == "kev":
            content = other.get("content", {})
            return {
                "kev_dateAdded": content.get("dateAdded", ""),
                "kev_reference": content.get("reference", ""),
                "kev_present": "True"
            }
    return {"kev_dateAdded": "", "kev_reference": "", "kev_present": "False"}

def extract_cwes(container):
    """Return semicolon-delimited CWE IDs and descriptions."""
    ids = []
    #descs = []
    for problem in container.get("problemTypes", []):
        for description in problem.get("descriptions", []):
            if description.get("type") == "CWE":
                ids.append(description.get("cweId", ""))
                #descs.append(description.get("description", ""))
    return {
        "cwe_ids":         ";".join(ids),
        #"cwe_descriptions":";".join(descs),
    }

def extract_root_problemtypes(cve_record):
    """Pull NVD-style problemtype descriptions from the root of the record."""
    descriptions = cve_record.get("containers", {}).get("cna", {}).get("problemTypes", {})
    #entries = cve_record.get("problemtype", {}) \
    #                    .get("problemtype_data", [])
    values = []
    for description in descriptions:
        entries = description.get("descriptions", [])
        for entry in entries:
            values.append(entry.get("description", []))
    return {"problem_types": ";".join(values)}

# List to hold parsed JSON objects
parsed_jsons = []
rows = []

# Walk through all subdirectories and files
for subdir, _, files in os.walk(root_dir):
    for file in files:
        if file.lower().startswith("cve-") and file.lower().endswith(".json"):
            file_path = os.path.join(subdir, file)
            #print(f"Parsing file {file_path}")
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    record = json.load(f)
                    #parsed_jsons.append(data)
                #row = {"source_file": file_path}
                #row['cve_id'] = record.get("cveMetadata").get("cveId")
                row = {'cve_id': record.get("cveMetadata").get("cveId")}
                adp = find_adp_container(record)
                if adp:
                    row.update(extract_cvss_fields(adp))
                    #print(extract_cvss_fields(adp))
                    row.update(extract_ssvc(adp))
                    row.update(extract_kev(adp))
                    row.update(extract_cwes(adp))
                else:
                    # initialize empty CVSS & metric fields if no ADP container
                    for ver in CVSS_VERSIONS:
                        row[f"{ver}_baseScore"]    = ""
                        row[f"{ver}_vectorString"] = ""
                        row[f"{ver}_scope"]    = ""
                        row[f"{ver}_attackVector"] = ""
                        row[f"{ver}_baseSeverity"]    = ""
                        row[f"{ver}_integrityImpact"] = ""
                        row[f"{ver}_userInteraction"]    = ""
                        row[f"{ver}_attackComplexity"] = ""
                        row[f"{ver}_availabilityImpact"]    = ""
                        row[f"{ver}_privilegesRequired"] = ""
                        row[f"{ver}_confidentialityImpact"]    = ""
                    row.update(extract_ssvc({"metrics": []}))
                    row.update(extract_kev({"metrics": []}))
                    #row.update({"cwe_ids": "", "cwe_descriptions": ""})
                    row.update({"cwe_ids": ""})

                # Pull root problem type descriptions
                row.update(extract_root_problemtypes(record))

                rows.append(row)

            except Exception as e:
                gv.logger.error(f"\tFailed to parse {file_path}: {e}")

#print(rows)
# Write out to CSV
fieldnames = ["cve_id"]
# CVSS columns
for ver in CVSS_VERSIONS:
    fieldnames += [f"{ver}_baseScore", f"{ver}_vectorString", f"{ver}_scope", f"{ver}_attackVector", f"{ver}_baseSeverity", f"{ver}_integrityImpact", f"{ver}_userInteraction", f"{ver}_attackComplexity", f"{ver}_availabilityImpact", f"{ver}_privilegesRequired", f"{ver}_confidentialityImpact"]
# SSVC & KEV
fieldnames += ["ssvc_exploitation", "ssvc_automatable", "ssvc_technicalImpact"]
fieldnames += ["kev_dateAdded", "kev_reference", "kev_present"]
# CWE & problem types
fieldnames += ["cwe_ids", "problem_types"]

with open(output_csv, "w", newline="", encoding="utf-8") as out_f:
    writer = csv.DictWriter(out_f, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(rows)

gv.logger.info(f"\tWriting CISA Vulnrichment data to {output_csv} complete!")

# Cleaning up after ourselves
cleanup = os.path.join(vulnrichment_dir, "vulnrichment-develop")

try:
    shutil.rmtree(cleanup)
    print("Folder and contents deleted successfully")
except FileNotFoundError:
    print("The folder does not exist")
except PermissionError:
    print("Permission denied to delete the folder")   

#####################################################################
# Now we download the NVD catalogue and process it to it's end file #
#####################################################################

gv.logger.info(f"Processing NVD catalogue.")
# Make sure temp folders exist
nvd_dir = f"{gv.tmp_dir}/nvd"
tmp_dir = gv.tmp_dir

gv.folder_create(nvd_dir)
local_filename = os.path.join(tmp_dir, "nvd_vulnrichment.zip")

gv.logger.info(f"\tDownloading NVD from {gv.cveproject_vulnrichment_list}")
response = requests.get(gv.cveproject_vulnrichment_list, stream=True)
with open(local_filename, 'wb') as f:
    for chunk in response.iter_content(chunk_size=8192):
        f.write(chunk)
gv.logger.info(f"\tFile downloaded to: {local_filename}")

# Step 3: Extract the ZIP contents
gv.logger.info(f"\tExtracting zip to {nvd_dir}/cvelistV5-main/cves")
with zipfile.ZipFile(local_filename, 'r') as zip_file:
    zip_file.extractall(nvd_dir)  # Change to your desired directory\
gv.logger.info(f"\tDone...")

gv.logger.info(f"\tProcessing NVD files.")
# Define all the helper functions and parse NVD data
def find_all(obj, key):
    """Yield every value for `key` found anywhere in nested dict/list."""
    stack = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            if key in cur:
                #print(cur[key])
                yield cur[key]
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)

# -----------------------
# CVSS extraction helpers
# -----------------------
# This was generated with AI assistance for json and XML search
def extract_cvss_entries(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Return list of found cvss-like dicts.
    """
    candidates = []
    q = deque([record])
    seen = set()
    while q:
        cur = q.popleft()
        if id(cur) in seen:
            continue
        seen.add(id(cur))
        if isinstance(cur, dict):
            # cna key required by template
            major_keys = ['cna', 'adp']
            for major_key in major_keys:
                top_cur = cur.get(major_key, {})
                # candidate: must have 'vectorString'
                for key in ["vectorString"]:
                    if key in json.dumps(top_cur):
                        if isinstance(top_cur, list):
                            for cur_index in top_cur:
                                if "metrics" in cur_index:
                                    if len(list(find_all(cur_index.get("metrics"), key))) > 0:
                                        candidates.append(cur_index.get("metrics"))
                                        break
                #for v in top_cur.values():
                #    q.append(v)
        elif isinstance(cur, list):
            for item in cur:
                q.append(item)
    # do light filtering: keep only dicts (remove very shallow mismatch)
    return [c for c in candidates if isinstance(c, list)]

def normalize_cvss(found_kv_pairs: Dict[str, Any]):# -> Dict[str, Any]:
    """
    Extract CVSS information from our found dicts
    Able to have multiple CVSS values returned as one file might contani multiple versions worth of information
    """
    # Normalize common key names
    version_keys = ["version","cvssVersion","cvss_version","cvssV3","cvssV2","cvssV4"]
    #version = cv.get("version") or cv.get("cvssVersion") or cv.get("cvss_version") or cv.get("cvssV3") or cv.get("cvssV2")
    vector_keys = ["vectorString","vector_string","vector"]
    base_keys = ["baseScore","base_score","score","base"]
    cvss = []
    for kv_pair in found_kv_pairs[0]:
        version = None
        base = None
        vector = None
        cvss_metrics = {}
        for vector_key in vector_keys:
            # If we find a vector, we know we're in the right spot to allow the version check, otherwise, no
            if len(list(find_all(kv_pair, vector_key))) > 0:
                vector = list(find_all(kv_pair, vector_key))[0]
                for version_key in version_keys:
                    if len(list(find_all(kv_pair, version_key))) > 0:
                        version = list(find_all(kv_pair, version_key))[0]
                for base_key in base_keys:
                    if len(list(find_all(kv_pair, base_key))) > 0:
                        base = list(find_all(kv_pair, base_key))[0]
        cvss_metrics['version'] = version
        cvss_metrics['base'] = base
        cvss_metrics['vector'] = vector
        if version == None and base == None and vector == None:
            varNone = None
        else:
            cvss.append(cvss_metrics)
    return cvss

# -----------------------
# SSVC extraction
# -----------------------
# This was generated with AI assistance for json and XML search
def extract_ssvc2(record: Dict[str, Any]) -> Dict[str, Optional[Any]]:
    """
    Find SSVC-related fields. Common SSVC keys: ssvc, ssvc_score, ssvc_exploitation, ssvc_automatable, ssvc_technical_impact
    Return a dict with keys ssvc_exploitation, ssvc_automatable, ssvc_technical_impact
    """
    ssvc = {}
    candidates = []
    ssvc_keys = ['Exploitation','Automatable','Technical Impact']
    for ssvc_key in ssvc_keys:
        ssvc[ssvc_key] = None
    q = deque([record])
    seen = set()
    while q:
        cur = q.popleft()
        if id(cur) in seen:
            continue
        seen.add(id(cur))
        if isinstance(cur, dict):
            # cna key required by template
            major_keys = ['cna', 'adp']
            for major_key in major_keys:
                top_cur = cur.get(major_key, {})
                #if "Exploitation" in json.dumps(top_cur) and "Automatable" in json.dumps(top_cur) and "Technical Impact" in json.dumps(top_cur):
                if all(ssvc_key in json.dumps(top_cur) for ssvc_key in ssvc_keys):
                    if isinstance(top_cur, list):
                        for cur_index in top_cur:
                            #if "metrics" in cur_index:
                            if all(ssvc_key in json.dumps(cur_index) for ssvc_key in ssvc_keys):
                                for ssvc_key in ssvc_keys:
                                    if len(list(find_all(cur_index.get("metrics"), ssvc_key))) > 0:
                                        ssvc[ssvc_key] = list(find_all(cur_index.get("metrics"), ssvc_key))[0]
                                    else:
                                        ssvc[ssvc_key] = None
                                break
                #for v in top_cur.values():
                #    q.append(v)
        elif isinstance(cur, list):
            for item in cur:
                q.append(item)
    return {
        "ssvc_exploitation": ssvc["Exploitation"],
        "ssvc_automatable": ssvc["Automatable"],
        "ssvc_technical_impact": ssvc["Technical Impact"],
    }

# -----------------------
# CISA KEV and is_exploitable heuristics
# -----------------------
# This was generated with AI assistance for json and XML search
def extract_cisa_kev(record: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
    """
    Heuristic checks for CISA Known Exploited Vulnerabilities (KEV).
    Looks for keys like 'cisaKEV', 'cisa_kev', 'cisa', 'kev', and references to 'CISA KEV'.
    If found, returns (True, date_added) where date_added may be None if not present.
    """
    # The text we want to search for is: known-exploited-vulnerabilities-catalog
    # CISA puts links to their catalog in their OTHER entries so this is part nof the URL that is consistent
    # direct keys
    date_added = None
    kev = False
    cisa_kev_keys = ["cisa_kev", "cisaKEV", "CISA_KEV", "cisaKev", "cisa", "kev"]
    q = deque([record])
    seen = set()
    while q:
        cur = q.popleft()
        if id(cur) in seen:
            continue
        seen.add(id(cur))
        if isinstance(cur, dict):
            # cna key required by template
            major_keys = ['cna', 'adp']
            for major_key in major_keys:
                top_cur = cur.get(major_key, {})
                #if "Exploitation" in json.dumps(top_cur) and "Automatable" in json.dumps(top_cur) and "Technical Impact" in json.dumps(top_cur):
                if "known-exploited-vulnerabilities-catalog" in json.dumps(top_cur):
                    if isinstance(top_cur, list):
                        for cur_index in top_cur:
                            #if "metrics" in cur_index:
                            if "known-exploited-vulnerabilities-catalog" in json.dumps(cur_index):
                                if len(list(find_all(cur_index.get("metrics"), "dateAdded"))) > 0:
                                    date_added = list(find_all(cur_index.get("metrics"), "dateAdded"))[0]
                                    kev = True
                                    return True, date_added
                                else:
                                    date_added = None
                                    kev = False
                                break
                #for v in top_cur.values():
                #    q.append(v)
        elif isinstance(cur, list):
            for item in cur:
                q.append(item)
    return False, None

# -----------------------
# CWE and problem type
# -----------------------
# This was generated with AI assistance for json and XML search
def extract_cwe_ids_and_problem_type(record: Dict[str, Any]) -> Tuple[List[str], Optional[str]]:
    """
    CWE IDs commonly in 'problemtype' -> 'problemtype_data' -> entries with 'description' strings containing 'CWE-123'.
    Problem type (human-friendly) often in 'problemtype' or in the CNA container 'problem_types' or 'problemtype' descriptions.
    We'll try several common places.
    """
    cwe_ids = set()
    q = deque([record])
    seen = set()
    while q:
        cur = q.popleft()
        if id(cur) in seen:
            continue
        seen.add(id(cur))
        if isinstance(cur, dict):
            # cna key required by template
            major_keys = ['cna', 'adp']
            for major_key in major_keys:
                top_cur = cur.get(major_key, {})
                if "cweId" in json.dumps(top_cur):
                    if isinstance(top_cur, list):
                        for cur_index in top_cur:
                            #if "metrics" in cur_index:
                            if "cweId" in json.dumps(cur_index):
                                if len(list(find_all(cur_index, "cweId"))) > 0:
                                    # We want ALL the CWE ID's that are listed for this vulnerability, so joining them together as a string
                                    cwe_ids = ";".join(list(set(find_all(cur_index, "cweId"))))
                                    return cwe_ids
                                else:
                                    cwe_ids = None
                                break
                #for v in top_cur.values():
                #    q.append(v)
        elif isinstance(cur, list):
            for item in cur:
                q.append(item)

    return sorted(cwe_ids)

"""
Actually do the extraction now that we defined the helper functions
"""
# Create needed variables:
# Define the root directory to search
root_dir = os.path.join(nvd_dir, "cvelistV5-main/cves")
output_csv = os.path.join(nvd_dir, "parsed_data.csv")
nvd_db_load_path = output_csv
CVSS_VERSIONS = ["cvssV3_1"]
# List to hold parsed JSON objects
parsed_jsons = []
rows = []

retval = []
header_row = "cve_id,date_published,date_updated,state,cvss_version,cvss_base_score,cvss_vector_string,cisa_kev,cisa_kev_date_added,is_exploitable,cwe_ids,ssvc_exploitation,ssvc_automatable,ssvc_technical_impact"
retval.append(header_row)
rows.append(header_row)

# Walk through all subdirectories and files
for subdir, _, files in os.walk(root_dir):
    for file in files:
        if file.lower().startswith("cve-") and file.lower().endswith(".json"):
            file_path = os.path.join(subdir, file)
            #print(f"Parsing file {file_path}")
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    doc = json.load(f)
                    #parsed_jsons.append(data)
                out: Dict[str, Any] = {}
                possible_roots = []
                if isinstance(doc, dict):
                    # common top-level containers in the schema
                    for candidate in ("cnaContainer", "cnaPublishedContainer", "cve", "containers", "CVE_data_meta", "CVE"):
                        if candidate in doc:
                            possible_roots.append(doc[candidate])
                    # also use the whole doc as candidate
                    possible_roots.append(doc)
                else:
                    possible_roots.append(doc)

                # pick the first dict-like candidate
                record = None
                for r in possible_roots:
                    if isinstance(r, dict):
                        record = r
                        break
                if record is None:
                    gv.logger.error(f"\tCannot find CVE record object in file.")
                    #sys.exit(2)

                cve_id = None
                for key in ["cveId", "CVE", "cve_id", "cveId"]:
                    if key in doc.get('cveMetadata', {}):
                        cve_id = doc.get('cveMetadata', {}).get(key, "")
                        break
                #out["cve_id"] = cve_id

                # dates and state (many possible keys)
                date_published = None
                for key in ["datePublished", "date_published", "datePublic", "publishedDate"]:
                    if key in doc.get('cveMetadata', {}):
                        date_published = doc.get('cveMetadata', {}).get(key, "")
                        break

                date_updated = None
                for key in ["dateUpdated", "date_updated", "lastModified", "updated"]:
                    if key in doc.get('cveMetadata', {}):
                        date_updated = doc.get('cveMetadata', {}).get(key, "")
                        break

                state = None
                for key in ["state", "cve_state", "status"]:
                    if key in doc.get('cveMetadata', {}):
                        state = doc.get('cveMetadata', {}).get(key, "")
                        break
                #out["cve_id"] = cve_id
                #out["date_published"] = date_published
                #out["date_updated"] = date_updated
                #out["state"] = state

                # Setting remaining values to None so they are only applied if a value is found
                out["cvss_version"] = str(None)
                out["cvss_base_score"] = str(None)
                out["cvss_vector_string"] = str(None)
                out["ssvc_exploitation"] = str(None)
                out["ssvc_automatable"] = str(None)
                out["ssvc_technical_impact"] = str(None)
                out["cisa_kev"] = str(None)
                out["cisa_kev_date_added"] = str(None)
                out["is_exploitable"] = str(False)
                out["cwe_ids"] = str(None)
                cisa_date = str(None)
                cisa_bool = str(False)

                # CVSS: return all cvss versions if multiple are included. This is necessary for research purposes
                # In reality, the most useful is the latest CVSS version as they tend to grow more discerning and accurate
                # We will need all CVSS versions available; however, we will use it to statistically upscale old versions
                # to new versions where new versions are not available.
                cvss_entries = extract_cvss_entries(record)
                if len(cvss_entries) > 0:
                    normalized = normalize_cvss(cvss_entries)
                else:
                    normalized = []
                # We are going to wait to add our CVSS versions to our string until the very end, as this is the only item that we 
                # can expect an array for

                # SSVC
                ssvc = extract_ssvc2(record)
                #out.update(ssvc)

                # CISA KEV
                cisa_bool, cisa_date = extract_cisa_kev(record)
                #out["cisa_kev"] = bool(cisa_bool)
                #out["cisa_kev_date_added"] = cisa_date

                # We want all CVSS version info in our output
                if len(normalized) > 0:
                    for normal_cvss in normalized:
                        label_version = (normal_cvss.get("version")).replace(".","")

                        # is_exploitable heuristic
                        # if cisa_bool is true, cisa_kev says it's been exploited
                        # If ssvc_exploitation is not set to none, then cisa_vulnrichment says it has seen at least POC code
                        # if CVSS 4.0 exploit maturity is set to E/P (Proof of concept) or E/A (Attacked) it's exploitable
                        # https://www.first.org/cvss/specification-document
                        if cisa_bool == True or out['ssvc_exploitation'] != "None" or "/E:A" in normal_cvss.get("vector") or "/E:P" in normal_cvss.get("vector"):
                            #out["is_exploitable"] = True
                            is_exploitable = True
                        else:
                            #out["is_exploitable"] = False
                            is_exploitable = False

                        # CWE ids and problem type
                        cwe_ids = extract_cwe_ids_and_problem_type(record)
                        #out["cwe_ids"] = cwe_ids

                        out["cve_id"] = cve_id
                        out["cvss_version"] = normal_cvss.get("version")
                        out["cvss_baseScore"] = normal_cvss.get("base")
                        out["cvss_vectorString"] = normal_cvss.get("vector")
                        out["date_published"] = date_published
                        out["date_updated"] = date_updated
                        out["state"] = state
                        out["cisa_kev"] = bool(cisa_bool)
                        out["cisa_kev_date_added"] = cisa_date
                        out["cwe_ids"] = cwe_ids
                        #out.update(ssvc)
                        out["is_exploitable"] = is_exploitable
                        #"cve_id,date_published,date_updated,state,cvss_version,cvss_base_score,cvss_vector_string,cisa_kev,cisa_kev_date_added,is_exploitable,cwe_ids,ssvc_exploitation,ssvc_automatable,ssvc_technical_impact"
                        row = ",".join([str(cve_id),str(date_published),str(date_updated),str(state),normal_cvss.get("version"),str(normal_cvss.get("base")),normal_cvss.get("vector"),str(bool(cisa_bool)),str(cisa_date),str(is_exploitable),str(cwe_ids),str(ssvc['ssvc_exploitation']),str(ssvc['ssvc_automatable']),str(ssvc['ssvc_technical_impact'])])
                        #header_row = "cve_id,             date_published,                      date_updated,                    state,             cvss_version,                             cvss_base_score,                               cvss_vector_string,                            cisa_kev,                       cisa_kev_date_added,                 is_exploitable,                      cwe_ids"
                        #row =        {"cve_id":str(cve_id),"date_published":str(date_published),"date_updated":str(date_updated),"state":str(state),"cvss_version":normal_cvss.get("version"),"cvss_base_score":str(normal_cvss.get("base")),"cvss_vector_string":normal_cvss.get("vector"),"cisa_kev":str(bool(cisa_bool)),"cisa_kev_date_added":str(cisa_date),"is_exploitable":str(is_exploitable),"cwe_ids":str(cwe_ids),"ssvc_exploitation":str(ssvc['ssvc_exploitation']),"ssvc_automatable":str(ssvc['ssvc_automatable']),"ssvc_technical_impact":str(ssvc['ssvc_technical_impact'])}
                        rows.append(row)
                        if "0000" in str(len(rows)):
                            # Not logging this because this is just to show humans it's moving
                            print(len(rows))
                        #",".join((map(str,list(normalized[0].values()))))
                        #retval.append(",".join((map(str,list(out.values())))))
                        #rows.append(out)
                else:
                    #retval.append(",".join((map(str,list(out.values())))))
                    row = ",".join([str(cve_id),str(date_published),str(date_updated),str(state),str(None),str(None),str(None),str(bool(cisa_bool)),str(cisa_date),str(False),str(None),str(ssvc['ssvc_exploitation']),str(ssvc['ssvc_automatable']),str(ssvc['ssvc_technical_impact'])])
                    rows.append(row)
                    if "0000" in str(len(rows)):
                        # Not logging this because this is just to show humans it's moving
                        print(len(rows))
            except Exception as e:
                gv.logging.error(f"\tFailed to parse {file_path}: {e}")

"""
Write the output CSV file
"""

#print(rows)

output_csv = os.path.join(nvd_dir, "nvd_parsed_data.csv")
nvd_db_load_path = output_csv
with open(output_csv, "w", newline="", encoding="utf-8") as out_f:
    for row in rows:
        out_f.write(row + '\n')
    #out_f.writelines(rows)
    #writer = csv.DictWriter(out_f, fieldnames=fieldnames)
    #writer.writeheader()
    #writer.writerows(rows)

gv.logger.info(f"\tWriting NVD Vulnrichment data to {output_csv} complete!")

cleanup = f"{nvd_dir}/cvelistV5-main/cves"

try:
    shutil.rmtree(cleanup)
    print("Folder and contents deleted successfully")
except FileNotFoundError:
    print("The folder does not exist")
except PermissionError:
    print("Permission denied to delete the folder")   

######################################################################
# Now we download the EPSS catalogue and process it to it's end file #
######################################################################

# gv.epss_list = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

gv.logger.info(f"Downloading EPSS data")

tmp_dir = gv.tmp_dir
epss_dir = os.path.join(tmp_dir, "epss")
gv.folder_create(epss_dir)
local_filename = os.path.join(tmp_dir, "epss_scores-current.csv.gz")
gzip_outfile = os.path.join(epss_dir, "epss_scores-current.csv")
epss_db_load_path = gzip_outfile

gv.logger.info(f"\tDownloading EPSS data from {gv.epss_list}")
response = requests.get(gv.epss_list, stream=True)
with open(local_filename, 'wb') as f:
    for chunk in response.iter_content(chunk_size=8192):
        f.write(chunk)
gv.logger.info(f"\tFile downloaded to: {local_filename}")

# Step 3: Extract the ZIP contents
gv.logger.info(f"\tExtracting zip to {gzip_outfile}")
with gzip.open(local_filename, 'rb') as gzip_file, open(gzip_outfile, "wb") as file_out:
    shutil.copyfileobj(gzip_file, file_out)
gv.logger.info(f"\tDone...")

# I have not found EPSS data to be super helpful so not really processing.

###########################################################################
# Now we download the exploitdb catalogue and process it to it's end file #
###########################################################################
# gv.exploitdb_list = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/ghdb.xml"

gv.logger.info("Downloading exploitdb data.")

tmp_dir = gv.tmp_dir
exploitdb_dir = os.path.join(tmp_dir, "exploitdb")
os.makedirs(tmp_dir, exist_ok=True)
gv.folder_create(exploitdb_dir)
local_filename = os.path.join(tmp_dir, "ghdb.xml")

gv.logger.info(f"\tDownloading file from {gv.exploitdb_list}")
response = requests.get(gv.exploitdb_list, stream=True)
with open(local_filename, 'wb') as f:
    for chunk in response.iter_content(chunk_size=8192):
        f.write(chunk)
gv.logger.info(f"\tFile downloaded to: {local_filename}")

gv.logger.info(f"\tProcessing exploitdb data")
"""
# Extract the CVE contents
"""
# This was generated with AI assistance for json and XML search
# Parse XML and locate <ghdb> element
tree = ET.parse(local_filename)
root = tree.getroot()
ghdb = root
if ghdb is None:
    raise ValueError("No <ghdb> element found in XML")

total = len(ghdb)
exploited = set()
prev_pct = -1

# Iterate through each exploit entry
for i, exploit in enumerate(ghdb, start=1):
    # Extract the textualDescription text (if present)
    desc_elem = exploit.find('textualDescription')
    raw = desc_elem.text or ""

    # Regex for “YYYY-NNNN…” following “CVE: ”
    m = re.search(r'(?<=CVE:\s)\d{4}-\d{4,7}', raw)
    if m:
        exploited.add(f"CVE-{m.group(0)}")

#exploited

output_csv = os.path.join(exploitdb_dir, "exploitdb_parsed_data.csv")
exploitdb_db_load_path = output_csv
with open(output_csv, "w", newline="", encoding="utf-8") as out_f:
    for row in exploited:
        out_f.write(row + '\n')
    #out_f.writelines(rows)
    #writer = csv.DictWriter(out_f, fieldnames=fieldnames)
    #writer.writeheader()
    #writer.writerows(rows)

gv.logger.info(f"\tWriting Exploitdb data to {output_csv} complete!")

##################################################################################
# Now we download the vulncheck nvd2++ catalogue and process it to it's end file #
##################################################################################
# gv.vulncheck_nvd2_list = "https://api.vulncheck.com/v3/backup/nist-nvd2"

gv.logger.info("Downloading vulncheck nvd2++ data."
               )
headers = {
"Accept": "application/json",
"Authorization": f"Bearer {gv.vulncheck_api_key}"}

tmp_dir = gv.tmp_dir
vulncheck_nvd2 = os.path.join(tmp_dir, "vulncheck_nvd2")
gv.folder_create(vulncheck_nvd2)
local_filename = os.path.join(tmp_dir, "vulncheck_nistnvd2_data.zip")

# Check if file exists and is older than 23 hours
if os.path.exists(local_filename):
    gv.logger.info(f"\tDeleting previous run file {local_filename}.")
    try:
        os.remove(local_filename)
    except FileNotFoundError:
        gv.logger.error(f"\tFile {local_filename} not found.")
    except PermissionError:
        gv.logger.error(f"Permission denied.")

gv.logger.info(f"\tDownloading from {gv.vulncheck_nvd2_list}")
response = requests.get(gv.vulncheck_nvd2_list, headers=headers, stream=True)
zip_file = requests.get(json.loads(response.content.decode('utf-8')).get("data")[0].get("url"), stream=True)
with open(local_filename, 'wb') as f:
    for chunk in zip_file.iter_content(chunk_size=8192):
        f.write(chunk)
gv.logger.info(f"\tFile downloaded to: {local_filename}")

# Step 3: Extract the ZIP contents
gv.logger.info(f"\tExtracting zip to {vulncheck_nvd2}")
with zipfile.ZipFile(local_filename, 'r') as zip_file:
    zip_file.extractall(vulncheck_nvd2)  # Change to your desired directory\
gv.logger.info(f"\tDone...")

gv.logger.info(f"\tProcessing NVD2++ data")
#############################################
# Walk through all subdirectories and files #
#############################################
# This was generated with AI assistance for json and XML search
for subdir, _, files in os.walk(vulncheck_nvd2):
    for file in files:
        if file.lower().startswith("nvdcve-") and file.lower().endswith(".json.gz"):
            file_path = os.path.join(subdir, file)

            # Extract the GZIP contents
            gv.logger.info(f"\tExtracting zip from {file_path}")
            with gzip.open(file_path, 'rb') as gzip_file, open((file_path.replace(".gz","")), "wb") as file_out:
                shutil.copyfileobj(gzip_file, file_out)
                #shutil.rmtree(gzip_file)
                os.remove(file_path)
            #print(f"Done...")
    gv.logger.info(f"\tDone unzipping all files...")

"""
# Extract the CVE contents
"""
# This was generated with AI assistance for json and XML search
# Create needed variables:
# Define the root directory to search
root_dir = vulncheck_nvd2
output_csv = os.path.join(vulncheck_nvd2, "parsed_data.csv")
vulncheck_nvd2_db_load_path = output_csv
#CVSS_VERSIONS = ["cvssMetricV2","cvssMetricV30","cvssMetricV31", "cvssMetricV40"]
CVSS_VERSIONS = ["2","3.0","3.1", "4.0"]
# List to hold parsed JSON objects
parsed_jsons = []
rows = []
header_row = "cve_id,date_published,date_updated,state,cvss_version,cvss_base_score,cvss_vector_string,exploitability_score,impact_score,cwe_ids"
rows.append(header_row)

# Walk through all subdirectories and files
for subdir, _, files in os.walk(root_dir):
    for file in files:
        if file.lower().startswith("nvdcve-") and file.lower().endswith(".json"):
            file_path = os.path.join(subdir, file)
            gv.logger.info(f"\tParsing file {file_path}")
            #print(f"Parsing file {file_path}")
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    doc = json.load(f)
                    #parsed_jsons.append(data)
                out: Dict[str, Any] = {}
                possible_roots = []
                vulnerabilities = doc.get("vulnerabilities")
                for cve in vulnerabilities:
                    find_all(cve,"cve")
                    row = None
                    cve_id = str(None)
                    cve_id = cve.get('cve').get('id')
                    #print(f"Parsing CVE: {cve_id}")
                    # Default values
                    #"cve_id,date_published,date_updated,state,cvss_version,cvss_base_score,cvss_vector_string,exploitability_score,impact_score,cwe_ids"
                    vectorString = str(None)
                    baseScore = str(None)
                    version = str(None)
                    exploitabilityScore = str(None)
                    impactScore = str(None)
                    cwe_ids = str(None)
                    date_published = str(None)
                    date_updated = str(None)
                    state = str(None)

                    # Now get the real values
                    cwe_id_list = []
                    if "cwe-" in json.dumps(cve) or "CWE-" in json.dumps(cve):
                        try:
                        #if len(cve.get('cve').get('weaknesses')) > 0:
                            for cwe_id in cve.get('cve').get('weaknesses')[0].get("description"):
                                cwe_id_list.append(cwe_id.get("value"))
                        except Exception as e:
                        #else:
                            gv.logger.error(f"\tFailed to correctly parse CWE search in file {file_path}: {e}")
                            pattern = r'\bcwe-\d{1,5}\b'
                            raw_data = json.dumps(cve)
                            cwe_id_list = re.findall(pattern, raw_data, flags=re.IGNORECASE)
                        cwe_ids = ";".join(cwe_id_list)
                    else:
                        cwe_ids = str(None)
                    date_published = cve.get('cve').get('published')
                    date_updated = cve.get('cve').get('lastModified')
                    state = cve.get('cve').get('vulnStatus')
                    for cvss_version in CVSS_VERSIONS:
                        #row = None
                        cvssV = cvss_version.replace(".","")
                        if cve.get('cve').get('metrics').get(f"cvssMetricV{cvssV}"):
                            cvss_data = cve.get('cve').get('metrics').get(f"cvssMetricV{cvssV}")[0]
                            if cvss_data:
                                vectorString = list(find_all(cvss_data,'vectorString'))[0]
                                baseScore = str(list(find_all(cvss_data,'baseScore'))[0])
                                version = str(list(find_all(cvss_data,'version'))[0])
                                if len(list(find_all(cvss_data,'exploitabilityScore'))) > 0:
                                    exploitabilityScore = str(list(find_all(cvss_data,'exploitabilityScore'))[0])
                                if len(list(find_all(cvss_data,'impactScore'))) > 0:
                                    impactScore = str(list(find_all(cvss_data,'impactScore'))[0])
                                row = f"{cve_id},{date_published},{date_updated},{state},{version},{baseScore},{vectorString},{exploitabilityScore},{impactScore},{cwe_ids}"
                                rows.append(row)
                    
                    # Writing a row
                    if row == None and cve_id != None:
                        row = f"{cve_id},{date_published},{date_updated},{state},{version},{baseScore},{vectorString},{exploitabilityScore},{impactScore},{cwe_ids}"
                        rows.append(row)

                    #if "0000" in str(len(rows)):
                    #    print(len(rows))
                    #",".join((map(str,list(normalized[0].values()))))
                    #retval.append(",".join((map(str,list(out.values())))))
                    #rows.append(out)
                #gv.logger.info(f"\tCleaning up file {file_path}")
                #Path(file).unlink(missing_ok=True)
                #if os.path.exists(file):
                #    gv.logger.error(f"Error deleting file {file_path}")
            except Exception as e:
                gv.logger.error(f"\tFailed to parse {file_path}: {e}")
                #gv.logger.info(f"\tCleaning up file {file_path}")
                #Path(file).unlink(missing_ok=True)
                #if os.path.exists(file):
                #    gv.logger.error(f"Error deleting file {file_path}")
        gv.logger.info(f"\tDone with file {file}")
        # Cleaning up after ourselves
        #gv.logger.info(f"\tCleaning up file {file_path}")
        #Path(file).unlink(missing_ok=True)
        #if os.path.exists(file):
        #    gv.logger.error(f"Error deleting file {file_path}")

"""
Now we write nvd vulncheck2 data to output CSV
"""
# This was generated with AI assistance for json and XML search
output_csv = os.path.join(vulncheck_nvd2, "vulncheck_nvd2_parsed_data.csv")
gv.logger.info(f"\tWriting parsed data to {output_csv}")
vulncheck_nvd2_db_load_path = output_csv
with open(output_csv, "w", newline="", encoding="utf-8") as out_f:
    for row in rows:
        out_f.write(row + '\n')

fieldnames = header_row.split(",")
unique = set()
with open(output_csv, newline='', encoding='utf-8') as f:
    reader = csv.DictReader(f)
    for row in reader:
        unique.add(row['cve_id'])

#print(f"Number of unique CVE IDs: {len(unique)}")
#print(f"Number of total lines in file: {len(rows)}")

gv.logger.info(f"\tWriting Vulncheck NVD2++ data to {output_csv} complete!")

# Define directory and pattern
directory = vulncheck_nvd2
pattern = "nvdcve*.json"  # Matches the JSON files

# Get list of files matching the pattern
files = glob.glob(os.path.join(directory, pattern))

# Delete each file
for file in files:
    try:
        os.remove(file)
        gv.logger.info(f"Deleted: {file}")
    except Exception as e:
        gv.logger.error(f"Error deleting {file}: {e}")   


"""
cleanup = f"{vulncheck_nvd2}"

try:
    shutil.rmtree(cleanup)
    print("Folder and contents deleted successfully")
except FileNotFoundError:
    print("The folder does not exist")
except PermissionError:
    print("Permission denied to delete the folder")   
"""


"""
Now we download the vulncheck mitre++ catalogue and process it to it's end file
# gv.vulncheck_mitre_list = "https://api.vulncheck.com/v3/backup/mitre-cvelist-v5"
"""
#gv.vulncheck_mitre_list = "https://api.vulncheck.com/v3/backup/mitre-cvelist-v5"

headers = {
"Accept": "application/json",
"Authorization": f"Bearer {gv.vulncheck_api_key}"}

gv.logger.info("Downloading vulncheck mitre++ data")

tmp_dir = gv.tmp_dir
vulncheck_mitre = os.path.join(tmp_dir, "vulncheck_mitre")
gv.folder_create(vulncheck_mitre)
local_filename = os.path.join(tmp_dir, "vulncheck_mitrecvelistv5_data.zip")

if os.path.exists(local_filename):
    try:
        os.remove(local_filename)
    except FileNotFoundError:
        print("File not found.")
    except PermissionError:
        print("Permission denied.")
    except e:
        print(f"Unknown error {e}")

#print(f"Downloading vulncheck mitre zip...")
gv.logger.info(f"\tDownloading data from {gv.vulncheck_mitre_list}")
response = requests.get(gv.vulncheck_mitre_list, headers=headers, stream=True)
zip_file = requests.get(json.loads(response.content.decode('utf-8')).get("data")[0].get("url"), stream=True)
with open(local_filename, 'wb') as f:
    for chunk in zip_file.iter_content(chunk_size=8192):
        f.write(chunk)
gv.logger.info(f"\tFile downloaded to: {local_filename}")

time.sleep(2)

# Step 3: Extract the ZIP contents
gv.logger.info(f"\tExtracting zip to {vulncheck_mitre}")
with zipfile.ZipFile(local_filename, 'r') as zip_file:
    zip_file.extractall(vulncheck_mitre)  # Change to your desired directory\
gv.logger.info(f"\tDone...")

"""
# Extract mitre the CVE contents
"""
gv.logger.info(f"\tExtracting CVE contents.")
# This was generated with AI assistance for json and XML search
root_dir = vulncheck_mitre
output_csv = os.path.join(vulncheck_mitre, "vulncheck_mitre_parsed_data.csv")
#CVSS_VERSIONS = ["cvssMetricV2","cvssMetricV30","cvssMetricV31", "cvssMetricV40"]
CVSS_VERSIONS = ["2","3.0","3.1", "4.0"]
# List to hold parsed JSON objects
parsed_jsons = []
rows = []
header_row = "cve_id,date_published,date_updated,state,cvss_version,cvss_base_score,cvss_vector_string,cwe_ids"
rows.append(header_row)

file_path = os.path.join(root_dir, "mitre-cve.json")
try:
    with open(file_path, 'r', encoding='utf-8') as f:
        #doc = json.load(f)
        out: Dict[str, Any] = {}
        possible_roots = []
        #vulnerabilities = doc.get("vulnerabilities")
        #for cve in doc:
        for cve in ijson.items(f, "item"):
            find_all(cve,"cve")
            row = None
            cve_id = str(None)
            cve_id = cve.get('cve')[0]
            #print(f"Parsing CVE: {cve_id}")
            # Default values
            #"cve_id,date_published,date_updated,state,cvss_version,cvss_base_score,cvss_vector_string,exploitability_score,impact_score,cwe_ids"
            vectorString = str(None)
            baseScore = str(None)
            version = str(None)
            exploitabilityScore = str(None)
            impactScore = str(None)
            cwe_ids = str(None)
            date_published = str(None)
            date_updated = str(None)
            state = str(None)

            # Now get the real values
            cwe_id_list = []
            raw_data = str(cve)

            pattern = r'\bcwe-\d{1,5}\b'
            cwe_id_list = re.findall(
                pattern,
                raw_data,
                flags=re.IGNORECASE
            )
            if len(cwe_id_list) > 0:
                cwe_ids = ";".join(cwe_id_list)
            else:
                cwe_ids = str(None) 
            date_published = cve.get('mitre_ref').get('cveMetadata').get('datePublished')
            date_updated = cve.get('mitre_ref').get('cveMetadata').get('dateUpdated')
            state = cve.get('mitre_ref').get('cveMetadata').get('state')
            if cve.get('mitre_ref').get('containers').get("cna").get("metrics"):
                for cvss_metric in cve.get('mitre_ref').get('containers').get("cna").get("metrics"):
                    for cvss_version in CVSS_VERSIONS:
                        #row = None
                        cvssV = cvss_version.replace(".","_")
                        #if cve.get('cve').get('metrics').get(f"cvssMetricV{cvssV}"):
                        if cvss_metric.get(f"cvssV{cvssV}"):
                            cvss_data = cvss_metric.get(f"cvssV{cvssV}")
                            if cvss_data:
                                vectorString = list(find_all(cvss_data,'vectorString'))[0]
                                # There were a few entries that had all other CVSS metrics but not base score for some reason?
                                #baseScore = str(list(find_all(cvss_data,'baseScore'))[0])
                                if len(list(find_all(cvss_data,'baseScore'))) > 0:
                                    baseScore = str(list(find_all(cvss_data,'baseScore'))[0])
                                version = str(list(find_all(cvss_data,'version'))[0])
                                row = f"{cve_id},{date_published},{date_updated},{state},{version},{baseScore},{vectorString},{cwe_ids}"
                                rows.append(row)
                    
                    # Writing a row
                    if row == None and cve_id != None:
                        row = f"{cve_id},{date_published},{date_updated},{state},{version},{baseScore},{vectorString},{cwe_ids}"
                        rows.append(row)
            else:
                row = f"{cve_id},{date_published},{date_updated},{state},{version},{baseScore},{vectorString},{cwe_ids}"
                rows.append(row)

            if "0000" in str(len(rows)):
                print(len(rows))
            #",".join((map(str,list(normalized[0].values()))))
            #retval.append(",".join((map(str,list(out.values())))))
            #rows.append(out)
except Exception as e:
    gv.logger.error(f"Failed to parse {file_path}: {e}")

# cleaning up after ourselves
Path(file_path).unlink(missing_ok = True)

"""
Here we save our file data
"""
output_csv = os.path.join(vulncheck_mitre, "vulncheck_mitre_parsed_data.csv")
gv.logger.info(f"\tSaving data to {output_csv}")
vulncheck_mitre_db_load_path = output_csv
with open(output_csv, "w", newline="", encoding="utf-8") as out_f:
    for row in rows:
        out_f.write(row + '\n')

fieldnames = header_row.split(",")
unique = set()
with open(output_csv, newline='', encoding='utf-8') as f:
    reader = csv.DictReader(f)
    for row in reader:
        unique.add(row['cve_id'])

#print(f"Number of unique CVE IDs: {len(unique)}")
#print(f"Number of total lines in file: {len(rows)}")

gv.logger.info(f"\tWriting Vulncheck Mitre++ data to {output_csv} complete!")

#######################
# NOW WE GET CWE DATA #
#######################
gv.logger.info(f"Downloading CWE data")
"""
Now we download the CWE data and process it to it's end file
"""
cwe_download_file = "https://cwe.mitre.org/data/csv/1000.csv.zip"

# Make sure temp folders exist
cwe_dir = f"{gv.tmp_dir}/cwe"
tmp_dir = gv.tmp_dir
gv.folder_create(cwe_dir)
local_filename = os.path.join(tmp_dir, "1000.csv.zip")

gv.logger.info(f"\tDownloading from {cwe_download_file}")
response = requests.get(cwe_download_file, stream=True)
with open(local_filename, 'wb') as f:
    for chunk in response.iter_content(chunk_size=8192):
        f.write(chunk)
gv.logger.info(f"\tFile downloaded to {local_filename}")

# Step 3: Extract the ZIP contents
gv.logger.info(f"\tExtracting zip to {cwe_dir}")
with zipfile.ZipFile(local_filename, 'r') as zip_file:
    zip_file.extractall(cwe_dir)  # Change to your desired directory\
gv.logger.info(f"\tDone...")

#########################
# NOW WE GET CAPEC DATA #
#########################

gv.logger.info(f"Downloading CAPEC file for CWE mapping")

# Make sure temp folders exist
gv.folder_create(gv.capec_dir)
local_filename = os.path.join(gv.capec_dir, "658.csv.zip")

gv.logger.info(f"\tDownloading capec file from {gv.capec_zip_url}")
response = requests.get(gv.capec_zip_url, stream=True)
with open(local_filename, 'wb') as f:
    for chunk in response.iter_content(chunk_size=8192):
        f.write(chunk)
gv.logger.info(f"\tFile downloaded to: {local_filename}")

# Step 3: Extract the ZIP contents
gv.logger.info(f"\tExtracting zip to {gv.capec_dir}/658.csv")
with zipfile.ZipFile(local_filename, 'r') as zip_file:
    zip_file.extractall(gv.capec_dir)  # Change to your desired directory\

gv.logger.info(f"\tDone...")
