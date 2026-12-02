# Import libraries
#!pip3 install requests
import csv
import time
import zipfile
import gzip
import os
import shutil
import json
from io import StringIO
import sys
from typing import Any, Dict, List, Optional, Tuple
from collections import deque
import xml.etree.ElementTree as ET
import re
import sqlite3
import pandas as pd
import requests
import global_variables as gv

#cwd = os.getcwd()
cwd = gv.cwd

##########################################
# NOW WE LOAD OUR DATA INTO OUR DATABASE #
##########################################

gv.logger.info("#####################################################")
gv.logger.info("# Loading downloaded files into the ExAMIn database #")
gv.logger.info("#####################################################")

# 1. Connect to the SQLite database - create it if it doesn't exist
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()

# Give the OS time to catch up that the database was created. If I didn't pause here
# we had like...a 30% error rate erroniously
time.sleep(2)

gv.logger.info("Loading CISA KEV")
# Read CSV into a DataFrame
kev = pd.read_csv(gv.cisa_kev_db_load_path)
# Write DataFrame to a new table in SQLite
kev.to_sql("cisa_kevs", conn, if_exists="replace", index=False)

gv.logger.info("Loading CISA vulnrichment")
# Read CSV into a DataFrame
vulnrichment = pd.read_csv(gv.vulnrichment_db_load_path)
# Write DataFrame to a new table in SQLite
vulnrichment.to_sql("cisa_vulnrichment", conn, if_exists="replace", index=False)

gv.logger.info("Loading Vulncheck KEV")
# Read CSV into a DataFrame
vulncheck_kev = pd.read_csv(gv.vulncheck_kev_db_load_path)
# Write DataFrame to a new table in SQLite
vulncheck_kev.to_sql("vulncheck_kev", conn, if_exists="replace", index=False)

gv.logger.info("Loading NVD")
# Read CSV into a DataFrame
nvd = pd.read_csv(gv.nvd_db_load_path)
# Write DataFrame to a new table in SQLite
nvd.to_sql("nvd", conn, if_exists="replace", index=False)

gv.logger.info("Loading EPSS")
# Read CSV into a DataFrame
epss = pd.read_csv(gv.epss_db_load_path, skiprows=1)
# Write DataFrame to a new table in SQLite
epss.to_sql("epss_scores", conn, if_exists="replace", index=False)

gv.logger.info("Loading ExploitDB")
# Read CSV into a DataFrame
exploitdb = pd.read_csv(gv.exploitdb_db_load_path, header=None, names=["field1"])
# Write DataFrame to a new table in SQLite
exploitdb.to_sql("exploitdb", conn, if_exists="replace", index=False)

gv.logger.info("Loading Vulncheck NVD2")
# Read CSV into a DataFrame
vulncheck_nvd2 = pd.read_csv(gv.vulncheck_nvd2_db_load_path)
# Write DataFrame to a new table in SQLite
vulncheck_nvd2.to_sql("vulncheck_nvd2", conn, if_exists="replace", index=False)

gv.logger.info("Loading Vulncheck MITRE")
# Read CSV into a DataFrame
vulncheck_mitre = pd.read_csv(gv.vulncheck_mitre_db_load_path)
# Write DataFrame to a new table in SQLite
vulncheck_mitre.to_sql("vulncheck_mitre", conn, if_exists="replace", index=False)

gv.logger.info("Loading CWE")
# Read CSV into a DataFrame
cwe = pd.read_csv(gv.cwe_db_load_path)
# Write DataFrame to a new table in SQLite
cwe.to_sql("cwe_list", conn, if_exists="replace", index=False)

conn.close()

##########################################
# NOW WE LOAD OUR DATA INTO OUR DATABASE #
##########################################

# 1. Connect to the SQLite database

gv.logger.info("Creating unified CVE table")
start = time.time()
debug_time_sql = False

gv.logger.info(" ")
gv.logger.info("Dropping table cve_unified if it exists...")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''DROP TABLE IF EXISTS cve_unified;
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Creating table cve_unified")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''CREATE TABLE "cve_unified" (
	"cve_id"	TEXT,
	"cve_state"	TEXT,
	"cisa_kev"	TEXT,
	"is_exploitable"	TEXT,
	"date_published"	TEXT,
	"date_updated"	TEXT,
	"cvss_v2_vector"	TEXT,
	"cvss_v2_score"	REAL,
	"cvss_v30_vector"	TEXT,
	"cvss_v30_score"	REAL,
	"cvss_v31_vector"	TEXT,
	"cvss_v31_score"	REAL,
	"cvss_v40_vector"	TEXT,
	"cvss_v40_score"	REAL,
    "cvss_latest_vector"    TEXT,
    "cvss_latest_score" REAL,
	"cwe_ids"	TEXT,
	"ssvc_exploitable"	TEXT,
	"ssvc_automatable"	TEXT,
	"ssvc_technical_impact"	TEXT
)''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Dropping table cvg if it exists...")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''DROP TABLE IF EXISTS cvg;
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Creating table cvg")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''CREATE TABLE "cvg" (
            "cve_id"	TEXT,
            "cvss_latest_score"	TEXT,
            "cvss_latest_vector"	TEXT,
            "cvg_score"	REAL,
            "cvg_vector"	TEXT,
            "likelihood_cluster"	INTEGER,
            "likelihood_level"	INTEGER,
            "likelihood_rating"	TEXT,
            "likelihood_criticality"	TEXT
)''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Dropping table cvg_reduced if it exists...")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''DROP TABLE IF EXISTS cvg_reduced;
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Creating table cvg_reduced")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''CREATE TABLE "cvg_reduced" (
            "cve_id"	TEXT,
            "cvg_score"	REAL,
            "cvg_vector"	TEXT,
            "reduction_amount" INTEGER,
            "reduction_reasoning" TEXT,
            "reduced_level"	INTEGER,
            "reduced_rating"	TEXT,
            "reduced_criticality"	TEXT
)''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Dropping table ssvc if it exists...")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''DROP TABLE IF EXISTS ssvc;
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Creating table ssvc")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''CREATE TABLE "ssvc" (
            "cve_id"	TEXT,
            "ssvc_exploitation"	TEXT,
            "ssvc_automatable"	TEXT,
            "ssvc_technical_impact"	TEXT,
            "likelihood_rating"	TEXT
)''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Adding CVE's to table")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''INSERT INTO cve_unified (cve_id)
SELECT cveID FROM cisa_kevs
UNION
SELECT cve_id FROM vulncheck_kev
UNION
SELECT cve_id FROM cisa_vulnrichment
UNION
SELECT cve FROM epss_scores
UNION
SELECT field1 FROM exploitdb
UNION
SELECT cve_id FROM nvd
UNION
SELECT cve_id FROM vulncheck_mitre
UNION
SELECT cve_id FROM vulncheck_nvd2;''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Setting KEV value from cisa kev")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''-- Update from CISA KEV
update cve_unified
set cisa_kev = 'True', is_exploitable = 'True'
--select * from cve_unified
where cve_id in (select cveID from cisa_kevs)
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Setting KEV value from vulncheck kev")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''-- Update from vulncheck KEV
update cve_unified
set is_exploitable = 'True'
--select * from cve_unified
where cve_id in (select cve_id from vulncheck_kev)
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Setting exploitable from vulnchrichment")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''-- Update from Vulnrichment
update cve_unified
set is_exploitable = 'True'
--select * from cve_unified
where cve_id in (select cve_id from cisa_vulnrichment where kev_present = 'True' or (ssvc_exploitation != 'none' and ssvc_exploitation != 'None' and ssvc_exploitation is not NULL))
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Setting exploitable from exploitdb")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''-- Update from exploitdb
update cve_unified
set is_exploitable = 'True'
--select * from cve_unified
where cve_id in (select field1 from exploitdb)
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Setting exploitable from NVD")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''-- Update from nvd
update cve_unified
set is_exploitable = 'True'
--select * from cve_unified
where cve_id in (select cve_id from nvd where cisa_kev = 'True' or is_exploitable = 'True')
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Setting kev from cisa kev")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''update cve_unified
set cisa_kev = 'True'
--select * from cve_unified
where cve_id in (select cve_id from nvd where cisa_kev = 'True')
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Setting exploitable based on vector strings from vulncheck NVD 2")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''-- Update from vulncheck_nvd2
--E:A is Exploit attacked
--E:P is Exploit Proof-Of-Concept
update cve_unified
set is_exploitable = 'True'
--select * from cve_unified
where cve_id in (select cve_id from vulncheck_nvd2 where cvss_vector_string like '%E:A%' or cvss_vector_string like '%E:P%')
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Normalizing cisa_kev and setting to False where it is currently NULL")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''update cve_unified set cisa_kev = 'False' where cisa_kev is NULL
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Normalizing is_exploitable and setting to False where it is currently NULL")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''update cve_unified set is_exploitable = 'False' where is_exploitable is NULL
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Updating state of the CVE submission from NVD")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''-- Update from nvd
update cve_unified as cu
set cve_state = n.state
from nvd as n where cu.cve_id = n.cve_id
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Updating state of CVE submission from vulncheck mitre")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''-- Update from vulncheck_mitre
update cve_unified as cu
set cve_state = n.state
from vulncheck_mitre as n where cu.cve_id = n.cve_id
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Updating state of CVE submission from vulncheck NVD 2")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''-- Update from nvd2
update cve_unified as cu
set cve_state = n.state
from vulncheck_nvd2 as n where cu.cve_id = n.cve_id
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Updating date_published from vulncheck NVD 2")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''update cve_unified as cu
set date_published = n.date_published
from vulncheck_nvd2 as n where cu.cve_id = n.cve_id
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Updating date_published from vulncheck mitre")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''update cve_unified as cu
set date_published = n.date_published
from vulncheck_mitre as n where cu.cve_id = n.cve_id and cu.date_published is NULL
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Updatintg date_updated from vulncheck NVD 2")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''update cve_unified as cu
set date_updated = n.date_updated
from vulncheck_nvd2 as n where cu.cve_id = n.cve_id
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Updateing date_updated from vulncheck mitre")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''update cve_unified as cu
set date_updated = n.date_updated
from vulncheck_mitre as n where cu.cve_id = n.cve_id and cu.date_published is NULL
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Updating v31 vector from cisa vulnrichment")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''update cve_unified as cu
set cvss_v31_vector = n.cvssV3_1_vectorString
from cisa_vulnrichment as n where cu.cve_id = n.cve_id
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Updating v2 vector from vulncheck NVD 2")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''-- NOW ALL CVSS VERSIONS
update cve_unified as cu
set cvss_v2_vector = n.cvss_vector_string
from vulncheck_nvd2 as n where cu.cve_id = n.cve_id and n.cvss_version = '2.0' and cvss_v2_vector is NULL
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Updating v3 vector from vulncheck NVD 2")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''update cve_unified as cu
set cvss_v30_vector = n.cvss_vector_string
from vulncheck_nvd2 as n where cu.cve_id = n.cve_id and n.cvss_version = '3.0' and cvss_v30_vector is NULL
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Updating v31 vector from vulncheck NVD 2")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''update cve_unified as cu
set cvss_v31_vector = n.cvss_vector_string
from vulncheck_nvd2 as n where cu.cve_id = n.cve_id and n.cvss_version = '3.1' and cvss_v31_vector is NULL
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Updating v4 vector from vulncheck NVD 2")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''update cve_unified as cu
set cvss_v40_vector = n.cvss_vector_string
from vulncheck_nvd2 as n where cu.cve_id = n.cve_id and n.cvss_version = '4.0' and cvss_v40_vector is NULL
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Updating v2 score from vulncheck NVD 2")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''update cve_unified as cu
set cvss_v2_score = n.cvss_base_score
from vulncheck_nvd2 as n where cu.cve_id = n.cve_id and n.cvss_version = '2.0' and n.cvss_base_score IS NOT NULL
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Updating v3 score from vulncheck NVD 2")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''update cve_unified as cu
set cvss_v30_score = n.cvss_base_score
from vulncheck_nvd2 as n where cu.cve_id = n.cve_id and n.cvss_version = '3.0' and n.cvss_base_score IS NOT NULL
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Updating v31 score from vulncheck NVD 2")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''update cve_unified as cu
set cvss_v31_score = n.cvss_base_score
from vulncheck_nvd2 as n where cu.cve_id = n.cve_id and n.cvss_version = '3.1' and n.cvss_base_score IS NOT NULL
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Updating v4 score from vulncheck NVD 2")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''update cve_unified as cu
set cvss_v40_score = n.cvss_base_score
from vulncheck_nvd2 as n where cu.cve_id = n.cve_id and n.cvss_version = '4.0' and n.cvss_base_score IS NOT NULL
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Getting CWEs from vulnrichment")
# Now update cve_unified one last time, from cisa_vulnrichment
# Get CWE notes column
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''select cve_id, cwe_ids, problem_types from cisa_vulnrichment;
''')
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

# 3. Fetch column names for CSV header
column_names = [description[0] for description in cursor.description]

# 4. Open CSV and write header + data rows
"""
with open(f'{gv.tmp_dir}/vulnrichment_cwes_problem.csv', 'w', newline='', encoding='utf-8') as csvfile:
    writer = csv.writer(csvfile)
    writer.writerow(column_names)       # header row
    writer.writerows(cursor.fetchall()) # all data rows
"""
rows = []

reader = [dict(zip(column_names, row)) for row in cursor.fetchall()]

#with open(f'{gv.tmp_dir}/vulnrichment_cwes_problem.csv', newline='', encoding='utf-8') as file:
    #reader = csv.DictReader(file)
for r in reader:
    cve = (r.get('cve_id') or '').strip()
    current_cwes = (r.get('cwe_ids') or '').strip()
    problem_types = (r.get('problem_types') or '').strip()

    pattern = re.compile(r'\bCWE-\d+\b', flags=re.IGNORECASE)
    cwe_set = set(pattern.findall(problem_types))
    
    full_cwe_list = (current_cwes + ";" + (";".join(list(cwe_set)))).strip(';')
    if full_cwe_list != ';':
        #gv.logger.info(full_cwe_list)
        row = {'cve_id':cve, 'cwes':full_cwe_list}
        rows.append(row)

# Write out fixed file
#column_names = ["cve_id","cwes"]
#with open(f'{gv.tmp_dir}/vulnrichment_cwes_fixed.csv', "w", newline="", encoding="utf-8") as out_f:
#    writer = csv.DictWriter(out_f, fieldnames=column_names)
#    writer.writeheader()
#    writer.writerows(rows)

# Read CSV into a DataFrame
#vulnrichment_cwes = pd.read_csv('/tmp/vulnrichment_cwes_fixed.csv', header=None, names=["cwe_ids"])
#vulnrichment_cwes = pd.read_csv(f'{gv.tmp_dir}/vulnrichment_cwes_fixed.csv', header=None, names=column_names)
vulnrichment_cwes = pd.DataFrame(rows)
# Write DataFrame to a new table in SQLite so we can use it during bulk statement later
vulnrichment_cwes.to_sql("vulnrichment_cwes", conn, if_exists="replace", index=False)
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Updating CWEs in cve_unified")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''update cve_unified as cu
set cwe_ids = n.cwe_ids
FROM
(
SELECT
  cve_id,
  REPLACE(
    group_concat(DISTINCT cwe_ids),  -- dedupe & comma‐sep
    ',',                             -- old delimiter
    ';'                              -- new delimiter
  ) AS cwe_ids
FROM (
  SELECT cveId   AS cve_id, cwes    AS cwe_ids FROM cisa_kevs
  UNION ALL
  SELECT cve_id,       cwe_ids      FROM cisa_vulnrichment
  UNION ALL
  SELECT cve_id,       cwes      FROM vulnrichment_cwes
  UNION ALL
  SELECT cve_id,       cwes      FROM vulncheck_kev
  UNION ALL
  SELECT cve_id,       cwe_ids      FROM nvd
  UNION ALL
  SELECT cve_id,       cwe_ids      FROM vulncheck_mitre
  UNION ALL
  SELECT cve_id,       cwe_ids      FROM vulncheck_nvd2
) AS all_cves
GROUP BY cve_id
ORDER BY cve_id
) as n where cu.cve_id = n.cve_id and cu.cwe_ids is NULL
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Updating ssvc_exploitable from cisa_vulnrichment")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''update cve_unified as cu
set ssvc_exploitable = n.ssvc_exploitation
from cisa_vulnrichment as n where cu.cve_id = n.cve_id and n.ssvc_exploitation is not NULL and n.ssvc_exploitation != 'none' and n.ssvc_exploitation != 'None' and cu.ssvc_exploitable is NULL
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Normalizing ssvc_exploitable, setting to none where NULL")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''update cve_unified set ssvc_exploitable = 'none' where ssvc_exploitable is NULL
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Updating ssvc_exploitable with data from exploitdb")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''-- Update from Vulnrichment exploitable field
update cve_unified
set ssvc_exploitable = 'poc'
--select * from cve_unified
where cve_id in (select field1 from exploitdb) and ssvc_exploitable in ('none','None')
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Updating ssvc_automatable with data from cisa_vulnrichment")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''update cve_unified as cu
set ssvc_automatable = n.ssvc_automatable
from cisa_vulnrichment as n where cu.cve_id = n.cve_id and n.ssvc_automatable is not NULL and n.ssvc_automatable != 'none' and n.ssvc_automatable != 'None' and cu.ssvc_automatable is NULL
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Normalizing ssvc_automatble to no if NULL")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''update cve_unified set ssvc_automatable = 'no' where ssvc_automatable is NULL
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Updating ssvc_technical_impact with information from cisa_vulnrichment")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''update cve_unified as cu
set ssvc_technical_impact = n.ssvc_technicalImpact
from cisa_vulnrichment as n where cu.cve_id = n.cve_id and n.ssvc_technicalImpact is not NULL and n.ssvc_technicalImpact != 'none' and n.ssvc_technicalImpact != 'None' and cu.ssvc_technical_impact is NULL
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Normalizing ssvc_technical_impact to partial where NULL")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''update cve_unified set ssvc_technical_impact = 'partial' where ssvc_technical_impact is NULL
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Normalizing cwe_ids")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''UPDATE cve_unified
SET   cwe_ids = REPLACE(cwe_ids, 'None;', '')
WHERE cwe_ids LIKE '%None;%';
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''UPDATE cve_unified
SET   cwe_ids = REPLACE(cwe_ids, ';NVD-CWE-Other', '')
WHERE cwe_ids LIKE '%;NVD-CWE-Other%';
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''UPDATE cve_unified
SET   cwe_ids = REPLACE(cwe_ids, 'NVD-CWE-Other;', '')
WHERE cwe_ids LIKE '%NVD-CWE-Other;%';
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''UPDATE cve_unified
SET   cwe_ids = REPLACE(cwe_ids, 'NVD-CWE-Other', '')
WHERE cwe_ids LIKE '%NVD-CWE-Other%';
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''UPDATE cve_unified
SET   cwe_ids = REPLACE(cwe_ids, 'NVD-CWE-noinfo','')
WHERE cwe_ids LIKE '%NVD-CWE-noinfo%';
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''UPDATE cve_unified
SET   cwe_ids = REPLACE(cwe_ids, '[];', '')
WHERE cwe_ids LIKE '%[];%';
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''UPDATE cve_unified
SET   cwe_ids = REPLACE(cwe_ids, '[]', '')
WHERE cwe_ids LIKE '%[]%';
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''UPDATE cve_unified
SET   cwe_ids = NULL
WHERE length(cwe_ids) = 0
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Normalizing ssvc_automatable because of irregular data in NVD")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''UPDATE cve_unified
SET   ssvc_automatable = 'yes'
--select * from cve_unified
WHERE ssvc_automatable in ('rapid','Rapid','RAPID','slow','Slow','SLOW')
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

# Create indexes to speed up future queries

gv.logger.info(" ")
gv.logger.info("Creating index for CVSSv30.")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''CREATE INDEX idx_cvss30_vector
ON cve_unified(cvss_v30_vector)
WHERE cvss_v30_vector IS NOT NULL;
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Creating index for CVSSv31.")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''CREATE INDEX idx_cvss31_vector
ON cve_unified(cvss_v31_vector)
WHERE cvss_v31_vector IS NOT NULL;
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Creating index for CVSSv40.")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''CREATE INDEX idx_cvss40_vector
ON cve_unified(cvss_v40_vector)
WHERE cvss_v40_vector IS NOT NULL;
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

gv.logger.info(" ")
gv.logger.info("Fixing incorrectly identified ssvc_exploitable tag.")
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''UPDATE cve_unified
SET ssvc_exploitable = 'active'
WHERE cisa_kev = 'True' and ssvc_exploitable = 'none';
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")

# This happens because a datasource has them as active
# they were found in exploitdb, or the cvss vector string
# indicated they were exploited
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''UPDATE cve_unified
SET ssvc_exploitable = 'poc'
WHERE is_exploitable = 'True' and ssvc_exploitable = 'none';
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")


"""
# Checking to make sure we do not see a reducttion the number of CWE's using this method
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''select count(*) from cve_unified where cwe_ids is NULL;
''')
gv.logger.info(cursor.fetchall())
conn.commit()
conn.close()
"""

"""
Now we fix the cwe_ids column. It contains many duplicate entries.
Rather than fix above, it's faster to just dedupe.
"""

#########################################
# NOW WE UPDATE THE CVSS_LATEST COLUMNS #
#########################################

conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''
UPDATE cve_unified
SET
    cvss_latest_vector = CASE
        WHEN cvss_v40_vector IS NOT NULL
             AND TRIM(UPPER(cvss_v40_vector)) NOT IN ('', 'NONE', 'NULL')
            THEN cvss_v40_vector

        WHEN cvss_v31_vector IS NOT NULL
             AND TRIM(UPPER(cvss_v31_vector)) NOT IN ('', 'NONE', 'NULL')
            THEN cvss_v31_vector

        WHEN cvss_v30_vector IS NOT NULL
             AND TRIM(UPPER(cvss_v30_vector)) NOT IN ('', 'NONE', 'NULL')
            THEN cvss_v30_vector

        WHEN cvss_v2_vector IS NOT NULL
             AND TRIM(UPPER(cvss_v2_vector)) NOT IN ('', 'NONE', 'NULL')
            THEN cvss_v2_vector

        ELSE NULL
    END,

    cvss_latest_score = CASE
        WHEN cvss_v40_vector IS NOT NULL
             AND TRIM(UPPER(cvss_v40_vector)) NOT IN ('', 'NONE', 'NULL')
            THEN cvss_v40_score

        WHEN cvss_v31_vector IS NOT NULL
             AND TRIM(UPPER(cvss_v31_vector)) NOT IN ('', 'NONE', 'NULL')
            THEN cvss_v31_score

        WHEN cvss_v30_vector IS NOT NULL
             AND TRIM(UPPER(cvss_v30_vector)) NOT IN ('', 'NONE', 'NULL')
            THEN cvss_v30_score

        WHEN cvss_v2_vector IS NOT NULL
             AND TRIM(UPPER(cvss_v2_vector)) NOT IN ('', 'NONE', 'NULL')
            THEN cvss_v2_score

        ELSE NULL
    END
''')
conn.commit()
conn.close()
if debug_time_sql:
    elapsed = time.time() - start
    gv.logger.info(f"Elapsed: {elapsed:.3f} seconds")


#########################################
# NOW WE UDPATE THE CVSS_LATEST COLUMNS #
#########################################

def dedupe_cwe(cwe_ids):
    if not cwe_ids:
        return cwe_ids

    seen = set()
    result = []

    for cwe in map(str.strip, cwe_ids.split(";")):
        if cwe and cwe not in seen:
            seen.add(cwe)
            result.append(cwe)

    return ";".join(result)


conn = sqlite3.connect(gv.examin_db_path)

# Performance settings for a one-time bulk operation
conn.execute("PRAGMA journal_mode=WAL")
conn.execute("PRAGMA synchronous=NORMAL")
conn.execute("PRAGMA temp_store=MEMORY")
conn.execute("PRAGMA cache_size=-500000")  # ~500 MB cache

conn.create_function("dedupe_cwe", 1, dedupe_cwe)

start = time.time()

conn.execute("BEGIN IMMEDIATE")

conn.execute("""
    UPDATE cve_unified
    SET cwe_ids = dedupe_cwe(cwe_ids)
""")

conn.commit()

elapsed = time.time() - start

gv.logger.info(f"Completed in {elapsed:.2f} seconds")

conn.close()

"""
# Checking to make sure we do not see a reducttion the number of CWE's using this method
conn = sqlite3.connect(gv.examin_db_path)
cursor = conn.cursor()
cursor.execute(r'''select count(*) from cve_unified where cwe_ids is NULL;
''')
gv.logger.info(cursor.fetchall())
conn.commit()
conn.close()
"""
