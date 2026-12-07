# Import libraries
#!pip3 install requests
#!pip3 install pandas
import math
from decimal import Decimal, ROUND_HALF_UP
import random
import csv
import time
import zipfile
import os
import shutil
import json
from typing import Dict, List, Optional, Union
from collections import OrderedDict,defaultdict
import re
from pathlib import Path
import sqlite3
import pandas as pd
import requests

import global_variables as gv
import ssvc_likelihood
import ssvc_impact
import ssvc_decision

import calibrated_vector_generation_class as cvg

#cwd = os.getcwd()
cwd = gv.cwd

with open(gv.examin_scoring_file, "r") as f:
    config = json.load(f)

###########################
# GENERATE FAKE VULN FILE #
###########################

#def generate_test_data(config,cvg_class,example_output_path, max_hosts=1000, max_cves=400):
def generate_test_data(config,all_cves,example_output_path, max_hosts=1000, max_cves=400):    
    # --- Parameters ---
    #max_hosts = 12000
    #max_cves = 1000

    # Ignore the first entry because it's the "max" value
    mission = list(config['mw']['mission'].keys())[1:]
    wellbeing = list(config['mw']['wellbeing'].keys())[1:]

    # --- Helper function ---
    def get_cve(cvss_input):
        return random.choice(cvss_input)

    # --- Load CVE IDs ---
    #cvss = [x['cve_id'] for x in cvg_class.cvss_v4]
    #cvss = list(all_cves.keys())
    cvss = all_cves

    cves_set = set()
    host_tuples = []
    cve_tuples = []

    cve_count = len(cvss)

    num_of_cves = random.randint(1, max_cves)
    cve_list = [get_cve(cvss) for _ in range(num_of_cves)]
    [cves_set.add(cve) for cve in cve_list]
    cves_set_list = list(cves_set)
    placeholders = ",".join("?" for _ in cves_set_list)

    conn = sqlite3.connect(gv.examin_db_path)
    cursor = conn.cursor()
    query = fr"""
    SELECT
        cve_id,
        date_published,
        ssvc_exploitable,
        ssvc_automatable,
        ssvc_technical_impact,
        cvss_latest_vector as cvss_vector,
        cvss_latest_score as cvss_score,
        cvg_vector,
        cvg_score,
        likelihood_criticality
    FROM cve_risk_table
    WHERE cve_id IN ({placeholders})
    """

    cursor.execute(query, cves_set_list)
    column_names = [description[0] for description in cursor.description]
    my_value =cursor.fetchall()
    cve_dict = [dict(zip(column_names, row)) for row in my_value]
    conn.commit()
    conn.close()
    cvss_criticality = {0:"Low", 1:"Low", 2:"Low", 3:"Low", 4:"Medium", 5:"Medium", 6:"Medium", 7:"High", 8:"High", 9:"High", 10:"Critical"}
    # Now we generate the ssvc_likelihood_output.csv value into cve_tuples
    for cve in cve_dict:
        likelihood_assessment = ssvc_likelihood.manual_calc_mem(cve['ssvc_exploitable'],cve['ssvc_automatable'],cve['ssvc_technical_impact'], config)
        cvss_crit_score = (str(cve.get('cvss_latest_score', '0.0') or '0.0')).split('.')[0]
        cvss_score = int(cvss_crit_score.split('.')[0])

        # cve_id, date_published, likelihood_level, likelihood_rating, exploitability, automatability, tech impact, cvss_score, cvg_score, cvss_criticality, cvg_criticality
        cve_tuples.append((cve['cve_id'],cve['date_published'],likelihood_assessment['level'],likelihood_assessment['likelihood'],cve['ssvc_exploitable'],cve['ssvc_automatable'],cve['ssvc_technical_impact'], cve['cvss_score'],cve['cvg_score'], cvss_criticality[cvss_score], cve['likelihood_criticality']))

    # --- Generate vulnerable file ---
    example_vulnerable_file = []
    header = ["computer_name", "cve_list", "business_importance", "customer_impact"]
    example_vulnerable_file.append(header)

    for host_num in range(1, max_hosts + 1):
        fake_computer_name = f"test-pc-{host_num}"
        random_mission = random.choice(mission)
        random_wellbeing = random.choice(wellbeing)
        impact_assessment = ssvc_impact.manual_calc(random_mission,random_wellbeing)
        impact_rating = ssvc_impact.impact_cluster_to_rating_mapper[impact_assessment['cluster']]
        row = [
            str(fake_computer_name),
            ";".join(cve_list),
            random_mission,
            random_wellbeing
        ]
        # host_name, impact_level, impact_rating, mission, wellbeing
        host_tuples.append((row[0],impact_assessment['level'],impact_rating, random_mission, random_wellbeing))
        example_vulnerable_file.append(row)

    # Write impact file
    ssvc_impact_output_columns = ["host_name", "impact_level", "impact_criticality", "mission", "wellbeing"]

    with open(f"{gv.cwd}/ssvc_impact_output.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        # Write header row
        writer.writerow(ssvc_impact_output_columns)
        # Write tuple rows
        writer.writerows(host_tuples)

    # Write likelihood file
    #cve_id, date_published, likelihood_level, likelihood_rating, exploitability, automatability, tech impact, cvss_score, cvg_score, cvss_criticality, cvg_criticality
    ssvc_likelihood_output_columns = ["cve_id", "date_published", "likelihood_level", "likelihood_criticality", "ssvc_exploitability", "ssvc_automatability", "ssvc_technical_impact", "cvss_score", "cvg_score", "cvss_criticality", "cvg_criticality"]

    with open(f"{gv.cwd}/ssvc_likelihood_output.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        # Write header row
        writer.writerow(ssvc_likelihood_output_columns)
        # Write tuple rows
        writer.writerows(cve_tuples)

    # --- Save to CSV ---
    with open(example_output_path, "w", newline='', encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerows(example_vulnerable_file)

    print(f"Generated vulnerable file with {len(example_vulnerable_file)-1} hosts → {example_output_path}")

###########################
# GENERATE FAKE VULN FILE #
###########################

"""
# Below is how you'd test this file if you were just doing debugging
VarNone = None

# Load reduced risk into a variable:
conn = sqlite3.connect(gv.examin_db_path)
#conn.row_factory = sqlite3.Row
cursor = conn.cursor()
cursor.execute(r'''SELECT
    * from cve_risk_table;''')

# 3. Fetch column names for CSV header
#self.db_data = cursor.fetchall()
localVar = cursor.fetchall()
columns = [col[0] for col in cursor.description]
risk_data = [dict(zip(columns, row)) for row in localVar]

cve_ssvc = [{"cve_id": x['cve_id'],"likelihood_data":ssvc_likelihood.manual_calc_mem(x['ssvc_exploitable'],x['ssvc_automatable'],x['ssvc_technical_impact'], config),"cvg_v4": x['cvg_vector'],"cvg_score": x['cvg_score'],"cwe_ids": x['cwe_ids'],"exploitability": x['ssvc_exploitable'],"automatable": x['ssvc_automatable'],"impact": x['ssvc_technical_impact'],"reduction_amount":x['reduction_amount'],"reduced_rating":x["reduced_rating"],"reduced_criticality":x["reduced_criticality"]} for x in risk_data]

cve_ssvc_dict = {}

for x in cve_ssvc:
    if x['cwe_ids'] is not None:
        cwe_ids = ";".join(list(set([y.strip() for y in x['cwe_ids'].split(";")])))
    else:
        cwe_ids = ''
    cve_ssvc_dict[x['cve_id']] = {"likelihood":x['reduced_rating'],"likelihood_lvl":max(1, x['likelihood_data']['level'] - x['reduction_amount']),"cvg_v4": x['cvg_v4'],"cvg_score": x['cvg_score'],"cwe_ids": cwe_ids,"exploitability": x['exploitability'],"automatable": x['automatable'],"impact": x['impact']}

all_cves = list(cve_ssvc_dict.keys())

#generate_test_data(config,all_cves,gv.example_vulnerable_file_output)
generate_test_data(config,cve_ssvc_dict,gv.example_vulnerable_file_output)

# Now we generate ssvc_likelihood_output.py

# Now we generate ssvc_impact_output.py

# Both of these will be used to create excel/google sheets heatmaps
"""
