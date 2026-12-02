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

    # --- Load CVE IDs ---
    #cvss = [x['cve_id'] for x in cvg_class.cvss_v4]
    cvss = all_cves

    cve_count = len(cvss)

    # --- Helper function ---
    def get_cve():
        return random.choice(cvss)

    # --- Generate vulnerable file ---
    example_vulnerable_file = []
    header = ["computer_name", "cve_list", "business_importance", "customer_impact"]
    example_vulnerable_file.append(header)

    for host_num in range(1, max_hosts + 1):
        fake_computer_name = f"test-pc-{host_num}"
        num_of_cves = random.randint(1, max_cves)
        cve_list = [get_cve() for _ in range(num_of_cves)]
        row = [
            str(fake_computer_name),
            ";".join(cve_list),
            random.choice(mission),
            random.choice(wellbeing)
        ]
        example_vulnerable_file.append(row)

    # --- Save to CSV ---
    with open(example_output_path, "w", newline='', encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerows(example_vulnerable_file)

    print(f"Generated vulnerable file with {len(example_vulnerable_file)-1} hosts → {example_output_path}")

###########################
# GENERATE FAKE VULN FILE #
###########################
