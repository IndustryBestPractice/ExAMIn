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

########################################
# Prioritize vulnerabilities per asset #
########################################

gv.logger.info("##########################")
gv.logger.info("# Prioritization Process #")
gv.logger.info("##########################")

#cwd = os.getcwd()
cwd = gv.cwd

############################
# GENERATE TEST ASSET FILE #
generate_test_file = True
if generate_test_file:
    gv.logger.info("Generating test asset file set to True")
else:
    gv.logger.info("Generating test asset file set to False")
# GENERATE TEST ASSET FILE #
############################

########################################################
# DETERMINE IF YOU WANT TO USE CVG OR RISK REDUCED CVG #
use_risk_reduced_cvg_data = True
if use_risk_reduced_cvg_data:
    gv.logger.info("Using reduced risk CVG scores.")
else:
    gv.logger.info("Using default CVG scores.")
# DETERMINE IF YOU WANT TO USE CVG OR RISK REDUCED CVG #
########################################################

with open(gv.examin_scoring_file, "r") as f:
    config = json.load(f)

#cvg_class = cvg.cvg()
#cvg_class.full_build()
#my_class.load_database()

if use_risk_reduced_cvg_data:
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
else:
    import calibrated_vector_generation_class as cvg
    risk_data = None
    cvg_class = cvg.cvg()
    cvg_class.full_build()
    #my_class.load_database()

varNone = None
#[x for x in my_class.cvss_v4]
#[x for x in my_class.cvss_v4 if 'CVG' in x['cvss_v40_vector'] and 'CVE-2025' in x['cve_id']][800]
#[x['cvss_v40_vector'] for x in my_class.cvss_v4]
#[{"cve_id": x['cve_id'],"cvg_v4": x['cvss_v40_vector']} for x in my_class.cvss_v4]
#[{"cve_id": x['cve_id'],"cvg_v4": x['cvss_v40_vector'],"cvg_score": x['cvss_v40_score'],"exploitability": x['ssvc_exploitable'],"automatable": x['ssvc_automatable'],"impact": x['ssvc_technical_impact']} for x in my_class.cvss_v4]

cve_ssvc_dict = {}
#cve_ssvc = [{"cve_id": x['cve_id'],"likelihood":ssvc_likelihood.manual_calc_mem(x['ssvc_exploitable'],x['ssvc_automatable'],x['ssvc_technical_impact'], config)['likelihood'],"likelihood_lvl":ssvc_likelihood.manual_calc_mem(x['ssvc_exploitable'],x['ssvc_automatable'],x['ssvc_technical_impact'], config)['level'],"cvg_v4": x['cvss_v40_vector'],"cvg_score": x['cvss_v40_score'],"exploitability": x['ssvc_exploitable'],"automatable": x['ssvc_automatable'],"impact": x['ssvc_technical_impact']} for x in cvg_class.cvss_v4]
#cve_ssvc = [{"cve_id": x['cve_id'],"likelihood_data":ssvc_likelihood.manual_calc_mem(x['ssvc_exploitable'],x['ssvc_automatable'],x['ssvc_technical_impact'], config),"cvg_v4": x['cvss_v40_vector'],"cvg_score": x['cvss_v40_score'],"cwe_ids": x['cwe_ids'],"exploitability": x['ssvc_exploitable'],"automatable": x['ssvc_automatable'],"impact": x['ssvc_technical_impact']} for x in cvg_class.cvss_v4]
if use_risk_reduced_cvg_data:
    cve_ssvc = [{"cve_id": x['cve_id'],"likelihood_data":ssvc_likelihood.manual_calc_mem(x['ssvc_exploitable'],x['ssvc_automatable'],x['ssvc_technical_impact'], config),"cvg_v4": x['cvg_vector'],"cvg_score": x['cvg_score'],"cwe_ids": x['cwe_ids'],"exploitability": x['ssvc_exploitable'],"automatable": x['ssvc_automatable'],"impact": x['ssvc_technical_impact'],"reduction_amount":x['reduction_amount'],"reduced_rating":x["reduced_rating"],"reduced_criticality":x["reduced_criticality"]} for x in risk_data]
else:
    cve_ssvc = [{"cve_id": x['cve_id'],"likelihood_data":ssvc_likelihood.manual_calc_mem(x['ssvc_exploitable'],x['ssvc_automatable'],x['ssvc_technical_impact'], config),"cvg_v4": x['cvss_v40_vector'],"cvg_score": x['cvss_v40_score'],"cwe_ids": x['cwe_ids'],"exploitability": x['ssvc_exploitable'],"automatable": x['ssvc_automatable'],"impact": x['ssvc_technical_impact']} for x in cvg_class.all_v4]

"""
What we're looking for above in the cve_ssvc variable is a list of dicts with these fields:
cve_id
likelihood_data containing: likelihood and level
cvg/cvss vector
cvg/cvss score
cwe_ids
ssvc_exploitable
ssvc_automatable
ssvc_technical_impact
"""

for x in cve_ssvc:
    if x['cwe_ids'] is not None:
        cwe_ids = ";".join(list(set([y.strip() for y in x['cwe_ids'].split(";")])))
    else:
        cwe_ids = ''
    if use_risk_reduced_cvg_data:
        cve_ssvc_dict[x['cve_id']] = {"likelihood":x['reduced_rating'],"likelihood_lvl":max(1, x['likelihood_data']['level'] - x['reduction_amount']),"cvg_v4": x['cvg_v4'],"cvg_score": x['cvg_score'],"cwe_ids": cwe_ids,"exploitability": x['exploitability'],"automatable": x['automatable'],"impact": x['impact']}
    else:
        cve_ssvc_dict[x['cve_id']] = {"likelihood":x['likelihood_data']['likelihood'],"likelihood_lvl":x['likelihood_data']['level'],"cvg_v4": x['cvg_v4'],"cvg_score": x['cvg_score'],"cwe_ids": cwe_ids,"exploitability": x['exploitability'],"automatable": x['automatable'],"impact": x['impact']}
    #cve_ssvc_dict[cve_id] = {"exploitation":exploitation, "automatable":automatable, "technical_impact":tech_impact}

    
#########################################
# NOW WE UPGRADE ALL OUR MISSING SCORES #
#########################################

if generate_test_file:
    all_cves = list(cve_ssvc_dict.keys())
    import testing_dataset_creation as tdc
    #tdc.generate_test_data(config,cvg_class,example_vulnerable_file_output)
    tdc.generate_test_data(config,all_cves,gv.example_vulnerable_file_output)

##############
# APPLY SSVC #
##############

cve_dict = {}
#cve_ssvc_dict = {}
host_mw_dict = {}

clustering_by_cve = defaultdict(list)
clustering_by_host = defaultdict(list)
clustering_by_decision_host = defaultdict(lambda: defaultdict(list))
clustering_by_decision_cve = defaultdict(lambda: defaultdict(list))

# Out of all the CVE's in our database, these are the most common values for each category so it is most likely to be these
exploitation_default = 'none'
automatable_default = 'no'
impact_default = 'partial'

mission_default = 'support'
wellbeing_default = 'minimal'

decision_cache = {}
for likelihood in range(1,6):
    for impact in range(1,6):
        key = (likelihood, impact)
        if key not in decision_cache:
            decision_cache[key] = ssvc_decision.matrix_calc(likelihood,impact)

p = Path(gv.vulnerable_file_output)
gv.logger.info(gv.vulnerable_file_output)
with p.open("r", encoding="utf-8", newline="") as vuln_file:
    reader = csv.DictReader(vuln_file)           # or csv.DictReader(fh)
    #header = next(reader)             # read header row (ValueError if file empty)
    #gv.logger.info("columns:", header)
    for index,row in enumerate(reader):
        host = row['computer_name']
        business_importance = row.get('business_importance', mission_default).lower()
        customer_impact = row.get('customer_impact', wellbeing_default).lower()

        # row is a list of strings matching header order
        if host not in host_mw_dict:
            host_mw_dict[host] = {}

        host_mw_dict[host]['mission'] = business_importance
        host_mw_dict[host]['wellbeing'] = customer_impact
        impact = ssvc_impact.manual_calc(business_importance,customer_impact)
        #gv.logger.info(row)
        cve_list = (
            cve.strip().upper()
            for cve in row['cve_list'].split(';')
        )
        #for cve in row['cve_list'].split(";"):
        for cve in cve_list:
            #cve = cve.strip().upper()
            #cve = cve
            if cve in cve_ssvc_dict:
                #decision = ssvc_tree_data['exploitation'][cve_dict.get('exploitation', exploitation_default).lower()]['automatable'][cve_dict.get('automatable', automatable_default).lower()]['technical impact'][cve_dict.get('technical_impact', impact_default).lower()]['mission'][row.get('business_importance', mission_default).lower()]['wellbeing'][row.get('customer_impact', wellbeing_default).lower()]
                #decision = ssvc_decision.matrix_calc(cve_ssvc['likelihood_lvl'],impact['level'])
                decision = decision_cache[(cve_ssvc_dict[cve]['likelihood_lvl'],impact['level'])]
                #gv.logger.info(f"{cve} -> exploitation::{cve_dict['exploitation']} -> automatable::{cve_dict['automatable']} -> technical impact::{cve_dict['technical_impact']} -> mission::{row['business_importance']} -> wellbeing::{row['customer_impact']}")
            else:
                decision = "Track*"

            #if cve not in clustering_by_cve:
            #    clustering_by_cve[cve] = []
            clustering_by_cve[cve].append({'computer_name':host,'ssvc_decision':decision})
            
            #if host not in clustering_by_host:
            #    clustering_by_host[host] = []
            clustering_by_host[host].append({'cve_id':cve,'ssvc_decision':decision})

            #if decision not in clustering_by_decision_host:
            #    clustering_by_decision_host[decision] = {}
            #if host not in clustering_by_decision_host[decision]:
            #    clustering_by_decision_host[decision][host] = []
            clustering_by_decision_host[decision][host].append(cve)

            #if decision not in clustering_by_decision_cve:
            #    clustering_by_decision_cve[decision] = {}
            #if cve not in clustering_by_decision_cve[decision]:
            #    clustering_by_decision_cve[decision][cve] = []
            clustering_by_decision_cve[decision][cve].append(host)

#clustering_by_cve
#clustering_by_host
#clustering_by_decision_host
#clustering_by_decision_cve

##############
# APPLY SSVC #
##############

#####################
# MAP CWE TO CAPECS #
#####################

# Create CWE -> capec_id map

# doing it both ways because neither is a 1:1 relationship so it'll be easy to look up later
capec_to_cwe_map = {}
cwe_to_capec_map = {}
#This is MITRE ATT&CK
attack_to_capec = {}

with Path(gv.capec_file).open("r", encoding="utf-8", newline="") as capec_full:
    reader = csv.DictReader(capec_full)
    for row in reader:
        attack_ids = []
        capec_id = row["'ID"]
        related_cwes = list(set(row["Related Weaknesses"].strip("::").strip().split("::")))
        for mapping in row["Taxonomy Mappings"].split("TAXONOMY NAME:"):
            if mapping.split(":")[0] == "ATTACK":
                attack_ids.append(mapping.split(":")[2])


        if capec_id not in capec_to_cwe_map.keys():
            capec_to_cwe_map[capec_id] = related_cwes

        for cwe in related_cwes:
            if cwe not in cwe_to_capec_map:
                cwe_to_capec_map[cwe] = []

            cwe_to_capec_map[cwe].append(capec_id)

        for attack_id in attack_ids:
            if attack_id not in attack_to_capec.keys():
                attack_to_capec[attack_id] = []

            attack_to_capec[attack_id].append(capec_id)
        
        varNone = None

# Now mapping mitre ATT&CK tactic to the technique
attack_stix_data = requests.get("https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json").json()

attack_id_to_phase = {}

for attack_id in attack_to_capec.keys():
    if attack_id not in attack_id_to_phase.keys():
        attack_id_to_phase[attack_id] = []
    for obj in attack_stix_data["objects"]:
        if obj.get("type") == "attack-pattern":
            for ref in obj.get("external_references", []):
                if ref.get("external_id") == f"T{attack_id}":
                    #gv.logger.info("Technique:", ref["external_id"])
                    for phase in obj.get("kill_chain_phases", []):
                        #gv.logger.info("Tactic:", phase["phase_name"])
                        attack_id_to_phase[attack_id].append(phase["phase_name"])

varNone = None

#####################
# MAP CWE TO CAPECS #
#####################

################
# APPLY EXaMIn #
################


"""
    CVSS -> 4 classification, low, medium, high, critical -> 1,2,3,4 -> max = 4 -> weight% = 17
    
    EATI -> E -> none, poc, active -> 1,2,3 -> max = 3
    EATI -> A -> yes, no -> 1,2 -> max 2
    EATI -> TI -> partial, total -> 1,2 -> max 2

    EATI -> max combined = 7 -> weight% = 30

    MW -> M -> minimal, support, essential -> 1,2,3 -> max 3
    MW -> W -> minimal, material, irreversible -> 1,2,3 -> max 3

    MW -> max combined = 6 -> weight% = 26

    AC -> low, high -> 1,2 -> max 2 -> weight% = 8.6

    AV -> network/adjascent/local/physical -> 4,3,2,1 -> max 4 -> weight% = 17

    total max added together = 23 -> divide each max by 23 to get weighted %
"""

# This was generated with AI assistance - This was taking 30 minutes to run initially and I couldn't sort out why it was so slow, so I asked AI to analyze and make recommendations.
# I validated results before and after

max_score = config['severity']['max'] + config['eati']['max'] + config['mw']['max'] + config['ac']['max'] + config['av']['max']

sv_weight = (config['severity']['max'] / max_score) * 100
eati_weight = (config['eati']['max'] / max_score) * 100
mw_weight = (config['mw']['max'] / max_score) * 100
ac_weight = (config['ac']['max'] / max_score) * 100
av_weight = (config['av']['max'] / max_score) * 100

weights = [sv_weight, eati_weight, mw_weight, ac_weight, av_weight]

# KROMAN start here 20261101
#cve_dict_keys

# First lets calculate the score values where we can for the CVE's
cve_index = list(cve_ssvc_dict.keys())
attack_to_capec_index = list(attack_to_capec.keys())
cwe_to_capec_map_index = list(cwe_to_capec_map.keys())
attack_id_to_phase_index = list(attack_id_to_phase.keys())

capec_to_attack = {}

for attack_id in attack_to_capec_index:
    for capec_id in attack_to_capec[attack_id]:
        if capec_id not in capec_to_attack.keys():
            capec_to_attack[capec_id] = []
        capec_to_attack[capec_id].append(attack_id)

capec_to_attack_index = list(capec_to_attack.keys())

shiftleft_cwe_index = []

phases = set()

for cwe_id in cwe_to_capec_map_index:
    capec_ids = cwe_to_capec_map[cwe_id]
    for capec_id in capec_ids:
        if capec_id in capec_to_attack_index:
            attack_ids = capec_to_attack[capec_id]
            for attack_id in attack_ids:
                if attack_id in attack_id_to_phase_index:
                    for phase in attack_id_to_phase[attack_id]:
                        #if phase.lower() == 'reconnaissance' or phase.lower() == 'resource-development' or phase.lower() == 'initial-access':
                        phases.add(phase.lower())
                        #if phase.lower() == 'lateral-movement' or phase.lower() == 'privilege-escalation' or phase.lower() == 'initial-access':
                        if phase.lower() in gv.shift_left_mitre_categories:
                            if cwe_id != '':
                                shiftleft_cwe_index.append(cwe_id)

shiftleft_cwe_index = list(set(shiftleft_cwe_index))
#phases

#list(set(cve_dict[cve]['cwe_ids'].strip("'[").strip("['").strip("']").strip("]'").strip("[]").strip().split(";")))
# Clean up the mess that we get from the DB. We'll have to fix this going into the DB at some point.
for cve in cve_ssvc_dict.keys():
    cve_ssvc_dict[cve]['cwe_ids'] = cve_ssvc_dict[cve]['cwe_ids'].strip("'[").strip("['").strip("']").strip("]'").strip("[]").strip()
    cve_ssvc_dict[cve]['cwe_ids'] = cve_ssvc_dict[cve]['cwe_ids'].replace("[];","")

cve_to_index = {cve: i for i, cve in enumerate(cve_index)}

for cve in cve_index:
    idx = cve_to_index[cve]

    cve_dict = cve_ssvc_dict[cve]

    #if '000' in str(idx):
    #    gv.logger.info(idx)
    cvss_score = float(cve_dict['cvg_score'])
    # First calculate the CVSS severity score
    if cvss_score >= 0.0 and cvss_score < 4.0:
        cve_dict['severity_score'] = 1 #"low"
    elif cvss_score >= 4.0 and cvss_score < 7.0:
        cve_dict['severity_score'] = 2 #"medium"
    elif cvss_score >= 7.0 and cvss_score < 9.0:
        cve_dict['severity_score'] = 3 #"high"
    elif cvss_score >= 9.0:
        cve_dict['severity_score'] = 4 #"critical"

    # Now we add the Exploitation,Automatable,Technical Impact score - ETIA score
    e_val = cve_dict['exploitability'].lower()
    E = config['eati']['e'].get(e_val,1)

    a_val = cve_dict['automatable'].lower()
    A = config['eati']['a'].get(a_val,1)

    ti_val = cve_dict['impact'].lower()
    TI = config['eati']['ti'].get(ti_val,1)
    
    cve_dict['eati_score'] = E + A + TI

    # Now we do attack complexity: AC Score
    #AttackComplexity = [x.split(":")[1].lower() for x in cve_dict['cvg_v4'].split("/") if "AC:" in x]
    if "AC:L".lower() in cve_dict['cvg_v4'].lower():
        # Attack Complexity low is the riskier option here, so worth 2
        cve_dict['ac_score'] = config['ac']['l']
    else:
        cve_dict['ac_score'] = config['ac']['h']

    attack_vector = [x.split(":")[1] for x in cve_dict['cvg_v4'].split("/") if "AV:" in x][0].lower()
    cve_dict['av_score'] = config['av'][attack_vector]

    #capec_to_attack = {}

    #for attack_id in attack_to_capec_index:
    #    for capec_id in attack_to_capec[attack_id]:
    #        if capec_id not in capec_to_attack.keys():
    #            capec_to_attack[capec_id] = []
    #        capec_to_attack[capec_id].append(attack_id)

    #capec_to_attack_index = list(capec_to_attack.keys())

    # Now we do Mitre Shift Left score
    # For this, we just check if the mitre tactic for the vuln is in: Initial Access, Resource Development or Reconnaissance
    cwes = list(set(cve_dict['cwe_ids'].strip().split(";")))
    cve_dict['shiftleft'] = 1
    shiftleft_flag = False
    for cwe in cwes:
        cwe = cwe.strip().replace('None','')
        if cwe != '':
            cwe_id = cwe.split("-")[1]
            if cwe_id in shiftleft_cwe_index:
                cve_dict['shiftleft'] = 2

    # Bulk update the original
    cve_ssvc_dict[cve] = cve_dict
    varNone = None
        
                                
varNone = None
    
    # We'll do MW Score last, since we need to pivot from CVE to HOST focused
    # Now we do the Mission + Wellbeing scores - MW Score

max_score = config['severity']['max'] + config['eati']['max'] + config['mw']['max'] + config['av']['max'] + config['ac']['max'] + config['shiftleft']['max']

sv_weight = (config['severity']['max'] / max_score) * 100
eati_weight = (config['eati']['max'] / max_score) * 100
mw_weight = (config['mw']['max'] / max_score) * 100
ac_weight = (config['ac']['max'] / max_score) * 100
av_weight = (config['av']['max'] / max_score) * 100
shiftleft_weight = (config['shiftleft']['max'] / max_score) * 100

weights = [sv_weight, eati_weight, mw_weight, av_weight, ac_weight, shiftleft_weight]

# Normalize weights to be 100
weights = [w / sum(weights) for w in weights]

#clustering_by_cve
#clustering_by_host
#clustering_by_decision_host
#clustering_by_decision_cve

#decisions = ['Act','Attend','Track*','Track']
decisions = ['Act','Attend']
redemption_rank = []
#host_mw_dict
for decision in decisions:
    if decision in clustering_by_decision_host.keys():
        for hostname in clustering_by_decision_host[decision].keys():
            for cve in clustering_by_decision_host[decision][hostname]:
                cve_dict = cve_ssvc_dict[cve]
                # defaults
                m_score = config['mw']['mission'].get(host_mw_dict[hostname]['mission'].lower(),1)
                w_score = config['mw']['wellbeing'].get(host_mw_dict[hostname]['wellbeing'].lower(),1)

                # Create weighted score
                if cve == 'CVE-2017-3506':
                    #gv.logger.info(cve_dict['CVE-2017-3506'])
                    #gv.logger.info(host_mw_dict[hostname])
                    varNone = None
                    
                #sv = cve_dict[cve]['severity_score'] * .195
                sv = cve_dict['severity_score'] * sv_weight
                #eati = cve_dict[cve]['eati_score'] * .33
                eati = cve_dict['eati_score'] * eati_weight
                #mw = (m_score + w_score) * .285
                mw = (m_score + w_score) * mw_weight
                #ac = cve_dict[cve]['ac_score'] * .095
                ac = cve_dict['ac_score'] * ac_weight
                av = cve_dict['av_score'] * av_weight
                #shiftleft = cve_dict[cve]['shiftleft'] * .095
                shiftleft = cve_dict['shiftleft'] * shiftleft_weight
                priority_score = sv + eati + mw + ac + av + shiftleft
                redemption_rank.append([hostname,cve,priority_score,decision])

#sorted_rank = sorted(redemption_rank, key=lambda x:(x[0], x[2]), reverse=True)
sorted_rank = sorted(redemption_rank, key=lambda x:float(x[2]), reverse=True)
#sorted_rank = sorted(redemption_rank, key=lambda x:(x[3], float(x[2])), reverse=True)
varNone = None

# --- Generate vulnerable file ---
sorted_rank_file_data = []
header = ["computer_name", "cve_id", "priority_score", "ssvc_decision"]
sorted_rank_file_data.append(header)

for data in sorted_rank:
    row = [
        str(data[0]),
        str(data[1]),
        str(data[2]),
        str(data[3])
    ]
    sorted_rank_file_data.append(row)

import pandas as pd
import numpy as np

# Load data into a dataframe
df = pd.DataFrame(sorted_rank_file_data[1:], columns=sorted_rank_file_data[0])

# remove decimals without rounding (truncate toward zero)
# convert safely to numeric first (handles strings, blanks, etc...)
df['priority_score'] = pd.to_numeric(df["priority_score"], errors="coerce")

# remove decimals (truncate, not round) and keep as integer column for grouping
df['priority_score_int'] = np.trunc(df["priority_score"]).astype("Int64")

df["priority_score"] = df["priority_score"].astype(int)

# Rename decisions
df["ssvc_decision"] = df["ssvc_decision"].replace({
    "Act": "Critical",
    "Attend": "High"
})

df = df.sort_values(
    ["ssvc_decision", "priority_score_int"],
    ascending=[True, False]
)

df["priority_rank"] = (
    df.groupby("ssvc_decision")["priority_score_int"]
      .rank(method="dense", ascending=False)
      .astype(int)
)

# Select and order only desired output columns
output_df = df[
    [
        "computer_name",
        "cve_id",
        "ssvc_decision",
        "priority_rank"
    ]
]

varNone = None
output_df.to_csv(gv.examin_output, index=False)
