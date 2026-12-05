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
from collections import OrderedDict
import re
from pathlib import Path
import sqlite3
import pandas as pd
import requests

import global_variables as gv
import ssvc_likelihood
import ssvc_impact
import ssvc_decision
import ssvc_likelihood_reduction as slr

#################################
# GET DATA FOR UPGRADE FROM SQL #
#################################
gv.logger.info("########################################################")
gv.logger.info("# Loading the Calibrated Vector Generation (CVG) logic #")
gv.logger.info("########################################################")

#cwd = os.getcwd()
cwd = gv.cwd

cvss_all_data_export = f'{cwd}/cvss_all_vector_cwe_export.csv'
export_file_name = cvss_all_data_export

cvss_cvg_conversion_export = f"{cwd}/cvg_full_conversion.csv"       # per-CVE boolean comparison output
full_cvss_manufactured_output = cvss_cvg_conversion_export

cvg_only_out = f"{cwd}/cvg_only_conversion.csv"

ssvc_json_path = f'{cwd}/ssvc_decision_tree.json'
ssvc_tree_json_path = ssvc_json_path

example_vulnerable_file_output = f"{cwd}/example_vulnerable_file_fake.csv"

examin_output = f'{cwd}/ExAMIn_output.csv'

examin_db_path = f'{cwd}/ExAMIn.db'

with open(gv.examin_scoring_file, "r") as f:
    config = json.load(f)

class cvg():
    ui_probability = {}
    s_probability = {}
    sc_probability = {}
    si_probability = {}
    sa_probability = {}
    # Build map for CVE -> CWE
    v3_cve_cwe_map = {}
    v4_cve_cwe_map = {}
    db_path = gv.examin_db_path
    db_data = None
    # This was generated with AI assistance because I wasn't able to make it elegant and fast on my own using straight python and no numpy/pandas
    # v3 upgrade nodes
    ui_prob_table = None
    s_prob_table = None
    # v4 upgrade nodes
    sc_prob_table = None
    si_prob_table = None
    sa_prob_table = None
    cvss_v4 = None
    cvg_v4 = None
    all_v4 = None
    vector = {
        'metrics': {
            'base': {
                'AV': ['N', 'A', 'L', 'P'],
                'AC': ['L', 'H'],
                'AT': ['N', 'P'],
                'PR': ['N', 'L', 'H'],
                'UI': ['N', 'P', 'A'],
                'VC': ['N', 'L', 'H'],
                'VI': ['N', 'L', 'H'],
                'VA': ['N', 'L', 'H'],
                'SC': ['N', 'L', 'H'],
                'SI': ['N', 'L', 'H'],
                'SA': ['N', 'L', 'H'],
            },
            'threat': {
                'E': ['X', 'A', 'P', 'U']
            },
            'environmental': {
                'CR': ['X', 'H', 'M', 'L'],
                'IR': ['X', 'H', 'M', 'L'],
                'AR': ['X', 'H', 'M', 'L'],
                'MAV': ['X', 'N', 'A', 'L', 'P'],
                'MAC': ['X', 'L', 'H'],
                'MAT': ['X', 'N', 'P'],
                'MPR': ['X', 'N', 'L', 'H'],
                'MUI': ['X', 'N', 'P', 'A'],
                'MVC': ['X', 'H', 'L', 'N'],
                'MVI': ['X', 'H', 'L', 'N'],
                'MVA': ['X', 'H', 'L', 'N'],
                'MSC': ['X', 'H', 'L', 'N'],
                'MSI': ['X', 'S', 'H', 'L', 'N'],
                'MSA': ['X', 'S', 'H', 'L', 'N'],
            },
            'supplemental': {
                'S': ['X', 'N', 'P'],
                'AU': ['X', 'N', 'Y'],
                'R': ['X', 'A', 'U', 'I'],
                'V': ['X', 'D', 'C'],
                'RE': ['X', 'L', 'M', 'H'],
                'U': ['X', 'Clear', 'Green', 'Amber', 'Red'],
            }
        }
    }

    BASE_NOMENCLATURE = "CVSS-B"

    __v3_lookup = {}
    __v4_lookup = {}
    __v4_rainbow_url = "https://raw.githubusercontent.com/NetKingJ/CVSS/refs/heads/main/generate_cvss_vectors/cvss_4.0_(CVSS-B)_combinations.txt"
    __v3_rainbow_url = "https://raw.githubusercontent.com/NetKingJ/CVSS/refs/heads/main/generate_cvss_vectors/cvss_3.1_(CVSS-B)_combinations.txt"

    #------------------------------------------------------------
    # CVSS-v4 combined Base+Threat lookup table (macrovector → raw score)
    #  Extracted from FIRST’s cvss_lookup.js
    #------------------------------------------------------------
    cvssLookup_global = {"000000": 10,"000001": 9.9,"000010": 9.8,"000011": 9.5,"000020": 9.5,"000021": 9.2,"000100": 10,"000101": 9.6,"000110": 9.3,"000111": 8.7,"000120": 9.1,"000121": 8.1,"000200": 9.3,"000201": 9,"000210": 8.9,"000211": 8,"000220": 8.1,"000221": 6.8,"001000": 9.8,"001001": 9.5,"001010": 9.5,"001011": 9.2,"001020": 9,"001021": 8.4,"001100": 9.3,"001101": 9.2,"001110": 8.9,"001111": 8.1,"001120": 8.1,"001121": 6.5,"001200": 8.8,"001201": 8,"001210": 7.8,"001211": 7,"001220": 6.9,"001221": 4.8,"002001": 9.2,"002011": 8.2,"002021": 7.2,"002101": 7.9,"002111": 6.9,"002121": 5,"002201": 6.9,"002211": 5.5,"002221": 2.7,"010000": 9.9,"010001": 9.7,"010010": 9.5,"010011": 9.2,"010020": 9.2,"010021": 8.5,"010100": 9.5,"010101": 9.1,"010110": 9,"010111": 8.3,"010120": 8.4,"010121": 7.1,"010200": 9.2,"010201": 8.1,"010210": 8.2,"010211": 7.1,"010220": 7.2,"010221": 5.3,"011000": 9.5,"011001": 9.3,"011010": 9.2,"011011": 8.5,"011020": 8.5,"011021": 7.3,"011100": 9.2,"011101": 8.2,"011110": 8,"011111": 7.2,"011120": 7,"011121": 5.9,"011200": 8.4,"011201": 7,"011210": 7.1,"011211": 5.2,"011220": 5,"011221": 3,"012001": 8.6,"012011": 7.5,"012021": 5.2,"012101": 7.1,"012111": 5.2,"012121": 2.9,"012201": 6.3,"012211": 2.9,"012221": 1.7,"100000": 9.8,"100001": 9.5,"100010": 9.4,"100011": 8.7,"100020": 9.1,"100021": 8.1,"100100": 9.4,"100101": 8.9,"100110": 8.6,"100111": 7.4,"100120": 7.7,"100121": 6.4,"100200": 8.7,"100201": 7.5,"100210": 7.4,"100211": 6.3,"100220": 6.3,"100221": 4.9,"101000": 9.4,"101001": 8.9,"101010": 8.8,"101011": 7.7,"101020": 7.6,"101021": 6.7,"101100": 8.6,"101101": 7.6,"101110": 7.4,"101111": 5.8,"101120": 5.9,"101121": 5,"101200": 7.2,"101201": 5.7,"101210": 5.7,"101211": 5.2,"101220": 5.2,"101221": 2.5,"102001": 8.3,"102011": 7,"102021": 5.4,"102101": 6.5,"102111": 5.8,"102121": 2.6,"102201": 5.3,"102211": 2.1,"102221": 1.3,"110000": 9.5,"110001": 9,"110010": 8.8,"110011": 7.6,"110020": 7.6,"110021": 7,"110100": 9,"110101": 7.7,"110110": 7.5,"110111": 6.2,"110120": 6.1,"110121": 5.3,"110200": 7.7,"110201": 6.6,"110210": 6.8,"110211": 5.9,"110220": 5.2,"110221": 3,"111000": 8.9,"111001": 7.8,"111010": 7.6,"111011": 6.7,"111020": 6.2,"111021": 5.8,"111100": 7.4,"111101": 5.9,"111110": 5.7,"111111": 5.7,"111120": 4.7,"111121": 2.3,"111200": 6.1,"111201": 5.2,"111210": 5.7,"111211": 2.9,"111220": 2.4,"111221": 1.6,"112001": 7.1,"112011": 5.9,"112021": 3,"112101": 5.8,"112111": 2.6,"112121": 1.5,"112201": 2.3,"112211": 1.3,"112221": 0.6,"200000": 9.3,"200001": 8.7,"200010": 8.6,"200011": 7.2,"200020": 7.5,"200021": 5.8,"200100": 8.6,"200101": 7.4,"200110": 7.4,"200111": 6.1,"200120": 5.6,"200121": 3.4,"200200": 7,"200201": 5.4,"200210": 5.2,"200211": 4,"200220": 4,"200221": 2.2,"201000": 8.5,"201001": 7.5,"201010": 7.4,"201011": 5.5,"201020": 6.2,"201021": 5.1,"201100": 7.2,"201101": 5.7,"201110": 5.5,"201111": 4.1,"201120": 4.6,"201121": 1.9,"201200": 5.3,"201201": 3.6,"201210": 3.4,"201211": 1.9,"201220": 1.9,"201221": 0.8,"202001": 6.4,"202011": 5.1,"202021": 2,"202101": 4.7,"202111": 2.1,"202121": 1.1,"202201": 2.4,"202211": 0.9,"202221": 0.4,"210000": 8.8,"210001": 7.5,"210010": 7.3,"210011": 5.3,"210020": 6,"210021": 5,"210100": 7.3,"210101": 5.5,"210110": 5.9,"210111": 4,"210120": 4.1,"210121": 2,"210200": 5.4,"210201": 4.3,"210210": 4.5,"210211": 2.2,"210220": 2,"210221": 1.1,"211000": 7.5,"211001": 5.5,"211010": 5.8,"211011": 4.5,"211020": 4,"211021": 2.1,"211100": 6.1,"211101": 5.1,"211110": 4.8,"211111": 1.8,"211120": 2,"211121": 0.9,"211200": 4.6,"211201": 1.8,"211210": 1.7,"211211": 0.7,"211220": 0.8,"211221": 0.2,"212001": 5.3,"212011": 2.4,"212021": 1.4,"212101": 2.4,"212111": 1.2,"212121": 0.5,"212201": 1,"212211": 0.3,"212221": 0.1}

    #------------------------------------------------------------
    # Numeric “levels” for each metric used in raw exploitability & impact interpolation
    #------------------------------------------------------------
    metric_levels: Dict[str, Dict[str, float]] = {
        "AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3},
        "PR": {"N": 0.0, "L": 0.1, "H": 0.2},
        "UI": {"N": 0.0, "P": 0.1, "A": 0.2},

        "AC": {"L": 0.0, "H": 0.1},
        "AT": {"N": 0.0, "P": 0.1},

        "VC": {"H": 0.0, "L": 0.1, "N": 0.2},
        "VI": {"H": 0.0, "L": 0.1, "N": 0.2},
        "VA": {"H": 0.0, "L": 0.1, "N": 0.2},

        "SC": {"H": 0.1, "L": 0.2, "N": 0.3},
        "SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
        "SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},

        "CR": {"H": 0.0, "M": 0.1, "L": 0.2},
        "IR": {"H": 0.0, "M": 0.1, "L": 0.2},
        "AR": {"H": 0.0, "M": 0.1, "L": 0.2},

        "E":  {"U": 0.2, "P": 0.1, "A": 0.0},
    }

    # max_composed maps each EQ digit to the vector‐string fragments
    max_composed = {
        "eq1": {
            0: ["AV:N/PR:N/UI:N/"],
            1: ["AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"],
            2: ["AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"],
        },
        "eq2": {
            0: ["AC:L/AT:N/"],
            1: ["AC:H/AT:N/", "AC:L/AT:P/"],
        },
        "eq3": {
            0: {
                "0": ["VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"],
                "1": ["VC:H/VI:H/VA:L/CR:M/IR:M/AR:M/", 
                    "VC:H/VI:H/VA:H/CR:M/IR:M/AR:H/"],
            },
            1: {
                "0": ["VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/", 
                    "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/"],
                "1": ["VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/",
                    "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/",
                    "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/",
                    "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/",
                    "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/"],
            },
            2: {
                "1": ["VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"]
            },
        },
        "eq4": {
            0: ["SC:H/SI:S/SA:S/"],
            1: ["SC:H/SI:H/SA:H/"],
            2: ["SC:L/SI:L/SA:L/"],
        },
        "eq5": {
            0: ["E:A/"],
            1: ["E:P/"],
            2: ["E:U/"],
        },
    }

    # max_severity maps each EQ (or EQ3+EQ6 combined) to their maximum severity distances
    max_severity = {
        "eq1": {0: 1, 1: 4, 2: 5},
        "eq2": {0: 1, 1: 2},
        "eq3eq6": {
            0: {0: 7, 1: 6},
            1: {0: 8, 1: 8},
            2: {1: 10},
        },
        "eq4": {0: 6, 1: 5, 2: 4},
        "eq5": {0: 1, 1: 1, 2: 1},
    }

    def full_build(self):
        gv.logger.info("Performing full build from scratch...")
        #self.load_database()
        #self.rainbow_tables()
        rows,v4rows = self.__build_cve_cwe_map()
        self.__build_probabilities(rows,v4rows)
        rows, cvg_rows, all_rows = self.calc_all_cvg()
        self.cvss_v4 = rows
        self.cvg_v4 = cvg_rows
        self.all_v4 = all_rows
        self.update_db_with_ssvc()
        self.update_db_with_cvg()
        self.criticality_reduction()
        self.create_reduced_risk_table()
        varNone = None

    def cve_cvg(self, lookup_cve):
        lookup_cve = lookup_cve.upper()
        gv.logger.info(f"Performing CVG generation for {lookup_cve} build from scratch...")
        #self.load_database()
        #self.rainbow_tables()
        rows,v4rows = self.__build_cve_cwe_map()
        self.__build_probabilities(rows,v4rows)
        rows, cvg_rows = self.calc_single_cvg(lookup_cve)
        self.cvss_v4 = rows[0]
        self.cvg_v4 = cvg_rows[0]
        gv.logger.info(self.cvg_v4['cvss_v40_vector'])
        return self.cvg_v4
        varNone = None

    def __init__(self):
        gv.logger.info("Class instantiated")
        self.load_database()
        self.rainbow_tables()
        varNone = None

    def load_database(self):
        # 1. Connect to the SQLite database
        conn = sqlite3.connect(self.db_path)
        #conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute(r'''SELECT
            cu.cve_id,
            cu.cisa_kev,
            cu.is_exploitable,

            substr(cu.cve_id,5,4) AS year_published,
            cu.date_published,
            substr(cu.date_published,1,4) AS year_discovered,

            cu.cvss_v40_score,

            COALESCE(
                cu.cvss_v31_score,
                cu.cvss_v30_score
            ) AS cvss_v3x_score,

            cu.cvss_v2_score,

            cu.cvss_v40_vector,

            COALESCE(
                REPLACE(cu.cvss_v31_vector,'CVSS:3.1','CVSS:3.X'),
                REPLACE(cu.cvss_v30_vector,'CVSS:3.0','CVSS:3.X')
            ) AS cvss_v3x_vector,

            cu.cvss_v2_vector,

            cu.cwe_ids,
            cu.ssvc_exploitable,
            cu.ssvc_automatable,
            cu.ssvc_technical_impact

        FROM cve_unified cu
        WHERE COALESCE(
                cu.cvss_v40_vector,
                cu.cvss_v31_vector,
                cu.cvss_v30_vector,
                cu.cvss_v2_vector
            ) IS NOT NULL;''')

        # 3. Fetch column names for CSV header
        #self.db_data = cursor.fetchall()
        localVar = cursor.fetchall()
        columns = [col[0] for col in cursor.description]
        self.db_data = [dict(zip(columns, row)) for row in localVar]
        #self.db_data = [dict(row) for row in cursor.fetchall()]

        # 5. Clean up
        conn.close()

    def __is_populated(self, value):
        if value is None:
            return False

        if isinstance(value, str) and value == '':
            return False

        if isinstance(value, float) and math.isnan(value):
            return False

        if isinstance(value, str) and len(value) == 0:
            return False

        return True

    def __build_cve_cwe_map(self):
        for r in self.db_data:
            cve = (r.get('cve_id') or '').strip()
            v3vector = r.get('cvss_v3x_vector','')
            v4vector = r.get('cvss_v40_vector','')
            if self.__is_populated(v3vector):
                if cve not in self.v3_cve_cwe_map.keys():
                    self.v3_cve_cwe_map[cve] = {}
                for vector_val in v3vector.split("/"):
                    if vector_val.strip().split(":")[0].strip().upper() == "UI":
                        self.v3_cve_cwe_map[cve]['UI'] = vector_val.strip().split(":")[1].strip().upper()
                    if vector_val.strip().split(":")[0].strip().upper() == "S":
                        self.v3_cve_cwe_map[cve]['S'] = vector_val.strip().split(":")[1].strip().upper()

                cwes = r.get('cwe_ids','')
                if self.__is_populated(cwes):
                    for cwe in cwes.split(";"):
                        cwe = cwe.strip("[").strip("]")
                        if 'cwes' not in self.v3_cve_cwe_map[cve].keys():
                            self.v3_cve_cwe_map[cve]['cwes'] = []
                        if cwe not in self.v3_cve_cwe_map[cve]['cwes']:
                            if len(cwe) != 0:
                                self.v3_cve_cwe_map[cve]['cwes'].append(cwe)
                else:
                    self.v3_cve_cwe_map[cve]['cwes'] = []

            if self.__is_populated(v4vector):
                if cve not in self.v4_cve_cwe_map.keys():
                    self.v4_cve_cwe_map[cve] = {}
                for vector_val in v4vector.split("/"):
                    if vector_val.strip().split(":")[0].strip().upper() == "SC":
                        self.v4_cve_cwe_map[cve]['SC'] = vector_val.strip().split(":")[1].strip().upper()
                    if vector_val.strip().split(":")[0].strip().upper() == "SI":
                        self.v4_cve_cwe_map[cve]['SI'] = vector_val.strip().split(":")[1].strip().upper()
                    if vector_val.strip().split(":")[0].strip().upper() == "SA":
                        self.v4_cve_cwe_map[cve]['SA'] = vector_val.strip().split(":")[1].strip().upper()

                cwes = r.get('cwe_ids','')
                if self.__is_populated(cwes):
                    for cwe in cwes.split(";"):
                        cwe = cwe.strip("[").strip("]")
                        if 'cwes' not in self.v4_cve_cwe_map[cve].keys():
                            self.v4_cve_cwe_map[cve]['cwes'] = []
                        if cwe not in self.v4_cve_cwe_map[cve]['cwes']:
                            if len(cwe) != 0:
                                self.v4_cve_cwe_map[cve]['cwes'].append(cwe)
                else:
                    self.v4_cve_cwe_map[cve]['cwes'] = []

        rows = []
        for cve, entry in self.v3_cve_cwe_map.items():
            ui = entry["UI"]
            s = entry["S"]
            for cwe in entry["cwes"]:
                rows.append({"CVE": cve, "UI": ui, "S": s, "CWE": cwe})

        v4rows = []
        for cve, entry in self.v4_cve_cwe_map.items():
            sc = entry["SC"]
            si = entry["SI"]
            sa = entry["SA"]
            for cwe in entry["cwes"]:
                v4rows.append({"CVE": cve, "SC": sc, "SI": si, "SA": sa, "CWE": cwe})

        return [rows,v4rows]

    def __build_probabilities(self, rows, v4rows):
        df = pd.DataFrame(rows)
        v4df = pd.DataFrame(v4rows)

        ######
        # UI #
        ######
        # Count associations
        ui_counts = df.groupby(["CWE", "UI"]).size().unstack(fill_value=0)
        # Convert to probabilities
        ui_probs = ui_counts.div(ui_counts.sum(axis=1), axis=0)
        #gv.logger.info(ui_probs)


        #####
        # S #
        #####
        # Count associations
        s_counts = df.groupby(["CWE", "S"]).size().unstack(fill_value=0)
        # Convert to probabilities
        s_probs = s_counts.div(s_counts.sum(axis=1), axis=0)
        #gv.logger.info(s_probs)

        ######
        # SC #
        ######
        # Count associations
        sc_counts = v4df.groupby(["CWE", "SC"]).size().unstack(fill_value=0)
        # Convert to probabilities
        sc_probs = sc_counts.div(sc_counts.sum(axis=1), axis=0)
        #gv.logger.info(sc_probs)

        ######
        # SI #
        ######
        # Count associations
        si_counts = v4df.groupby(["CWE", "SI"]).size().unstack(fill_value=0)
        # Convert to probabilities
        si_probs = si_counts.div(si_counts.sum(axis=1), axis=0)
        #gv.logger.info(sc_probs)

        ######
        # SA #
        ######
        # Count associations
        sa_counts = v4df.groupby(["CWE", "SA"]).size().unstack(fill_value=0)
        # Convert to probabilities
        sa_probs = sa_counts.div(sa_counts.sum(axis=1), axis=0)
        #gv.logger.info(sc_probs)

        # This was generated with AI assistance because I wasn't able to make it elegant and fast on my own using straight python and no numpy/pandas
        # v3 upgrade nodes
        self.ui_prob_table = pd.DataFrame(ui_probs).T
        self.s_prob_table = pd.DataFrame(s_probs).T
        # v4 upgrade nodes
        self.sc_prob_table = pd.DataFrame(sc_probs).T
        self.si_prob_table = pd.DataFrame(si_probs).T
        self.sa_prob_table = pd.DataFrame(sa_probs).T
        ######################################################
        # BUILD PROBABILITY TABLES FOR V2 -> V3 - V4 UPGRADE #
        ######################################################

    ###########################################
    # FUNCTIONS FOR PROBABILITY DETERMINATION #
    ###########################################
    def predict_ui_average(self, cwes, prob_table, default="N"):
        """
        Predict UI value for a CVE given its CWEs using simple averaging.

        Parameters
        ----------
        cwes : list of str
            List of CWE identifiers associated with the CVE.
        prob_table : pd.DataFrame
            DataFrame with index = CWE, columns = ["N","R"], values = probabilities.
            Example:
                CWE-193   N=0.5, R=0.5
                CWE-617   N=1.0, R=0.0
        default : str
            Default UI value if no CWEs are provided ("N" or "R").

        Returns
        -------
        dict
            {"N": prob_N, "R": prob_R, "prediction": "N" or "R"}
        """

        # Case 1: No CWEs
        if not cwes:
            return {"N": 1.0 if default=="N" else 0.0,
                    "R": 1.0 if default=="R" else 0.0,
                    "prediction": default}

        # Collect probabilities for each CWE
        prob_N_list, prob_R_list = [], []
        for cwe in cwes:
            if cwe in prob_table.index:
                prob_N_list.append(prob_table.loc[cwe, "N"])
                prob_R_list.append(prob_table.loc[cwe, "R"])

        # Case 2: If none of the CWEs are in the table
        if not prob_N_list:
            return {"N": 1.0 if default=="N" else 0.0,
                    "R": 1.0 if default=="R" else 0.0,
                    "prediction": default}

        # Case 3: Average across CWEs
        prob_N = sum(prob_N_list) / len(prob_N_list)
        prob_R = sum(prob_R_list) / len(prob_R_list)

        prediction = "N" if prob_N >= prob_R else "R"

        return {"N": prob_N, "R": prob_R, "prediction": prediction}

    def predict_s_average(self, cwes, prob_table, default="U"):
        """
        Predict S value for a CVE given its CWEs using simple averaging.

        Parameters
        ----------
        cwes : list of str
            List of CWE identifiers associated with the CVE.
        prob_table : pd.DataFrame
        default : str
            Default S value if no CWEs are provided ("C" or "U").

        Returns
        -------
        dict
            {"C": prob_C "U": prob_U, "prediction": "C" or "U"}

        # We can see from our data that S == U is more than 3x likely, so we'll use this as the default
        select count(*) from cve_unified where cvss_v31_vector like '%/S:C/%' or cvss_v30_vector like '%/S:C/%' --46,484
        select count(*) from cve_unified where cvss_v31_vector like '%/S:U/%' or cvss_v30_vector like '%/S:U/%' --173,305
        """

        # Case 1: No CWEs
        if not cwes:
            return {"C": 1.0 if default=="C" else 0.0,
                    "U": 1.0 if default=="U" else 0.0,
                    "prediction": default}

        # Collect probabilities for each CWE
        prob_C_list, prob_U_list = [], []
        for cwe in cwes:
            if cwe in prob_table.index:
                prob_C_list.append(prob_table.loc[cwe, "C"])
                prob_U_list.append(prob_table.loc[cwe, "U"])

        # Case 2: If none of the CWEs are in the table
        if not prob_C_list:
            return {"C": 1.0 if default=="C" else 0.0,
                    "U": 1.0 if default=="U" else 0.0,
                    "prediction": default}

        # Case 3: Average across CWEs
        prob_C = sum(prob_C_list) / len(prob_C_list)
        prob_U = sum(prob_U_list) / len(prob_U_list)

        prediction = "C" if prob_C >= prob_U else "U"

        return {"C": prob_C, "U": prob_U, "prediction": prediction}

    def predict_v4_subsequent_cia_average(self, cwes, prob_table, default="N"):
        """
        Predict SC value for a CVE given its CWEs using simple averaging.
        Works with three possible values: H, L, N.

        Parameters
        ----------
        cwes : list of str
            List of CWE identifiers associated with the CVE.
        prob_table : pd.DataFrame
            DataFrame with index = CWE, columns = ["H","L","N"], values = probabilities.
            Example:
                CWE-193   H=0.2, L=0.3, N=0.5
                CWE-617   H=0.0, L=0.0, N=1.0
        default : str
            Default SC value if no CWEs are provided ("H", "L", or "N").

        Returns
        -------
        dict
            {"H": prob_H, "L": prob_L, "N": prob_N, "prediction": "H"/"L"/"N"}

        # We can see we are almost 5x more likely to have N be the value, so that's what we're using as our default
        select count(*) from cve_unified where cvss_v40_vector like '%/SC:H/%' --932
        select count(*) from cve_unified where cvss_v40_vector like '%/SC:L/%' --749
        select count(*) from cve_unified where cvss_v40_vector like '%/SC:N/%' --10,639

        select count(*) from cve_unified where cvss_v40_vector like '%/SI:H/%' --844
        select count(*) from cve_unified where cvss_v40_vector like '%/SI:L/%' --688
        select count(*) from cve_unified where cvss_v40_vector like '%/SI:N/%' --10788

        select count(*) from cve_unified where cvss_v40_vector like '%/SA:H/%' --795
        select count(*) from cve_unified where cvss_v40_vector like '%/SA:L/%' --427
        select count(*) from cve_unified where cvss_v40_vector like '%/SA:N/%' --11,098
        """

        # Case 1: No CWEs
        if not cwes:
            return {"H": 1.0 if default=="H" else 0.0,
                    "L": 1.0 if default=="L" else 0.0,
                    "N": 1.0 if default=="N" else 0.0,
                    "prediction": default}

        # Collect probabilities for each CWE
        prob_H_list, prob_L_list, prob_N_list = [], [], []
        for cwe in cwes:
            if cwe in prob_table.index:
                prob_H_list.append(prob_table.loc[cwe, "H"])
                prob_L_list.append(prob_table.loc[cwe, "L"])
                prob_N_list.append(prob_table.loc[cwe, "N"])

        # Case 2: If none of the CWEs are in the table
        if not prob_H_list and not prob_L_list and not prob_N_list:
            return {"H": 1.0 if default=="H" else 0.0,
                    "L": 1.0 if default=="L" else 0.0,
                    "N": 1.0 if default=="N" else 0.0,
                    "prediction": default}

        # Case 3: Average across CWEs
        prob_H = sum(prob_H_list) / len(prob_H_list) if prob_H_list else 0.0
        prob_L = sum(prob_L_list) / len(prob_L_list) if prob_L_list else 0.0
        prob_N = sum(prob_N_list) / len(prob_N_list) if prob_N_list else 0.0

        # Pick the highest probability
        probs = {"H": prob_H, "L": prob_L, "N": prob_N}
        prediction = max(probs, key=probs.get)

        return {**probs, "prediction": prediction}
    ###########################################
    # FUNCTIONS FOR PROBABILITY DETERMINATION #
    ###########################################

    def parse_vectorstring(self, vector_string: str) -> Dict[str, str]:
        if vector_string == None:
            varNone = None
        payload = re.sub(r"^CVSS:3\.0/", "", vector_string, flags=re.IGNORECASE)
        payload = re.sub(r"^CVSS:3\.1/", "", payload, flags=re.IGNORECASE)
        payload = re.sub(r"^CVSS:4\.0/", "", payload, flags=re.IGNORECASE)
        payload = re.sub(r"^CVG:3\.X/", "", payload, flags=re.IGNORECASE)
        payload = re.sub(r"^CVG:4\.0/", "", payload, flags=re.IGNORECASE)
        metrics: Dict[str, str] = {}
        for token in payload.split("/"):
            if ":" not in token:
                continue
            k, v = token.split(":", 1)
            metrics[k] = v
        return metrics

    #########################
    # UPGRADE FROM V2 TO V3 #
    #########################
    # This was generated with AI assistance - initially due to a home electrical problem my original code was lost.
    # I am faster in powershell than in python, so I created these in powershell and asked AI to convert them for me. I validated the same operation before and after.
    def parse_cvss2(self, vector: str) -> Dict[str, str]:
        """
        Parse a CVSS v2 vector string into a dictionary mapping metric -> value.

        Example input:
        "AV:N/AC:L/AU:N/C:P/I:N/A:N"
        Returns:
        {"AV":"N", "AC":"L", "AU":"N", "C":"P", "I":"N", "A":"N"}
        """
        # result dictionary to return
        parsed: Dict[str, str] = {}

        # Defensive: if input is empty or None, return an empty dict
        if not vector:
            return parsed

        # Split on "/" to get components like "AV:N", "AC:L", etc.
        parts = vector.split("/")

        # Iterate over parts and pick only those containing ":" (metric:value)
        for part in parts:
            # Skip anything that is not a key:value pair
            if ":" not in part:
                continue
            # Split on the first ":" only so values containing ":" (if any) are preserved
            key, val = part.split(":", 1)
            # Strip whitespace and store the raw token value (no normalization beyond trimming)
            parsed[key.strip()] = val.strip()

        return parsed

    def map_v2_to_v3_base(self, v2: Dict[str, str], cwes, ui_prob_table, s_prob_table) -> Dict[str, str]:
        """
        Map CVSS v2 base metrics to a CVSS v3.1 base metric map.

        The mapping follows the policy encoded in the original PowerShell:
        - AV/AC/AU (->PR) map with conservative defaults
        - UI defaults to "N" (v2 has no UI)
        - S defaults to "U" (v2 has no scope)
        - Impact mapping: v2 N->N, P->L, C->H
        """
        # Initialize v3 map with sensible defaults; "X" means unspecified in this mapping
        v3: Dict[str, str] = {
            "AV": "X",  # Attack Vector
            "AC": "X",  # Attack Complexity
            "PR": "X",  # Privileges Required (mapped from v2 AU)
            "UI": "N",  # User Interaction: v2 has no UI concept => default to None
            "S":  "U",  # Scope: v2 lacks scope => Unchanged
            "C":  "X",  # Confidentiality Impact
            "I":  "X",  # Integrity Impact
            "A":  "X",  # Availability Impact
        }

        # --- AV: Access Vector mapping ---
        # v2 codes: N (Network), A (Adjacent), L (Local)
        # v3.1 also supports P (Physical) which v2 does not have.
        av = (v2.get("AV") or "").strip().upper()
        if av == "N":
            v3["AV"] = "N"
        elif av == "A":
            v3["AV"] = "A"
        elif av == "L":
            v3["AV"] = "L"
        else:
            # fallback to Network if missing or unrecognized
            v3["AV"] = "N"

        # --- AC: Access Complexity mapping ---
        # v2: L (Low), M (Medium), H (High)
        # v3.1: L (Low), H (High) -> map M/H -> L conservatively
        """
        # We can see from our queries that attack complexity tends to skew low, often approximately 10x for v3 and v4
        select count(*) from cve_unified where cvss_v2_vector like '%/AC:H/%' --5,522
        select count(*) from cve_unified where cvss_v2_vector like '%/AC:M/%' --69,762
        select count(*) from cve_unified where cvss_v2_vector like '%/AC:L/%' --114,421

        select count(*) from cve_unified where cvss_v31_vector like '%/AC:H/%' or cvss_v30_vector like '%/AC:H/%' --20,752
        select count(*) from cve_unified where cvss_v31_vector like '%/AC:L/%' or cvss_v30_vector like '%/AC:L/%' --198,643

        select count(*) from cve_unified where cvss_v40_vector like '%/AC:H/%' --1,081
        select count(*) from cve_unified where cvss_v40_vector like '%/AC:L/%' --11,239
        """
        ac = (v2.get("AC") or "").strip().upper()
        # We skew lower based on the native CVSS numbers
        #if ac == "L":
        if ac in {"L", "M"}:
            v3["AC"] = "L"
        #elif ac in {"M", "H"}:
        elif ac == "H":
            v3["AC"] = "H"
        else:
            # conservative default to High complexity if unclear
            v3["AC"] = "H"

        # --- PR: Privileges Required mapping from v2 AU (Authentication) ---
        # v2 AU: N (None), S (Single), M (Multiple)
        # v3.1 PR: N (None), L (Low), H (High)
        au = (v2.get("Au") or "").strip().upper()
        if au == "N":
            v3["PR"] = "N"
        elif au == "S":
            v3["PR"] = "L"
        elif au == "M":
            v3["PR"] = "H"
        else:
            # assume Low if unclear (conservative but not maximal)
            v3["PR"] = "L"

        # --- UI: v2 has no UI concept, so exploitation requires no user interaction ---
        # Originally set this to N since there was no mapping
        # but thinking better of it, we find that if multiple auths are required it is likely
        # that the user is authorizing at least one of those through MFA etc.
        # v3["UI"] = "N"
        #(predict_ui_average(cwes, ui_prob_table))['prediction']
        #if au == "M":
        #    v3["UI"] = "R"
        #else:
        #    v3["UI"] = "N"
        v3["UI"] = (self.predict_ui_average(cwes, ui_prob_table))['prediction']

        # --- S: Scope is not present in v2, map to Unchanged (U) ---
        #v3["S"] = "U"
        v3["S"] = (self.predict_s_average(cwes, s_prob_table))['prediction']

        # --- Impacts: map v2 C/I/A (N/P/C) -> v3 C/I/A (N/L/H) ---
        def map_impact(v2_val: str) -> str:
            """
            Helper to map v2 impact tokens to v3 tokens:
            v2 'N' -> v3 'N'
            v2 'P' -> v3 'L' (Partial -> Low)
            v2 'C' -> v3 'H' (Complete -> High)
            default -> 'N'
            """
            tok = (v2_val or "").strip().upper()
            if tok == "N":
                return "N"
            if tok == "P":
                return "L"
            if tok == "C":
                return "H"
            return "N"

        # Map confidentiality
        v3["C"] = map_impact(v2.get("C"))
        # Map integrity
        v3["I"] = map_impact(v2.get("I"))
        # Map availability
        v3["A"] = map_impact(v2.get("A"))

        return v3

    def build_cvss31_vector(self, v3map: Dict[str, str]) -> str:
        """
        Build a CVSS:3.1 base vector string from the v3 metric map.

        The canonical order for CVSS 3.1 base vector is:
        AV/AC/PR/UI/S/C/I/A
        Metrics with value "X" or missing are omitted from the output.
        """
        # Order mandated by CVSS 3.1
        order = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]

        parts = []
        for k in order:
            # Get the value and skip if missing, empty, or explicitly "X" (unspecified)
            v = v3map.get(k)
            if v and v != "X":
                # Format metric:value exactly like "AV:N"
                parts.append(f"{k}:{v}")

        # Join parts with "/" and prepend the "CVSS:3.1/" prefix
        #return "CVSS:3.x/" + "/".join(parts) if parts else "CVSS:3.x/"
        return "CVG:3.x/" + "/".join(parts) if parts else "CVG:3.x/"

    def v3_calc(self, v3_vector_string: str) -> str:
        """
        Compute the CVSS v3 Base Score from a vector string and
        return it formatted with one decimal place (e.g. "7.0").
        """
        # 1) Weight tables
        weights = {
            'AV': {'N': 0.85, 'A': 0.62, 'L': 0.55, 'P': 0.20},
            'AC': {'L': 0.77, 'H': 0.44},
            'PR': {
                'U': {'N': 0.85, 'L': 0.62, 'H': 0.27},
                'C': {'N': 0.85, 'L': 0.68, 'H': 0.50}
            },
            'UI': {'N': 0.85, 'R': 0.62},
            'C':  {'N': 0.00, 'L': 0.22, 'H': 0.56},
            'I':  {'N': 0.00, 'L': 0.22, 'H': 0.56},
            'A':  {'N': 0.00, 'L': 0.22, 'H': 0.56}
        }

        # 2) Parse the vector string into a dict: {"AV":"N", "AC":"L", …}
        metrics = dict(item.split(':') for item in v3_vector_string.split('/'))

        # 3) Lookup numeric values
        av    = weights['AV'][metrics['AV']]
        ac    = weights['AC'][metrics['AC']]
        scope = metrics['S']
        pr    = weights['PR'][scope][metrics['PR']]
        ui    = weights['UI'][metrics['UI']]
        c     = weights['C'][metrics['C']]
        i_    = weights['I'][metrics['I']]
        a     = weights['A'][metrics['A']]

        # 4) Compute exploitability and impact factor
        exploit = 8.22 * av * ac * pr * ui
        impact_factor = 1 - (1 - c) * (1 - i_) * (1 - a)

        # 5) Compute impact based on scope
        if scope == 'U':
            impact = 6.42 * impact_factor
        else:
            impact = 7.52 * (impact_factor - 0.029) \
                    - 3.25 * (impact_factor - 0.02) ** 15

        # 6) Sum and apply caps, then round up to one decimal place
        raw_score = impact + exploit
        if scope == 'U':
            final = min(raw_score, 10)
        else:
            final = min(1.08 * raw_score, 10)

        # Round up to nearest 0.1
        base_score = math.ceil(final * 10) / 10.0
        return f"{base_score:.1f}"

    #########################
    # UPGRADE FROM V2 TO V3 #
    #########################

    #########################
    # UPGRADE FROM V3 TO V4 #
    #########################
    # This was generated with AI assistance - initially due to a home electrical problem my original code was lost.
    # I am faster in powershell than in python, so I created these in powershell and asked AI to convert them for me. I validated the same operation before and after.
    def round_to_decimal_places(self, value: float) -> float:
        """
        Round a float to one decimal place using “round half away from zero.”
        An EPSILON is added to avoid floating-point artifacts.
        """
        EPSILON = 10 ** -6
        d = Decimal(str(value + EPSILON))
        return float(d.quantize(Decimal('0.1'), rounding=ROUND_HALF_UP))

    class EquivalentClasses:
        """
        Compute the six 'equivalent class' digits (EQ1–EQ6) for a CVSS v4 vector,
        given a dict of metric values (base, threat, environmental).
        """
        def __init__(self, metrics: Dict[str, str]):
            # metrics: e.g. {'AV':'N','AC':'L',…,'E':'X','MSI':'X','MSA':'X','CR':'X',…}
            self.metrics = metrics

        def get_effective_metric_value(self, m: str) -> Optional[str]:
            """
            Return the effective value for metric `m`, applying:
            1) worst-case defaults when raw == 'X'
            2) environmental override if 'M'+m is set (and ≠ 'X')
            3) otherwise the raw metric value
            """
            worst_case_defaults = {
                "E":  "A",
                "CR": "H",
                "IR": "H",
                "AR": "H",
            }

            raw = self.metrics.get(m)
            # 1) if raw == 'X' and we have a worst-case default, use it
            if raw == 'X' and m in worst_case_defaults:
                return worst_case_defaults[m]

            # 2) environmental override: M<m>
            modified = self.metrics.get(f"M{m}")
            if modified is not None and modified != 'X':
                return modified

            # 3) otherwise whatever was set (may be None if missing)
            return raw

        def compute_eq1(self) -> str:
            AV = self.get_effective_metric_value('AV')
            PR = self.get_effective_metric_value('PR')
            UI = self.get_effective_metric_value('UI')

            # all three None → 0
            if AV == 'N' and PR == 'N' and UI == 'N':
                return '0'
            # any one N (but not all), and AV!='P' → 1
            if ('N' in (AV, PR, UI)
                and not (AV == PR == UI == 'N')
                and AV != 'P'):
                return '1'
            # otherwise → 2
            return '2'

        def compute_eq2(self) -> str:
            AC = self.get_effective_metric_value('AC')
            AT = self.get_effective_metric_value('AT')
            # Low+None → 0, else 1
            return '0' if (AC == 'L' and AT == 'N') else '1'

        def compute_eq3(self) -> str:
            VC = self.get_effective_metric_value('VC')
            VI = self.get_effective_metric_value('VI')
            VA = self.get_effective_metric_value('VA')

            if VC == 'H' and VI == 'H':
                return '0'
            if any(x == 'H' for x in (VC, VI, VA)):
                return '1'
            return '2'

        def compute_eq4(self) -> str:
            MSI = self.get_effective_metric_value('MSI')
            MSA = self.get_effective_metric_value('MSA')
            SC  = self.get_effective_metric_value('SC')
            SI  = self.get_effective_metric_value('SI')
            SA  = self.get_effective_metric_value('SA')

            if MSI == 'S' or MSA == 'S':
                return '0'
            if any(x == 'H' for x in (SC, SI, SA)):
                return '1'
            return '2'

        def compute_eq5(self) -> str:
            # Attacked → 0, POC → 1, Unreported → 2
            return {'A':'0', 'P':'1', 'U':'2'}.get(
                self.get_effective_metric_value('E'),
                '2'
            )

        def compute_eq6(self) -> str:
            CR = self.get_effective_metric_value('CR')
            IR = self.get_effective_metric_value('IR')
            AR = self.get_effective_metric_value('AR')
            VC = self.get_effective_metric_value('VC')
            VI = self.get_effective_metric_value('VI')
            VA = self.get_effective_metric_value('VA')

            # any required pairing both 'H' → 0
            if (CR == 'H' and VC == 'H') or \
            (IR == 'H' and VI == 'H') or \
            (AR == 'H' and VA == 'H'):
                return '0'
            return '1'

        def cvss_vector(self) -> str:
            """
            Return the 6-digit macrovector string, e.g. "102201".
            """
            parts = [
                self.compute_eq1(),
                self.compute_eq2(),
                self.compute_eq3(),
                self.compute_eq4(),
                self.compute_eq5(),
                self.compute_eq6(),
            ]
            return ''.join(parts)

    def get_severity_breakdown(self, macro_vector: str) -> Dict[str, str]:
        """
        Given a 6-character macro vector (e.g. "002201"), return an ordered
        mapping of each CVSS v4 macro position to its severity string.
        """
        # Descriptions for each macro position (EQ1..EQ6)
        macro_vector_details = [
            "Exploitability",
            "Complexity",
            "Vulnerable system",
            "Subsequent system",
            "Exploitation",
            "Security requirements"
        ]

        # Which descriptions use only two severity levels
        two_level = {"Complexity", "Security requirements"}

        # Lookup tables
        three_severities = ["High", "Medium", "Low"]
        two_severities   = ["High", "Low"]

        # Validate input length
        if len(macro_vector) < 6:
            raise ValueError("macro_vector must be a 6-character string (eq1..eq6)")

        result = OrderedDict()
        for idx, description in enumerate(macro_vector_details):
            # choose which severity list to use
            options = two_severities if description in two_level else three_severities

            digit_char = macro_vector[idx]
            try:
                digit = int(digit_char)
            except ValueError:
                digit = 0

            # ensure index is in range; fallback to 0 if out of range
            if 0 <= digit < len(options):
                severity = options[digit]
            else:
                severity = options[0]

            result[description] = severity

        return result

    def get_effective_metric_value(self, metrics: Dict[str, str], metric: str) -> Optional[str]:
        """
        Return the “effective” value for a CVSS metric, applying:
        1) worst-case defaults when raw == 'X'
        2) environmental override if 'M'+metric is set (and ≠ 'X')
        3) otherwise the raw metric value (may be None)
        """
        worst_case_defaults = {
            "E":  "A",
            "CR": "H",
            "IR": "H",
            "AR": "H",
        }

        raw = metrics.get(metric)
        # 1) default worst-case
        if raw == "X" and metric in worst_case_defaults:
            return worst_case_defaults[metric]

        # 2) environmental override
        modified = metrics.get(f"M{metric}")
        if modified is not None and modified != "X":
            return modified

        # 3) otherwise raw
        return raw

    def update_metrics_from_vector_string(self, vector_string: str) -> Dict[str, str]:
        """
        Parse a CVSS:4.0 vector string into a dict of metric→value.
        Fill in any missing Threat/Environmental base metrics with 'X'.
        """
        # strip leading "CVSS:4.0/"
        payload = re.sub(r"^CVSS:4\.0/", "", vector_string, flags=re.IGNORECASE)
        metrics: Dict[str, str] = {}
        for token in payload.split("/"):
            if ":" not in token:
                continue
            k, v = token.split(":", 1)
            metrics[k] = v

        # ensure base and threat metrics exist (fill missing with 'X')
        for key in ("E", "CR", "VC", "IR", "VI", "AR", "VA"):
            metrics.setdefault(key, "X")

        return metrics

    def get_eq_maxes(self, macro_vector: str, eq: int) -> List[str]:
        """
        Given a 6-char macro vector (e.g. "102201") and an EQ index (1–6),
        return the pre-composed vector fragments from max_composed.
        """
        # macro_vector[eq-1] is a digit char; convert to int to index the dict
        idx = int(macro_vector[eq - 1])
        return self.max_composed[f"eq{eq}"][idx]

    def get_max_severity_vectors_for_eq(self, macro_vector: str, eq: int) -> List[str]:
        """
        Alias for get_eq_maxes; returns the same vector fragments.
        """
        return self.get_eq_maxes(macro_vector, eq)

    def get_severity_rating(self, score: float) -> str:
        """
        Map a numeric CVSS score to a textual severity band.
        """
        if score == 0.0:
            return "None"
        if 0.1 <= score <= 3.9:
            return "Low"
        if 4.0 <= score <= 6.9:
            return "Medium"
        if 7.0 <= score <= 8.9:
            return "High"
        if 9.0 <= score <= 10.0:
            return "Critical"
        return "Unknown"

    def extract_value_metric(self, metric: str, s: str) -> Optional[str]:
        """
        From a slash-delimited CVSS vector string (e.g. "AV:L/AC:H/…"),
        extract the value for the given metric key.
        Returns None if the metric isn’t present.
        """
        # e.g. find "AC:" then read until next "/"
        pattern = re.escape(metric) + r":([^/]+)"
        m = re.search(pattern, s)
        return m.group(1) if m else None

    def calculate_severity_distances(self, 
        max_vector: str,
        metrics: Dict[str, str],
        metric_levels: Dict[str, Dict[str, float]]
    ) -> Dict[str, Optional[float]]:
        """
        For each metric in metric_levels:
        1) compute the “effective” value from the current metrics dict
        2) extract the metric’s value from a max_vector string
        3) subtract level(extracted) from level(effective)
        """
        distances: Dict[str, Optional[float]] = {}
        for metric, levels in metric_levels.items():
            # 1) effective value (e.g. considers defaults/environmental overrides)
            # Replacing R with P to be on teh cautious side
            effective = self.get_effective_metric_value(metrics, metric).replace('R','P')
            # 2) value from the max severity fragment
            extracted = self.extract_value_metric(metric, max_vector)

            if effective is None or extracted is None:
                distances[metric] = None
            else:
                distances[metric] = levels[effective] - levels[extracted]

        return distances

    def calculate_severity_rating(self, score: float) -> str:
        """
        Map a CVSS numeric score to its severity category.

        - 0.0             → "None"
        - 0.1 - 3.9       → "Low"
        - 4.0 - 6.9       → "Medium"
        - 7.0 - 8.9       → "High"
        - 9.0 - 10.0      → "Critical"
        - anything else  → "Unknown"
        """
        if score == 0.0:
            return "None"
        if 0.1 <= score <= 3.9:
            return "Low"
        if 4.0 <= score <= 6.9:
            return "Medium"
        if 7.0 <= score <= 8.9:
            return "High"
        if 9.0 <= score <= 10.0:
            return "Critical"
        return "Unknown"

    def cvss40_calculate_score(self, 
        vector_string: str,
        print_stats: bool = False
    ) -> Union[str, List[str]]:
        """
        Compute the CVSS v4.0 score (Base + Threat) for a vector string, then
        normalize by “severity distances” to the next-lower macrovector. If
        print_stats is True, return lines of human-readable stats instead of
        just the score.
        """
        # 1. Parse into metrics dict (fills missing Threat/Env with 'X')
        metrics: Dict[str, str] = self.update_metrics_from_vector_string(vector_string)

        # 2. Shortcut: if all Impact metrics = 'N', score is 0.0
        NO_IMPACT = ("VC", "VI", "VA", "SC", "SI", "SA")
        if all(metrics.get(m) == "N" for m in NO_IMPACT):
            return f"{0.0:.1f}"

        STEP = 0.1

        # 3. Compute the 6-digit macrovector
        macro_vector = self.EquivalentClasses(metrics).cvss_vector()

        # 4. Lookup the raw Base+Threat value
        value: float = self.cvssLookup_global[macro_vector]

        # 5. Break into digits
        eq1, eq2, eq3, eq4, eq5, eq6 = (int(d) for d in macro_vector)

        # 6. Build “next-lower” macrovectors for eq1, eq2
        eq1_nxt = f"{eq1+1}{eq2}{eq3}{eq4}{eq5}{eq6}"
        eq2_nxt = f"{eq1}{eq2+1}{eq3}{eq4}{eq5}{eq6}"

        # 7. Handle eq3 & eq6 interplay
        eq3eq6_nxt: Optional[str] = None
        eq3eq6_left: Optional[str] = None
        eq3eq6_right: Optional[str] = None

        if eq3 == 1 and eq6 == 1:
            eq3eq6_nxt = f"{eq1}{eq2}{eq3+1}{eq4}{eq5}{eq6}"
        elif eq3 == 0 and eq6 == 1:
            eq3eq6_nxt = f"{eq1}{eq2}{eq3+1}{eq4}{eq5}{eq6}"
        elif eq3 == 1 and eq6 == 0:
            eq3eq6_nxt = f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6+1}"
        elif eq3 == 0 and eq6 == 0:
            eq3eq6_left  = f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6+1}"
            eq3eq6_right = f"{eq1}{eq2}{eq3+1}{eq4}{eq5}{eq6}"
        else:
            eq3eq6_nxt = f"{eq1}{eq2}{eq3+1}{eq4}{eq5}{eq6+1}"

        eq4_nxt = f"{eq1}{eq2}{eq3}{eq4+1}{eq5}{eq6}"
        eq5_nxt = f"{eq1}{eq2}{eq3}{eq4}{eq5+1}{eq6}"

        # 8. Lookup scores for “next-lower” macrovectors
        score_eq1_nxt    = self.cvssLookup_global.get(eq1_nxt)
        score_eq2_nxt    = self.cvssLookup_global.get(eq2_nxt)

        if eq3 == 0 and eq6 == 0 and eq3eq6_left and eq3eq6_right:
            left  = self.cvssLookup_global.get(eq3eq6_left, math.nan)
            right = self.cvssLookup_global.get(eq3eq6_right, math.nan)
            score_eq3eq6_nxt = max(left, right)
        else:
            score_eq3eq6_nxt = self.cvssLookup_global.get(eq3eq6_nxt)

        score_eq4_nxt = self.cvssLookup_global.get(eq4_nxt)
        score_eq5_nxt = self.cvssLookup_global.get(eq5_nxt)

        # 9. Retrieve max-severity fragments for each EQ
        eq1_maxes = self.get_max_severity_vectors_for_eq(macro_vector, 1)
        eq2_maxes = self.get_max_severity_vectors_for_eq(macro_vector, 2)
        eq3_dict  = self.get_max_severity_vectors_for_eq(macro_vector, 3)
        eq3_maxes = eq3_dict[str(eq6)]
        eq4_maxes = self.get_max_severity_vectors_for_eq(macro_vector, 4)
        eq5_maxes = self.get_max_severity_vectors_for_eq(macro_vector, 5)

        # 10. Cartesian-product of fragments → candidate max vectors
        max_vectors: List[str] = [
            f1 + f2 + f3 + f4 + f5
            for f1 in eq1_maxes
            for f2 in eq2_maxes
            for f3 in eq3_maxes
            for f4 in eq4_maxes
            for f5 in eq5_maxes
        ]

        # 11. Pick the first max_vector whose all distances ≥ 0
        chosen_distances = {}
        for cand in max_vectors:
            d = self.calculate_severity_distances(cand, metrics, self.metric_levels)
            if not any(val is not None and val < 0 for val in d.values()):
                chosen_distances = d
                break

        # 12. Compute current severity distances by summing buckets
        d = chosen_distances
        curr_eq1    = d["AV"] + d["PR"] + d["UI"]
        curr_eq2    = d["AC"] + d["AT"]
        curr_eq3eq6 = d["VC"] + d["VI"] + d["VA"] + d["CR"] + d["IR"] + d["AR"]
        curr_eq4    = d["SC"] + d["SI"] + d["SA"]
        curr_eq5    = 0.0

        # 13. Compute “available” distances to next-lower macro
        def avail(raw: float, nxt: Optional[float]) -> float:
            return math.nan if nxt is None else raw - nxt

        avail_eq1    = avail(value, score_eq1_nxt)
        avail_eq2    = avail(value, score_eq2_nxt)
        avail_eq3eq6 = avail(value, score_eq3eq6_nxt)
        avail_eq4    = avail(value, score_eq4_nxt)
        avail_eq5    = avail(value, score_eq5_nxt)

        # 14. Max possible distances from max_severity data
        max_eq1    = self.max_severity["eq1"][eq1]    * STEP
        max_eq2    = self.max_severity["eq2"][eq2]    * STEP
        max_eq3eq6 = self.max_severity["eq3eq6"][eq3][eq6] * STEP
        max_eq4    = self.max_severity["eq4"][eq4]    * STEP

        # 15. Normalize and weight each EQ dimension
        n_exist = 0
        norm1 = norm2 = norm3 = norm4 = norm5 = 0.0

        def accumulate(av, curr, mx):
            nonlocal n_exist
            if not math.isnan(av):
                n_exist += 1
                pct = curr / mx if mx else 0.0
                return av * pct
            return 0.0

        norm1 = accumulate(avail_eq1,    curr_eq1,    max_eq1)
        norm2 = accumulate(avail_eq2,    curr_eq2,    max_eq2)
        norm3 = accumulate(avail_eq3eq6, curr_eq3eq6, max_eq3eq6)
        norm4 = accumulate(avail_eq4,    curr_eq4,    max_eq4)
        if not math.isnan(avail_eq5):
            n_exist += 1
            norm5 = 0.0

        # 16. Mean normalized distance
        mean_dist = 0.0 if n_exist == 0 else (norm1 + norm2 + norm3 + norm4 + norm5) / n_exist

        # 17. Final clamped & rounded score
        raw_score = max(0.0, min(10.0, value - mean_dist))
        score     = self.round_to_decimal_places(raw_score)

        # 18. Optional debug output
        if print_stats:
            severity = self.get_severity_rating(score)
            return [
                f"Vector String: {vector_string}",
                f"Macro Vector : {macro_vector}",
                f"Score        : {score:.1f}",
                f"Severity     : {severity}",
                ""
            ]

        return f"{score:.1f}"

    def map_v3_to_v4_base(self, v3map: str, v4cwes, scprob_table, siprob_table, saprob_table, evidence_of_propagation: bool = False) -> Dict[str, str]:
        """
        Map CVSS v3 base metrics to a minimal CVSS v4 base map according to the policy encoded
        in the original PowerShell.

        - v3map: dictionary from parse_cvss31()
        - evidence_of_propagation: if True, subsequent-system impacts (SC/SI/SA) are set to H,
        otherwise they default to L as a conservative middle ground.

        The function returns a dict for v4 base metrics with keys:
        AV, AC, AT, PR, UI, VC, VI, VA, SC, SI, SA
        Values use v4 letters like N/L/H/X as in the original mapping.
        """
        v3map = self.parse_vectorstring(v3map)
        # initialize v4 base metrics with defaults
        # X chosen for unspecified M* metrics later in original script; here we use X for unknown
        v4 = {
            # Exploitability group
            "AV": "X", "AC": "X", "AT": "X", "PR": "X", "UI": "X",
            # Vulnerable-system impacts (VC/VI/VA)
            "VC": "X", "VI": "X", "VA": "X",
            # Subsequent-system impacts (SC/SI/SA)
            "SC": "X", "SI": "X", "SA": "X",
        }

        # --- AV (Attack Vector)
        # If v3 provided AV, preserve it (v3 and v4 share semantics for AV)
        # Otherwise default to "N" (remote network).
        if "AV" in v3map:
            v4["AV"] = v3map["AV"]
        else:
            v4["AV"] = "N"

        # --- AC (Attack Complexity)
        # Preserve AC if present; default to "L" (low) otherwise.
        if "AC" in v3map:
            v4["AC"] = v3map["AC"]
        else:
            v4["AC"] = "L"

        # --- AT (Attack Requirements) NEW in v4
        # PowerShell default decision: choose AT=N based on v3 semantics
        # If there is evidence the exploit is targeted, caller can set evidence_of_propagation
        #if v4["AC"] == "L":
        #    v4["AT"] = "N"
        #else:
        #    v4["AT"] = "P"
        # Most vulnerabilities do not have attack requirements.
        # After further testing, there is not a strong enough correlation for the above logic to hold.
        v4["AT"] = "N"

        # --- PR (Privileges Required)
        # Direct mapping from v3 PR; default to "N" if not present
        if "PR" in v3map:
            v4["PR"] = v3map["PR"]
        else:
            v4["PR"] = "N"

        # --- UI (User Interaction)
        # Direct mapping from v3 UI; default to "N" if not present
        if "UI" in v3map:
            #v4["UI"] = v3map["UI"]
            if v3map["UI"] == "R":
                v4["UI"] = "P"
            else:
                v4["UI"] = "N"
        else:
            v4["UI"] = "N"

        # --- Impact mapping: v3 C/I/A -> v4 vulnerable-system (VC/VI/VA)
        # Mapping rule:
        #  - If v3 metric is "H" map to "H", if "L" map to "L", otherwise map to "N".
        def map_impact(v3_val: str) -> str:
            if v3_val == "H":
                return "H"
            if v3_val == "L":
                return "L"
            return "N"

        # map Confidentiality -> VC
        if "C" in v3map:
            v4["VC"] = map_impact(v3map["C"])
        else:
            # original script defaulted to H when missing; preserve that behavior
            v4["VC"] = "H"

        # map Integrity -> VI
        if "I" in v3map:
            v4["VI"] = map_impact(v3map["I"])
        else:
            v4["VI"] = "H"

        # map Availability -> VA
        if "A" in v3map:
            v4["VA"] = map_impact(v3map["A"])
        else:
            v4["VA"] = "H"

        # --- Subsequent-system impacts (SC/SI/SA): apply policy
        # Conservative default: set subsequent impacts to "L" unless evidence_of_propagation is True.
        if evidence_of_propagation or v3map['S'] == 'C':
            v4["SC"], v4["SI"], v4["SA"] = "H", "H", "H"
        else:
            #v4["SC"], v4["SI"], v4["SA"] = "L", "L", "L"
            v4["SC"], v4["SI"], v4["SA"] = (self.predict_v4_subsequent_cia_average(v4cwes,scprob_table))['prediction'], (self.predict_v4_subsequent_cia_average(v4cwes,siprob_table))['prediction'], (self.predict_v4_subsequent_cia_average(v4cwes,saprob_table))['prediction']

        # return the v4 base-only mapping
        return v4

    def build_cvss40_base_string(self, v4map: dict) -> str:
        """
        Build a CVSS:4.0 base-only vector string from a v4 metric map.

        Parameters
        ----------
        v4map : dict
            Mapping of CVSS v4 metric keys to their values, e.g. {"AV":"N","AC":"L",...}

        Returns
        -------
        str
            CVSS v4 base-only vector like "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:L/SI:L/SA:L"
        """
        # Define the canonical order of base metrics for CVSS 4.0
        order = ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"]

        # parts will collect metric:value strings for any metric we include
        parts = []

        # Iterate in the defined order so the resulting vector has a stable ordering
        for k in order:
            # Get the value for this metric from the provided map
            # Use dict.get to avoid KeyError if the key is missing
            val = v4map.get(k)

            # Skip metrics that are not present or explicitly marked as "X" (unspecified)
            # The original PowerShell also treated empty/falsy values as omitted
            if val and val != "X":
                # Format "KEY:VALUE" and append to parts
                parts.append(f"{k}:{val}")

        # Join with "/" and prepend the CVSS 4.0 prefix
        #if parts:
        #    return "CVSS:4.0/" + "/".join(parts)
        # If there are no parts, still return the CVSS:4.0 prefix (consistent behaviour)
        #return "CVSS:4.0/"
        return "CVG:4.0/" + "/".join(parts) if parts else "CVG:4.0/"

    def rainbow_tables(self):
        ################################################
        # DOWNLOAD RAINBOW TABLE FOR FASTER SCORE CALC #
        ################################################
        # Using pre-computed rainbow tables.
        # After a random sample that I ran through my own checkers, they appear to be correct and they're listed on the first.org github
        # So an official endorsement from the CVSS organization is good enough for me.
        # https://github.com/FIRSTdotorg/cvss-resources
        # https://github.com/NetKingJ/CVSS/tree/main
        gv.logger.info("Downloading CVSS v4 rainbow table")
        try:
            response = requests.get(self.__v4_rainbow_url, timeout=10)
        except:
            response = None
        if response:
            if response.status_code == 200:
                for line in response.iter_lines():
                    vector,score = line.decode().split("\t")
                    self.__v4_lookup[vector] = score

        gv.logger.info("Downloading CVSS v3 rainbow table")
        try:
            response = requests.get(self.__v3_rainbow_url, timeout=10)
        except:
            response = None
        if response:
            if response.status_code == 200:
                for line in response.iter_lines():
                    vector,score = line.decode().split("\t")
                    self.__v3_lookup[vector.replace("CVSS:3.1","CVSS:3.x")] = score

    def calc_all_cvg(self):
        rows = []
        cvg_rows = []
        all_rows = []
        for row in self.db_data:
            cvss_row = row.copy()
            cvg_calculated = False
            if row['cve_id'] in self.v3_cve_cwe_map.keys():
                v3cwes = self.v3_cve_cwe_map[row['cve_id']]['cwes']
            else:
                v3cwes = []
            if row['cve_id'] in self.v4_cve_cwe_map.keys():
                v4cwes = self.v4_cve_cwe_map[row['cve_id']]['cwes']
            else:
                v4cwes = []
            #if '000' in str(reader.line_num):
            #    gv.logger.info(str(reader.line_num))
            # row is an ordered dict of strings
            #v2_mask = df["cvss_v2_vector"].notna() & df["cvss_v3x_vector"].isna() & df["cvss_v40_vector"].isna()
            if not self._cvg__is_populated(row['cvss_v3x_vector']) and not self._cvg__is_populated(row['cvss_v40_vector']) and self._cvg__is_populated(row['cvss_v2_vector']):
                cvg_calculated = True
                # Change v2 to v3
                v2_map = self.parse_cvss2(row['cvss_v2_vector'])
                #v3_map = map_v2_to_v3_base(v2_map)
                v3_map = self.map_v2_to_v3_base(v2_map, v3cwes, self.ui_prob_table, self.s_prob_table)
                if v3_map == None:
                    varNone = None
                cvg_v3_vector = self.build_cvss31_vector(v3_map)
                if cvg_v3_vector == None:
                    varNone = None
                if cvg_v3_vector.replace("CVG:","CVSS:") in self.__v3_lookup:
                    cvg_v3_score = self.__v3_lookup[cvg_v3_vector.replace("CVG:","CVSS:")]
                else:
                    cvg_v3_score = self.v3_calc(cvg_v3_vector)

                # Change calculated v3 to v4
                #cvg_v4_map = map_v3_to_v4_base(cvg_v3_vector)
                cvg_v4_map = self.map_v3_to_v4_base(cvg_v3_vector, v4cwes, self.sc_prob_table, self.si_prob_table, self.sa_prob_table)
                cvg_v4_vector = self.build_cvss40_base_string(cvg_v4_map)
                if cvg_v4_vector.replace("CVG:","CVSS:") in self.__v4_lookup:
                    cvg_v4_score = self.__v4_lookup[cvg_v4_vector.replace("CVG:","CVSS:")]
                else:
                    cvg_v4_score = self.cvss40_calculate_score(cvg_v4_vector)
                row['cvss_v3x_vector'] = cvg_v3_vector
                row['cvss_v40_vector'] = cvg_v4_vector
                row['cvss_v3x_score'] = cvg_v3_score
                row['cvss_v40_score'] = cvg_v4_score

            #v3_mask = df["cvss_v3x_vector"].notna() & df["cvss_v2_vector"].isna() & df["cvss_v40_vector"].isna()
            if self._cvg__is_populated(row['cvss_v3x_vector']) and not self._cvg__is_populated(row['cvss_v40_vector']) and not self._cvg__is_populated(row['cvss_v2_vector']):
            #if row['cvss_v3x_vector'] != '' and row['cvss_v2_vector'] == '' and row['cvss_v40_vector'] == '':
                cvg_calculated = True
                # Change v3 to v2
                #cvg_v2_vector = convert_cvss_v3_to_v2(row['cvss_v3x_vector'])
                #cvg_v2_score = v2_calc(cvg_v2_vector)

                # Change v3 to v4
                cvg_v4_map = self.map_v3_to_v4_base(row['cvss_v3x_vector'], v4cwes, self.sc_prob_table, self.si_prob_table, self.sa_prob_table)
                cvg_v4_vector = self.build_cvss40_base_string(cvg_v4_map)
                if cvg_v4_vector in self.__v4_lookup:
                    cvg_v4_score = self.__v4_lookup[cvg_v4_vector]
                else:
                    cvg_v4_score = self.cvss40_calculate_score(cvg_v4_vector)
                #row['cvss_v2_vector'] = cvg_v2_vector
                row['cvss_v40_vector'] = cvg_v4_vector
                #row['cvss_v2_score'] = cvg_v2_score
                row['cvss_v40_score'] = cvg_v4_score

            #v2_v3_mask = df["cvss_v3x_vector"].notna() & df["cvss_v2_vector"].notna() & df["cvss_v40_vector"].isna()
            #if row['cvss_v3x_vector'] != '' and row['cvss_v2_vector'] != '' and row['cvss_v40_vector'] == '':
            if self._cvg__is_populated(row['cvss_v3x_vector']) and not self._cvg__is_populated(row['cvss_v40_vector']) and self._cvg__is_populated(row['cvss_v2_vector']):
                cvg_calculated = True
                # Change v3 to v4
                cvg_v4_map = self.map_v3_to_v4_base(row['cvss_v3x_vector'], v4cwes, self.sc_prob_table, self.si_prob_table, self.sa_prob_table)
                cvg_v4_vector = self.build_cvss40_base_string(cvg_v4_map)
                if cvg_v4_vector in self.__v4_lookup:
                    cvg_v4_score = self.__v4_lookup[cvg_v4_vector]
                else:
                    cvg_v4_score = self.cvss40_calculate_score(cvg_v4_vector)
                row['cvss_v40_vector'] = cvg_v4_vector
                row['cvss_v40_score'] = cvg_v4_score

            #rows.append(row)
            rows.append(cvss_row)
            if cvg_calculated == True:
                cvg_rows.append(row)
            all_rows.append(row)
            cvg_calculated = False
            varNone = None

        return (rows, cvg_rows, all_rows)

    def calc_single_cvg(self, input_cve):
        rows = []
        cvg_rows = []
        row = [x for x in self.db_data if x['cve_id'] == input_cve]
        cvss_row = [x for x in self.db_data if x['cve_id'] == input_cve]
        if len(row) != 1:
            gv.logger.info("There has been a fatal error and the CVE was not found. Exiting!")
        row = row[0]
        cvg_calculated = False
        if row['cve_id'] in self.v3_cve_cwe_map.keys():
            v3cwes = self.v3_cve_cwe_map[row['cve_id']]['cwes']
        else:
            v3cwes = []
        if row['cve_id'] in self.v4_cve_cwe_map.keys():
            v4cwes = self.v4_cve_cwe_map[row['cve_id']]['cwes']
        else:
            v4cwes = []
        #if '000' in str(reader.line_num):
        #    gv.logger.info(str(reader.line_num))
        # row is an ordered dict of strings
        #v2_mask = df["cvss_v2_vector"].notna() & df["cvss_v3x_vector"].isna() & df["cvss_v40_vector"].isna()
        if not self._cvg__is_populated(row['cvss_v3x_vector']) and not self._cvg__is_populated(row['cvss_v40_vector']) and self._cvg__is_populated(row['cvss_v2_vector']):
            cvg_calculated = True
            # Change v2 to v3
            v2_map = self.parse_cvss2(row['cvss_v2_vector'])
            #v3_map = map_v2_to_v3_base(v2_map)
            v3_map = self.map_v2_to_v3_base(v2_map, v3cwes, self.ui_prob_table, self.s_prob_table)
            if v3_map == None:
                varNone = None
            cvg_v3_vector = self.build_cvss31_vector(v3_map)
            if cvg_v3_vector == None:
                varNone = None
            if cvg_v3_vector.replace("CVG:","CVSS:") in self.__v3_lookup:
                cvg_v3_score = self.__v3_lookup[cvg_v3_vector.replace("CVG:","CVSS:")]
            else:
                cvg_v3_score = self.v3_calc(cvg_v3_vector)

            # Change calculated v3 to v4
            #cvg_v4_map = map_v3_to_v4_base(cvg_v3_vector)
            cvg_v4_map = self.map_v3_to_v4_base(cvg_v3_vector, v4cwes, self.sc_prob_table, self.si_prob_table, self.sa_prob_table)
            cvg_v4_vector = self.build_cvss40_base_string(cvg_v4_map)
            if cvg_v4_vector.replace("CVG:","CVSS:") in self.__v4_lookup:
                cvg_v4_score = self.__v4_lookup[cvg_v4_vector.replace("CVG:","CVSS:")]
            else:
                cvg_v4_score = self.cvss40_calculate_score(cvg_v4_vector)
            row['cvss_v3x_vector'] = cvg_v3_vector
            row['cvss_v40_vector'] = cvg_v4_vector
            row['cvss_v3x_score'] = cvg_v3_score
            row['cvss_v40_score'] = cvg_v4_score

        #v3_mask = df["cvss_v3x_vector"].notna() & df["cvss_v2_vector"].isna() & df["cvss_v40_vector"].isna()
        if self._cvg__is_populated(row['cvss_v3x_vector']) and not self._cvg__is_populated(row['cvss_v40_vector']) and not self._cvg__is_populated(row['cvss_v2_vector']):
        #if row['cvss_v3x_vector'] != '' and row['cvss_v2_vector'] == '' and row['cvss_v40_vector'] == '':
            cvg_calculated = True
            # Change v3 to v2
            #cvg_v2_vector = convert_cvss_v3_to_v2(row['cvss_v3x_vector'])
            #cvg_v2_score = v2_calc(cvg_v2_vector)

            # Change v3 to v4
            cvg_v4_map = self.map_v3_to_v4_base(row['cvss_v3x_vector'], v4cwes, self.sc_prob_table, self.si_prob_table, self.sa_prob_table)
            cvg_v4_vector = self.build_cvss40_base_string(cvg_v4_map)
            if cvg_v4_vector in self.__v4_lookup:
                cvg_v4_score = self.__v4_lookup[cvg_v4_vector]
            else:
                cvg_v4_score = self.cvss40_calculate_score(cvg_v4_vector)
            #row['cvss_v2_vector'] = cvg_v2_vector
            row['cvss_v40_vector'] = cvg_v4_vector
            #row['cvss_v2_score'] = cvg_v2_score
            row['cvss_v40_score'] = cvg_v4_score

        #v2_v3_mask = df["cvss_v3x_vector"].notna() & df["cvss_v2_vector"].notna() & df["cvss_v40_vector"].isna()
        #if row['cvss_v3x_vector'] != '' and row['cvss_v2_vector'] != '' and row['cvss_v40_vector'] == '':
        if self._cvg__is_populated(row['cvss_v3x_vector']) and not self._cvg__is_populated(row['cvss_v40_vector']) and self._cvg__is_populated(row['cvss_v2_vector']):
            cvg_calculated = True
            # Change v3 to v4
            cvg_v4_map = self.map_v3_to_v4_base(row['cvss_v3x_vector'], v4cwes, self.sc_prob_table, self.si_prob_table, self.sa_prob_table)
            cvg_v4_vector = self.build_cvss40_base_string(cvg_v4_map)
            if cvg_v4_vector in self.__v4_lookup:
                cvg_v4_score = self.__v4_lookup[cvg_v4_vector]
            else:
                cvg_v4_score = self.cvss40_calculate_score(cvg_v4_vector)
            row['cvss_v40_vector'] = cvg_v4_vector
            row['cvss_v40_score'] = cvg_v4_score

        if self._cvg__is_populated(row['cvss_v40_vector']):
            cvg_calculated = True

        #rows.append(row)
        rows.append(cvss_row)
        if cvg_calculated == True:
            cvg_rows.append(row)
        cvg_calculated = False
        varNone = None

        return (rows, cvg_rows)

    def criticality_reduction(self):
        """
        This reduces the likelihood level baase on set factors
        
        If Attack Requirements = P & SSVC_Automatable = No & Attack Complexity = High: -1 likelihood level

        If Attack Requirements = P
        """
        varNone = None
        likelihood_reduced_values = []
        for index, entry in enumerate(self.all_v4):
            #slr.manual_calc_mem("CVE-2026-0073","CVG:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N","no",config)
            if entry['cisa_kev'] == 'True':
                reduction_amount = 0
                reduction_reason = "CVE is in CISA KEV and cannot be reduced."
                reduction_level = 5
                reduction_rating = 'Certain'
                reduction_criticality = 'Critical'
            else:
                reduction = slr.manual_calc_mem(entry['cve_id'],entry['cvss_v40_vector'],entry['ssvc_automatable'],entry['ssvc_exploitable'],entry['cisa_kev'],config)
                likelihood = ssvc_likelihood.manual_calc_mem(entry['ssvc_exploitable'], entry['ssvc_automatable'], entry['ssvc_technical_impact'], config)
                reduction_amount = reduction['lvl_reduction_amount']
                reduction_reason = reduction['reduction_reasoning']
                reduction_level = max(1, likelihood['level'] - reduction_amount)
                reduction_rating = ssvc_likelihood.likelihood_level_to_rating_mapper[reduction_level]
                reduction_criticality = ssvc_likelihood.likelihood_level_to_criticality_mapper[reduction_level]
            likelihood_reduced_values.append((entry['cve_id'],entry['cvss_v40_score'],entry['cvss_v40_vector'],reduction_amount,reduction_reason,reduction_level,reduction_rating,reduction_criticality))


        gv.logger.info(" ")
        gv.logger.info("Dropping table cvg_reduced if it exists...")
        conn = sqlite3.connect(gv.examin_db_path)
        cursor = conn.cursor()
        cursor.execute(r'''DROP TABLE IF EXISTS cvg_reduced;
        ''')
        conn.commit()
        conn.close()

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

        # 1. Connect to the SQLite database
        conn = sqlite3.connect(self.db_path)
        #conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        # The value of self.cvg_v4 will give us the complete data we need for each cve_id
        cursor.executemany(
            """
            INSERT INTO cvg_reduced (
                cve_id,
                cvg_score,
                cvg_vector,
                reduction_amount,
                reduction_reasoning,
                reduced_level,
                reduced_rating,
                reduced_criticality
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            likelihood_reduced_values
        )

        conn.commit()
        conn.close()


    def update_db_with_cvg(self):
        """
        This updates the ExAMIn.db file with the following info:

        Creates cvg table to add the following columns:
            cve_id - The cve_id
            cvss_latest_score - The latest official CVSS version score
            cvss_latest_vector - the latest official CVSS version vector string
            cvg_score - The CVG score
            cvg_vector - The CVG vector
            likelihood_cluster - The likelihood cluster as calculated from the scoring json
            likelihood_level - The likelihood level as calculated from the scoring json
            likelihood_rating - The likelihood rating as calculated from the scoring json
            likelihood_criticality - The likelihood criticallity as calculated from the scoring json
        """
        varNone = None
        rows = []
        for index, entry in enumerate(self.cvss_v4):
            cve_id = entry['cve_id']
            cvss_latest_score = next((v for v in (entry['cvss_v40_score'], entry['cvss_v3x_score'], entry['cvss_v2_score']) if v is not None), None)
            cvss_latest_vector = next((v for v in (entry['cvss_v40_vector'], entry['cvss_v3x_vector'], entry['cvss_v2_vector']) if v is not None), None)
            cvg_score = self.all_v4[index]['cvss_v40_score']
            cvg_vector = self.all_v4[index]['cvss_v40_vector']
            likelihood = ssvc_likelihood.manual_calc_mem(entry['ssvc_exploitable'],entry['ssvc_automatable'],entry['ssvc_technical_impact'], config)
            if entry['cisa_kev'] == 'True':
                likelihood_cluster = 7
                likelihood_level = 5
                likelihood_rating = "Certain"
                likelihood_criticality = 'Critical'
            else:
                likelihood_cluster = likelihood['cluster']
                likelihood_level = likelihood['level']
                likelihood_rating = ssvc_likelihood.likelihood_cluster_to_rating_mapper[likelihood['cluster']]
                likelihood_criticality = ssvc_likelihood.likelihood_cluster_to_criticality_mapper[likelihood['cluster']]

            rows.append((cve_id,cvss_latest_score,cvss_latest_vector,cvg_score,cvg_vector,likelihood_cluster,likelihood_level,likelihood_rating,likelihood_criticality))

        gv.logger.info(" ")
        gv.logger.info("Dropping table cvg if it exists...")
        conn = sqlite3.connect(gv.examin_db_path)
        cursor = conn.cursor()
        cursor.execute(r'''DROP TABLE IF EXISTS cvg;
        ''')
        conn.commit()
        conn.close()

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

        # 1. Connect to the SQLite database
        conn = sqlite3.connect(self.db_path)
        #conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        # The value of self.cvg_v4 will give us the complete data we need for each cve_id
        cursor.executemany(
            """
            INSERT INTO cvg (
                cve_id,
                cvss_latest_score,
                cvss_latest_vector,
                cvg_score,
                cvg_vector,
                likelihood_cluster,
                likelihood_level,
                likelihood_rating,
                likelihood_criticality
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows
        )

        conn.commit()
        conn.close()

    def update_db_with_ssvc(self):
        """
        This updates the ExAMIn.db file with the following info:

        Creates ssvc table to add the following columns:
            cve_id - The cve_id
            ssvc_exploitation - The SSVC exploitation observed from CISA
            ssvc_automatable - The SSVC automatable observed from CISA
            ssvc_technical_impact - The SSVC technical impact observed from CISA
            likelihood_rating - The likelihood rating as calculated from the scoring json
        """
        varNone = None
        ssvc_rows = []
        for index, entry in enumerate(self.cvss_v4):
            cve_id = entry['cve_id']
            ssvc_exploitation = entry['ssvc_exploitable']
            ssvc_automatable = entry['ssvc_automatable']
            ssvc_technical_impact = entry['ssvc_technical_impact']
            if entry['cisa_kev'] == 'True':
                likelihood_rating = "Certain"
            else:
                likelihood = ssvc_likelihood.manual_calc_mem(entry['ssvc_exploitable'],entry['ssvc_automatable'],entry['ssvc_technical_impact'], config)
                likelihood_rating = ssvc_likelihood.likelihood_cluster_to_rating_mapper[likelihood['cluster']]

            ssvc_rows.append((cve_id,ssvc_exploitation,ssvc_automatable,ssvc_technical_impact,likelihood_rating))

        gv.logger.info(" ")
        gv.logger.info("Dropping table ssvc if it exists...")
        conn = sqlite3.connect(gv.examin_db_path)
        cursor = conn.cursor()
        cursor.execute(r'''DROP TABLE IF EXISTS ssvc;
        ''')
        conn.commit()
        conn.close()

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

        # 1. Connect to the SQLite database
        conn = sqlite3.connect(self.db_path)
        #conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        # The value of self.cvg_v4 will give us the complete data we need for each cve_id
        cursor.executemany(
            """
            INSERT INTO ssvc (
                cve_id,
                ssvc_exploitation,
                ssvc_automatable,
                ssvc_technical_impact,
                likelihood_rating
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            ssvc_rows
        )

        conn.commit()
        conn.close()

    def create_reduced_risk_table(self):
        """
        This updates the ExAMIn.db with a table that joins all info into a real risk review table.
        """
        varNone = None

        gv.logger.info(" ")
        gv.logger.info("Dropping table cve_risk_table if it exists...")
        conn = sqlite3.connect(gv.examin_db_path)
        cursor = conn.cursor()
        cursor.execute(r'''DROP TABLE IF EXISTS cve_risk_table;
        ''')
        conn.commit()
        conn.close()

        gv.logger.info(" ")
        gv.logger.info("Creating table cve_risk_table")
        conn = sqlite3.connect(gv.examin_db_path)
        cursor = conn.cursor()
        cursor.execute(r'''CREATE TABLE cve_risk_table AS
                    SELECT
                        cu.cve_id,
                        cu.cisa_kev,
                        cu.date_published,
                        cu.date_updated,
                        c.cvss_latest_vector,
                        c.cvss_latest_score,
                        c.cvg_vector,
                        c.cvg_score,
                        c.likelihood_rating,
                        c.likelihood_criticality,
                        cr.reduction_amount,
                        cr.reduced_rating,
                        cr.reduced_criticality,
                        cr.reduction_reasoning,
                        cu.cwe_ids,
                        cu.ssvc_exploitable,
                        cu.ssvc_automatable,
                        cu.ssvc_technical_impact
                    FROM cve_unified cu
                    JOIN cvg_reduced cr
                        ON cr.cve_id = cu.cve_id
                    JOIN cvg c
                        ON c.cve_id = cu.cve_id''')
        conn.commit()
        conn.close()

        # 1. Connect to the SQLite database
        conn = sqlite3.connect(self.db_path)
        #conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        # The value of self.cvg_v4 will give us the complete data we need for each cve_id
        cursor.execute(
            """
            CREATE UNIQUE INDEX idx_cvg_results_cve
                ON cve_risk_table(cve_id);
            """
        )

        conn.commit()
        conn.close()

        # 1. Connect to the SQLite database
        conn = sqlite3.connect(self.db_path)
        #conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        # The value of self.cvg_v4 will give us the complete data we need for each cve_id
        cursor.execute(
            """
            CREATE INDEX idx_cvg_results_rating
                ON cve_risk_table(reduced_rating);
            """
        )

        conn.commit()
        conn.close()

# Testing #
#cvg_class = cvg()
#cvg_class.cve_cvg('CVE-2026-114432')

#"""
cvg_class = cvg()
cvg_class.full_build()
#cvg_class.update_db_with_ssvc()
#cvg_class.update_db_with_cvg()
#cvg_class.criticality_reduction()
#cvg_class.cve_cvg('CVE-2026-114432')
#cvg_class.cve_cvg('CVE-2021-44228')
#"""

"""
import calibrated_vector_generation_class as cvg
cvg_class = cvg.cvg()
cvg_class.full_build()
cvg_class.update_db_with_cvg()
cvg_class.criticality_reduction()
cvg_class.cve_cvg('CVE-2026-114432')
cvg_class.cve_cvg('CVE-2021-44228')
cvg_class.cve_cvg('CVE-2017-0144')
"""
