import os
import logging
import json
from logging.handlers import RotatingFileHandler
import sqlite3
import global_variables as gv

gv.logger.info("#################################")
gv.logger.info("# SSVC Likelihood Determination #")
gv.logger.info("#################################")

#cwd = os.getcwd()
cwd = gv.cwd
with open(gv.examin_scoring_file, "r") as f:
    config = json.load(f)

likelihood_cluster_to_rating_mapper = {
        7:"Certain", 
        6:"Likely", 
        5:"Possible", 
        4:"Unlikely", 
        3:"Remote"
    }

likelihood_cluster_to_level_mapper = {
        7:5,
        6:4,
        5:3,
        4:2,
        3:1
    }

likelihood_level_to_criticality_mapper = {
        5:"Critical",
        4:"High",
        3:"Medium",
        2:"Low",
        1:"Informational"
    }

likelihood_level_to_rating_mapper = {
        5:"Certain", 
        4:"Likely", 
        3:"Possible", 
        2:"Unlikely", 
        1:"Remote"
    }

likelihood_cluster_to_criticality_mapper = {
        7:"Critical",
        6:"High",
        5:"Medium",
        4:"Low",
        3:"Informational"
    }

"""
The impact on the organization and the customer, correlated by their combined values
These numbers can be adjusted however your org wants to assess risk
==========================================================================================================
|    Exploitation    |      Automation      |   Technical Impact   | Cluster | Level | Likelihood Rating |
==========================================================================================================
|     Active (3)     |       Yes (2)        |      Total (2)       |    7    |   5   |     Certain       |
----------------------------------------------------------------------------------------------------------
|     Active (3)     |       Yes (2)        |      Partial (1)     |    6    |   4   |     Likely        |
|       PoC (3)      |       Yes (2)        |      Total (2)       |    6    |   4   |     Likely        |
|     Active (3)     |        No (1)        |      Total (2)       |    6    |   4   |     Likely        |
----------------------------------------------------------------------------------------------------------
|     Active (3)     |        No (1)        |      Partial (1)     |    5    |   3   |     Possible      |
|       PoC (2)      |        No (1)        |      Total (2)       |    5    |   3   |     Possible      |
|       PoC (2)      |       Yes (2)        |      Partial (1)     |    5    |   3   |     Possible      |
|      None (1)      |       Yes (2)        |      Total (2)       |    5    |   3   |     Possible      |
----------------------------------------------------------------------------------------------------------
|       PoC (2)      |        No (1)        |      Partial (1)     |    4    |   2   |     Unlikely      |
|      None (1)      |       Yes (2)        |      Partial (1)     |    4    |   2   |     Unlikely      |
|      None (1)      |        No (1)        |      Total (2)       |    4    |   2   |     Unlikely      |
----------------------------------------------------------------------------------------------------------
|      None (1)      |        No (1)        |      Partial (1)     |    3    |   1   |     Remote        |
"""

def db_calc(db_path, scoring_file_path, cve_id):
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    cursor.execute(fr"""select
                cve_id,
                ssvc_exploitable,
                ssvc_automatable,
                ssvc_technical_impact,
                COALESCE(cvss_v40_vector
                    ,cvss_v40_vector
                    ,cvss_v31_vector
                    ,cvss_v30_vector
                    ,cvss_v2_vector
                ) AS cvss_vector
                from cve_unified
                    where cve_id = '?'""", (cve_id,))
    column_names = [description[0] for description in cursor.description]
    my_value =cursor.fetchall()
    conn.commit()
    conn.close()
    if len(my_value) != 1:
        error_message = "Unknown error occurred"
        if len(my_value) > 1:
            error_message = "Too many CVE_ID rows returned"
        if len(my_value == 0):
            error_message = "No CVE_ID rows returned"
        retval = {"cve_id":None,"likelihood":None,"ssvc_exploitable":None,"ssvc_automatable":None,"ssvc_technical_impact":None, "ret_message":f"{error_message}"}
    else:
        db_data = my_value[0]
        with open(scoring_file_path, "r") as f:
            config = json.load(f)

def manual_calc(exploitability, automatability, tech_impact, scoring_file_path):
    with open(scoring_file_path, "r") as f:
        config = json.load(f)
    
    ret_message = "success"
    if exploitability.lower() not in list(config['eati']['e'].keys())[1:]:
        ret_message = "Exploitability not within accepted values"
    if automatability.lower() not in list(config['eati']['a'].keys())[1:]:
        ret_message = "Automatability not within accepted values"
    if tech_impact.lower() not in list(config['eati']['ti'].keys())[1:]:
        ret_message = "Technical Impact not within accepted values"
    if ret_message != "success":
        retval = {"cve_id":None,"likelihood":None,"ssvc_exploitable":None,"ssvc_automatable":None,"ssvc_technical_impact":None, "ret_message":f"{ret_message}"}
        return retval
    else:
        #E = 1
        #A = 1
        #TI = 1

        e_val = exploitability.lower()
        a_val = automatability.lower()
        ti_val = tech_impact.lower()

        E = config['eati']['e'].get(e_val)
        A = config['eati']['a'].get(a_val)
        TI = config['eati']['ti'].get(ti_val)

        cve_likelihood_cluster = E + A + TI
        cve_likelihood_rating = likelihood_cluster_to_rating_mapper[cve_likelihood_cluster]
        retval = {"likelihood":cve_likelihood_rating.lower(), "level":likelihood_cluster_to_level_mapper[cve_likelihood_cluster], "cluster":cve_likelihood_cluster, "ssvc_exploitability":e_val, "ssvc_automatable":a_val, "ssvc_technical_impact":ti_val, "ret_message":f"{ret_message}"}
        return retval

def manual_calc_mem(exploitability, automatability, tech_impact, scoring_config):    
    config = scoring_config
    ret_message = "success"
    if exploitability.lower() not in list(config['eati']['e'].keys())[1:]:
        ret_message = "Exploitability not within accepted values"
    if automatability.lower() not in list(config['eati']['a'].keys())[1:]:
        ret_message = "Automatability not within accepted values"
    if tech_impact.lower() not in list(config['eati']['ti'].keys())[1:]:
        ret_message = "Technical Impact not within accepted values"
    if ret_message != "success":
        retval = {"cve_id":None,"likelihood":None,"ssvc_exploitable":None,"ssvc_automatable":None,"ssvc_technical_impact":None, "ret_message":f"{ret_message}"}
        return retval
    else:
        #E = 1
        #A = 1
        #TI = 1

        e_val = exploitability.lower()
        a_val = automatability.lower()
        ti_val = tech_impact.lower()

        E = config['eati']['e'].get(e_val)
        A = config['eati']['a'].get(a_val)
        TI = config['eati']['ti'].get(ti_val)

        cve_likelihood_cluster = E + A + TI
        cve_likelihood_rating = likelihood_cluster_to_rating_mapper[cve_likelihood_cluster]
        retval = {"likelihood":cve_likelihood_rating.lower(), "level":likelihood_cluster_to_level_mapper[cve_likelihood_cluster], "cluster":cve_likelihood_cluster, "ssvc_exploitability":e_val, "ssvc_automatable":a_val, "ssvc_technical_impact":ti_val, "ret_message":f"{ret_message}"}
        return retval

test = manual_calc_mem("active","no","partial",config)
varNone = None
