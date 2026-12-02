import os
import logging
import json
from logging.handlers import RotatingFileHandler
import sqlite3
import global_variables as gv

gv.logger.info("###########################################")
gv.logger.info("# SSVC Likelihood Reduction Determination #")
gv.logger.info("###########################################")

#cwd = os.getcwd()
cwd = gv.cwd
with open(gv.examin_scoring_file, "r") as f:
    config = json.load(f)

reduction_level_to_score_mapper = {
        1:2,
        2:2,
        3:1,
        4:1,
        5:0,
        6:0,
        7:0,
        8:0
    }

AT_scores = {
    "N":0,
    "P":1
}

# Attack complexity of high means you are circumventing some built in control and it is therefore...complex.
AC_scores = {
    "L":0,
    "H":1
}

# Requireing active user interaction is a bit more burdensome
UI_scores = {
    "N":0,
    "P":1,
    "A":2
}

# P severly limits access, so increases by 3
# L limits access to physically in front of, or already having a foothold on device, so increase by 2
AV_scores = {
    "N":0,
    "A":1,
    "L":2,
    "P":3
}

PR_scores = {
    "N":0,
    "L":1,
    "H":2
}

# Considering building in criticality independant reduction limits
# Just setting reductions to a limit of 2 at most, and making the threshhold score fairly high
# is likely fine...as CVSSv4 is used more fore scoring, this might change though?
def friction_mapper(criticality, friction_score):
    retval = None
    if criticality == "Critical":
        varNone = None
    elif criticality == "High":
        varNone = None
    elif criticality == "Medium":
        varNone = None
    elif criticality == "Low":
        varNone = None
    elif criticality == "High":
        varNone = None
    else:
        varNone = None

    return retval

def level_calc(tuple_matrix):
    """
    In order, the tuple is comprised of:
    Attack Complexity, Attack Requirements, Attack Vector, SSVC automatability
    """

    # The order of the below tuples is:
    # AC, AT, AV, Automatable
    SCORE_MATRIX = {
    ("H","P","P","N"): 1,
    ("H","N","P","N"): 2,
    ("L","P","P","N"): 2,
    ("H","P","L","N"): 2,
    ("H","P","P","Y"): 2,
    ("L","N","P","N"): 3,
    ("H","N","L","N"): 3,
    ("L","P","L","N"): 3,
    ("H","P","A","N"): 3,
    ("H","N","P","Y"): 3,
    ("L","P","P","Y"): 3,
    ("H","P","L","Y"): 3,
    ("L","N","L","N"): 4,
    ("H","N","A","N"): 4,
    ("L","P","A","N"): 4,
    ("H","P","N","N"): 4,
    ("L","N","P","Y"): 5,
    ("H","N","L","Y"): 5,
    ("L","P","L","Y"): 5,
    ("H","P","A","Y"): 5,
    ("L","N","A","N"): 6,
    ("H","N","N","N"): 6,
    ("L","P","N","N"): 6,
    ("L","N","L","Y"): 6,
    ("H","N","A","Y"): 6,
    ("L","P","A","Y"): 6,
    ("H","P","N","Y"): 6,
    ("L","N","N","N"): 7,
    ("L","N","A","Y"): 7,
    ("H","N","N","Y"): 7,
    ("L","P","N","Y"): 7,
    ("L","N","N","Y"): 8
    }

    # The order of the below tuples is:
    # AC, AT, AV, Automatable, UI
    SCORE_MATRIX_V2 = {
    ("H","P","P","N","A"): 1,
    ("H","P","P","N","P"): 2,
    ("H","N","P","N","A"): 2,
    ("L","P","P","N","A"): 2,
    ("H","P","L","N","A"): 2,
    ("H","P","P","Y","A"): 2,
    ("H","P","P","N","N"): 3,
    ("H","N","P","N","P"): 3,
    ("L","P","P","N","P"): 3,
    ("H","P","L","N","P"): 3,
    ("H","P","P","Y","P"): 3,
    ("L","N","P","N","A"): 3,
    ("H","N","L","N","A"): 3,
    ("L","P","L","N","A"): 3,
    ("H","P","A","N","A"): 3,
    ("H","N","P","Y","A"): 3,
    ("L","P","P","Y","A"): 3,
    ("H","P","L","Y","A"): 3,
    ("H","N","P","N","N"): 4,
    ("L","P","P","N","N"): 4,
    ("H","P","L","N","N"): 4,
    ("H","P","P","Y","N"): 4,
    ("L","N","P","N","P"): 4,
    ("H","N","L","N","P"): 4,
    ("L","P","L","N","P"): 4,
    ("H","P","A","N","P"): 4,
    ("H","N","P","Y","P"): 4,
    ("L","P","P","Y","P"): 4,
    ("H","P","L","Y","P"): 4,
    ("L","N","L","N","A"): 4,
    ("H","N","A","N","A"): 4,
    ("L","P","A","N","A"): 4,
    ("H","P","N","N","A"): 4,
    ("L","N","P","Y","A"): 4,
    ("H","N","L","Y","A"): 4,
    ("L","P","L","Y","A"): 4,
    ("H","P","A","Y","A"): 4,
    ("L","N","P","N","N"): 5,
    ("H","N","L","N","N"): 5,
    ("L","P","L","N","N"): 5,
    ("H","P","A","N","N"): 5,
    ("H","N","P","Y","N"): 5,
    ("L","P","P","Y","N"): 5,
    ("H","P","L","Y","N"): 5,
    ("L","N","L","N","P"): 5,
    ("H","N","A","N","P"): 5,
    ("L","P","A","N","P"): 5,
    ("H","P","N","N","P"): 5,
    ("L","N","P","Y","P"): 5,
    ("H","N","L","Y","P"): 5,
    ("L","P","L","Y","P"): 5,
    ("H","P","A","Y","P"): 5,
    ("L","N","A","N","A"): 5,
    ("H","N","N","N","A"): 5,
    ("L","P","N","N","A"): 5,
    ("L","N","L","Y","A"): 5,
    ("H","N","A","Y","A"): 5,
    ("L","P","A","Y","A"): 5,
    ("H","P","N","Y","A"): 5,
    ("L","N","L","N","N"): 6,
    ("H","N","A","N","N"): 6,
    ("L","P","A","N","N"): 6,
    ("H","P","N","N","N"): 6,
    ("L","N","P","Y","N"): 6,
    ("H","N","L","Y","N"): 6,
    ("L","P","L","Y","N"): 6,
    ("H","P","A","Y","N"): 6,
    ("L","N","A","N","P"): 6,
    ("H","N","N","N","P"): 6,
    ("L","P","N","N","P"): 6,
    ("L","N","L","Y","P"): 6,
    ("H","N","A","Y","P"): 6,
    ("L","P","A","Y","P"): 6,
    ("H","P","N","Y","P"): 6,
    ("L","N","N","N","A"): 6,
    ("L","N","A","Y","A"): 6,
    ("H","N","N","Y","A"): 6,
    ("L","P","N","Y","A"): 6,
    ("L","N","A","N","N"): 7,
    ("H","N","N","N","N"): 7,
    ("L","P","N","N","N"): 7,
    ("L","N","L","Y","N"): 7,
    ("H","N","A","Y","N"): 7,
    ("L","P","A","Y","N"): 7,
    ("H","P","N","Y","N"): 7,
    ("L","N","N","N","P"): 7,
    ("L","N","A","Y","P"): 7,
    ("H","N","N","Y","P"): 7,
    ("L","P","N","Y","P"): 7,
    ("L","N","N","Y","A"): 7,
    ("L","N","N","N","N"): 8,
    ("L","N","A","Y","N"): 8,
    ("H","N","N","Y","N"): 8,
    ("L","P","N","Y","N"): 8,
    ("L","N","N","Y","P"): 8,
    ("L","N","N","Y","N"): 9
    }

    #return SCORE_MATRIX_V2[tuple_matrix]
    return SCORE_MATRIX[tuple_matrix]

# To test: level_calc(("H","P","P","N"))

friction_score_point_reduction_mapper = {
    0:0,
    1:0,
    2:0,
    3:1,
    4:1,
    5:1,
    6:1,
    7:1,
    8:2

}

"""
There are combinations of vulnerability metadata that make a vulnerability less likely to be exploited 

+-------------------+---------------------+---------------+-------------+---------+-------+------------------+
| Attack Complexity | Attack Requirements | Attack Vector | Automatable | Cluster | Level | Score Adjustment |
+-------------------+---------------------+---------------+-------------+---------+-------+------------------+
|     High          |      Present        |   Physical    |    No       |   4     |    1  |       -2         |
|     High          |      None           |   Physical    |    No       |   5     |    2  |       -2         |
|     Low           |      Present        |   Physical    |    No       |   5     |    2  |       -2         |
|     High          |      Present        |   Local       |    No       |   5     |    2  |       -2         |
|     High          |      Present        |   Physical    |    Yes      |   5     |    2  |       -2         |
|     Low           |      None           |   Physical    |    No       |   6     |    3  |       -1         |
|     High          |      None           |   Local       |    No       |   6     |    3  |       -1         |
|     Low           |      Present        |   Local       |    No       |   6     |    3  |       -1         |
|     High          |      Present        |   Adjacent    |    No       |   6     |    3  |       -1         |
|     High          |      None           |   Physical    |    Yes      |   6     |    3  |       -1         |
|     Low           |      Present        |   Physical    |    Yes      |   6     |    3  |       -1         |
|     High          |      Present        |   Local       |    Yes      |   6     |    3  |       -1         |
|     Low           |      None           |   Local       |    No       |   7     |    4  |       -1         |
|     High          |      None           |   Adjacent    |    No       |   7     |    4  |       -1         |
|     Low           |      Present        |   Adjacent    |    No       |   7     |    4  |       -1         |
|     High          |      Present        |   Network     |    No       |   7     |    4  |       -1         |
|     Low           |      None           |   Physical    |    Yes      |   7     |    5  |        0         |
|     High          |      None           |   Local       |    Yes      |   7     |    5  |        0         |
|     Low           |      Present        |   Local       |    Yes      |   7     |    5  |        0         |
|     High          |      Present        |   Adjacent    |    Yes      |   7     |    5  |        0         |
|     Low           |      None           |   Adjacent    |    No       |   8     |    6  |        0         |
|     High          |      None           |   Network     |    No       |   8     |    6  |        0         |
|     Low           |      Present        |   Network     |    No       |   8     |    6  |        0         |
|     Low           |      None           |   Local       |    Yes      |   8     |    6  |        0         |
|     High          |      None           |   Adjacent    |    Yes      |   8     |    6  |        0         |
|     Low           |      Present        |   Adjacent    |    Yes      |   8     |    6  |        0         |
|     High          |      Present        |   Network     |    Yes      |   8     |    6  |        0         |
|     Low           |      None           |   Network     |    No       |   9     |    7  |        0         |
|     Low           |      None           |   Adjacent    |    Yes      |   9     |    7  |        0         |
|     High          |      None           |   Network     |    Yes      |   9     |    7  |        0         |
|     Low           |      Present        |   Network     |    Yes      |   9     |    7  |        0         |
|     Low           |      None           |   Network     |    Yes      |   10    |    8  |        0         |
+-------------------+---------------------+---------------+-------------+---------+-------+------------------+
```
"""

def manual_calc_mem(cve_id, vector_string, ssvc_automatable, cisa_kev, ssvc_exploitable, scoring_config):
    config = scoring_config

    # Split incoming cvg vector
    vectors = vector_string.split("/")[1:]
    # Attack Requirements
    vector_at = [x.split(":")[1].upper() for x in vectors if "AT" in x.split(":")[0].upper()][0]
    # User Interaction
    vector_ui = [x.split(":")[1].upper() for x in vectors if "UI" in x.split(":")[0].upper()][0]
    # Attack Complexity
    if ssvc_exploitable != "none":
        # If the attack is exploitable, it's complexity doesn't REALLY matter that much anymore
        vector_ac = "L"
    else:    
        vector_ac = [x.split(":")[1].upper() for x in vectors if "AC" in x.split(":")[0].upper()][0]
    # Attack Vector
    vector_av = [x.split(":")[1].upper() for x in vectors if "AV" in x.split(":")[0].upper()][0]
    # Privileges Required
    vector_pr = [x.split(":")[1].upper() for x in vectors if "PR" in x.split(":")[0].upper()][0]

    # Setting scores like this to show that even if not "automatable" it's still possible
    # This is technically now smishing works I think. Automating the text is fine, but you're not automating the attack
    # AI blurs this line and makes this addition questionable an AI could smish a person and then respond to a text or call
    # But for now, we'll keep it here as is.
    automatable = {
        "yes":"Y",
        "no":"N",
        "N":1,
        "Y":2
    }

    # This is the added friction in place for a vulnerability
    # The higher the friction the less likely it is to be used by a threat actor.
    friction_score = AT_scores[vector_at] + UI_scores[vector_ui] + AC_scores[vector_ac] + AV_scores[vector_av] + PR_scores[vector_pr] + automatable[automatable[ssvc_automatable]]


    reduction_cluster = config["at"][vector_at.lower()] + config["ac"][vector_ac.lower()] + config["av"][vector_av.lower()] + automatable[automatable[ssvc_automatable]]

    #Attack Complexity, Attack Requirements, Attack Vector, SSVC automatability
    reduction_level = level_calc((f"{vector_ac}",f"{vector_at}",f"{vector_av}",f"{automatable[ssvc_automatable]}"))
    #reduction_amount = reduction_level_to_score_mapper[reduction_level]

    if friction_score > 8:
        reduction_amount = 2
    else:
        reduction_amount = friction_score_point_reduction_mapper[friction_score]

    if vector_av == "P":
        vector_reason = "Attack vector is physical and extremely unlikely."
    elif vector_av == "L":
        vector_reason = "Attack Vector is local and requires local access."
    else:
        vector_reason = ""

    if ssvc_automatable == "no":
        automatable_reason = "The attack cannot be automated by a human at scale. CTI needed for AI capabilities."
    else:
        automatable_reason = ""

    if vector_at == "P":
        requirements_reason = "The vulnerability has some specific attack requirements that reduce it's broad scope."
    else:
        requirements_reason = ""

    if vector_ac == "H":
        complexity_reason = "The attack complexity is High."
    else:
        complexity_reason = ""

    if vector_ui == "A":
        interaction_reason = "The attack requires active user interaction."
    elif vector_ui == "P":
        interaction_reason = "The attack requires passive user interaction."
    else:
        interaction_reason = ""

    if vector_pr == "L":
        privilege_reason = "The attack requires at least user level permissions."
    elif vector_pr == "H":
        privilege_reason = "The attack requires admin level permissions."
    else:
        privilege_reason = ""

    if reduction_amount > 0:
        #reduction_reasoning = " ".join([vector_reason,automatable_reason,requirements_reason,complexity_reason])
        reduction_reasoning = " ".join([vector_reason,interaction_reason,requirements_reason,complexity_reason,privilege_reason])
    else:
        reduction_reasoning = "No Reduction"
    #if cisa_kev:
    #    retval = {"cve_id":cve_id, 
    #        "lvl_reduction_amount": 0,
    #        "reduction_reasoning": "No reduction becausee it is included in CISA KEV."
    #        }
    #else:
    #    retval = {"cve_id":cve_id, 
    #        "lvl_reduction_amount": reduction_level_to_score_mapper[reduction_level],
    #        "reduction_reasoning": reduction_reasoning
    #        }

    retval = {"cve_id":cve_id, 
        "lvl_reduction_amount": reduction_amount,
        "reduction_reasoning": reduction_reasoning
    }

    return retval

"""
with open(gv.examin_scoring_file, "r") as f:
    config = json.load(f)
test = manual_calc_mem("CVE-2026-0073","CVG:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N","no",config)
varNone = None
"""