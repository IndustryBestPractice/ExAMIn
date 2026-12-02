import os
import json
import logging
from logging.handlers import RotatingFileHandler
import global_variables as gv

gv.logger.info("#############################")
gv.logger.info("# SSVC Impact Determination #")
gv.logger.info("#############################")

#cwd = os.getcwd()
cwd = gv.cwd
with open(gv.examin_scoring_file, "r") as f:
    config = json.load(f)

impact_cluster_to_rating_mapper = {
    6:"Critical",
    5:"Severe",
    4:"Major",
    3:"Moderate",
    2:"Minor"
}

impact_cluster_to_level_mapper = {
    6:5,
    5:4,
    4:3,
    3:2,
    2:1
}

impact_cluster_to_criticality_mapper = {
    6:"Critical",
    5:"High",
    4:"Medium",
    3:"Low",
    2:"None"
}

# m = mission variable name
# w = wellbeing variable name

"""
The impact on the organization and the customer, correlated by their combined values
These numbers can be adjusted however your org wants to assess risk
======================================================================
|    Mission    |      Impact      | Cluster | Level | Impact Rating |
======================================================================
| Essential (3) | Irreversible (3) |    6    |   5   |    Critical   |
----------------------------------------------------------------------
| Essential (3) |   Material (2)   |    5    |   4   |    Severe     |
|  Support (2)  | Irreversible (3) |    5    |   4   |    Severe     |
----------------------------------------------------------------------
| Essential (3) |    Minimal (1)   |    4    |   3   |     Major     |
|  Support (2)  |   Material (2)   |    4    |   3   |     Major     |
|  Minimal (1)  | Irreversible (3) |    4    |   3   |     Major     |
----------------------------------------------------------------------
|  Support (2)  |    Minimal (1)   |    3    |   2   |    Moderate   |
|  Minimal (1)  |   Material (2)   |    3    |   2   |    Moderate   |
----------------------------------------------------------------------
|  Minimal (1)  |    Minimal (1)   |    2    |   1   |     Minor     |
"""

def impact_score_calc(mission, wellbeing):
# These are the values passed to the method
    m_val = mission.lower()
    w_val = wellbeing.lower()

    # These are the values they map to in the scoring config file
    m = config['mw']['mission'].get(m_val)
    w = config['mw']['wellbeing'].get(w_val)

    # This is the resultant score that can't be more than the total
    retval = m + w
    return retval

def manual_calc(mission, wellbeing):
    cluster = impact_score_calc(mission, wellbeing)
    impact = impact_cluster_to_rating_mapper[cluster]
    level = impact_cluster_to_level_mapper[cluster]

    retval = {"impact":impact.lower(), "level":level, "cluster":cluster, "ssvc_mission":mission, "ssvc_wellbeing":wellbeing, "ret_message":"success"}
    return retval

test = manual_calc("essential","minimal")
varNone = None
