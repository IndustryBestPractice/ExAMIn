import os
import global_variables as gv

gv.logger.info("###############################")
gv.logger.info("# SSVC Decision Determination #")
gv.logger.info("###############################")

#cwd = os.getcwd()
cwd = gv.cwd

"""
This is a heat map that shows the intersection between Likelihood (left column)
and Impact (each choice within a column)

|              |            IMPACT LEVEL - stoplight/heatmap          |
-----------------------------------------------------------------------
| L |==================================================================
| I |  Level   |     1    |    2     |    3    |    4      |    5     |
| K |==================================================================
| E |          |
| L |    1     |   Green  |  Green   | Green   | Yellow    | Yellow   |
| I |    2     |   Green  | Yellow   | Yellow  | Yellow    | Yellow   |
| H |    3     |   Green  | Yellow   | Orange  | Orange    | Orange   |
| O |    4     |  Yellow  | Orange   | Orange  | Orange    | Red      |
| O |    5     |  Yellow  | Orange   | Orange  | Red       | Red      |
| D |          |
---------------------------------------------------------------------

|              |            IMPACT LEVEL - cvss language              |
-----------------------------------------------------------------------
| L |==================================================================
| I |  Level   |     1    |    2     |    3    |    4      |    5     |
| K |==================================================================
| E |          |
| L |    1     |   Low    |   Low    |  Low    |  Medium   | Medium   |
| I |    2     |   Low    |  Medium  | Medium  |  Medium   | Medium   |
| H |    3     |   Low    |  Medium  |  High   |   High    |  High    |
| O |    4     |  Medium  |   High   |  High   |   High    | Critical |
| O |    5     |  Medium  |   High   |  High   |  Critical | Critical |
| D |          |
---------------------------------------------------------------------


|              |  IMPACT LEVEL - Purdue Now/Next/Never variant      |
---------------------------------------------------------------------
| L |================================================================
| I |  Level   |     1    |    2     |     3    |    4    |    5    |
| K |================================================================
| E |          |
| L |    1     | Deferred | Deferred | Deferred | Monitor | Monitor |
| I |    2     | Deferred | Monitor  | Monitor  | Monitor | Monitor |
| H |    3     | Deferred | Monitor  |  Urgent  | Urgent  | Urgent  |
| O |    4     | Monitor  |  Urgent  |  Urgent  | Urgent  |   Now   |
| O |    5     | Monitor  |  Urgent  |  Urgent  |   Now   |   Now   |
| D |          |
---------------------------------------------------------------------
"""

# In our actual calculation we use the SSVC framework language just so its easy to map back to the official framework
# However, above is the same default layout but using different words depending on how you best understand "risk of compromise".
# The "level" comes from each, the likelihood calculation, and the impact calculation.
# They each have a level and decision is the cross section between them.

def matrix_calc(likelihood_level, impact_level):
    SCORE_MATRIX = {
        1: {1: "Track", 2: "Track", 3: "Track", 4: "Track*", 5: "Track*"},
        2: {1: "Track", 2: "Track*", 3: "Track*", 4: "Track*", 5: "Track*"},
        3: {1: "Track", 2: "Track*", 3: "Attend", 4: "Attend", 5: "Attend"},
        4: {1: "Track*", 2: "Attend", 3: "Attend", 4: "Attend", 5: "Act"},
        5: {1: "Track*", 2: "Attend", 3: "Attend", 4: "Act", 5: "Act"},
    }

    try:
        return SCORE_MATRIX[likelihood_level][impact_level]
    except KeyError:
        raise ValueError("Likelihood and impact must both be integers from 1 to 5.")

test = matrix_calc(5,3)
#matrix_calc(2,4)
varNone = None
