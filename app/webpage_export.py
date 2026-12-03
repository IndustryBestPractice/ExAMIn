# Import libraries
#!pip3 install requests
#!pip3 install pandas
import os
from collections import defaultdict
from pathlib import Path
import json
import sqlite3

import global_variables as gv

############################
# Export Data to Dashboard #
############################

#python3 -m http.server 8000

#cwd = os.getcwd()
cwd = gv.cwd
webpage_output = f"{cwd}/data.json"

with open(gv.examin_scoring_file, "r") as f:
    config = json.load(f)

DB_FILE = gv.examin_db_path

#################
# web db create #
#################
conn = sqlite3.connect(DB_FILE)
conn.execute("ATTACH DATABASE 'index.db' AS indexdb")

# Copy table structure
table_sql = conn.execute("""
SELECT sql
FROM sqlite_master
WHERE type='table'
  AND name='cve_risk_table'
""").fetchone()[0]

conn.execute("DROP TABLE IF EXISTS indexdb.cve_risk_table")
conn.execute(
    table_sql.replace(
        "CREATE TABLE cve_risk_table",
        "CREATE TABLE indexdb.cve_risk_table"
    )
)

# Copy data
conn.execute("""
INSERT INTO indexdb.cve_risk_table
SELECT *
FROM cve_risk_table
""")

conn.commit()
conn.close()
'''
conn = sqlite3.connect(f"{cwd}/index.db")

conn.execute("""CREATE INDEX idx_cve
ON cve_risk_table(cve_id);
""")

conn.execute("""CREATE INDEX idx_kev
ON cve_risk_table(cisa_kev);
""")

conn.execute("""CREATE INDEX idx_likelihood_criticality
ON cve_risk_table(likelihood_criticality);
""")

conn.execute("""CREATE INDEX idx_reduced_criticality
ON cve_risk_table(reduced_criticality);
""")

conn.execute("""CREATE INDEX idx_likelihood_rating
ON cve_risk_table(likelihood_rating);
""")

conn.execute("""CREATE INDEX idx_exploitable
ON cve_risk_table(ssvc_exploitable);
""")

conn.execute("""CREATE INDEX idx_automatable
ON cve_risk_table(ssvc_automatable);
""")

conn.execute("""CREATE INDEX idx_technical_impact
ON cve_risk_table(ssvc_technical_impact);
""")

conn.execute("""CREATE INDEX idx_date_published
ON cve_risk_table(date_published);
""")

conn.execute("""CREATE INDEX idx_date_updated
ON cve_risk_table(date_updated);
""")

conn.commit()
conn.close()
'''

print("Created index.db with table and indexes")

#if (gv.github_actions):
if os.getenv("GITHUB_ACTIONS") == "true":
    varNone = None
else:
    from compression import gzip
    import shutil

    input_file = "index.db"

    #output_file = "index.db.gz"
    output_file = Path.cwd() / ".." / "web" / "index.db.gz"
    output_file = output_file.resolve()

    with open(input_file, 'rb') as f_in:
        with gzip.open(output_file, 'wb', compresslevel=6) as f_out:
            shutil.copyfileobj(f_in, f_out)

    print(f"Compressed {input_file} to {output_file}")   
#################
# web db create #
#################

CRIT_MAP = {
    "Critical": 4,
    "High": 3,
    "Medium": 2,
    "Low": 1
}

conn = sqlite3.connect(DB_FILE)
conn.row_factory = sqlite3.Row

rows = [
    dict(r)
    for r in conn.execute(
        "SELECT * FROM cve_risk_table"
    )
]

#
# Heatmaps
#

heatmap_current = defaultdict(int)
heatmap_reduction = defaultdict(int)

#
# Summary
#

total_cves = len(rows)

reduced_count = 0
unchanged_count = 0
increased_count = 0

criticality_drops = []

cvss_scores = []
cvg_scores = []
reduction_amounts = []

for row in rows:

    likelihood_criticality = (
        row.get("likelihood_criticality")
        or "Unknown"
    )

    reduced_criticality = (
        row.get("reduced_criticality")
        or "Unknown"
    )

    likelihood_rating = (
        row.get("likelihood_rating")
        or "Unknown"
    )

    #
    # Heatmap #1
    #

    heatmap_current[
        f"{likelihood_criticality}|{likelihood_rating}"
    ] += 1

    #
    # Heatmap #2
    #

    heatmap_reduction[
        f"{likelihood_criticality}|{reduced_criticality}"
    ] += 1

    #
    # CVSS / CVG stats
    #

    if row.get("cvss_latest_score") is not None:
        cvss_scores.append(
            float(row["cvss_latest_score"])
        )

    if row.get("cvg_score") is not None:
        cvg_scores.append(
            float(row["cvg_score"])
        )

    if row.get("reduction_amount") is not None:
        reduction_amounts.append(
            float(row["reduction_amount"])
        )

    #
    # Reduction tracking
    #

    if (
        likelihood_criticality in CRIT_MAP
        and reduced_criticality in CRIT_MAP
    ):

        original = CRIT_MAP[
            likelihood_criticality
        ]

        reduced = CRIT_MAP[
            reduced_criticality
        ]

        delta = original - reduced

        criticality_drops.append(delta)

        if delta > 0:
            reduced_count += 1

        elif delta == 0:
            unchanged_count += 1

        else:
            increased_count += 1

#
# Summary object
#

summary = {
    "total_cves": total_cves,

    "reduced_count": reduced_count,
    "unchanged_count": unchanged_count,
    "increased_count": increased_count,

    "reduced_percent":
        round(
            (reduced_count / total_cves) * 100,
            2
        ) if total_cves else 0,

    "unchanged_percent":
        round(
            (unchanged_count / total_cves) * 100,
            2
        ) if total_cves else 0,

    "increased_percent":
        round(
            (increased_count / total_cves) * 100,
            2
        ) if total_cves else 0,

    "avg_cvss_score":
        round(
            sum(cvss_scores) /
            len(cvss_scores),
            2
        ) if cvss_scores else None,

    "avg_cvg_score":
        round(
            sum(cvg_scores) /
            len(cvg_scores),
            2
        ) if cvg_scores else None,

    "avg_reduction_amount":
        round(
            sum(reduction_amounts) /
            len(reduction_amounts),
            2
        ) if reduction_amounts else None,

    "max_cvss_score":
        max(cvss_scores)
        if cvss_scores else None,

    "max_cvg_score":
        max(cvg_scores)
        if cvg_scores else None,

    "avg_criticality_drop":
        round(
            sum(criticality_drops) /
            len(criticality_drops),
            2
        ) if criticality_drops else None
}

output = {
    "summary": summary,
    "heatmap_current":
        dict(heatmap_current),
    "heatmap_reduction":
        dict(heatmap_reduction),
    "cves": rows
}

with open(
    webpage_output,
    "w",
    encoding="utf-8"
) as f:
    json.dump(
        output,
        f,
        ensure_ascii=False
    )

conn.close()

print(
    f"Exported {total_cves:,} CVEs"
)
