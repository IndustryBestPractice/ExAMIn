# ExAMIn
Risk Based Vulnerability Prioritization Framework

## HOW TO USE THE DATABASE
The file ExAMIn.db is updated daily via an automated process. If you just want to download the db and use it for yourself as a good centralized place for basic CVE data, please do!

The main tables are:
**cve_unified** - The main unification and normalization table for all the datasources.

**cvg** - This contains the CVE + latest native CVSS score and vector for each CVE + the CVG score and vector.

**cvg_reduced** - This contains the CVE + CVG score and vector + the severity reduction matrix information, details and results.

**cve_risk_table** - This contains the CVE + KEV + date published/modified + latest CVSS score/vector + cvg score/vector + original criticality + reduced criticality/reasoning + cwes + SSVC data. This is the most helpful table in my opinion and is the one the webpage is built off of.

## HOW TO DOWNLOAD AND RUN YOURSELF
If you want to download and run yourself, just download all the python files. Create a VENV if you want to. Next, install dependencies if needed. Nothing crazy is needed - just things like pandas, requests, numpy, ijson.
Run the **ExAMIn.py** file which will run the ENTIRE chain and create a new ExAMIn.db file, and index.db and index.db.gz file.

If you believe you have additional threat intel that changes a CVE in some way, feel free to create a file in the CTI directory named like CVE-2026-113007.json. It is a standard json file that takes any CVSS vector from any CVSS version, and updates the ExAMIN.db cve_unified table before any additional CVG or risk reduction is done on them. Valid values are:

- Any valid base CVSS vector string key/value pair from any CVSS version.
        - **NOTE** if you use a v2 metric, the CVE must have a CVSS vector string in one of the datasources already for it to be updated. Same goes for v3 and v4. This is intended to modify the base characteristics of a CVE before any CVG or other risk based work is performed.
Examples are:
- AV:<P/L/A/N>
- SSVC_EXPLOITABLE:<none/poc/active>
- SSVC_AUTOMATABLE:<no/yes>
- SSVC_TECHNICAL_IMPACT:<partial/total>
- NOTE1:"First note"
- NOTE2:"Second note"
- NOTE3:"etc..."

If you want to run the process without re-downloading all the datasources again because that can take a while, just create a duplicate chain in the ExAMIn.py file without the datasource_pull entry or run each of the processes manually like so:

python3 database_create.py && python3 cti_input.py && python3 calibrated_vector_generation_class.py && python3 webpage_export.py

## HOW TO MODIFY THE PROCESS
If you choose to download and run for yourself, there are a few important things to note:

1) This whole process takes an input file called **example_vulnerable_file_fake.csv**. This is configurable in the **global_variables.py** file.
2) This file is a CSV that configured with the following columns of data:
**computer_name,cve_list,business_importance,customer_impact**

- the **business_importance** takes input from SSVC customer_impact vector (minimal/support/essential)
- the **customer_impact** takes input from SSVC wellbeing_impact vector (minimal/material/irreversible)
- **cve_list** is a semi-colon delimited list of CVE's found on each computer name in the **computer_name** column.
3) If you do NOT want to use the "risk reduction" modifiers and instead rely only on SSVC for criticality, open the **prioritization.py** file and modify the variable **use_risk_reduced_cvg_data** to False.
4) If you intend on bringing your own vulnerability file from your own vulnerability scanner, modify the file **prioritization.py** file and modify the variable **generate_test_file** to False. Otherwise, it will generate fake computer/CVE pairs just to complete the whole process.

This will generate a file called **ExAMIn_output.csv**. This file will contain a prioritized list of Host/CVE combinations that that should be resolved in order. This will help resource strapped teams REALLY focus.

# USE CASE
1) You are a small shop. You just stood up your vulnerability management program. You have no budget and no tools. You download OpenVAS Community Edition and do vulnerability scanning. Create the necessary input file for this project, and run it. Take the output and ask your admin team to fix JUST THOSE CVE's if they don't have time to do anything else.

2) You are a cyber analyst at a large retail firm. Your organization has money and resources, but are cutting back on staff due to "AI" and efficiency. You are on a team of 4. You keep reading in the news about all these VERY SCARY vulnerabilities and you are getting burnt out. If everything is scary, nothing is scary. Use this process similar to #1. Generate the output file and tell your teams to focus on those.

When your boss asks about **SCARY VULN OF THE WEEK #18**, use this web page to look it up and show them why it's not actually scary. Listing things in terms of exploitability usually helps.

# WHEN TO IGNORE THIS RANKING
DMZ assets should never be trifled with. If you have an exploitable vulnerability on a DMZ asset, there is no "risk reduction" - patch it ASAP.

# WHERE THIS PROJECT CAME FROM

**ExAMIn (Exploitable, Automatable, Mission Impact, Wellbeing Impact, ATT&CK Mapping INdex)** is an open-source vulnerability prioritization framework designed to help resource-constrained organizations focus remediation efforts on vulnerabilities that present the greatest real-world risk.

Traditional vulnerability management programs frequently rely on CVSS severity values as a prioritization mechanism despite CVSS being designed as a measure of vulnerability severity rather than likelihood of exploitation. As vulnerability volumes continue to increase, this approach becomes increasingly difficult to operationalize effectively.

ExAMIn combines data enrichment, modern vulnerability scoring methodologies, and stakeholder-specific decision models to create an actionable remediation ordering process.

## Background

The ExAMIn framework was developed as part of the Georgia Institute of Technology OMS Cybersecurity Practicum research project:

> ExAMIn – Vulnerability Sifting, Sorting, and Prioritization in Small and Medium Size Businesses

The research identified several key challenges:

- More than 300,000 published CVEs exist.
- CVE publication rates continue to increase.
- Most organizations lack the resources to manually assess and prioritize every vulnerability.
- CVSS is commonly used as a prioritization score despite being a severity framework.
- Existing risk assessments often require asset valuations and business context unavailable to small and medium-sized organizations.

The objective of ExAMIn is to provide a repeatable, explainable, risk-informed methodology for vulnerability remediation prioritization.

## Framework Overview

The ExAMIn process consists of five stages:

```text
Vulnerability Identification (Traditional Vulnerability Scanning Results)
        ↓
Data Enrichment
        ↓
Calibrated Vector Generation (CVG)
        ↓
SSVC Prioritization Clustering
        ↓
ExAMIn Ranking
```

### 1. Vulnerability Identification

The National Vulnerability Database (NVD) is used as the authoritative source of CVE identifiers.

A Community Vulncheck API key is also required.

### 2. Data Enrichment

ExAMIn enriches CVEs with information from:

- NVD
- CISA Vulnrichment
- CISA KEV
- VulnCheck KEV
- VulnCheck NVDv1/v2
- VulnCheck MITRE
- ExploitDB

This enrichment provides:

- Known exploitation status
- Additional CWE mappings
- CVSS metadata
- SSVC decision points
- ATT&CK mapping opportunities
- Complete CVE picture

![CVE meta data overlap](Research%20and%20Images/cve-metric-overlap-in-datasets.png)

### 3. Calibrated Vector Generation (CVG)

A major challenge in vulnerability analysis is the existence of multiple CVSS versions.

CVG attempts to normalize vulnerabilities into a comparable modern scoring model by:

- Translating older CVSS vectors into CVSSv4 concepts.
- Leveraging CWE correlations.
- Using probabilistic mapping of missing metrics.
- Producing approximate CVSSv4 vector strings for older vulnerabilities.

![CVG Flowchart](Research%20and%20Images/cvg-upgrade-path.png)   

Research found generated vectors achieved approximately:

- 73.9% accuracy when transforming CVSSv2 → CVSSv3
- 74.7% accuracy when transforming CVSSv3 → CVSSv4
- This closely correlates with existing transformation accuracy where existing v2 → v3 and existing v3 → v4 were approximately 80% consistent on identical per metric comparison.

The goal of updating all CVE's to a consistent scoring method is to achieve a consistent analysis of "risk". Because more than 70% of CVE's exist within 1.0 CVSS point of a criticality phase change, using the most current risk aware scoring method if vital:
![CVSS v2 Transition Banding](Research%20and%20Images/cvss-transition-banding-v2.png)
![CVSS v3 Transition Banding](Research%20and%20Images/cvss-transition-banding-v3.png)
![CVSS v4 Transition Banding](Research%20and%20Images/cvss-transition-banding-v4.png)
![CVSS Transition Banding Summary](Research%20and%20Images/cvss-transition-phases.png)

### 4. SSVC Prioritization

The resulting enriched dataset is processed through the CISA Stakeholder-Specific Vulnerability Categorization (SSVC) framework.
- https://www.cisa.gov/resources-tools/resources/stakeholder-specific-vulnerability-categorization-ssvc
- https://www.cisa.gov/ssvc-calculator


Primary decision factors include:

- Exploitability
- Automatability
- Technical Impact

This dramatically reduces the number of vulnerabilities likely to require immediate remediation attention.

### 5. ExAMIn Prioritization

A weighted scoring model combines:

- CVSS severity
- Exploitability
- Automatability
- Technical impact
- Mission impact
- Human wellbeing impact
- MITRE ATT&CK alignment
- CVSS vector analysis reduction

This produces a sorted remediation list on a per-host and per-CVE basis.
- The goal is not to take over patch management, but to allow sys admins or defenders to identify the truly risky areas where patch management is missing or failing.
- It is impossible to reach 100% compliance, and it is impossible to reach it fast, but it's not impossible to focus just on what matters (i.e. vulnerability management) and leave the rest to established processes and programs (i.e. patch management).

## Dashboard

The GitHub Pages dashboard provides:

- CVE searching
- Heatmap visualizations
- SSVC filtering
- Criticality filtering
- CISA KEV filtering
- Date-based filtering
- Detailed vulnerability inspection

The dashboard uses:

- SQLite
- SQL.js
- Browser-side SQLite-WASM execution
- Compressed SQLite delivery (`index.db.gz`)

allowing hundreds of thousands of CVEs to be explored without requiring a backend.

## Repository Contents

```text
index.html
    Browser-based dashboard

index.db.gz
    Compressed SQLite vulnerability dataset

sql-wasm.js
sql-wasm.wasm
    Browser SQLite runtime

datasource_pull.py
    Data collection and enrichment

calibrated_vector_generation.py
    CVG scoring engine

Other
    Other prioritization scripts that aid in completing the entire process
```

## Running Locally

Python:

```bash
python -m http.server 8000
```

Browse to:

```text
http://localhost:8000
```

## Research Limitations

ExAMIn is intended as a prioritization aid and not a replacement for:

- Regulatory requirements
- Formal risk assessments
- Internal governance processes
- Auditor-approved prioritization programs

Organizations subject to compliance frameworks should validate alignment with their regulatory obligations before operational use.

## Citation

Roman, Kevin.

> ExAMIn – Vulnerability Sifting, Sorting, and Prioritization in Small and Medium Size Businesses.

Georgia Institute of Technology,
OMS Cybersecurity Practicum,
CS 6727.

> B. Dodiya, U. K. Singh, and V. Gupta - “Trend Analysis of the CVE Classes Across CVSS Metrics,”
Available:
https://www.ijcaonline.org/archives/volume183/number33/dodiya-2021-ijca-
921718.pdf

> J. Wunder, A. Kurtz, C. Eichenmüller, F. Gassmann, and Z. Benenson - “Shedding Light on CVSS Scoring Inconsistencies: A User-Centric Study on Evaluating Widespread Security Vulnerabilities,”
Available:
http://arxiv.org/abs/2308.15259
https://arxiv.org/pdf/2308.15259

## License

See LICENSE file for project licensing.
