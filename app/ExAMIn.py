import subprocess
import sys
from pathlib import Path

#cwd = os.getcwd()
cwd = Path(__file__).resolve().parent

# Using rapid7 as an example data pull for getting vulnerability information from a VM product
#script_chain = ["rapid7_bulk_api_export","rapid7_bulk_api_vuln_remediation_export","rapid7_parquet_reader","datasource_pull","cve_likelihood_output","calibrated_vector_generation","archive_files"]
script_chain = ["datasource_pull","database_create","cti_input","calibrated_vector_generation_class","prioritization","webpage_export"]

for script in script_chain:
    print(f"Running {script}.py")
    try:
        result = subprocess.run(
            [sys.executable, f"{cwd}/{script}.py"],
            capture_output = True,
            text = True,
            check = True
        )
    except subprocess.CalledProcessError as e:
        print(f"Error running {script}.py: {e}")
    except FileNotFoundError:
        print(f"{script}.py not found.")
