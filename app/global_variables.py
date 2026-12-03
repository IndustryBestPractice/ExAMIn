import os
import shutil
import sys
import logging
from logging.handlers import RotatingFileHandler
import math
from pathlib import Path

class ColorFormatter(logging.Formatter):
    COLORS = {
        logging.INFO: "\033[92m", #green
        logging.WARNING: "\033[93m", #yellow
        logging.ERROR: "\033[91m", #red
    }
    PREFIXES = {
        logging.INFO: "   [+]",
        logging.WARNING: "[-]",
        logging.ERROR: "  [!]"
    }
    RESET = "\033[0m"

    def format(self, record):
        color = self.COLORS.get(record.levelno, "")
        prefix = self.PREFIXES.get(record.levelno, "")
        record.msg = f"{prefix} {record.msg}"
        message = super().format(record)
        return f"{color}{message}{self.RESET}"

rotation_handler = RotatingFileHandler("ExAMIn.log", maxBytes=1000000, backupCount=3)
console_handler = logging.StreamHandler()
console_handler.setFormatter(ColorFormatter("%(message)s"))
logging.basicConfig(
    level = logging.INFO,
    handlers = [rotation_handler],
    format = "%(asctime)s %(levelname)s %(message)s"
)

logger = logging.getLogger("ExAMIn")
logger.setLevel(logging.INFO)
logger.addHandler(console_handler)

logger.info("##########################################")
logger.info("# Loading global variables and functions #")
logger.info("##########################################")

#cwd = os.getcwd()
cwd = Path(__file__).resolve().parent
#running_user = os.getlogin()

########################################################################
########################################################################

def folder_create(folder_to_create):
    logger.info(f"Ensuring {folder_to_create} exists")
    if os.path.exists(folder_to_create):
        logger.info(f"Removing previous run directory {folder_to_create}")
        shutil.rmtree(folder_to_create)
        logger.info("Done")

    os.makedirs(folder_to_create,exist_ok=True)
    if not os.path.exists(folder_to_create):
        logger.error(f"Error creating downloads directory: '{folder_to_create}'")
        raise Exception(f"Failed to create temporary directory!")
        sys.exit(98)

def is_populated(value):
    if value is None:
        return False

    if isinstance(value, str) and value == '':
        return False

    if isinstance(value, float) and math.isnan(value):
        return False

    if isinstance(value, str) and len(value) == 0:
        return False

    return True


tmp_dir = f"{cwd}/tmp"
#folder_create(tmp_dir)

github_actions = True

capec_dir = f"{tmp_dir}/mitre_capec"
capec_zip_url = "https://capec.mitre.org/data/csv/658.csv.zip"
capec_file = fr"{capec_dir}/658.csv" 

r7_bulk_dir = f"/{tmp_dir}/r7_bulk"

my_org_domain = "contoso.com"
examin_db_path = f"{cwd}/ExAMIn.db"
examin_scoring_file = f"{cwd}/examin_scoring_advanced.json"

cisa_kev_list = "https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv"
cisa_vulnrichment_list = "https://github.com/cisagov/vulnrichment/archive/refs/heads/develop.zip"
# cveproject is NVD
cveproject_vulnrichment_list = "https://github.com/CVEProject/cvelistV5/archive/refs/heads/main.zip"
epss_list = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
exploitdb_list = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/ghdb.xml"
vulncheck_nvd2_list = "https://api.vulncheck.com/v3/backup/nist-nvd2"
vulncheck_mitre_list = "https://api.vulncheck.com/v3/backup/mitre-cvelist-v5"

vulncheck_kev_list = "https://api.vulncheck.com/v3/backup/vulncheck-kev"

cwe_db_load_path = f"{tmp_dir}/cwe/1000.csv"

vulncheck_api_key = os.getenv('ExAMIn_Vulncheck_API')

# DB Create File
kev_dir = f"{tmp_dir}/cisa_kev"
output_path = f"{kev_dir}/cisa_kevs.csv"

cisa_kev_db_load_path = f"{tmp_dir}/cisa_kev/cisa_kevs.csv"
vulnrichment_db_load_path= f"{tmp_dir}/cisa_vulnrichment/parsed_data.csv"
vulncheck_kev_db_load_path= f"{tmp_dir}/vulncheck_kev/vulnrichment_kev_data.csv"
nvd_db_load_path= f"{tmp_dir}/nvd/nvd_parsed_data.csv"
epss_db_load_path= f"{tmp_dir}/epss/epss_scores-current.csv"
exploitdb_db_load_path= f"{tmp_dir}/exploitdb/exploitdb_parsed_data.csv"
vulncheck_nvd2_db_load_path= f"{tmp_dir}/vulncheck_nvd2/vulncheck_nvd2_parsed_data.csv"
vulncheck_mitre_db_load_path= f"{tmp_dir}/vulncheck_mitre/vulncheck_mitre_parsed_data.csv"


# Prioritization variables
examin_output = f'{cwd}/ExAMIn_output.csv'

# These categories are the only ones that realistically are used, or are part of the kill
# chain that affect compromise
shift_left_mitre_categories = ['lateral-movement','privilege-escalation','initial-access']

example_vulnerable_file_output = f"{cwd}/example_vulnerable_file_fake.csv"
# If you have your actual file, you can put it's path here otherwise, we'll just use the example
#vulnerable_file_output = f"{cwd}/real_vulnerable_file.csv"
vulnerable_file_output = example_vulnerable_file_output
