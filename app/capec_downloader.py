import os
import time
import zipfile
import sys
import shutil
import requests
import global_variables as gv

import logging
from logging.handlers import RotatingFileHandler

class ColorFormatter(logging.Formatter):
    COLORS = {
        logging.INFO: "\033[92m", #green
        logging.WARNING: "\033[93m", #yellow
        logging.ERROR: "\033[91m", #red
    }
    PREFIXES = {
        logging.INFO: "[+]",
        logging.WARNING: "[-]",
        logging.ERROR: "[!]"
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

logger.info("###############################")
logger.info("# Initiating CAPEC Downloader #")
logger.info("###############################")

time.sleep(2)

def capec_downloader(capec_zip_url):
    # Make sure temp folders exist
    capec_dir = f"{gv.capec_dir}"
    gv.folder_create(capec_dir)

    local_filename = os.path.join(gv.tmp_dir, "658.csv.zip")

    # Check if file exists and is older than 23 hours
    if os.path.exists(local_filename):
        file_age_seconds = time.time() - os.path.getmtime(local_filename)
        if file_age_seconds < 23 * 3600:
            logger.info(f"Skipping download {local_filename} is less than 23 hours old.")
        else:
            logger.info(f"File is older than 23 hours. Re-downloading...")
            response = requests.get(capec_zip_url, stream=True)
            with open(local_filename, 'wb') as f:
                for chunk in response.iter_content(chunk_size=8192):
                    f.write(chunk)
            logger.info(f"File re-downloaded to: {local_filename}")
    else:
        logger.info(f"File not found. Downloading...")
        response = requests.get(capec_zip_url, stream=True)
        with open(local_filename, 'wb') as f:
            for chunk in response.iter_content(chunk_size=8192):
                f.write(chunk)
        logger.info(f"File downloaded to: {local_filename}")

    logger.info(f"Extracting zip to {capec_dir}/658.csv")
    with zipfile.ZipFile(local_filename, 'r') as zip_file:
        zip_file.extractall(capec_dir)

capec_downloader(f"{gv.capec_zip_url}")
