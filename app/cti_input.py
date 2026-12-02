# Import libraries
#!pip3 install requests
import os
import json
import re
import sqlite3
from pathlib import Path
import global_variables as gv

#cwd = os.getcwd()
cwd = gv.cwd

gv.logger.info("#######################")
gv.logger.info("# Importing CTI files #")
gv.logger.info("#######################")

# ============================================================
# CONFIG
# ============================================================

DB_PATH = gv.examin_db_path

BATCH_SIZE = 5000

CVE_FILE_RE = re.compile(
    r"^(CVE-\d{4}-\d+)\.json$",
    re.IGNORECASE,
)

VECTOR_RE_CACHE = {}


# ============================================================
# VALID CVSS VALUES
# ============================================================

VALID_VECTORS = {

    #
    # Shared metrics
    #

    "AV": {"N", "A", "L", "P"},
    "AC": {"L", "H"},

    #
    # CVSS v2
    #

    "Au": {"N", "S", "M"},

    #
    # CVSS v3.x
    #

    "PR": {"N", "L", "H"},
    "UI": {"N", "R"},
    "S": {"U", "C"},

    "C": {"N", "L", "H"},
    "I": {"N", "L", "H"},
    "A": {"N", "L", "H"},

    #
    # CVSS v4
    #

    "AT": {"N", "P"},

    "VC": {"N", "L", "H"},
    "VI": {"N", "L", "H"},
    "VA": {"N", "L", "H"},

    "SC": {"N", "L", "H"},
    "SI": {"N", "L", "H"},
    "SA": {"N", "L", "H"},

    #
    # Threat metrics
    #

    "E": {"X", "A", "P", "U"},

    #
    # v2/v3 temporal metrics
    #

    "RL": {
        "X",
        "O",
        "T",
        "W",
        "U"
    },

    "RC": {
        "X",
        "U",
        "R",
        "C"
    }
}

VALID_SSVC_EXPLOITABLE = {
    "none",
    "poc",
    "active",
}

VALID_SSVC_AUTOMATABLE = {
    "yes",
    "no",
}

VALID_SSVC_TECHNICAL_IMPACT = {
    "partial",
    "total",
}


# ============================================================
# FIND CTI DIRECTORY
# ============================================================

def find_cti_dir(cwd):

    cwd = Path(cwd)

    for item in cwd.iterdir():

        if (
            item.is_dir()
            and item.name.lower() == "cti"
        ):
            return item

    return None


# ============================================================
# CVSS VECTOR UPDATE
# ============================================================

def replace_metric(vector, metric, value):

    if metric not in VECTOR_RE_CACHE:
        VECTOR_RE_CACHE[metric] = re.compile(
            rf"{metric}:[A-Z]+"
        )

    regex = VECTOR_RE_CACHE[metric]

    if regex.search(vector):
        return regex.sub(
            f"{metric}:{value}",
            vector,
        )

    return f"{vector}/{metric}:{value}"

def get_vector_version(vector):

    if not vector:
        return None

    vector = vector.strip()

    if vector.startswith("CVSS:4.0/"):
        return "v40"

    if vector.startswith("CVSS:3.1/"):
        return "v31"

    if vector.startswith("CVSS:3.0/"):
        return "v30"

    if (
        "AV:" in vector
        and "AC:" in vector
        and "Au:" in vector
        and not vector.startswith("CVSS:")
    ):
        return "v2"

    return None


def get_vector_column(version):

    return {
        "v40": "cvss_v40_vector",
        "v31": "cvss_v31_vector",
        "v30": "cvss_v30_vector",
        "v2": "cvss_v2_vector",
    }.get(version)


VALID_METRICS_BY_VERSION = {

    "v40": {
        "AV", "AC", "AT", "PR", "UI",
        "VC", "VI", "VA",
        "SC", "SI", "SA",
        "E"
    },

    "v31": {
        "AV", "AC", "PR", "UI",
        "S", "C", "I", "A",
        "E", "RL", "RC"
    },

    "v30": {
        "AV", "AC", "PR", "UI",
        "S", "C", "I", "A",
        "E", "RL", "RC"
    },

    "v2": {
        "AV", "AC", "Au",
        "C", "I", "A",
        "E", "RL", "RC"
    }
}


# ============================================================
# FIND CTI FILES
# ============================================================

def collect_cti_files(cti_dir):

    cti_files = {}

    for path in cti_dir.glob("*.json"):

        match = CVE_FILE_RE.match(path.name)

        if not match:
            continue

        gv.logger.info(f"Found CTI file {path.name}")
        cve_id = match.group(1).upper()

        current = cti_files.get(cve_id)

        if current is None:
            cti_files[cve_id] = path
            continue

        try:

            if (
                path.stat().st_mtime
                > current.stat().st_mtime
            ):
                cti_files[cve_id] = path

        except OSError:
            pass

    return cti_files


# ============================================================
# CTI FILE PARSING
# ============================================================

def parse_cti_file(path):

    with path.open(
        "r",
        encoding="utf-8"
    ) as infile:

        data = json.load(infile)

    vector_updates = {}

    db_updates = {}

    #
    # CVSS VECTOR DATA
    #

    for metric, valid_values in (
        VALID_VECTORS.items()
    ):

        if metric not in VALID_VECTORS:
            raise ValueError(
                f"Unknown metric {metric}"
            )

        if metric not in data:
            continue

        value = str(
            data[metric]
        ).upper()

        if value not in valid_values:
            raise ValueError(
                f"Invalid {metric}:{value}"
            )

        vector_updates[metric] = value

    #
    # SSVC EXPLOITABLE
    #

    if "SSVC_EXPLOITABLE" in data:

        value = str(
            data["SSVC_EXPLOITABLE"]
        ).lower()

        if (
            value
            not in VALID_SSVC_EXPLOITABLE
        ):
            raise ValueError(
                f"Invalid "
                f"SSVC_EXPLOITABLE={value}"
            )

        db_updates[
            "ssvc_exploitable"
        ] = value

    #
    # SSVC AUTOMATABLE
    #

    if "SSVC_AUTOMATABLE" in data:

        value = str(
            data["SSVC_AUTOMATABLE"]
        ).lower()

        if (
            value
            not in VALID_SSVC_AUTOMATABLE
        ):
            raise ValueError(
                f"Invalid "
                f"SSVC_AUTOMATABLE={value}"
            )

        db_updates[
            "ssvc_automatable"
        ] = value

    #
    # SSVC TECHNICAL IMPACT
    #

    if "SSVC_TECHNICAL_IMPACT" in data:

        value = str(
            data["SSVC_TECHNICAL_IMPACT"]
        ).lower()

        if (
            value
            not in VALID_SSVC_TECHNICAL_IMPACT
        ):
            raise ValueError(
                f"Invalid "
                f"SSVC_TECHNICAL_IMPACT={value}"
            )

        db_updates[
            "ssvc_technical_impact"
        ] = value

    return (
        vector_updates,
        db_updates,
    )


# ============================================================
# LOAD EXISTING CVE DATA
# ============================================================

def load_cves(cursor):

    data = {}

    for (
        cve_id,
        latest,
        v40,
        v31,
        v30,
        v2
    ) in cursor.execute(
        """
        SELECT
            cve_id,
            cvss_latest_vector,
            cvss_v40_vector,
            cvss_v31_vector,
            cvss_v30_vector,
            cvss_v2_vector
        FROM cve_unified
        """
    ):

        data[cve_id] = {
            "latest": latest,
            "cvss_v40_vector": v40,
            "cvss_v31_vector": v31,
            "cvss_v30_vector": v30,
            "cvss_v2_vector": v2,
        }

    return data


# ============================================================
# MAIN IMPORT
# ============================================================

def import_cti(
    cwd,
    db_path,
):

    cti_dir = find_cti_dir(cwd)

    if cti_dir is None:

        raise RuntimeError(
            f"CTI directory "
            f"not found under {cwd}"
        )

    cti_files = collect_cti_files(
        cti_dir
    )

    gv.logger.info(
        f"Discovered "
        f"{len(cti_files):,} "
        f"CTI files"
    )

    conn = sqlite3.connect(
        db_path
    )

    conn.execute(
        "PRAGMA journal_mode=WAL"
    )

    conn.execute(
        "PRAGMA synchronous=NORMAL"
    )

    cursor = conn.cursor()

    gv.logger.info(
        "Loading CVE lookup "
        "from database..."
    )

    cve_lookup = load_cves(
        cursor
    )

    gv.logger.info(
        f"Loaded "
        f"{len(cve_lookup):,} "
        f"database CVEs"
    )

    updates = []

    failures = 0
    processed = 0

    for (
        cve_id,
        path,
    ) in cti_files.items():

        processed += 1

        try:

            db_row = cve_lookup.get(cve_id)

            if db_row is None:
                continue

            current_vector = db_row["latest"]

            if current_vector is None:
                continue

            (
                vector_updates,
                db_updates,
            ) = parse_cti_file(path)
            vector_version = get_vector_version(
                current_vector
            )

            if vector_version is None:
                raise ValueError(
                    f"Unable to determine CVSS version "
                    f"for {cve_id}"
                )

            allowed_metrics = (
                VALID_METRICS_BY_VERSION[
                    vector_version
                ]
            )

            for metric in vector_updates:

                if metric not in allowed_metrics:

                    raise ValueError(
                        f"{metric} is not valid for "
                        f"{vector_version}"
                    )

            new_vector = (
                current_vector
            )

            if (
                new_vector
                and vector_updates
            ):

                for (
                    metric,
                    value,
                ) in (
                    vector_updates.items()
                ):

                    new_vector = (
                        replace_metric(
                            new_vector,
                            metric,
                            value,
                        )
                    )

            target_column = get_vector_column(
                vector_version
            )

            updates.append(
                (
                    new_vector,

                    target_column,
                    new_vector,

                    target_column,
                    new_vector,

                    target_column,
                    new_vector,

                    target_column,
                    new_vector,

                    db_updates.get(
                        "ssvc_exploitable"
                    ),

                    db_updates.get(
                        "ssvc_exploitable"
                    ),

                    db_updates.get(
                        "ssvc_automatable"
                    ),

                    db_updates.get(
                        "ssvc_technical_impact"
                    ),

                    cve_id,
                )
            )

        except Exception as exc:

            failures += 1

            gv.logger.info(
                f"[ERROR] "
                f"{path.name}: "
                f"{exc}"
            )

    gv.logger.info(
        f"Prepared "
        f"{len(updates):,} "
        f"database updates"
    )

    update_sql = """
    UPDATE cve_unified
    SET

        cvss_latest_vector =
            COALESCE(
                ?,
                cvss_latest_vector
            ),

        cvss_v40_vector =
            CASE
                WHEN ? = 'cvss_v40_vector'
                THEN ?
                ELSE cvss_v40_vector
            END,

        cvss_v31_vector =
            CASE
                WHEN ? = 'cvss_v31_vector'
                THEN ?
                ELSE cvss_v31_vector
            END,

        cvss_v30_vector =
            CASE
                WHEN ? = 'cvss_v30_vector'
                THEN ?
                ELSE cvss_v30_vector
            END,

        cvss_v2_vector =
            CASE
                WHEN ? = 'cvss_v2_vector'
                THEN ?
                ELSE cvss_v2_vector
            END,

        ssvc_exploitable =
            COALESCE(
                ?,
                ssvc_exploitable
            ),

        is_exploitable =
            CASE
                WHEN ? IN ('poc', 'active')
                THEN 'True'
                ELSE is_exploitable
            END,

        ssvc_automatable =
            COALESCE(
                ?,
                ssvc_automatable
            ),

        ssvc_technical_impact =
            COALESCE(
                ?,
                ssvc_technical_impact
            )

    WHERE cve_id = ?
    """

    total_batches = (
        len(updates)
        + BATCH_SIZE
        - 1
    ) // BATCH_SIZE

    for batch_num, start in enumerate(
        range(
            0,
            len(updates),
            BATCH_SIZE
        ),
        start=1
    ):

        batch = updates[
            start:
            start + BATCH_SIZE
        ]

        cursor.executemany(
            update_sql,
            batch,
        )

        conn.commit()

        gv.logger.info(
            f"Committed batch "
            f"{batch_num:,}"
            f"/"
            f"{total_batches:,}"
        )

    conn.close()

    gv.logger.info("")
    gv.logger.info("Import complete")
    gv.logger.info(
        f"Processed: "
        f"{processed:,}"
    )
    gv.logger.info(
        f"Updated: "
        f"{len(updates):,}"
    )
    gv.logger.info(
        f"Failures: "
        f"{failures:,}"
    )


# ============================================================
# ENTRY
# ============================================================

if __name__ == "__main__":

    cwd = Path.cwd()

    import_cti(
        cwd=cwd,
        db_path=DB_PATH,
    )
