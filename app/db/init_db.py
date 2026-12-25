"""Database initialization and LogHub catalog seeding helpers."""

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.database import Base, get_engine, get_session_factory
from app.db.models import Dataset


def get_official_loghub_catalog() -> list[dict]:
    """Return official LogHub dataset manifest derived from logpai/loghub and Zenodo 10.5281/zenodo.1144100.

    Download URLs and checksums are resolved dynamically against the Zenodo record API
    when refreshing metadata; baseline sample URLs point to official logpai/loghub 2k logs.
    """
    zenodo_record = "https://zenodo.org/records/8196385/files"
    github_raw = "https://raw.githubusercontent.com/logpai/loghub/master"
    return [
        {
            "name": "HDFS_v1",
            "category": "Distributed Systems",
            "description": "Hadoop Distributed File System log (38.7h, 11,175,629 lines, labeled blocks).",
            "source_url": f"{zenodo_record}/HDFS_v1.zip?download=1",
            "sample_url": f"{github_raw}/HDFS/HDFS_2k.log",
            "archive_filename": "HDFS_v1.zip",
            "size_bytes": 1578400000,
            "is_labeled": True,
        },
        {
            "name": "HDFS_v2",
            "category": "Distributed Systems",
            "description": "Large-scale HDFS cluster log (71,118,073 lines, unlabeled).",
            "source_url": f"{zenodo_record}/HDFS_v2.zip?download=1",
            "sample_url": f"{github_raw}/HDFS/HDFS_2k.log",
            "archive_filename": "HDFS_v2.zip",
            "size_bytes": 17244000000,
            "is_labeled": False,
        },
        {
            "name": "HDFS_v3",
            "category": "Distributed Systems",
            "description": "Instrumented HDFS TraceBench log (14,778,079 lines, labeled).",
            "source_url": f"{zenodo_record}/HDFS_v3_TraceBench.zip?download=1",
            "sample_url": f"{github_raw}/HDFS/HDFS_2k.log",
            "archive_filename": "HDFS_v3_TraceBench.zip",
            "size_bytes": 3178000000,
            "is_labeled": True,
        },
        {
            "name": "Hadoop",
            "category": "Distributed Systems",
            "description": "Hadoop MapReduce job logs with failure injection (394,308 lines).",
            "source_url": f"{zenodo_record}/Hadoop.zip?download=1",
            "sample_url": f"{github_raw}/Hadoop/Hadoop_2k.log",
            "archive_filename": "Hadoop.zip",
            "size_bytes": 50970000,
            "is_labeled": True,
        },
        {
            "name": "Spark",
            "category": "Distributed Systems",
            "description": "Apache Spark cluster job logs (2.75 GiB).",
            "source_url": f"{zenodo_record}/Spark.tar.gz?download=1",
            "sample_url": f"{github_raw}/Spark/Spark_2k.log",
            "archive_filename": "Spark.tar.gz",
            "size_bytes": 2952790000,
            "is_labeled": False,
        },
        {
            "name": "Zookeeper",
            "category": "Distributed Systems",
            "description": "Apache ZooKeeper service coordination logs (26.7d, 74,380 lines).",
            "source_url": f"{zenodo_record}/Zookeeper.tar.gz?download=1",
            "sample_url": f"{github_raw}/Zookeeper/Zookeeper_2k.log",
            "archive_filename": "Zookeeper.tar.gz",
            "size_bytes": 10433000,
            "is_labeled": False,
        },
        {
            "name": "OpenStack",
            "category": "Distributed Systems",
            "description": "OpenStack cloud infrastructure logs with failure injection (207,820 lines).",
            "source_url": f"{zenodo_record}/OpenStack.tar.gz?download=1",
            "sample_url": f"{github_raw}/OpenStack/OpenStack_2k.log",
            "archive_filename": "OpenStack.tar.gz",
            "size_bytes": 61457000,
            "is_labeled": True,
        },
        {
            "name": "BGL",
            "category": "Supercomputers",
            "description": "Blue Gene/L supercomputer logs (214.7d, 4,747,963 lines, labeled).",
            "source_url": f"{zenodo_record}/BGL.zip?download=1",
            "sample_url": f"{github_raw}/BGL/BGL_2k.log",
            "archive_filename": "BGL.zip",
            "size_bytes": 743190000,
            "is_labeled": True,
        },
        {
            "name": "HPC",
            "category": "Supercomputers",
            "description": "High-performance computing cluster node logs (32.00 MiB).",
            "source_url": f"{zenodo_record}/HPC.zip?download=1",
            "sample_url": f"{github_raw}/HPC/HPC_2k.log",
            "archive_filename": "HPC.zip",
            "size_bytes": 33554432,
            "is_labeled": False,
        },
        {
            "name": "Thunderbird",
            "category": "Supercomputers",
            "description": "Thunderbird supercomputer log (244d, 211,212,192 lines, labeled).",
            "source_url": f"{zenodo_record}/Thunderbird.tar.gz?download=1",
            "sample_url": f"{github_raw}/Thunderbird/Thunderbird_2k.log",
            "archive_filename": "Thunderbird.tar.gz",
            "size_bytes": 31782757000,
            "is_labeled": True,
        },
        {
            "name": "Windows",
            "category": "Operating Systems",
            "description": "Windows CBS event logs (226.7d, 114,608,388 lines).",
            "source_url": f"{zenodo_record}/Windows.tar.gz?download=1",
            "sample_url": f"{github_raw}/Windows/Windows_2k.log",
            "archive_filename": "Windows.tar.gz",
            "size_bytes": 28013900000,
            "is_labeled": False,
        },
        {
            "name": "Linux",
            "category": "Operating Systems",
            "description": "Linux system syslog messages (2.25 MiB).",
            "source_url": f"{zenodo_record}/Linux.tar.gz?download=1",
            "sample_url": f"{github_raw}/Linux/Linux_2k.log",
            "archive_filename": "Linux.tar.gz",
            "size_bytes": 2359296,
            "is_labeled": False,
        },
        {
            "name": "Mac",
            "category": "Operating Systems",
            "description": "macOS system logs (16.09 MiB).",
            "source_url": f"{zenodo_record}/Mac.tar.gz?download=1",
            "sample_url": f"{github_raw}/Mac/Mac_2k.log",
            "archive_filename": "Mac.tar.gz",
            "size_bytes": 16871587,
            "is_labeled": False,
        },
        {
            "name": "Android_v1",
            "category": "Mobile Systems",
            "description": "Android framework system logs v1 (1,555,005 lines).",
            "source_url": f"{zenodo_record}/Android_v1.zip?download=1",
            "sample_url": f"{github_raw}/Android/Android_2k.log",
            "archive_filename": "Android_v1.zip",
            "size_bytes": 192277000,
            "is_labeled": False,
        },
        {
            "name": "Android_v2",
            "category": "Mobile Systems",
            "description": "Android framework system logs v2 (3.38 GiB).",
            "source_url": f"{zenodo_record}/Android_v2.zip?download=1",
            "sample_url": f"{github_raw}/Android/Android_2k.log",
            "archive_filename": "Android_v2.zip",
            "size_bytes": 3629247000,
            "is_labeled": False,
        },
        {
            "name": "HealthApp",
            "category": "Standalone Software",
            "description": "Mobile health application logs (10.5d, 253,395 lines).",
            "source_url": f"{zenodo_record}/HealthApp.tar.gz?download=1",
            "sample_url": f"{github_raw}/HealthApp/HealthApp_2k.log",
            "archive_filename": "HealthApp.tar.gz",
            "size_bytes": 23530000,
            "is_labeled": False,
        },
        {
            "name": "Apache",
            "category": "Server Applications",
            "description": "Apache HTTP server error logs (~56,481 lines).",
            "source_url": f"{zenodo_record}/Apache.tar.gz?download=1",
            "sample_url": f"{github_raw}/Apache/Apache_2k.log",
            "archive_filename": "Apache.tar.gz",
            "size_bytes": None,
            "is_labeled": False,
        },
        {
            "name": "OpenSSH",
            "category": "Server Applications",
            "description": "OpenSSH server authentication and session logs (28.4d, 655,146 lines).",
            "source_url": f"{zenodo_record}/SSH.tar.gz?download=1",
            "sample_url": f"{github_raw}/OpenSSH/OpenSSH_2k.log",
            "archive_filename": "SSH.tar.gz",
            "size_bytes": 73421000,
            "is_labeled": False,
        },
        {
            "name": "Proxifier",
            "category": "Standalone Software",
            "description": "Proxifier proxy client connection logs (21,329 lines).",
            "source_url": f"{zenodo_record}/Proxifier.tar.gz?download=1",
            "sample_url": f"{github_raw}/Proxifier/Proxifier_2k.log",
            "archive_filename": "Proxifier.tar.gz",
            "size_bytes": 2537553,
            "is_labeled": False,
        },
    ]


def seed_loghub_datasets(db: Session) -> int:
    """Insert missing LogHub dataset rows without overwriting existing download states."""
    inserted = 0
    for item in get_official_loghub_catalog():
        existing = db.query(Dataset).filter(Dataset.name == item["name"]).first()
        if existing is None:
            db.add(Dataset(**item))
            inserted += 1
    db.commit()
    return inserted


def init_database(seed_datasets: bool = True) -> None:
    """Ensure workspace folders, create all database tables, and seed dataset catalog."""
    settings = get_settings()
    settings.ensure_directories()
    engine = get_engine()
    Base.metadata.create_all(bind=engine)
    if seed_datasets:
        factory = get_session_factory()
        with factory() as db:
            seed_loghub_datasets(db)
