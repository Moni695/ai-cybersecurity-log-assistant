"""Unit tests for all log parsers, registry auto-detection, quality reports, and edge cases."""

from pathlib import Path

from app.parsers.registry import default_registry
from app.services.log_ingestion import ingest_log_file


SAMPLE_LINES = {
    "openssh.log": (
        "Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for invalid user admin from 173.234.31.186 port 38926 ssh2",
        "openssh",
    ),
    "apache.log": (
        "[Thu Jun 09 06:07:04 2005] [error] [client 222.166.160.184] Directory index forbidden by rule: /var/www/html/",
        "apache",
    ),
    "linux.log": (
        "Jun 14 15:16:01 combo sshd(pam_unix)[19939]: authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser= rhost=218.188.2.4  user=root",
        "linux",
    ),
    "windows.log": (
        "2016-09-28 04:30:30, Info                  CBS    Loaded Servicing Stack v6.1.7601.23505",
        "windows",
    ),
    "hdfs.log": (
        "081109 203615 148 INFO dfs.DataNode$DataXceiver: Receiving block blk_-1608999687919862906 src: /10.250.19.102:54106 dest: /10.250.19.102:50010",
        "hdfs",
    ),
    "bgl.log": (
        "KERNDTLB 1117838570 2005.06.03 R02-M1-N0-C:J12-U11 2005-06-03-15.42.50.363779 R02-M1-N0-C:J12-U11 RAS KERNEL FATAL data TLB error interrupt",
        "bgl",
    ),
    "hadoop.log": (
        "2015-10-18 18:01:47,978 INFO [main] org.apache.hadoop.mapreduce.v2.app.MRAppMaster: Created MRAppMaster",
        "hadoop",
    ),
    "spark.log": (
        "17/06/09 20:10:40 INFO executor.CoarseGrainedExecutorBackend: Registered signal handlers",
        "spark",
    ),
    "zookeeper.log": (
        "2015-07-29 17:41:44,747 - INFO  [QuorumPeer[myid=1]/0:0:0:0:0:0:0:0:2181:FastLeaderElection@774] - Notification time out: 3200",
        "zookeeper",
    ),
    "openstack.log": (
        "nova-api.log.1.2017-05-16_13:53:08 2017-05-16 00:00:00.008 25746 INFO nova.osapi_wsgi.server [req-1] 10.11.10.1 GET /v2 status: 200",
        "openstack",
    ),
}


def test_all_loghub_parsers_detect_and_parse(tmp_path: Path):
    for fname, (line, expected_parser) in SAMPLE_LINES.items():
        fpath = tmp_path / fname
        fpath.write_text(f"{line}\n{line}\n", encoding="utf-8")
        parser = default_registry.detect_parser(fpath)
        assert parser.name == expected_parser
        parsed = parser.parse_line(line, 1, expected_parser, fname)
        assert parsed is not None
        assert parsed.timestamp is not None
        assert parsed.event_template is not None

        if expected_parser == "bgl":
            assert parsed.ip_address is None
            assert parsed.username is None
            assert parsed.ground_truth_label == "anomaly:KERNDTLB"
        if expected_parser == "openssh":
            assert parsed.ip_address == "173.234.31.186"
            assert parsed.username == "admin"
            assert parsed.event_type == "auth_failure"


def test_csv_json_and_generic_ingestion_quality_and_duplicates(db_session, tmp_path: Path):
    # JSONL with one malformed line and one duplicate line
    jsonl_file = tmp_path / "events.jsonl"
    row1 = '{"timestamp":"2026-01-01T10:00:00Z","ip":"10.0.0.5","username":"alice","level":"ERROR","message":"Permission denied"}'
    jsonl_file.write_text(f"{row1}\n{row1}\nNOT_VALID_JSON\n", encoding="utf-8")

    q = ingest_log_file(db_session, jsonl_file, source_dataset="json_test")
    assert q["total_records"] == 3
    assert q["parsed_records"] == 2
    assert q["failed_records"] == 1
    assert q["duplicate_records"] == 1
    assert q["timestamp_coverage_pct"] == 100.0
    assert "ip_address" in q["extracted_fields"]

    # CSV parsing
    csv_file = tmp_path / "sample.csv"
    csv_file.write_text(
        "timestamp,ip,message,severity\n2026-01-01 11:00:00,192.168.1.9,Login failed,WARNING\n",
        encoding="utf-8",
    )
    q_csv = ingest_log_file(db_session, csv_file, source_dataset="csv_test")
    assert q_csv["detected_parser"] == "structured_csv"
    assert q_csv["parsed_records"] == 1

    # Empty file handling
    empty_file = tmp_path / "empty.log"
    empty_file.write_text("", encoding="utf-8")
    q_empty = ingest_log_file(db_session, empty_file, source_dataset="empty_test")
    assert q_empty["total_records"] == 0
    assert q_empty["parsed_records"] == 0
