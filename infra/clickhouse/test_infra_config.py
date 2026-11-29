"""Unit tests for ClickHouse OSS infrastructure configuration."""

from pathlib import Path
import re
import unittest
import xml.etree.ElementTree as ET


REPO_ROOT = Path(__file__).resolve().parents[2]
COMPOSE_FILE = REPO_ROOT / "docker-compose.yaml"
LIMITS_XML = REPO_ROOT / "infra" / "clickhouse" / "config.d" / "limits.xml"
INIT_SQL = REPO_ROOT / "infra" / "clickhouse" / "initdb.d" / "01_nextsocops.sql"
ENV_EXAMPLE = REPO_ROOT / ".env.example"


class ClickHouseInfraConfigTests(unittest.TestCase):
    def test_limits_xml_enforces_4gib_and_disables_noisy_system_logs(self) -> None:
        self.assertTrue(LIMITS_XML.is_file(), f"Missing {LIMITS_XML}")
        tree = ET.parse(LIMITS_XML)
        root = tree.getroot()
        self.assertEqual(root.tag, "clickhouse")

        max_mem = root.findtext("max_server_memory_usage")
        self.assertIsNotNone(max_mem)
        self.assertEqual(int(max_mem.strip()), 4 * 1024 * 1024 * 1024)

        mark_cache = root.findtext("mark_cache_size")
        self.assertIsNotNone(mark_cache)
        self.assertEqual(int(mark_cache.strip()), 256 * 1024 * 1024)

        for tag in ("query_thread_log", "trace_log", "metric_log", "asynchronous_metric_log"):
            elem = root.find(tag)
            self.assertIsNotNone(elem, f"Missing <{tag} remove=\"1\"/> in limits.xml")
            self.assertEqual(elem.attrib.get("remove"), "1")

    def test_init_sql_defines_all_four_single_node_tables_without_replicated_engines(self) -> None:
        self.assertTrue(INIT_SQL.is_file(), f"Missing {INIT_SQL}")
        sql = INIT_SQL.read_text(encoding="utf-8")

        self.assertIn("CREATE DATABASE IF NOT EXISTS nextsocops;", sql)
        self.assertNotIn("Replicated", sql)

        expected_tables = {
            "findings": "ReplacingMergeTree(created_at)",
            "case_events": "ReplacingMergeTree(created_at)",
            "investigation_sources": "ReplacingMergeTree(retrieved_at)",
            "investigation_metrics": "ReplacingMergeTree(finished_at)",
        }
        for table, engine in expected_tables.items():
            pattern = rf"CREATE TABLE IF NOT EXISTS nextsocops\.{table}\b.*?ENGINE\s*=\s*{re.escape(engine)}"
            self.assertRegex(
                sql,
                re.compile(pattern, re.DOTALL),
                f"Expected DDL for nextsocops.{table} using {engine}",
            )

        self.assertIn("tokenbf_v1(32768, 3, 0)", sql)
        self.assertIn("bloom_filter(0.01)", sql)

    def test_compose_binds_all_service_ports_to_loopback_and_configures_clickhouse(self) -> None:
        self.assertTrue(COMPOSE_FILE.is_file(), f"Missing {COMPOSE_FILE}")
        compose_text = COMPOSE_FILE.read_text(encoding="utf-8")

        # Validate every published port mapping in docker-compose.yaml binds explicitly to 127.0.0.1:
        blocks = re.findall(r"^    ports:\n((?:      - [^\n]+\n)+)", compose_text, re.MULTILINE)
        port_lines = [line.strip()[2:].strip('"') for block in blocks for line in block.splitlines()]
        required_ports = {
            "127.0.0.1:${POSTGRES_PORT:-5432}:5432",
            "127.0.0.1:${KEYCLOAK_PORT:-8081}:8080",
            "127.0.0.1:3000:5173",
            "127.0.0.1:${CLICKHOUSE_HTTP_PORT:-8123}:8123",
            "127.0.0.1:${CLICKHOUSE_TCP_PORT:-9000}:9000",
        }
        for port_spec in required_ports:
            self.assertIn(port_spec, port_lines)
        for port_line in port_lines:
            if ":" in port_line:
                self.assertTrue(
                    port_line.startswith("127.0.0.1:"),
                    f"Port mapping must bind to 127.0.0.1: {port_line}",
                )

        self.assertIn("image: clickhouse/clickhouse-server:26.11.5.8-alpine", compose_text)
        self.assertIn("image: postgres:19.0-alpine", compose_text)
        self.assertIn("pgdata19:/var/lib/postgresql", compose_text)
        self.assertIn("CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT: \"1\"", compose_text)
        self.assertIn("chdata26:/var/lib/clickhouse", compose_text)
        self.assertIn("./infra/clickhouse/config.d/limits.xml:/etc/clickhouse-server/config.d/limits.xml:ro", compose_text)
        self.assertIn("./infra/clickhouse/initdb.d:/docker-entrypoint-initdb.d:ro", compose_text)
        self.assertIn("262144", compose_text)
        self.assertIn("clickhouse-client", compose_text)
        for volume in ("pgdata19", "chdata26"):
            self.assertIn(f"  {volume}:", compose_text.split("\nvolumes:\n")[1])

    def test_env_example_contains_clickhouse_defaults(self) -> None:
        self.assertTrue(ENV_EXAMPLE.is_file(), f"Missing {ENV_EXAMPLE}")
        env_text = ENV_EXAMPLE.read_text(encoding="utf-8")
        for line in (
            "ENABLE_CLICKHOUSE=true",
            "CLICKHOUSE_URL=http://127.0.0.1:8123",
            "CLICKHOUSE_DB=nextsocops",
            "CLICKHOUSE_USER=nextsocops",
            "CLICKHOUSE_PASSWORD=nextsocops",
        ):
            self.assertIn(line, env_text)


if __name__ == "__main__":
    unittest.main()
