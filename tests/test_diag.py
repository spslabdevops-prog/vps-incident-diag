import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import diag  # noqa: E402


class TestDiagParsers(unittest.TestCase):
    def test_apache_443_missing_catchall_detected(self):
        sample = """
VirtualHost configuration:
*:443                  is a NameVirtualHost
         default server customer-alpha.example (/www/server/panel/vhost/apache/customer-alpha.conf:1)
         port 443 namevhost customer-alpha.example (/www/server/panel/vhost/apache/customer-alpha.conf:1)
         port 443 namevhost customer-beta.example (/www/server/panel/vhost/apache/customer-beta.conf:1)
"""
        res = diag.parse_apache_vhost_output(sample)
        self.assertTrue(res["detected"])
        self.assertFalse(res["has_safe_catchall"])
        self.assertEqual(res["default_server"]["server_name"], "customer-alpha.example")
        self.assertEqual(res["vhost_count"], 2)

    def test_apache_443_safe_catchall_detected(self):
        sample = """
*:443                  is a NameVirtualHost
         default server _default_ (/etc/apache2/sites-enabled/000-default-ssl.conf:1)
         port 443 namevhost _default_ (/etc/apache2/sites-enabled/000-default-ssl.conf:1)
         port 443 namevhost app.example (/etc/apache2/sites-enabled/app.conf:1)
"""
        res = diag.parse_apache_vhost_output(sample)
        self.assertTrue(res["detected"])
        self.assertTrue(res["has_safe_catchall"])

    def test_nginx_443_default_server_detection(self):
        missing = "server {\n  listen 443 ssl http2;\n  server_name a.example;\n}\n"
        present = "server {\n  listen 443 ssl default_server;\n  return 444;\n}\n"
        self.assertFalse(diag.parse_nginx_config_text(missing)["has_default_server"])
        self.assertTrue(diag.parse_nginx_config_text(present)["has_default_server"])

    def test_php_fpm_systemd_policy_evaluation(self):
        raw = "Id=php-fpm-74.service\nActiveState=active\nSubState=running\nOOMPolicy=stop\nRestart=no\n"
        props = diag.parse_systemd_show(raw)
        issues = diag.evaluate_php_fpm_unit(props)
        self.assertEqual(len(issues), 2)
        self.assertTrue(any("OOMPolicy=stop" in msg for _, msg in issues))
        self.assertTrue(any("Restart=no" in msg for _, msg in issues))

        healthy_raw = "Id=php8.3-fpm.service\nActiveState=active\nSubState=running\nOOMPolicy=continue\nRestart=on-failure\n"
        self.assertEqual(diag.evaluate_php_fpm_unit(diag.parse_systemd_show(healthy_raw)), [])

    def test_access_log_top_ips_and_redaction(self):
        lines = [
            '203.0.113.10 - - [17/Dec/2026:01:00:01 +0700] "GET /wp-login.php HTTP/1.1" 404 123',
            '203.0.113.10 - - [17/Dec/2026:01:00:02 +0700] "GET /xmlrpc.php HTTP/1.1" 404 123',
            '198.51.100.7 - - [17/Dec/2026:01:00:03 +0700] "GET / HTTP/1.1" 503 0',
            '198.51.100.7 - - [17/Dec/2026:01:00:04 +0700] "GET / HTTP/1.1" 504 0',
            '192.0.2.5 - - [17/Dec/2026:01:00:05 +0700] "GET /health HTTP/1.1" 200 15',
        ]
        plain = diag.parse_access_log_lines(lines, top_n=5, redact=False)
        self.assertEqual(plain["total_404"], 2)
        self.assertEqual(plain["total_5xx"], 2)
        self.assertEqual(plain["top_404"][0], {"ip": "203.0.113.10", "count": 2})
        self.assertEqual(plain["top_5xx"][0], {"ip": "198.51.100.7", "count": 2})

        masked = diag.parse_access_log_lines(lines, top_n=5, redact=True)
        self.assertEqual(masked["top_404"][0]["ip"], "<IP_1>")
        self.assertNotIn("203.0.113.10", json.dumps(masked))
        self.assertNotIn("198.51.100.7", json.dumps(masked))

    def test_node_options_persistence_detection(self):
        lines = [
            "# benign comment NODE_OPTIONS=--require /tmp/evil.cjs",
            "export PATH=/usr/local/bin:$PATH",
            "export NODE_OPTIONS='--require /root/.config/configstore/.node_init.cjs'",
        ]
        hits = diag.parse_node_options_lines("/etc/profile", lines)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["line"], 3)

    def test_formatters_output_valid_markdown_and_json(self):
        sample_report = {
            "version": diag.VERSION,
            "host": "<HOST>",
            "os": "Linux 6.8",
            "timestamp_utc": "2026-12-20T00:00:00+00:00",
            "duration_ms": 42,
            "summary": {"alerts": 1, "warnings": 0, "ok": 3},
            "findings": [
                {"severity": "ALERT", "module": "vhost_443", "message": "Missing :443 default vhost"},
                {"severity": "OK", "module": "host", "message": "Load normal"},
            ],
            "modules": {
                "access_logs": {
                    "top_404": [{"ip": "<IP_1>", "count": 50}],
                    "top_5xx": [{"ip": "<IP_2>", "count": 12}],
                }
            },
        }
        md = diag.format_markdown(sample_report)
        self.assertIn("| **ALERT** | `vhost_443` |", md)
        self.assertIn("`<IP_1>` (50)", md)
        txt = diag.format_text(sample_report)
        self.assertIn("Alerts=1", txt)


if __name__ == "__main__":
    unittest.main()
