"""Check exposed services and trust boundaries in the shipping Compose files."""

from pathlib import Path
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[1]


def compose(name):
    return yaml.safe_load((ROOT / name).read_text(encoding="utf-8"))


class ComposeTests(unittest.TestCase):
    def test_all_workers_and_the_web_service_mount_the_same_catalog(self):
        for file, names in [
            ("compose.yml", ["web"]), ("compose.linux.yml", ["worker"]),
            ("compose.web.yml", ["egress"]), ("compose.windows.yml", ["windows", "desktop"]),
            ("compose.cape.yml", ["cape"])
        ]:
            services = compose(file)["services"]
            for name in names:
                self.assertIn("${C4_ENVIRONMENTS_FILE:-./environments.json}:/app/environments.json:ro",
                              services[name]["volumes"])
        web = compose("compose.yml")["services"]["web"]
        self.assertEqual(web["environment"]["C4_EXPECTED_REVISION"], "${CONFIG_REVISION:?}")

    def test_oidc_group_is_required_and_only_the_proxy_can_supply_identity(self):
        env = compose("compose.yml")["services"]["auth"]["environment"]
        self.assertEqual(env["OAUTH2_PROXY_PROVIDER"], "oidc")
        self.assertEqual(env["OAUTH2_PROXY_ALLOWED_GROUPS"], "${OIDC_ALLOWED_GROUPS:?}")
        self.assertEqual(env["OAUTH2_PROXY_CODE_CHALLENGE_METHOD"], "S256")
        self.assertEqual(env["OAUTH2_PROXY_INSECURE_OIDC_SKIP_NONCE"], "false")
        self.assertEqual(env["OAUTH2_PROXY_REDIRECT_URL"], "https://${HOSTNAME_C4:?}/oauth2/callback")
        nginx = (ROOT / "nginx.conf").read_text(encoding="utf-8")
        for location in ("location / {", "location /api/ {"):
            block = nginx.split(location, 1)[1].split("\n    }", 1)[0]
            self.assertIn("auth_request /oauth2/auth;", block)
            self.assertIn("auth_request_set $subject $upstream_http_x_auth_request_user;", block)
            self.assertIn("proxy_set_header X-C4-Subject $subject;", block)
            self.assertIn('proxy_set_header Authorization "";', block)
            self.assertIn('proxy_set_header Cookie "";', block)

    def test_only_proxy_publishes_and_interactive_linux_worker_uses_kvm(self):
        stack = compose("compose.yml")
        services = stack["services"]
        self.assertEqual({name for name, service in services.items() if service.get("ports")}, {"proxy"})
        self.assertFalse(any(service.get("devices") for service in services.values()))
        linux = compose("compose.linux.yml")["services"]
        self.assertEqual({name for name, service in linux.items() if service.get("devices")}, {"worker"})
        worker = linux["worker"]
        self.assertEqual(worker["network_mode"], "none")
        self.assertEqual(worker["devices"], ["/dev/kvm:/dev/kvm:rw"])
        self.assertEqual(worker["cap_drop"], ["ALL"])
        self.assertTrue(worker["read_only"])
        self.assertNotIn("environment", worker)
        self.assertNotIn("privileged", worker)
        self.assertEqual(worker["volumes"], ["broker:/broker:ro", "./boot:/app/boot:ro",
                                             "${C4_ENVIRONMENTS_FILE:-./environments.json}:/app/environments.json:ro"])
        self.assertEqual(services["web"]["networks"], ["backend"])
        self.assertTrue(stack["networks"]["backend"]["internal"])
        self.assertNotIn("docker.sock", str(services))

    def test_optional_transports_are_separate_from_the_browser_and_kvm(self):
        guest = compose("compose.web.yml")["services"]
        self.assertEqual(guest["worker"]["network_mode"], "service:egress")
        self.assertEqual(guest["worker"]["volumes"], ["policy:/policy:ro"])
        self.assertEqual(guest["worker"]["depends_on"]["egress"]["condition"], "service_healthy")
        self.assertEqual(guest["egress"]["cap_add"], ["NET_ADMIN"])
        self.assertEqual(guest["egress"]["networks"], ["guests"])
        self.assertNotIn("devices", guest["egress"])
        windows = compose("compose.windows.yml")["services"]
        self.assertEqual(windows["desktop"]["network_mode"], "none")
        self.assertEqual(windows["desktop"]["cap_drop"], ["ALL"])
        self.assertNotIn("windows-broker", str(windows["desktop"]))
        for service in [*guest.values(), *windows.values()]:
            self.assertNotIn("ports", service)
            self.assertNotIn("privileged", service)
            self.assertNotIn("docker.sock", str(service))
