import os
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient


class CoStorTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = TemporaryDirectory(prefix="costor-lr7-")
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name)
        cls.credentials = {
            name: secrets.token_urlsafe(24)
            for name in ("ADMIN", "ORGADMIN", "EMPLOYEE", "CLIENT")
        }
        env = patch.dict(os.environ, {
            "COSTOR_DATA_DIR": str(cls.root),
            "COSTOR_JWT_SECRET": secrets.token_hex(32),
            "AGENT_REGISTER_TOKEN": secrets.token_hex(32),
            **{f"COSTOR_{role}_PASSWORD": value for role, value in cls.credentials.items()},
        })
        env.start()
        cls.addClassCleanup(env.stop)
        from app.main import app
        cls.http = cls.enterClassContext(TestClient(app))

    def login(self, username="admin", role="ADMIN"):
        response = self.http.post("/auth/login", json={
            "username": username, "password": self.credentials[role],
        })
        self.assertEqual(response.status_code, 200, response.text)
        return {"Authorization": f"Bearer {response.json()['access_token']}"}

    def send(self, method, path, headers, payload):
        response = self.http.request(method, path, headers=headers, json=payload)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def test_password_hash_and_verification(self):
        from app.security import hash_password, verify_password
        value = secrets.token_urlsafe(20)
        encoded = hash_password(value)
        self.assertNotEqual(encoded, hash_password(value))
        self.assertTrue(verify_password(value, encoded))
        self.assertFalse(verify_password(value + "x", encoded))
        self.assertFalse(verify_password(value, "invalid"))

    def test_folder_path_normalization(self):
        from app.services import ACLService
        self.assertEqual(ACLService.normalize_folder_path("  docs/sub/  "), "/docs/sub")
        self.assertEqual(ACLService.normalize_folder_path("/"), "/")

    def test_login_profile_personal_resource_and_block(self):
        admin = self.login()
        value = secrets.token_urlsafe(20)
        user = self.send("POST", "/auth/users", admin, {
            "username": "lr7-user", "password": value, "role": "employee",
        })
        payload = {"username": user["username"], "password": value}
        login = self.http.post("/auth/login", json=payload)
        self.assertEqual(login.status_code, 200, login.text)
        headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
        self.assertEqual(self.http.get("/auth/me", headers=headers).json()["id"], user["id"])
        resources = self.send("GET", "/acl/resources", headers, None)
        self.assertIn(f"user.{user['id']}.personal", {row["code"] for row in resources})
        groups = self.send("GET", "/acl/groups", admin, None)
        self.assertIn(f"user.{user['id']}.group", {row["code"] for row in groups})
        self.send("POST", f"/auth/users/{user['id']}/block", admin, None)
        self.assertEqual(self.http.post("/auth/login", json=payload).status_code, 401)
        self.assertEqual(self.http.get("/auth/me", headers=headers).status_code, 401)
        self.send("POST", f"/auth/users/{user['id']}/unblock", admin, None)
        self.assertEqual(self.http.post("/auth/login", json=payload).status_code, 200)

    def test_group_inheritance_and_deny_precedence(self):
        admin = self.login()
        client = self.login("client1", "CLIENT")
        user_id = self.http.get("/auth/me", headers=client).json()["id"]
        resource = self.send("POST", "/acl/resources", admin, {
            "code": "lr7-acl", "name": "ACL test", "path": "/lr7-acl", "resource_type": "folder",
        })
        group = {"name": "ACL group", "group_type": "department"}
        parent = self.send("POST", "/acl/groups", admin, {**group, "code": "lr7-parent"})
        child = self.send("POST", "/acl/groups", admin, {
            **group, "code": "lr7-child", "parent_id": parent["id"],
        })
        self.send("POST", "/acl/groups/bind-user", admin, {"user_id": user_id, "group_id": child["id"]})
        permission = {"permission_code": "view", "resource_id": resource["id"]}
        self.send("POST", "/acl/permissions/grant", admin, {**permission, "group_id": parent["id"], "allow": True})
        self.assertIn(resource["id"], {row["id"] for row in self.send("GET", "/acl/resources", client, None)})
        self.send("POST", "/acl/permissions/grant", admin, {**permission, "group_id": child["id"], "allow": False})
        self.assertNotIn(resource["id"], {row["id"] for row in self.send("GET", "/acl/resources", client, None)})

    def test_resource_quota_and_folder(self):
        admin = self.login()
        resource = self.send("POST", "/acl/resources", admin, {
            "code": "lr7-quota", "name": "Quota test", "path": "/lr7-quota", "resource_type": "folder",
        })
        updated = self.send("PUT", f"/acl/resources/{resource['id']}", admin, {"size_limit_mb": 12})
        self.assertEqual(updated["size_limit_mb"], 12)
        folder = self.send("POST", "/acl/folders", admin, {
            "resource_id": resource["id"], "folder_path": "lab/",
        })
        response = self.http.get(f"/acl/resources/{resource['id']}/folders", headers=admin)
        self.assertEqual(response.status_code, 200)
        self.assertEqual([(row["id"], row["folder_path"]) for row in response.json()], [(folder["id"], "/lab")])

    def test_agent_registration_and_heartbeat(self):
        payload = {"name": "lr7-node", "host": "127.0.0.1", "port": 9000, "agent_public_key": "test placeholder"}
        reply = self.send("POST", "/agent/control/register", {
            "X-Agent-Registration-Token": os.environ["AGENT_REGISTER_TOKEN"],
        }, payload)
        self.assertTrue(self.send(
            "POST", "/agent/control/heartbeat", {"X-Agent-Token": reply["agent_token"]},
            {"os_type": "Linux", "disks": []},
        )["ok"])
        nodes = self.http.get("/nodes", headers=self.login()).json()
        self.assertTrue(next(node for node in nodes if node["id"] == reply["node_id"])["last_seen"])

    def test_audit_success_and_error_with_filter(self):
        self.assertEqual(self.http.get("/health").status_code, 200)
        self.assertEqual(self.http.get("/lr7-missing").status_code, 404)
        response = self.http.get("/admin/audit", headers=self.login(), params={"principal": "anon"})
        self.assertEqual(response.status_code, 200)
        records = response.json()["items"]
        events = {(row["meta"].get("path"), row["meta"].get("status_code")) for row in records}
        self.assertIn(("/health", 200), events)
        self.assertIn(("/lr7-missing", 404), events)
        self.assertTrue(all(row["actor_type"] == "anonymous" for row in records))
