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
        # Configure the actual application constants before startup.
        from app import config, db, security
        settings = {
            "DB_PATH": cls.root / "app.db",
            "FILES_DIR": cls.root / "stored_files",
            "TEMP_DIR": cls.root / "tmp_transfers",
            "KEYS_DIR": cls.root / "keys",
            "SERVER_PRIVATE_KEY_PATH": cls.root / "keys" / "server_private.asc",
            "SERVER_PUBLIC_KEY_PATH": cls.root / "keys" / "server_public.asc",
            "JWT_SECRET": secrets.token_hex(32),
            "AGENT_REGISTRATION_TOKEN": secrets.token_hex(32),
        }
        cls.registration_token = settings["AGENT_REGISTRATION_TOKEN"]
        for name, value in settings.items():
            cls.enterClassContext(patch.object(config, name, value))
        cls.enterClassContext(patch.object(db, "DB_PATH", settings["DB_PATH"]))
        cls.enterClassContext(patch.object(security, "JWT_SECRET", settings["JWT_SECRET"]))

        from app import main, openpgp_utils, services
        from app.routers import agent_control, files, nodes
        for module in (main, openpgp_utils, services, agent_control, files, nodes):
            for name, value in settings.items():
                if hasattr(module, name):
                    cls.enterClassContext(patch.object(module, name, value))
        cls.http = cls.enterClassContext(TestClient(main.app))

        # Replace seeded passwords in the isolated database only.
        from app.repositories import UserRepository
        from app.security import hash_password
        users = UserRepository()
        for role, username in (("ADMIN", "admin"), ("ORGADMIN", "orgadmin"),
                               ("EMPLOYEE", "employee1"), ("CLIENT", "client1")):
            user = users.get_by_username(username)
            users.set_password_hash(user["id"], hash_password(cls.credentials[role]))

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
            "X-Agent-Registration-Token": self.registration_token,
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
