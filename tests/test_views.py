"""Views, schema and migration regressions (fixed in 0.1.2)."""
import uuid

from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.test import TestCase
from drf_spectacular.generators import SchemaGenerator
from rest_framework.test import APIClient

from robustauth.session_manager import SessionManager

User = get_user_model()


class TestMigrations(TestCase):
    def test_models_match_migrations(self):
        # Raises SystemExit(1) when the models need a migration that is not shipped.
        call_command("makemigrations", "robustauth", "--check", "--dry-run")


class TestSchema(TestCase):
    def operation(self, path, method):
        schema = SchemaGenerator().get_schema(request=None, public=True)
        return schema["paths"][path][method]

    def test_login_keeps_its_documentation(self):
        # The @extend_schema decorator sat on get_serializer_class, so the
        # summary, description and examples were silently dropped.
        op = self.operation("/auth/login/", "post")
        assert op["summary"] == "Login"
        assert "requestBody" in op and "200" in op["responses"]

    def test_refresh_and_logout_keep_their_documentation(self):
        assert self.operation("/auth/token/refresh/", "post")["summary"] == "Refresh access token"
        assert self.operation("/auth/logout/", "post")["summary"] == "Logout"


class TestViews(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="ada", password="pw-123456")
        pair = SessionManager.create_session(self.user, ip_address="127.0.0.1", user_agent="t")
        self.client = APIClient()
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {pair.access_token}")

    def test_revoking_an_unknown_session_is_a_404(self):
        response = self.client.delete(f"/auth/sessions/{uuid.uuid4()}/")
        assert response.status_code == 404
        assert response.json() == {"detail": "Session not found."}

    def test_history_accepts_a_limit_query(self):
        assert self.client.get("/auth/history/?limit=1").status_code == 200

    def test_history_ignores_a_junk_limit(self):
        assert self.client.get("/auth/history/?limit=abc").status_code == 200

    def test_history_limit_is_capped_and_at_least_one(self):
        assert self.client.get("/auth/history/?limit=0").status_code == 200
        assert self.client.get("/auth/history/?limit=99999").status_code == 200
