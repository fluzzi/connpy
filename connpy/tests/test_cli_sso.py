import datetime
import os
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import yaml

from connpy.cli.sso_handler import SSOHandler
from connpy.configfile import configfile
from connpy.server_config import ServerConfig

_UTC = datetime.timezone.utc  # noqa: UP017
_FAST_KDF = {"time_cost": 1, "memory_cost": 8192, "parallelism": 1}


def _make_local_app(tmp_path):
    srv_root = tmp_path / "srv"
    srv_root.mkdir(parents=True, exist_ok=True)
    personal_cfg = configfile(conf=str(srv_root / "config.yaml"))
    srv_cfg = ServerConfig(str(srv_root), raise_on_error=True)
    srv_cfg.init_vault(passphrase="CorrectHorseVault99!", interactive=False, kdf_params=_FAST_KDF)
    srv_cfg.secret_store.unlock_with_passphrase("CorrectHorseVault99!", cache_session=False)
    kek_dir = tmp_path / "srv_kek"
    kek_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    kek_file = kek_dir / "kek.key"
    kek_file.write_text(os.urandom(32).hex(), encoding="ascii")
    os.chmod(kek_file, 0o600)
    srv_cfg.secret_store.enroll_k8s(str(kek_dir), config_obj=srv_cfg, interactive=False)
    srv_cfg.secret_store.lock(local_only=True)
    app = SimpleNamespace(
        config=personal_cfg,
        services=SimpleNamespace(mode="local", users=None),
        _deferred_remote_init_error=None,
    )
    return app, srv_root, personal_cfg


def test_sso_handler_add_provider_with_allowed_domains(tmp_path):
    app, srv_root, _ = _make_local_app(tmp_path)
    before_personal = (srv_root / "config.yaml").read_text()
    handler = SSOHandler(app)

    mock_answers = {
        "jwks_url": "https://accounts.google.com/.well-known/jwks.json",
        "secret": "my-secret-key",
        "username_claim": "email",
        "algorithms": "RS256, HS256",
        "allowed_domains": "yyy.com, company.org",
    }
    args_mock = MagicMock()
    args_mock.provider = "google"

    with patch("inquirer.prompt", return_value=mock_answers):
        handler.add_provider(args_mock)

    reloaded = ServerConfig(str(srv_root), raise_on_error=True)
    assert reloaded.state == "A"
    providers = reloaded.config.get("sso", {}).get("providers", {})
    assert "google" in providers
    google_cfg = providers["google"]
    assert google_cfg["jwks_url"] == "https://accounts.google.com/.well-known/jwks.json"
    assert google_cfg["secret"].startswith("enc:v2:")
    reloaded.secret_store.unlock_with_passphrase("CorrectHorseVault99!", cache_session=False)
    assert (
        reloaded.secret_store.decrypt(
            google_cfg["secret"],
            owner_scope="sso:google",
            field_type="sso.secret",
        )
        == "my-secret-key"
    )
    assert google_cfg["username_claim"] == "email"
    assert google_cfg["algorithms"] == ["RS256", "HS256"]
    assert google_cfg["allowed_domains"] == ["yyy.com", "company.org"]
    assert (srv_root / "config.yaml").read_text() == before_personal


def test_sso_handler_add_provider_allowed_domains_empty(tmp_path):
    app, srv_root, _ = _make_local_app(tmp_path)
    before_personal = (srv_root / "config.yaml").read_text()
    handler = SSOHandler(app)

    mock_answers = {
        "jwks_url": "https://accounts.google.com/.well-known/jwks.json",
        "secret": "",
        "username_claim": "sub",
        "algorithms": "RS256",
        "allowed_domains": "   ",
    }
    args_mock = MagicMock()
    args_mock.provider = "google"

    with patch("inquirer.prompt", return_value=mock_answers):
        handler.add_provider(args_mock)

    raw_srv = yaml.safe_load((srv_root / "server.yaml").read_text())
    google_cfg = raw_srv["sso"]["providers"]["google"]
    assert "allowed_domains" not in google_cfg
    assert (srv_root / "config.yaml").read_text() == before_personal
