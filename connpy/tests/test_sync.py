"""Tests for connpy.services.sync_service"""
import datetime
import json
import os
import sys
import warnings
import zipfile
from collections import namedtuple
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
import yaml
from Crypto.PublicKey import RSA

from connpy.auth_token_store import TokenStore
from connpy.configfile import configfile
from connpy.secret_store import (
    KEYBAG_FILENAME,
    VAULT_KEYSET_FILENAME,
    SecretStore,
    generate_node_unique_id,
)
from connpy.services import sync_service
from connpy.services.exceptions import (
    KeybagIntegrityError,
    LegacyCiphertextRejectedError,
)
from connpy.services.sync_service import PORTABLE_KEYBAG_FILENAME, SyncService

_UTC = datetime.timezone.utc  # noqa: UP017

@pytest.fixture
def mock_config():
    config = MagicMock()
    config.defaultdir = "/fake/dir"
    config.file = "/fake/dir/config.yaml"
    config.key = "/fake/dir/.osk"
    config.cachefile = "/fake/dir/.cache"
    config.fzf_cachefile = "/fake/dir/.fzf_cache"
    config.config = {"sync": True, "sync_remote": False}
    return config

class TestSyncService:
    def test_init(self, mock_config):
        s = SyncService(mock_config)
        assert s.sync_enabled is True
        assert s.token_file == os.path.join("/fake/dir", "gtoken.json")

    @patch("connpy.services.sync_service.Credentials")
    def test_get_credentials_success(self, MockCreds, tmp_path, mock_config):
        token_dir = tmp_path / "sync_dir"
        token_dir.mkdir(mode=0o700)
        os.chmod(token_dir, 0o700)
        mock_config.defaultdir = str(token_dir)
        token_file = token_dir / "gtoken.json"
        token_file.write_text('{"token": "abc", "refresh_token": "r"}', encoding="utf-8")
        os.chmod(token_file, 0o600)

        mock_cred_instance = MagicMock()
        mock_cred_instance.valid = True
        MockCreds.from_authorized_user_info.return_value = mock_cred_instance

        s = SyncService(mock_config)
        creds = s.get_credentials()
        assert creds == mock_cred_instance
        MockCreds.from_authorized_user_info.assert_called_once()

    def test_get_credentials_not_found(self, tmp_path, mock_config):
        token_dir = tmp_path / "missing_dir"
        token_dir.mkdir(mode=0o700)
        mock_config.defaultdir = str(token_dir)
        s = SyncService(mock_config)
        assert s.get_credentials() is None

    @patch("connpy.services.sync_service.zipfile.ZipFile")
    @patch("connpy.services.sync_service.os.path.exists")
    @patch("connpy.services.sync_service.os.path.basename")
    def test_compress_and_upload_local(self, mock_basename, mock_exists, MockZipFile, mock_config):
        mock_basename.return_value = "config.yaml"
        mock_exists.return_value = True
        s = SyncService(mock_config)

        # Mocking list_backups and upload_file to avoid real API calls
        s.list_backups = MagicMock(return_value=[])
        s.upload_file = MagicMock(return_value=True)

        zip_mock = MagicMock()
        MockZipFile.return_value.__enter__.return_value = zip_mock

        s.compress_and_upload()
        # Verify zip includes local config but NEVER includes .osk
        zip_mock.write.assert_called_once_with(s.config.file, "config.yaml")
        assert all(call.args[1] != ".osk" for call in zip_mock.write.call_args_list)

    @patch("connpy.services.sync_service.zipfile.ZipFile")
    @patch("connpy.services.sync_service.os.stat")
    @patch("connpy.services.sync_service.os.path.islink")
    @patch("connpy.services.sync_service.os.path.exists")
    @patch("connpy.services.sync_service.os.remove")
    def test_perform_restore(
        self, mock_remove, mock_exists, mock_islink, mock_stat, MockZipFile, mock_config
    ):
        import io
        import stat as stat_mod

        mock_islink.return_value = False
        mock_stat.return_value = os.stat_result(
            (stat_mod.S_IFREG | 0o600, 0, 0, 1, os.getuid(), os.getgid(), 128, 0, 0, 0)
        )

        # Mock exists to return False for caches during cleanup phase
        def exists_side_effect(path):
            if ".cache" in path or ".fzf_cache" in path:
                return False
            return True

        mock_exists.side_effect = exists_side_effect

        s = SyncService(mock_config)
        zip_mock = MagicMock()
        zip_mock.infolist.return_value = [
            SimpleNamespace(
                filename="config.yaml",
                file_size=64,
                external_attr=0,
                is_dir=lambda: False,
            ),
            SimpleNamespace(
                filename=".osk",
                file_size=32,
                external_attr=0,
                is_dir=lambda: False,
            ),
        ]
        zip_mock.open.return_value.__enter__.return_value = io.BytesIO(
            b"connections: {}\nprofiles: {}\nconfig: {}\n"
        )
        MockZipFile.return_value.__enter__.return_value = zip_mock

        assert s.perform_restore("/fake/zip.zip") is True
        zip_mock.extract.assert_not_called()

    def test_v2_compress_and_upload_filters_portable_slots_and_never_ships_osk(self, tmp_path):
        """Real v2 vault exports keybag.portable.json stripped of local keyring/k8s slots and never includes .osk."""
        d = tmp_path / "zk_up"
        d.mkdir(mode=0o700)
        bundle = SecretStore.build_initial_migration_bundle(
            dir_hash16="0" * 16,
            passphrase="TestPassphrase2026!",
            kdf_params={"time_cost": 1, "memory_cost": 8192, "parallelism": 1},
            include_keyring_slot=False,
        )
        (d / KEYBAG_FILENAME).write_text(json.dumps(bundle["keybag_dict"], indent=2))
        os.chmod(d / KEYBAG_FILENAME, 0o600)
        (d / VAULT_KEYSET_FILENAME).write_text(bundle["keyset_public_id"] + "\n")
        os.chmod(d / VAULT_KEYSET_FILENAME, 0o600)
        uid = generate_node_unique_id()
        cfg_doc = {
            "config": {"case": False, "idletime": 30, "fzf": False, "sync": True, "min_security_version": 2},
            "connections": {"n1": {"host": "10.0.0.1", "type": "connection", "protocol": "ssh", "password": "", "unique_id": uid}},
            "profiles": {"default": {"host": "", "protocol": "ssh", "password": ""}},
        }
        (d / "config.yaml").write_text(yaml.safe_dump(cfg_doc, sort_keys=False))
        os.chmod(d / "config.yaml", 0o600)
        cfg = configfile(conf=str(d / "config.yaml"))
        fake_kr = MagicMock()
        fake_kr.get_password.return_value = None
        with patch.object(TokenStore, "_get_secure_keyring_backend", return_value=fake_kr):
            cfg.secret_store.unlock_with_passphrase("TestPassphrase2026!", cache_session=False)
            cfg.secret_store.enroll_keyring(config_obj=cfg, interactive=False)
        assert any(s.get("type") == "keyring" for s in cfg.secret_store.read_keybag_public_header()["slots"])

        captured_entries: dict[str, bytes] = {}
        svc = SyncService(cfg)
        svc.list_backups = list

        def _cap_upload(zip_path, _ts):
            with zipfile.ZipFile(zip_path, "r") as zf:
                for n in zf.namelist():
                    captured_entries[n] = zf.read(n)
            return True

        svc.upload_file = _cap_upload
        assert svc.compress_and_upload() is True
        assert ".osk" not in captured_entries
        assert "config.yaml" in captured_entries
        assert PORTABLE_KEYBAG_FILENAME in captured_entries
        port_kb = json.loads(captured_entries[PORTABLE_KEYBAG_FILENAME].decode("utf-8"))
        assert all(s.get("type") in ("passphrase", "recovery") for s in port_kb["slots"])

    def test_branch0_v1_restore_and_v2_fail_closed_checks(self, tmp_path):
        """Branch 0 restores v1 backup keeping .osk; v2 rejects v1 restore & upload without keybag."""
        # Branch 0 v1 restore on real configfile preserves local .osk
        d1 = tmp_path / "v1_dir"
        d1.mkdir(mode=0o700)
        (d1 / ".osk").write_bytes(RSA.generate(1024).export_key("PEM"))
        os.chmod(d1 / ".osk", 0o600)
        cfg_v1 = configfile(conf=str(d1 / "config.yaml"), key=str(d1 / ".osk"))
        z1 = tmp_path / "v1_bak.zip"
        with zipfile.ZipFile(z1, "w") as zf:
            zf.writestr(
                "config.yaml",
                yaml.safe_dump(
                    {
                        "config": {"case": True, "idletime": 45},
                        "connections": {"v1h": {"host": "10.0.0.9", "type": "connection", "protocol": "ssh"}},
                        "profiles": {"default": {"host": "", "protocol": "ssh", "password": ""}},
                    },
                    sort_keys=False,
                ),
            )
            zf.writestr(".osk", b"OTHER-OSK-SHOULD-BE-SKIPPED")
        assert SyncService(cfg_v1).perform_restore(str(z1)) is True
        assert "v1h" in configfile(conf=str(d1 / "config.yaml"), key=str(d1 / ".osk")).connections
        assert b"OTHER-OSK" not in (d1 / ".osk").read_bytes()

        # v2 vault rejects v1 restore (missing keybag.portable.json) & missing keybag upload fails closed
        d2 = tmp_path / "v2_dir"
        d2.mkdir(mode=0o700)
        bundle = SecretStore.build_initial_migration_bundle(
            dir_hash16="0" * 16,
            passphrase="TestPassphrase2026!",
            kdf_params={"time_cost": 1, "memory_cost": 8192, "parallelism": 1},
            include_keyring_slot=False,
        )
        (d2 / KEYBAG_FILENAME).write_text(json.dumps(bundle["keybag_dict"]))
        os.chmod(d2 / KEYBAG_FILENAME, 0o600)
        (d2 / VAULT_KEYSET_FILENAME).write_text(bundle["keyset_public_id"] + "\n")
        os.chmod(d2 / VAULT_KEYSET_FILENAME, 0o600)
        (d2 / "config.yaml").write_text(
            yaml.safe_dump(
                {"config": {"min_security_version": 2}, "connections": {}, "profiles": {"default": {}}},
                sort_keys=False,
            )
        )
        os.chmod(d2 / "config.yaml", 0o600)
        cfg_v2 = configfile(conf=str(d2 / "config.yaml"))
        with pytest.raises(LegacyCiphertextRejectedError):
            SyncService(cfg_v2).perform_restore(str(z1))

        os.unlink(d2 / KEYBAG_FILENAME)
        with pytest.raises(KeybagIntegrityError):
            SyncService(cfg_v2).compress_and_upload()

    @patch.object(SyncService, "get_credentials")
    @patch("connpy.services.sync_service.build")
    def test_list_backups(self, mock_build, mock_get_credentials, mock_config):
        mock_get_credentials.return_value = MagicMock()
        mock_service = MagicMock()
        mock_build.return_value = mock_service
        
        mock_service.files().list().execute.return_value = {
            "files": [
                {"id": "1", "name": "backup1.zip", "appProperties": {"timestamp": "1000", "date": "2024"}}
            ]
        }
        
        s = SyncService(mock_config)
        files = s.list_backups()
        assert len(files) == 1
        assert files[0]["id"] == "1"
        assert files[0]["timestamp"] == "1000"

    def test_google_api_core_python_version_future_warning_is_silenced_and_idempotent(
        self,
    ):
        with warnings.catch_warnings(record=True) as recorded:
            warnings.resetwarnings()
            warnings.simplefilter("always")
            sync_service._silence_google_python_version_warning()
            sync_service._silence_google_python_version_warning()

            count = sum(
                1
                for f in warnings.filters
                if f[0] == "ignore"
                and f[2] is FutureWarning
                and getattr(f[1], "pattern", None)
                == sync_service._GOOGLE_PY_VERSION_WARNING_MESSAGE
                and getattr(f[3], "pattern", None)
                == sync_service._GOOGLE_PY_VERSION_WARNING_MODULE
            )
            assert count == 1

            warnings.warn_explicit(
                "You are using a Python version (3.11.2) which Google will stop supporting...",
                FutureWarning,
                filename="fake_file.py",
                lineno=1,
                module="google.api_core._python_version_support",
                registry={},
            )
            warnings.warn_explicit(
                "You are using a Python version (3.11.2)\nwhich Google will stop supporting...",
                FutureWarning,
                filename="fake_file.py",
                lineno=1,
                module="google.api_core._python_version_support",
                registry={},
            )
            assert len(recorded) == 0

            # 4 negative controls with registry={}
            warnings.warn_explicit(
                "Other deprecation",
                FutureWarning,
                filename="fake_file.py",
                lineno=1,
                module="google.api_core._python_version_support",
                registry={},
            )
            warnings.warn_explicit(
                "You are using a Python version (3.11.2) which Google will stop supporting...",
                FutureWarning,
                filename="fake_file.py",
                lineno=1,
                module="google.api_core.other",
                registry={},
            )
            warnings.warn_explicit(
                "You are using a Python version (3.11.2) which Google will stop supporting...",
                FutureWarning,
                filename="fake_file.py",
                lineno=1,
                module="other.module",
                registry={},
            )
            warnings.warn_explicit(
                "You are using a Python version (3.11.2) which Google will stop supporting...",
                DeprecationWarning,
                filename="fake_file.py",
                lineno=1,
                module="google.api_core._python_version_support",
                registry={},
            )
            assert len(recorded) == 4

    def test_real_google_api_core_check_python_version_is_silenced(self):
        pv_mod = pytest.importorskip("google.api_core._python_version_support")
        version_info_cls = namedtuple("version_info", ["major", "minor", "micro"])
        fake_sys = SimpleNamespace(
            version_info=version_info_cls(3, 11, 2),
            version="3.11.2",
        )
        with patch.object(pv_mod, "sys", fake_sys):
            with warnings.catch_warnings(record=True) as raw_recorded:
                warnings.resetwarnings()
                warnings.simplefilter("always")
                try:
                    pv_mod.check_python_version(today=datetime.date(2026, 10, 28))
                except (AttributeError, TypeError) as exc:
                    pytest.skip(f"Incompatible google-api-core internals: {exc}")
                if not any(issubclass(w.category, FutureWarning) for w in raw_recorded):
                    pytest.skip(
                        "Version table in installed google-api-core did not emit warning for 3.11.2 on 2026-10-28"
                    )

            with warnings.catch_warnings(record=True) as filtered_recorded:
                warnings.resetwarnings()
                warnings.simplefilter("always")
                sync_service._silence_google_python_version_warning()
                try:
                    pv_mod.check_python_version(today=datetime.date(2026, 10, 28))
                except (AttributeError, TypeError) as exc:
                    pytest.skip(f"Incompatible google-api-core internals: {exc}")
                assert len(filtered_recorded) == 0

    @pytest.mark.parametrize(
        "attr_name,module_name,target_attr",
        [(k, v[0], v[1]) for k, v in sync_service._GOOGLE_LAZY_IMPORTS.items()],
    )
    def test_getattr_lazy_symbols_reapply_filter_cache_and_unknown_raises(
        self, attr_name, module_name, target_attr
    ):
        had_attr = attr_name in sync_service.__dict__
        saved_val = sync_service.__dict__.get(attr_name)
        if had_attr:
            delattr(sync_service, attr_name)

        try:
            sentinel_obj = object()
            fake_mod = MagicMock(**{target_attr: sentinel_obj})
            with patch.dict(sys.modules, {module_name: fake_mod}):
                with warnings.catch_warnings(record=True) as recorded:
                    warnings.resetwarnings()
                    warnings.simplefilter("always")

                    resolved = getattr(sync_service, attr_name)
                    assert resolved is sentinel_obj
                    assert sync_service.__dict__[attr_name] is sentinel_obj

                    warnings.warn_explicit(
                        "You are using a Python version (3.11.2) which Google will stop supporting...",
                        FutureWarning,
                        filename="fake_file.py",
                        lineno=1,
                        module="google.api_core._python_version_support",
                        registry={},
                    )
                    assert len(recorded) == 0

                    warnings.warn_explicit(
                        "Unrelated future warning",
                        FutureWarning,
                        filename="other.py",
                        lineno=1,
                        module="other.module",
                        registry={},
                    )
                    assert len(recorded) == 1
        finally:
            if had_attr:
                setattr(sync_service, attr_name, saved_val)
            elif attr_name in sync_service.__dict__:
                delattr(sync_service, attr_name)

        with patch(
            "connpy.services.sync_service._silence_google_python_version_warning"
        ) as mock_silence:
            with pytest.raises(
                AttributeError,
                match="module 'connpy.services.sync_service' has no attribute 'non_existent_attr'",
            ):
                sync_service.__getattr__("non_existent_attr")
            mock_silence.assert_not_called()
            assert "non_existent_attr" not in sync_service.__dict__

    def test_v2_upload_includes_backup_manifest_app_properties_and_upload_before_prune(self, tmp_path):
        """SPEC-22: v2 compress_and_upload includes backup_manifest.json, <=124B appProperties, and uploads before pruning."""
        d = tmp_path / "zk_spec22"
        d.mkdir(mode=0o700)
        bundle = SecretStore.build_initial_migration_bundle(
            dir_hash16="0" * 16,
            passphrase="TestPassphrase2026!",
            kdf_params={"time_cost": 1, "memory_cost": 8192, "parallelism": 1},
            include_keyring_slot=False,
        )
        (d / KEYBAG_FILENAME).write_text(json.dumps(bundle["keybag_dict"], indent=2))
        os.chmod(d / KEYBAG_FILENAME, 0o600)
        (d / VAULT_KEYSET_FILENAME).write_text(bundle["keyset_public_id"] + "\n")
        os.chmod(d / VAULT_KEYSET_FILENAME, 0o600)
        uid = generate_node_unique_id()
        cfg_doc = {
            "config": {
                "case": False,
                "idletime": 30,
                "fzf": False,
                "sync": True,
                "min_security_version": 2,
                "sync_instance": "workstation-1",
                "sync_retention": 2,
            },
            "connections": {"n1": {"type": "connection", "host": "10.0.0.1", "unique_id": uid}},
            "profiles": {"default": {}},
        }
        (d / "config.yaml").write_text(yaml.safe_dump(cfg_doc, sort_keys=False))
        os.chmod(d / "config.yaml", 0o600)
        cfg = configfile(conf=str(d / "config.yaml"))
        svc = SyncService(cfg)

        events: list[str] = []
        uploaded_names: list[str] = []
        uploaded_props: list[dict[str, str]] = []

        fake_drive = MagicMock()
        existing_files = [
            {
                "id": "old_1",
                "name": "b1.zip",
                "appProperties": {
                    "timestamp": "100",
                    "date": "2024-01-01 00:00:00",
                    "schema": "2",
                    "scope": "local",
                    "sync_instance": "workstation-1",
                },
            },
            {
                "id": "old_2",
                "name": "b2.zip",
                "appProperties": {
                    "timestamp": "200",
                    "date": "2024-01-01 00:01:00",
                    "schema": "2",
                    "scope": "local",
                    "sync_instance": "workstation-1",
                },
            },
            {
                "id": "old_3",
                "name": "b3.zip",
                "appProperties": {
                    "timestamp": "300",
                    "date": "2024-01-01 00:02:00",
                    "schema": "2",
                    "scope": "local",
                    "sync_instance": "workstation-1",
                },
            },
        ]

        def _fake_create(body, media_body, fields):
            events.append("upload")
            uploaded_props.append(dict(body.get("appProperties") or {}))
            with zipfile.ZipFile(media_body._filename, "r") as zf:
                uploaded_names.extend(zf.namelist())
            existing_files.append(
                {
                    "id": "new_4",
                    "name": os.path.basename(media_body._filename),
                    "appProperties": dict(body.get("appProperties") or {}),
                }
            )
            return MagicMock(execute=lambda: {"id": "new_4"})

        def _fake_delete(fileId):
            events.append(f"delete:{fileId}")
            return MagicMock(execute=lambda: None)

        fake_drive.files.return_value.list.return_value.execute.return_value = {"files": existing_files}
        fake_drive.files.return_value.create.side_effect = _fake_create
        fake_drive.files.return_value.delete.side_effect = _fake_delete

        with (
            patch.object(svc, "get_credentials", return_value=MagicMock()),
            patch(
                "connpy.services.sync_service._get_google_libs",
                return_value=(
                    MagicMock(),
                    MagicMock(),
                    lambda *_a, **_kw: fake_drive,
                    MagicMock(),
                    MagicMock(),
                    lambda fp: SimpleNamespace(_filename=fp),
                    MagicMock(),
                    Exception,
                ),
            ),
        ):
            assert svc.compress_and_upload() is True

        assert sync_service.BACKUP_MANIFEST_FILENAME in uploaded_names
        assert events[0] == "upload"
        assert "delete:old_1" in events[1:]
        assert "delete:old_2" in events[1:]
        assert "delete:old_3" not in events
        assert "delete:new_4" not in events
        assert uploaded_props and all(
            len((k + v).encode("utf-8")) <= 124 for k, v in uploaded_props[0].items()
        )

