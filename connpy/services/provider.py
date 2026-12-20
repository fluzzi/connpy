import datetime
import inspect
from contextlib import suppress

from .exceptions import InvalidConfigurationError

_UTC = datetime.timezone.utc  # noqa: UP017


class RemoteStub:
    def __getattr__(self, name):
        raise NotImplementedError(
            "Remote mode (gRPC) is not yet available. "
            "Use local mode or wait for the gRPC implementation."
        )


class ServiceProvider:
    """Dynamic service backend. Transparently provides local or remote services."""

    def __init__(
        self,
        config,
        mode="local",
        remote_host=None,
        enforce_context: bool = True,
        *,
        allow_insecure_legacy: bool = False,
        is_remote_user_workspace: bool = False,
    ):
        from ..auth_utils import AuthAttemptTracker

        self.mode = mode
        self.config = config
        self.remote_host = remote_host
        self.enforce_context = bool(enforce_context)
        self.is_remote_user_workspace = bool(is_remote_user_workspace)
        from ..auth_token_store import resolve_allow_insecure_legacy

        self.allow_insecure_legacy = bool(
            allow_insecure_legacy or resolve_allow_insecure_legacy(config=config)
        )
        self.auth_tracker = AuthAttemptTracker()
        self.nodes = None
        self._system = None
        self._execution = None
        self._import_export = None
        self._sync = None
        self._users = None
        self._ai = None
        self._sftp = None
        self._completion = None
        self._channel = None
        self._raw_channel = None
        self._endpoint = None
        self._token_store = None
        self._on_remote_mutation = None
        self.set_enforce_context(self.enforce_context)

        if mode == "local":
            self._init_local()
        elif mode == "remote":
            self._init_remote()
        else:
            raise ValueError(f"Unknown service mode: {mode}")

    def set_enforce_context(self, enforce_context: bool) -> None:
        self.enforce_context = bool(enforce_context)
        if self.config is not None and not hasattr(self.config, "assert_called"):
            self.config._enforce_context = self.enforce_context
        for svc in (
            getattr(self, "nodes", None),
            self._execution,
            self._import_export,
        ):
            if svc is not None and hasattr(svc, "enforce_context"):
                svc.enforce_context = self.enforce_context
    
    def _init_local(self):
        from .config_service import ConfigService
        from .context_service import ContextService
        from .node_service import NodeService
        from .plugin_service import PluginService
        from .profile_service import ProfileService

        self.nodes = NodeService(self.config, enforce_context=self.enforce_context)
        self.profiles = ProfileService(self.config)
        self.config_svc = ConfigService(
            self.config,
            is_remote_user_workspace=self.is_remote_user_workspace,
        )
        self.plugins = PluginService(self.config)
        self.context = ContextService(self.config)

    def _init_remote(self):
        # Allow ConfigService to work locally so the user can revert the mode
        from .config_service import ConfigService
        from .context_service import ContextService

        self.config_svc = ConfigService(self.config)
        self.context = ContextService(self.config)

        if not self.remote_host:
            raise InvalidConfigurationError("Remote host must be specified in remote mode")

        from ..auth_token_store import TokenStore
        from ..grpc_layer import tls
        from ..grpc_layer.stubs import (
            AIStub,
            AuthStub,
            CompletionStub,
            ConfigStub,
            ExecutionStub,
            ImportExportStub,
            NodeStub,
            PluginStub,
            ProfileStub,
            SftpStub,
            SystemStub,
        )

        store = TokenStore.for_config(self.config)
        self._token_store = store
        channel, raw_channel, endpoint = tls.build_client_channel(
            self.remote_host,
            config=self.config,
            token_store=store,
            allow_insecure_legacy=self.allow_insecure_legacy,
        )
        self._channel = channel
        self._raw_channel = raw_channel
        self._endpoint = endpoint
        
        # Surgical fix: Keep ConfigService local for mode/theme management, 
        # but delegate encryption to the server stub.
        config_remote = ConfigStub(
            channel,
            remote_host=self.remote_host,
            on_remote_mutation=self._on_remote_mutation,
        )
        self.config_remote = config_remote
        self.config_svc.encrypt_password = config_remote.encrypt_password

        self.nodes = NodeStub(
            channel,
            remote_host=self.remote_host,
            config=self.config,
            on_remote_mutation=self._on_remote_mutation,
        )
        self.profiles = ProfileStub(
            channel,
            remote_host=self.remote_host,
            node_stub=self.nodes,
            on_remote_mutation=self._on_remote_mutation,
        )
        self.plugins = PluginStub(channel, remote_host=self.remote_host)
        self.ai = AIStub(channel, remote_host=self.remote_host)
        self.system = SystemStub(channel, remote_host=self.remote_host)
        self.execution = ExecutionStub(
            channel,
            remote_host=self.remote_host,
            config=self.config,
            node_stub=self.nodes,
        )
        self.import_export = ImportExportStub(
            channel,
            remote_host=self.remote_host,
            on_remote_mutation=self._on_remote_mutation,
        )
        self.auth = AuthStub(channel, remote_host=self.remote_host)
        self.sftp = SftpStub(channel, remote_host=self.remote_host)
        self.completion = CompletionStub(
            channel,
            remote_host=self.remote_host,
            on_remote_mutation=self._on_remote_mutation,
        )

    def set_remote_mutation_callback(self, callback) -> None:
        """Attach or clear the post-mutation callback across remote gRPC stubs."""
        self._on_remote_mutation = callback
        for stub_attr in ("nodes", "profiles", "import_export", "config_remote"):
            stub_obj = getattr(self, stub_attr, None)
            if stub_obj is not None and hasattr(stub_obj, "_on_remote_mutation"):
                stub_obj._on_remote_mutation = callback
        if self._completion is not None and hasattr(self._completion, "_on_remote_mutation"):
            self._completion._on_remote_mutation = callback

    @property
    def system(self):
        if self._system is None and self.mode == "local":
            from .system_service import SystemService
            self._system = SystemService(self.config)
        return self._system

    @system.setter
    def system(self, value):
        self._system = value

    @property
    def execution(self):
        if self._execution is None and self.mode == "local":
            from .execution_service import ExecutionService
            params = inspect.signature(ExecutionService.__init__).parameters
            kwargs = {}
            if "attempt_tracker" in params:
                kwargs["attempt_tracker"] = self.auth_tracker
            if "enforce_context" in params:
                kwargs["enforce_context"] = self.enforce_context
            self._execution = ExecutionService(self.config, **kwargs)
        return self._execution

    @execution.setter
    def execution(self, value):
        self._execution = value

    @property
    def import_export(self):
        if self._import_export is None and self.mode == "local":
            from .import_export_service import ImportExportService
            params = inspect.signature(ImportExportService.__init__).parameters
            if "enforce_context" in params:
                self._import_export = ImportExportService(
                    self.config, enforce_context=self.enforce_context
                )
            else:
                self._import_export = ImportExportService(self.config)
        return self._import_export

    @import_export.setter
    def import_export(self, value):
        self._import_export = value

    @property
    def sync(self):
        if self._sync is None:
            from .sync_service import SyncService
            self._sync = SyncService(self.config)
        return self._sync

    @sync.setter
    def sync(self, value):
        self._sync = value

    @property
    def users(self):
        if self._users is None and self.mode == "local":
            from .user_service import UserService
            self._users = UserService(self.config.defaultdir)
        return self._users

    @users.setter
    def users(self, value):
        self._users = value

    @property
    def ai(self):
        if self._ai is None and self.mode == "local":
            from .ai_service import AIService
            self._ai = AIService(self.config)
        return self._ai

    @ai.setter
    def ai(self, value):
        self._ai = value

    @property
    def sftp(self):
        if self._sftp is None and self.mode == "local":
            from .sftp_service import SftpService

            self._sftp = SftpService(self.config, auth_tracker=self.auth_tracker)
        return self._sftp

    @sftp.setter
    def sftp(self, value):
        self._sftp = value

    @property
    def completion(self):
        if self._completion is None and self.mode == "local":
            from .completion_service import CompletionService

            self._completion = CompletionService(self.config)
        return self._completion

    @completion.setter
    def completion(self, value):
        self._completion = value

    def close(self) -> None:
        """Close any underlying gRPC channel held by this provider."""
        if self._raw_channel is not None:
            with suppress(Exception):
                self._raw_channel.close()
            self._raw_channel = None
        self._channel = None
        if self._execution is not None and hasattr(self._execution, "close"):
            with suppress(Exception):
                self._execution.close()
        if self._sftp is not None and hasattr(self._sftp, "close"):
            with suppress(Exception):
                self._sftp.close()
        if self._completion is not None and hasattr(self._completion, "close"):
            with suppress(Exception):
                self._completion.close()
