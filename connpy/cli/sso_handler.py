import datetime
import os
import sys

import yaml

from .. import printer
from ..auth_token_store import _is_mock_obj
from ..secret_store import is_enc_v2_blob, validate_sso_provider_name
from ..server_config import ServerConfig
from ..services.exceptions import SecretFormatSkewError

_UTC = datetime.timezone.utc  # noqa: UP017


class SSOHandler:
    def __init__(self, app):
        self.app = app

    def _resolve_server_config(self) -> ServerConfig:
        server_root = os.path.abspath(str(self.app.config.defaultdir))
        users_svc = getattr(getattr(self.app, "services", None), "users", None)
        if (
            users_svc is not None
            and not _is_mock_obj(users_svc)
            and callable(getattr(users_svc, "has_mode_b_user_at_path", None))
        ):
            has_mode_b = users_svc.has_mode_b_user_at_path(server_root)
        else:
            from ..services.user_service import UserService

            has_mode_b = UserService(server_root).has_mode_b_user_at_path(server_root)
        return ServerConfig(server_root, has_mode_b_at_root=has_mode_b, raise_on_error=True)

    def dispatch(self, args):
        deferred_err = getattr(self.app, "_deferred_remote_init_error", None)
        if self.app.services.mode == "remote" or deferred_err is not None:
            printer.error("SSO management commands are only available in local/server-side mode.")
            sys.exit(1)

        # Parse actions from argparse mutually exclusive options
        if getattr(args, "add", None):
            args.action = "add"
            args.provider = args.add[0]
        elif getattr(args, "delete", None):
            args.action = "del"
            args.provider = args.delete[0]
        elif getattr(args, "list", False):
            args.action = "list"
        elif getattr(args, "show", None):
            args.action = "show"
            args.provider = args.show[0]

        action = getattr(args, "action", None)
        
        if action == "add":
            return self.add_provider(args)
        elif action == "del":
            return self.delete_provider(args)
        elif action == "list":
            return self.list_providers(args)
        elif action == "show":
            return self.show_provider(args)
        else:
            printer.error(f"Unknown action: {action}")
            sys.exit(1)

    def add_provider(self, args):
        import inquirer
        provider = args.provider
        srv_cfg = self._resolve_server_config()
        sso = srv_cfg.config.get("sso", {})
        providers = sso.get("providers", {})

        existing = providers.get(provider, {})
        if existing:
            printer.warning(f"SSO Provider '{provider}' already exists. Overwriting/Editing it.")
        
        # Interactive questionnaire
        questions = [
            inquirer.Text("jwks_url", message="JWKS URL (optional, press Enter to skip)", default=existing.get("jwks_url", "")),
            inquirer.Text("secret", message="Client Secret / Shared Secret (optional, press Enter to skip)", default=existing.get("secret", "")),
            inquirer.Text("username_claim", message="Username Claim", default=existing.get("username_claim", "sub")),
            inquirer.Text("algorithms", message="Algorithms (comma separated)", default=",".join(existing.get("algorithms", ["RS256"]))),
            inquirer.Text("allowed_domains", message="Allowed/Trusted Email Domains (comma separated, optional)", default=",".join(existing.get("allowed_domains", [])))
        ]
        
        answers = inquirer.prompt(questions)
        if not answers:
            printer.warning("Operation cancelled.")
            sys.exit(130)
            
        jwks_url = answers["jwks_url"].strip()
        secret = answers["secret"].strip()
        username_claim = answers["username_claim"].strip()
        algorithms_str = answers["algorithms"].strip()
        allowed_domains_str = answers.get("allowed_domains", "").strip()
        
        if not jwks_url and not secret:
            printer.error("You must configure either a JWKS URL or a Secret.")
            sys.exit(1)
            
        if not username_claim:
            printer.error("Username claim cannot be empty.")
            sys.exit(1)
            
        algorithms = [alg.strip() for alg in algorithms_str.split(",") if alg.strip()]
        if not algorithms:
            algorithms = ["RS256"]
            
        allowed_domains = [domain.strip() for domain in allowed_domains_str.split(",") if domain.strip()]

        provider_data = {
            "username_claim": username_claim,
            "algorithms": algorithms,
        }
        if jwks_url:
            provider_data["jwks_url"] = jwks_url
        if allowed_domains:
            provider_data["allowed_domains"] = allowed_domains

        def _mutator(doc, store):
            eff_secret = secret
            if eff_secret and not eff_secret.startswith("$") and not is_enc_v2_blob(eff_secret):
                validate_sso_provider_name(provider)
                if store is not None:
                    sealed = store.encrypt(
                        eff_secret,
                        owner_scope=f"sso:{provider}",
                        field_type="sso.secret",
                    )
                    if not is_enc_v2_blob(sealed):
                        raise SecretFormatSkewError("Expected enc:v2 envelope for SSO secret")
                    eff_secret = sealed
            entry = dict(provider_data)
            if eff_secret:
                entry["secret"] = eff_secret
            doc_sso = doc.setdefault("sso", {})
            doc_provs = doc_sso.setdefault("providers", {})
            doc_provs[provider] = entry
            return doc

        # Save server.yaml cleanly (bootstraps virgin root first; seals enc:v2 in server.keybag.json if active)
        try:
            srv_cfg.mutate(
                _mutator,
                unlock_vault=bool(secret and not secret.startswith("$")),
                interactive=sys.stdin.isatty(),
            )
            printer.success(f"SSO Provider '{provider}' saved successfully to server.yaml.")
        except Exception as e:  # noqa: BLE001
            printer.error(f"Failed to save SSO configuration: {e}")
            sys.exit(1)

    def delete_provider(self, args):
        provider = args.provider
        srv_cfg = self._resolve_server_config()
        sso = srv_cfg.config.get("sso", {})
        providers = sso.get("providers", {})

        if provider not in providers:
            printer.error(f"SSO Provider '{provider}' not found.")
            sys.exit(1)

        # Confirm delete
        import inquirer
        questions = [inquirer.Confirm("confirm", message=f"Are you sure you want to delete SSO Provider '{provider}'?", default=False)]
        answers = inquirer.prompt(questions)
        if not answers or not answers["confirm"]:
            printer.info("Delete cancelled.")
            return

        def _mutator(doc, _store):
            doc_provs = (doc.get("sso") or {}).get("providers") or {}
            doc_provs.pop(provider, None)
            return doc

        try:
            srv_cfg.mutate(_mutator)
            printer.success(f"SSO Provider '{provider}' deleted successfully from server.yaml.")
        except Exception as e:  # noqa: BLE001
            printer.error(f"Failed to save SSO configuration: {e}")
            sys.exit(1)

    def list_providers(self, args):
        srv_cfg = self._resolve_server_config()
        sso = srv_cfg.config.get("sso", {})
        providers = sso.get("providers", {})
        if not providers:
            printer.warning("No SSO providers configured.")
            return
            
        # Print list in YAML format
        providers_list = list(providers.keys())
        yaml_str = yaml.dump(providers_list, sort_keys=False, default_flow_style=False)
        printer.data("Configured SSO Providers", yaml_str)

    def show_provider(self, args):
        provider = args.provider
        srv_cfg = self._resolve_server_config()
        sso = srv_cfg.config.get("sso", {})
        providers = sso.get("providers", {})

        if provider not in providers:
            printer.error(f"SSO Provider '{provider}' not found.")
            sys.exit(1)

        data = providers[provider]
        
        # Mask client secret for display if it's sensitive and not an env var starting with $
        display_data = data.copy()
        secret = display_data.get("secret")
        if secret and not secret.startswith("$"):
            display_data["secret"] = "********"
            
        yaml_str = yaml.dump(display_data, sort_keys=False, default_flow_style=False)
        printer.data(f"SSO Provider: {provider}", yaml_str)
