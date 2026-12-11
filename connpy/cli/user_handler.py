import datetime
import getpass
import os
import sys

import yaml

from .. import printer
from ..services.exceptions import ConnpyError

_UTC = datetime.timezone.utc  # noqa: UP017

class UserHandler:
    def __init__(self, app):
        self.app = app

    def dispatch(self, args):
        deferred_err = getattr(self.app, "_deferred_remote_init_error", None)
        if self.app.services.mode == "remote" or deferred_err is not None:
            printer.error("User management commands are only available in local/server-side mode.")
            sys.exit(1)

        raw_add = getattr(args, "add", None)
        raw_del = getattr(args, "delete", None)
        raw_list = getattr(args, "list", False) is True
        raw_show = getattr(args, "show", None)
        raw_regen = getattr(args, "regen_password", None)
        raw_set_role = getattr(args, "set_role", None)
        is_add = isinstance(raw_add, (list, tuple)) and len(raw_add) > 0
        is_set_role = isinstance(raw_set_role, (list, tuple)) and len(raw_set_role) == 2

        # Parse actions from argparse mutually exclusive options
        if is_add:
            args.action = "add"
            args.username = raw_add[0]
        elif isinstance(raw_del, (list, tuple)) and len(raw_del) > 0:
            args.action = "del"
            args.username = raw_del[0]
        elif raw_list:
            args.action = "list"
        elif isinstance(raw_show, (list, tuple)) and len(raw_show) > 0:
            args.action = "show"
            args.username = raw_show[0]
        elif isinstance(raw_regen, (list, tuple)) and len(raw_regen) > 0:
            args.action = "regen_password"
            args.username = raw_regen[0]
        elif is_set_role:
            args.action = "set_role"
            args.username = raw_set_role[0]
            args.role = raw_set_role[1]

        action = getattr(args, "action", None)
        has_admin_flag = getattr(args, "admin", False) is True
        raw_path = getattr(args, "path", None)
        has_path_flag = isinstance(raw_path, (list, tuple, str)) and bool(raw_path)
        if action != "add" and (has_admin_flag or has_path_flag):
            printer.error("--admin and --path may only be used together with --add.")
            sys.exit(2)

        if action == "add":
            return self.add_user(args)
        elif action == "del":
            return self.delete_user(args)
        elif action == "list":
            return self.list_users(args)
        elif action == "show":
            return self.show_user(args)
        elif action == "regen_password":
            return self.regen_password(args)
        elif action == "set_role":
            return self.set_role(args)
        else:
            printer.error(f"Unknown action: {action}")
            sys.exit(1)

    def add_user(self, args):
        username = getattr(args, "username", None)
        if not username:
            printer.error("Username is required. Usage: connpy user --add <username>")
            sys.exit(1)

        custom_path = getattr(args, "path", None)
        if isinstance(custom_path, (list, tuple)):
            custom_path = custom_path[0] if custom_path else None
        elif not isinstance(custom_path, str):
            custom_path = None
        from ..services.user_service import DEFAULT_USER_ROLE

        role = "admin" if (getattr(args, "admin", False) is True) else DEFAULT_USER_ROLE

        try:
            password = getpass.getpass("Enter password for new user: ")
            if not password:
                printer.error("Password cannot be empty.")
                sys.exit(1)
            confirm = getpass.getpass("Confirm password: ")
            if password != confirm:
                printer.error("Passwords do not match.")
                sys.exit(1)
        except (KeyboardInterrupt, EOFError):
            printer.warning("\nOperation cancelled.")
            sys.exit(130)

        try:
            self.app.services.users.create_user(
                username,
                password,
                config_path=custom_path,
                role=role,
            )
            printer.success(f"User '{username}' created successfully (role: {role}).")
        except ConnpyError as e:
            printer.error(str(e))
            sys.exit(1)
        except ValueError as e:
            printer.error(str(e))
            sys.exit(1)
        except Exception as e:  # noqa: BLE001
            printer.error(f"Failed to create user: {e}")
            sys.exit(1)

    def delete_user(self, args):
        username = getattr(args, "username", None)
        if not username:
            printer.error("Username is required. Usage: connpy user --del <username>")
            sys.exit(1)

        try:
            was_last_admin = (
                bool(self.app.services.users.is_admin(username))
                and int(self.app.services.users.count_admins()) <= 1
            )
            self.app.services.users.delete_user(username)
            printer.success(f"User '{username}' deleted successfully.")
            if was_last_admin:
                printer.warning(
                    "Deleted user was the last 'admin' account; zero 'admin' accounts remain."
                )
        except ConnpyError as e:
            printer.error(str(e))
            sys.exit(1)
        except ValueError as e:
            printer.error(str(e))
            sys.exit(1)
        except Exception as e:  # noqa: BLE001
            printer.error(f"Failed to delete user: {e}")
            sys.exit(1)

    def set_role(self, args):
        from ..services.user_service import VALID_USER_ROLES

        username = getattr(args, "username", None)
        role = getattr(args, "role", None)
        if not username or not isinstance(role, str) or role not in VALID_USER_ROLES:
            printer.error(
                f"Usage: connpy user --set-role <username> <{'|'.join(sorted(VALID_USER_ROLES))}>"
            )
            sys.exit(2)
        try:
            prev_is_admin = bool(self.app.services.users.is_admin(username))
            self.app.services.users.set_role(username, role)
            printer.success(f"Updated role for '{username}' to '{role}'.")
            if prev_is_admin and role != "admin" and int(self.app.services.users.count_admins()) == 0:
                printer.warning(
                    "Zero 'admin' accounts remain in registry.yaml; grant admin locally before running remote admin operations."
                )
        except ConnpyError as e:
            printer.error(str(e))
            sys.exit(1)
        except ValueError as e:
            printer.error(str(e))
            sys.exit(1)
        except OSError as e:
            printer.error(f"Failed to update user role: {e}")
            sys.exit(1)

    def list_users(self, args):
        try:
            users = self.app.services.users.list_users()
            if not users:
                printer.warning("No users registered.")
                return
            
            # Format custom config path, falling back to computed default path instead of null/None
            formatted_users = []
            for u in users:
                formatted_u = u.copy()
                if not formatted_u.get("config_path"):
                    formatted_u["config_path"] = os.path.join(self.app.services.users.users_dir, formatted_u["username"])
                formatted_users.append(formatted_u)
            
            yaml_str = yaml.dump(formatted_users, sort_keys=False, default_flow_style=False)
            printer.data("Registered Users", yaml_str)
        except Exception as e:  # noqa: BLE001
            printer.error(f"Failed to list users: {e}")
            sys.exit(1)

    def show_user(self, args):
        username = getattr(args, "username", None)
        if not username:
            printer.error("Username is required. Usage: connpy user --show <username>")
            sys.exit(1)

        try:
            user = self.app.services.users.get_user(username)
            if not user:
                printer.error(f"User '{username}' not found.")
                sys.exit(1)
            
            # Hide the password hash from the CLI output for safety
            safe_user = {k: v for k, v in user.items() if k != "password_hash"}
            if not safe_user.get("config_path"):
                safe_user["config_path"] = os.path.join(self.app.services.users.users_dir, username)
            
            yaml_str = yaml.dump(safe_user, sort_keys=False, default_flow_style=False)
            printer.data(f"User: {username}", yaml_str)
        except ValueError as e:
            printer.error(str(e))
            sys.exit(1)
        except Exception as e:  # noqa: BLE001
            printer.error(f"Failed to retrieve user details: {e}")
            sys.exit(1)

    def regen_password(self, args):
        username = getattr(args, "username", None)
        if not username:
            printer.error("Username is required. Usage: connpy user --regen-password <username>")
            sys.exit(1)

        try:
            user = self.app.services.users.get_user(username)
            if not user:
                printer.error(f"User '{username}' not found.")
                sys.exit(1)
        except ValueError as e:
            printer.error(str(e))
            sys.exit(1)
        except Exception as e:  # noqa: BLE001
            printer.error(f"Failed to retrieve user details: {e}")
            sys.exit(1)

        try:
            new_password = getpass.getpass("Enter new password: ")
            if not new_password:
                printer.error("Password cannot be empty.")
                sys.exit(1)
            confirm = getpass.getpass("Confirm new password: ")
            if new_password != confirm:
                printer.error("Passwords do not match.")
                sys.exit(1)
        except (KeyboardInterrupt, EOFError):
            printer.warning("\nOperation cancelled.")
            sys.exit(130)

        try:
            self.app.services.users.admin_change_password(username, new_password)
            printer.success(f"Password for user '{username}' regenerated successfully.")
        except ValueError as e:
            printer.error(str(e))
            sys.exit(1)
        except Exception as e:  # noqa: BLE001
            printer.error(f"Failed to regenerate password: {e}")
            sys.exit(1)
